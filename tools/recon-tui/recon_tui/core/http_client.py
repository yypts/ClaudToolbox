"""统一 HTTP/TLS/WHOIS/TCP 客户端。

- 全项目只有本模块导入 urllib.request / socket / ssl 并发起网络请求。
- 每次请求前都通过 ScopeChecker 与 RateLimiter；重定向逐跳校验范围。
- 仅允许 GET 与 HEAD，绝不构造其他 HTTP 方法。
- 响应体只按需读取有限字节；不保存完整页面，不发送认证凭据。
"""
from __future__ import annotations

import http.client
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Iterable
from urllib.parse import urljoin, urlsplit

from .errors import AuthorizationError, ScopeViolation, StageCancelled
from .model import RateConfig
from .ratelimit import RateLimiter
from .safety import ALLOWED_HTTP_METHODS, assert_non_destructive_method
from .scope import ScopeChecker


@dataclass
class HttpResponse:
    request_url: str
    url: str
    status: int = 0
    reason: str = ""
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytes = b""
    truncated: bool = False
    redirects: list[dict[str, object]] = field(default_factory=list)
    blocked_redirect: str | None = None
    blocked_reason: str = ""
    method: str = "GET"
    elapsed_ms: int = 0
    error: str | None = None

    def header_values(self, name: str) -> list[str]:
        lname = name.lower()
        return [v for k, v in self.headers if k.lower() == lname]

    def header(self, name: str, default: str = "") -> str:
        values = self.header_values(name)
        return "; ".join(values) if values else default

    @property
    def content_type(self) -> str:
        return self.header("Content-Type", "")

    def text(self, encoding: str | None = None) -> str:
        ctype = self.content_type.lower()
        enc = encoding
        if not enc:
            if "charset=" in ctype:
                enc = ctype.split("charset=", 1)[1].split(";", 1)[0].strip().strip('"\'')
            else:
                enc = "utf-8"
        try:
            return self.body.decode(enc, errors="replace")
        except LookupError:
            return self.body.decode("utf-8", errors="replace")

    def headers_text(self, redact_header=None) -> str:
        lines = [f"{self.method} {self.url if self.status else self.request_url} -> {self.status} {self.reason}".rstrip()]
        for k, v in self.headers:
            if redact_header:
                v = redact_header(k, v)
            lines.append(f"{k}: {v}")
        if self.blocked_redirect:
            lines.append(f"[范围校验] 拒绝跟随重定向: {self.blocked_redirect} ({self.blocked_reason})")
        if self.error:
            lines.append(f"[错误] {self.error}")
        return "\n".join(lines)


@dataclass
class TlsFetchResult:
    url: str
    der_cert: bytes | None = None
    chain_der: list[bytes] = field(default_factory=list)
    tls_version: str = ""
    cipher: str = ""
    error: str | None = None
    elapsed_ms: int = 0


@dataclass
class WhoisResult:
    query: str
    server: str
    raw: str = ""
    error: str | None = None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """禁止 urllib 自动跟随重定向，由客户端逐跳做范围校验。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


def _sanitize_header_value_for_raw(name: str, value: str) -> str:
    # Set-Cookie 的 value 绝不进入原始输出；仅显示属性。
    if name.lower() == "set-cookie":
        parts = [p.strip() for p in value.split(";")]
        if not parts:
            return ""
        attrs = [p for p in parts[1:] if p]
        return f"{parts[0].split('=', 1)[0]}=<redacted>" + ("; " + "; ".join(attrs) if attrs else "")
    return value


class HttpClient:
    """ScopeChecker + RateLimiter + 非破坏性约束的统一入口。"""

    def __init__(
        self,
        scope: ScopeChecker,
        limiter: RateLimiter,
        *,
        cfg: RateConfig | None = None,
        authorized: bool = False,
        require_authorized: bool = False,
        cancel_event: threading.Event | None = None,
        allow_public: bool = False,
    ):
        self.scope = scope
        self.limiter = limiter
        self.cfg = (cfg or limiter.config).validate()
        self.authorized = authorized
        self.require_authorized = require_authorized
        self.cancel_event = cancel_event or limiter.cancel_event()
        self.allow_public = allow_public
        self._ssl_ctx = ssl.create_default_context()
        self._ssl_ctx.check_hostname = False
        self._ssl_ctx.verify_mode = ssl.CERT_NONE
        self._last_headers: list[tuple[str, str]] = []
        self._timeout_streak = 0
        self._backoff_lock = threading.Lock()
        self._opener = urllib.request.build_opener(
            _NoRedirect(),
            urllib.request.HTTPSHandler(context=self._ssl_ctx),
        )

    # ------------------------------------------------------------------ guards
    def _guard(self, url: str) -> None:
        if self.require_authorized and not self.authorized:
            raise AuthorizationError("需要授权确认：未授权的目标禁止主动请求")
        if self.allow_public:
            # 公开数据源客户端只允许调用方给定的固定第三方 URL；不做目标范围判断。
            return
        self.scope.require(url)

    def _wait_backoff(self) -> None:
        with self._backoff_lock:
            streak = self._timeout_streak
        if streak >= 2:
            delay = min(5.0, 0.5 * (streak - 1))
            deadline = time.monotonic() + delay
            while time.monotonic() < deadline:
                if self.cancel_event.is_set():
                    raise StageCancelled("用户已中止")
                time.sleep(min(0.1, max(0.0, deadline - time.monotonic())))

    def _note_timeout(self, is_timeout: bool) -> None:
        with self._backoff_lock:
            if is_timeout:
                self._timeout_streak += 1
            else:
                self._timeout_streak = 0

    @staticmethod
    def _is_timeout(exc: BaseException) -> bool:
        if isinstance(exc, (socket.timeout, TimeoutError)):
            return True
        reason = getattr(exc, "reason", None)
        return isinstance(reason, (socket.timeout, TimeoutError)) or "timed out" in str(exc).lower()

    # ---------------------------------------------------------------- HTTP API
    def request(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        body_limit: int = 65_536,
        read_body: bool = True,
        allow_redirects: bool = True,
        max_redirects: int = 5,
    ) -> HttpResponse:
        method = assert_non_destructive_method(method)
        started = time.monotonic()
        self._guard(url)
        current = url
        redirects: list[dict[str, object]] = []
        hops = 0
        self._last_headers = []

        while True:
            if self.cancel_event.is_set():
                raise StageCancelled("用户已中止")
            if method not in ALLOWED_HTTP_METHODS:  # 防御性二次检查
                raise AuthorizationError(f"拒绝 HTTP 方法: {method}")
            self._wait_backoff()
            host = urlsplit(current).hostname or ""
            self.limiter.acquire(host, cancel_event=self.cancel_event)
            try:
                req_headers = self._build_headers(headers)
                req = urllib.request.Request(current, data=None, headers=req_headers, method=method)
                try:
                    resp = self._opener.open(req, timeout=self.timeout)
                except urllib.error.HTTPError as exc:
                    resp = exc
                except (urllib.error.URLError, ssl.SSLError, socket.timeout, TimeoutError, ConnectionError, OSError) as exc:
                    timeout = self._is_timeout(exc)
                    self._note_timeout(timeout)
                    # HTTPError 已在上面单独处理；到这里是传输失败。
                    reason = getattr(exc, "reason", exc)
                    return HttpResponse(
                        request_url=url,
                        url=current,
                        status=0,
                        headers=[],
                        body=b"",
                        redirects=redirects,
                        blocked_redirect=None,
                        method=method,
                        elapsed_ms=int((time.monotonic() - started) * 1000),
                        error=f"请求失败: {type(reason).__name__}: {reason}",
                    )
                try:
                    status = int(getattr(resp, "status", getattr(resp, "code", 0)) or 0)
                    reason = str(getattr(resp, "reason", "") or "")
                    header_items: list[tuple[str, str]] = []
                    raw_headers = getattr(resp, "headers", None)
                    if raw_headers is not None:
                        try:
                            header_items = [(str(k), str(v)) for k, v in raw_headers.items()]
                        except Exception:
                            header_items = []
                    try:
                        final_url = resp.geturl() or current
                    except Exception:
                        final_url = current
                    location = ""
                    for k, v in header_items:
                        if k.lower() == "location":
                            location = v
                            break
                    self._last_headers = header_items
                    self._note_timeout(False)

                    if status in {301, 302, 303, 307, 308} and location and allow_redirects:
                        # 读取并丢弃重定向响应体；不保存响应正文。
                        try:
                            resp.read(2048)
                        except Exception:
                            pass
                        next_url = urljoin(current, location)
                        redirects.append({"from": current, "to": next_url, "status": status})
                        hops += 1
                        if hops > max_redirects:
                            return HttpResponse(
                                request_url=url,
                                url=current,
                                status=status,
                                reason=reason,
                                headers=header_items,
                                body=b"",
                                redirects=redirects,
                                method=method,
                                elapsed_ms=int((time.monotonic() - started) * 1000),
                                error="重定向次数超过上限",
                            )
                        decision = self.scope.check(next_url, record=True) if not self.allow_public else None
                        if decision is not None and not decision.allowed:
                            return HttpResponse(
                                request_url=url,
                                url=current,
                                status=status,
                                reason=reason,
                                headers=header_items,
                                body=b"",
                                redirects=redirects,
                                blocked_redirect=next_url,
                                blocked_reason=decision.reason,
                                method=method,
                                elapsed_ms=int((time.monotonic() - started) * 1000),
                            )
                        current = next_url
                        if status == 303:
                            method = "GET"
                        # 继续下一跳；每跳都会重新范围校验与速率限制。
                        continue

                    data = b""
                    truncated = False
                    if read_body and method != "HEAD" and body_limit > 0:
                        try:
                            limit = int(body_limit)
                            data = resp.read(limit + 1)
                            if len(data) > limit:
                                data = data[:limit]
                                truncated = True
                        except Exception as exc:
                            data = b""
                            truncated = False
                            return HttpResponse(
                                request_url=url,
                                url=final_url,
                                status=status,
                                reason=reason,
                                headers=header_items,
                                body=b"",
                                redirects=redirects,
                                method=method,
                                elapsed_ms=int((time.monotonic() - started) * 1000),
                                error=f"读取响应体失败: {exc}",
                            )
                    return HttpResponse(
                        request_url=url,
                        url=current,
                        status=status,
                        reason=reason,
                        headers=header_items,
                        body=data,
                        truncated=truncated,
                        redirects=redirects,
                        method=method,
                        elapsed_ms=int((time.monotonic() - started) * 1000),
                    )
                finally:
                    try:
                        resp.close()
                    except Exception:
                        pass
            finally:
                self.limiter.release()

    def _build_headers(self, headers: dict[str, str] | None) -> dict[str, str]:
        result = {
            "User-Agent": self.cfg.user_agent,
            "Accept": "*/*",
            "Accept-Encoding": "identity",
            "Connection": "close",
        }
        for k, v in (headers or {}).items():
            lk = str(k).lower()
            if lk in {"host", "content-length", "transfer-encoding"}:
                continue
            result[str(k)] = str(v)
        return result

    @property
    def timeout(self) -> int:
        return max(1, int(self.cfg.request_timeout))

    # ------------------------------------------------------------------- TLS
    def fetch_tls_certificate(self, url: str) -> TlsFetchResult:
        """建立纯 TLS 连接并返回叶子证书 DER 与可用证书链 DER。

        该调用也受范围与速率限制，且只进行 TLS 握手，不发送 HTTP 数据。
        """
        started = time.monotonic()
        if self.require_authorized and not self.authorized:
            raise AuthorizationError("需要授权确认：未授权的目标禁止 TLS 探测")
        if not self.allow_public:
            self.scope.require(url)
        sp = urlsplit(url)
        if (sp.scheme or "").lower() != "https":
            return TlsFetchResult(url=url, error="TLS 探测仅支持 https URL")
        host = sp.hostname or ""
        port = sp.port or 443
        host_ascii = host.encode("idna").decode("ascii") if any(ord(c) > 127 for c in host) else host
        if self.cancel_event.is_set():
            raise StageCancelled("用户已中止")
        self.limiter.acquire(f"tls:{host}", cancel_event=self.cancel_event)
        sock = None
        try:
            raw = socket.create_connection((host_ascii, port), timeout=self.timeout)
            sock = self._ssl_ctx.wrap_socket(raw, server_hostname=host_ascii)
            der = sock.getpeercert(binary_form=True)
            chain: list[bytes] = []
            for getter_name in ("get_verified_chain", "get_unverified_chain"):
                getter = getattr(sock, getter_name, None)
                if getter is None:
                    continue
                try:
                    chain_objs = getter() or []
                    for obj in chain_objs:
                        try:
                            if isinstance(obj, (bytes, bytearray)):
                                chain.append(bytes(obj))
                            else:
                                chain.append(obj.public_bytes(ssl._ssl.ENCODING_DER))  # type: ignore[attr-defined]
                        except Exception:
                            pass
                    if chain:
                        break
                except Exception:
                    continue
            cipher = sock.cipher()
            version = sock.version() or ""
            self._note_timeout(False)
            return TlsFetchResult(
                url=url,
                der_cert=der,
                chain_der=chain,
                tls_version=version,
                cipher=cipher[0] if cipher else "",
                elapsed_ms=int((time.monotonic() - started) * 1000),
            )
        except (ssl.SSLError, socket.timeout, TimeoutError, OSError) as exc:
            self._note_timeout(self._is_timeout(exc))
            return TlsFetchResult(
                url=url,
                error=f"TLS 连接失败: {type(exc).__name__}: {exc}",
                elapsed_ms=int((time.monotonic() - started) * 1000),
            )
        finally:
            try:
                if sock is not None:
                    sock.close()
            except Exception:
                pass
            self.limiter.release()

    # ------------------------------------------------------------------- TCP
    def probe_tcp(self, host: str, port: int, timeout: float | None = None) -> tuple[bool, str | None]:
        """TCP connect 探测（端口发现）。只检查连通性，不发送字节。"""
        allowed, reason, _ = self.scope.check_host(host, record=True, url_hint=f"tcp://{host}:{port}")
        if not allowed:
            raise ScopeViolation(f"tcp://{host}:{port}", reason)
        if self.require_authorized and not self.authorized:
            raise AuthorizationError("需要授权确认：未授权的目标禁止端口探测")
        if self.cancel_event.is_set():
            raise StageCancelled("用户已中止")
        self.limiter.acquire(f"tcp:{host}", cancel_event=self.cancel_event)
        sock = None
        try:
            host_ascii = host.encode("idna").decode("ascii") if any(ord(c) > 127 for c in host) else host
            sock = socket.create_connection((host_ascii, int(port)), timeout=float(timeout or self.timeout))
            return True, None
        except (socket.timeout, TimeoutError) as exc:
            return False, f"timeout: {exc}"
        except OSError as exc:
            return False, f"{type(exc).__name__}: {exc}"
        finally:
            try:
                if sock is not None:
                    sock.close()
            except Exception:
                pass
            self.limiter.release()

    # ----------------------------------------------------------------- WHOIS
    def _whois_query(self, server: str, query: str) -> WhoisResult:
        if self.cancel_event.is_set():
            raise StageCancelled("用户已中止")
        self.limiter.acquire(f"whois:{server}", cancel_event=self.cancel_event)
        sock = None
        try:
            sock = socket.create_connection((server, 43), timeout=self.timeout)
            sock.settimeout(self.timeout)
            sock.sendall((query.strip() + "\r\n").encode("ascii", errors="ignore"))
            chunks: list[bytes] = []
            total = 0
            while total < 65_536:
                try:
                    part = sock.recv(4096)
                except socket.timeout:
                    break
                if not part:
                    break
                chunks.append(part)
                total += len(part)
            return WhoisResult(query=query, server=server, raw=b"".join(chunks).decode("latin-1", errors="replace"))
        except (OSError, socket.timeout, TimeoutError) as exc:
            return WhoisResult(query=query, server=server, error=f"{type(exc).__name__}: {exc}")
        finally:
            try:
                if sock is not None:
                    sock.close()
            except Exception:
                pass
            self.limiter.release()

    def whois(self, domain: str) -> WhoisResult:
        """通过 IANA 转介查询 WHOIS；属于公开数据源访问。"""
        first = self._whois_query("whois.iana.org", domain)
        if first.error:
            return first
        referral = ""
        for line in first.raw.splitlines():
            if line.lower().startswith("refer:"):
                referral = line.split(":", 1)[1].strip()
                break
            if line.lower().startswith("whois:"):
                referral = line.split(":", 1)[1].strip()
                break
        if not referral:
            return first
        # 只允许查询域名形式，禁止把任意主机当作 WHOIS 服务器。
        if not all(ch.isalnum() or ch in ".-" for ch in referral) or "." not in referral:
            return first
        second = self._whois_query(referral, domain)
        if second.error:
            return first
        second.raw = f"[IANA referral -> {referral}]\n{second.raw}"
        return second

    # -------------------------------------------------------------- utilities
    @staticmethod
    def sanitized_raw_headers(resp: HttpResponse) -> str:
        return resp.headers_text(redact_header=_sanitize_header_value_for_raw)

    @staticmethod
    def redact_header(name: str, value: str) -> str:
        return _sanitize_header_value_for_raw(name, value)
