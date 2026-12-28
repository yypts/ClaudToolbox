"""统一 DNS 客户端（dnspython），所有查询经 RateLimiter 与预算控制。"""
from __future__ import annotations

import secrets
import threading
from dataclasses import dataclass, field

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdatatype
import dns.reversename
import dns.resolver

from .errors import ScopeViolation, StageCancelled
from .model import RateConfig
from .ratelimit import RateLimiter
from .scope import ScopeChecker


@dataclass
class DnsAnswer:
    name: str
    rdtype: str
    records: list[str] = field(default_factory=list)
    cnames: list[str] = field(default_factory=list)
    rcode: int = 0
    ttl: int = 0
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None

    @property
    def status(self) -> str:
        try:
            return dns.rcode.to_text(self.rcode)
        except Exception:
            return str(self.rcode)


@dataclass
class SubdomainAnswer:
    name: str
    a: list[str] = field(default_factory=list)
    aaaa: list[str] = field(default_factory=list)
    cname: list[str] = field(default_factory=list)
    error: str | None = None
    rcode: int = 0

    @property
    def hit(self) -> bool:
        return bool(self.a or self.aaaa or self.cname)

    @property
    def values(self) -> list[str]:
        return self.a + self.aaaa + self.cname


def _parse_rdata(rdtype: str, rdata) -> str:
    rt = rdtype.upper()
    if rt in {"A", "AAAA"}:
        return str(rdata)
    if rt in {"CNAME", "NS", "PTR"}:
        return str(rdata).rstrip(".")
    if rt == "MX":
        return f"{getattr(rdata, 'preference', '')} {str(getattr(rdata, 'exchange', '')).rstrip('.')}".strip()
    if rt == "TXT":
        try:
            return b"".join(rdata.strings).decode("utf-8", errors="replace")
        except Exception:
            return str(rdata)
    if rt == "SOA":
        return (
            f"{str(rdata.mname).rstrip('.')} {str(rdata.rname).rstrip('.')} "
            f"serial={rdata.serial} refresh={rdata.refresh} retry={rdata.retry} "
            f"expire={rdata.expire} minimum={rdata.minimum}"
        )
    if rt == "CAA":
        try:
            value = rdata.value.decode("utf-8", errors="replace") if isinstance(rdata.value, bytes) else str(rdata.value)
        except Exception:
            value = str(rdata)
        return f"{rdata.flags} {rdata.tag.decode(errors='replace') if isinstance(rdata.tag, bytes) else rdata.tag} {value}"
    return str(rdata).rstrip(".")


class DnsClient:
    def __init__(
        self,
        limiter: RateLimiter,
        cfg: RateConfig | None = None,
        *,
        scope: ScopeChecker | None = None,
        allow_public: bool = False,
        nameservers: list[str] | None = None,
        port: int = 53,
        cancel_event: threading.Event | None = None,
    ):
        self.limiter = limiter
        self.cfg = (cfg or limiter.config).validate()
        self.scope = scope
        self.allow_public = allow_public
        self.cancel_event = cancel_event or limiter.cancel_event()
        resolver = dns.resolver.Resolver(configure=not bool(nameservers))
        self.nameservers = list(nameservers or resolver.nameservers or ["8.8.8.8"])
        self.port = int(port or getattr(resolver, "port", 53) or 53)
        self.timeout = max(1.0, min(5.0, float(self.cfg.request_timeout)))
        self._counter = 0
        self._counter_lock = threading.Lock()

    # ------------------------------------------------------------------ guards
    def _check_name(self, name: str) -> None:
        if self.allow_public or self.scope is None:
            return
        allowed = self.scope.check_host(name, record=True)
        if not allowed.allowed:
            raise ScopeViolation(f"dns://{name}", allowed.reason)

    def _next_server(self) -> str:
        with self._counter_lock:
            idx = self._counter
            self._counter += 1
        return self.nameservers[idx % len(self.nameservers)]

    # ------------------------------------------------------------- raw querying
    def _send(self, name: str, rdtype: str) -> dns.message.Message:
        """单次 DNS 查询，受 DNS 并发上限、令牌桶与预算限制。"""
        last_exc: Exception | None = None
        attempts = max(1, min(2, len(self.nameservers)))
        for _attempt in range(attempts):
            if self.cancel_event.is_set():
                raise StageCancelled("用户已中止")
            server = self._next_server()
            self.limiter.acquire_dns(cancel_event=self.cancel_event)
            acquired = True
            try:
                query = dns.message.make_query(name, rdtype)
                response = dns.query.udp(query, server, port=self.port, timeout=self.timeout)
                if response.flags & dns.flags.TC:
                    # TCP 回退是真实发生的额外网络请求，必须再次消耗令牌与预算。
                    self.limiter.release_dns()
                    acquired = False
                    self.limiter.acquire_dns(cancel_event=self.cancel_event)
                    acquired = True
                    response = dns.query.tcp(query, server, port=self.port, timeout=self.timeout)
                return response
            except (dns.exception.DNSException, OSError, ValueError) as exc:
                last_exc = exc
            finally:
                if acquired:
                    self.limiter.release_dns()
        raise dns.exception.DNSException(str(last_exc) if last_exc else "DNS 查询失败")

    def _raw(self, name: str, rdtype: str) -> dns.message.Message | None:
        try:
            name = str(dns.name.from_text(name).canonicalize()) if name else name
        except Exception:
            name = name
        try:
            return self._send(name, rdtype)
        except Exception:
            return None

    def _query_answer(self, name: str, rdtype: str, *, check_scope: bool = True) -> DnsAnswer:
        if check_scope:
            self._check_name(name)
        try:
            response = self._send(name, rdtype)
        except Exception as exc:
            return DnsAnswer(name=name, rdtype=rdtype, rcode=-1, error=f"{type(exc).__name__}: {exc}")
        answer = DnsAnswer(name=name, rdtype=rdtype.upper(), rcode=response.rcode())
        for rrset in response.answer:
            for rdata in rrset:
                try:
                    text = _parse_rdata(rdtype, rdata)
                except Exception:
                    text = str(rdata).rstrip(".")
                if not text:
                    continue
                (answer.cnames if rdtype.upper() == "CNAME" else answer.records).append(text)
                if answer.ttl == 0:
                    answer.ttl = int(getattr(rrset, "ttl", 0) or 0)
        # CNAME 链在 A/AAAA 查询答案中也会出现，记录避免重复。
        if rdtype.upper() in {"A", "AAAA"}:
            cnames: list[str] = []
            for rrset in response.answer:
                if rrset.rdtype == dns.rdatatype.CNAME:
                    for rdata in rrset:
                        value = str(rdata).rstrip(".")
                        if value not in cnames:
                            cnames.append(value)
            answer.cnames = cnames
        return answer

    # --------------------------------------------------------------- public API
    def resolve(self, name: str, rdtype: str, *, check_scope: bool = True) -> DnsAnswer:
        return self._query_answer(name, rdtype, check_scope=check_scope)

    def resolve_records(self, name: str) -> dict[str, DnsAnswer]:
        result: dict[str, DnsAnswer] = {}
        for rdtype in ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA"):
            result[rdtype] = self.resolve(name, rdtype)
        return result

    def resolve_subdomain(self, name: str) -> SubdomainAnswer:
        """一次 A 查询 + 必要时 AAAA 查询，得到 A/AAAA/CNAME。"""
        self._check_name(name)
        out = SubdomainAnswer(name=name)
        first = self._query_answer(name, "A", check_scope=False)
        if first.error:
            out.error = first.error
            return out
        out.rcode = first.rcode
        out.a.extend(first.records)
        out.cname.extend(first.cnames)
        # A 命中或 CNAME 存在时补查 AAAA（数量很少，成本可控）。
        need_aaaa = bool(out.a or out.cname)
        if first.rcode == dns.rcode.NOERROR and not (out.a or out.cname):
            # 可能是仅 AAAA 的主机。
            need_aaaa = True
        if need_aaaa and first.rcode != dns.rcode.NXDOMAIN:
            second = self._query_answer(name, "AAAA", check_scope=False)
            if second.error:
                out.error = second.error
            else:
                out.aaaa.extend(second.records)
                for value in second.cnames:
                    if value not in out.cname:
                        out.cname.append(value)
        dedupe = lambda items: list(dict.fromkeys(items))  # noqa: E731
        out.a = dedupe(out.a)
        out.aaaa = dedupe(out.aaaa)
        out.cname = dedupe(out.cname)
        if not out.hit and out.rcode not in (dns.rcode.NXDOMAIN, dns.rcode.NOERROR):
            out.error = f"DNS 返回 {dns.rcode.to_text(out.rcode)}"
        return out

    def wildcard_probe(self, domain: str) -> SubdomainAnswer:
        token = secrets.token_hex(8)
        name = f"recon-wildcard-{token}.{domain}"
        result = self.resolve_subdomain(name)
        return result

    def ptr(self, ip: str) -> DnsAnswer:
        try:
            rev = dns.reversename.from_address(ip)
            return self.resolve(str(rev), "PTR", check_scope=not self.allow_public)
        except Exception as exc:
            return DnsAnswer(name=ip, rdtype="PTR", error=f"{type(exc).__name__}: {exc}")

    def resolve_ips(self, name: str, *, allow_public: bool | None = None) -> list[str]:
        """仅返回 IP（主要给被动 PTR 反查使用）。"""
        old = self.allow_public
        if allow_public is not None:
            self.allow_public = allow_public
        try:
            ips: list[str] = []
            for rdtype in ("A", "AAAA"):
                ans = self.resolve(name, rdtype, check_scope=False)
                for value in ans.records:
                    if value not in ips:
                        ips.append(value)
            return ips
        finally:
            self.allow_public = old
