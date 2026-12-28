"""测试夹具：本地 HTTP/HTTPS 目标、引擎与上下文助手。"""
from __future__ import annotations

import datetime
import ipaddress
import json
import ssl
import threading
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from recon_tui.core.config import load_config
from recon_tui.core.context import ReconContext
from recon_tui.core.dns_client import DnsAnswer, SubdomainAnswer
from recon_tui.core.engine import ReconEngine
from recon_tui.core.http_client import HttpResponse
from recon_tui.core.model import RateConfig, Target
from recon_tui.core.storage import SessionStore

HTML_PAGE = """<!doctype html>
<html xmlns="http://www.w3.org/1999/xhtml"><head>
<title>Demo 1.2.3</title>
<meta name="generator" content="WordPress 6.4.2">
<link rel="manifest" href="/manifest.json">
<script src="/react.production.min.js"></script>
<script src="/app.js"></script>
<script>
window.__CONFIG__ = {apiBase: "https://api.internal.corp", debug: true};
</script>
</head><body>
<h1>Demo</h1>
<!-- TODO: remove debug endpoint /api/internal -->
<!-- build: 2024-03-11 v1.2.3 -->
<div data-api="/internal/v2" data-role="admin">x</div>
<form action="/admin/login" method="post">
  <input type="hidden" name="csrf_token" value="CSRFTOKEN123456">
</form>
<p>Contact demo.user@corp.internal at 10.0.1.5, phone 13812345678.</p>
</body></html>
"""

JS_PAGE = """// FIXME: hardcoded key below
/* apikey=AKIAIOSFODNN7EXAMPLE */
fetch('/api/users').then(function (r) { return r.json(); });
console.log("debug output 123");
//# sourceMappingURL=app.js.map
"""

REACT_JS = """/* React stub for static fingerprint tests; never executed */\nReactDOM.render({}, document.body);\n"""


@dataclass
class ServerInfo:
    server: ThreadingHTTPServer
    port: int
    base_url: str
    requests: list[tuple[str, str]]
    extra: dict[str, Any]


def _make_handler(extra: dict[str, Any]):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def version_string(self) -> str:
            return "DemoServer/1.2"

        def _record(self) -> None:
            self.server.requests.append((self.command, self.path))  # type: ignore[attr-defined]

        def _send(self, code: int, body: bytes = b"", content_type: str = "text/html; charset=utf-8", headers: dict[str, str] | None = None) -> None:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            for key, value in (headers or {}).items():
                self.send_header(key, value)
            self.end_headers()
            if self.command != "HEAD" and body:
                try:
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError):
                    pass

        def do_HEAD(self) -> None:
            self._record()
            self._dispatch()

        def do_GET(self) -> None:
            self._record()
            self._dispatch()

        def _dispatch(self) -> None:
            port = self.server.server_address[1]
            base = f"http://127.0.0.1:{port}"
            path = self.path.split("?", 1)[0]
            if path == "/":
                headers = {
                    "X-Powered-By": "Express",
                    "X-Backend": "10.0.1.5",
                    "X-Debug": "true",
                    "Set-Cookie": "session=SUPERSECRETCOOKIEVALUE; HttpOnly; Secure; SameSite=Lax",
                    "Via": "1.1 demo",
                    "CF-Ray": "8f1a2b3c4d5e6f70-SJC",
                }
                self._send(200, HTML_PAGE.encode(), headers=headers)
            elif path == "/app.js":
                self._send(200, JS_PAGE.encode(), content_type="application/javascript")
            elif path == "/react.production.min.js":
                self._send(200, REACT_JS.encode(), content_type="application/javascript")
            elif path == "/robots.txt":
                body = f"User-agent: *\nDisallow: /admin/\nDisallow: /internal/\nSitemap: {base}/sitemap.xml\n".encode()
                self._send(200, body, content_type="text/plain")
            elif path == "/sitemap.xml":
                body = (
                    '<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                    f"<url><loc>{base}/from-sitemap</loc></url><url><loc>{base}/from-sitemap</loc></url>"
                    "</urlset>"
                ).encode()
                self._send(200, body, content_type="application/xml")
            elif path == "/manifest.json":
                body = json.dumps({"name": "Demo App", "start_url": "/", "description": "Demo manifest"}).encode()
                self._send(200, body, content_type="application/json")
            elif path == "/redir":
                self._send(302, b"", headers={"Location": "http://evil.invalid/landing"})
            elif path == "/redir-ok":
                self._send(302, b"", headers={"Location": "/ok"})
            elif path == "/ok":
                self._send(200, b"<html><title>OK</title>ok</html>")
            elif path == "/err":
                body = (
                    b"<html><body><h1>Server Error</h1>"
                    b"Traceback (most recent call last):\n"
                    b'  File "/var/www/app/main.py", line 9, in handler\n'
                    b"RuntimeError: boom\n</body></html>"
                )
                self._send(500, body)
            elif path == "/forbidden":
                self._send(403, b"forbidden")
            elif path in {"/.env", "/.git/HEAD", "/config.json"}:
                self._send(200, b"SECRET_SHOULD_NOT_BE_STORED=1\n")
            elif path in {"/admin", "/api", "/login"}:
                self._send(200, b"ok")
            elif path == "/admin/":
                self._send(403, b"denied")
            else:
                self._send(404, b"not found")

        def log_message(self, fmt: str, *args: Any) -> None:
            pass

    return Handler


@pytest.fixture
def target_server():
    info = ServerInfo(server=None, port=0, base_url="", requests=[], extra={})  # type: ignore[arg-type]
    server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler({}))
    server.requests = info.requests  # type: ignore[attr-defined]
    info.server = server
    info.port = server.server_address[1]
    info.base_url = f"http://127.0.0.1:{info.port}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield info
    server.shutdown()
    server.server_close()


def _make_tls_files(directory: Path) -> tuple[Path, Path]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.com")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=10))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("example.com"),
                    x509.DNSName("extra.example.com"),
                    x509.DNSName("extra.127.0.0.1"),
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    certfile = directory / "cert.pem"
    keyfile = directory / "key.pem"
    certfile.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    keyfile.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    return certfile, keyfile


@pytest.fixture
def tls_server(tmp_path):
    certfile, keyfile = _make_tls_files(tmp_path)
    info = ServerInfo(server=None, port=0, base_url="", requests=[], extra={})  # type: ignore[arg-type]
    server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler({}))
    server.requests = info.requests  # type: ignore[attr-defined]
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(certfile), str(keyfile))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    info.server = server
    info.port = server.server_address[1]
    info.base_url = f"https://127.0.0.1:{info.port}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield info
    server.shutdown()
    server.server_close()


def fast_rate(**overrides) -> RateConfig:
    base = dict(
        max_rps=200,
        per_host_rps=200,
        max_concurrency=8,
        max_total_requests=20_000,
        request_timeout=3,
        max_depth=2,
    )
    base.update(overrides)
    return RateConfig(**base)


def build_engine(
    tmp_path: Path,
    *,
    urls: list[str] | None = None,
    domain: str = "127.0.0.1",
    in_scope: list[str] | None = None,
    out_scope: list[str] | None = None,
    authorized: bool = True,
    rate: RateConfig | None = None,
    wordlist: Path | None = None,
    subdomain_wordlist: Path | None = None,
    options: dict[str, Any] | None = None,
) -> tuple[ReconEngine, Target]:
    cfg = load_config()
    cfg.rate = (rate or fast_rate()).validate()
    cfg.rules_dir = tmp_path / "user_rules"
    cfg.session_dir = tmp_path / "sessions"
    cfg.wordlist = wordlist
    cfg.subdomain_wordlist = subdomain_wordlist
    engine = ReconEngine(cfg, SessionStore(cfg.session_dir))
    if urls is None:
        urls = []
    target = Target(
        name="test-target",
        primary_domain=domain,
        urls=list(urls),
        in_scope=list(in_scope) if in_scope is not None else [domain],
        out_of_scope=list(out_scope or []),
        authorized=authorized,
        authorization_note="local test authorization" if authorized else "",
        notes="test fixture",
    )
    engine.set_target(target)
    if options:
        engine.options.update(options)
    return engine, target


def make_ctx(engine: ReconEngine, stage: str, *, data: dict[str, Any] | None = None, options: dict[str, Any] | None = None):
    target = engine.target
    assert target is not None
    state = engine.stage_states.setdefault(stage, {"status": "idle", "completed": set()})
    return ReconContext(
        stage=stage,
        target=target,
        cfg=engine.cfg,
        app_cfg=engine.app_cfg,
        scope=engine.scope,
        limiter=engine.limiter,
        budget=engine.budget,
        http=engine.http,
        public_http=engine.public_http,
        dns=engine.dns,
        public_dns=engine.public_dns,
        cancel_event=engine.cancel_event,
        prior_findings=list(engine.findings),
        stage_state=state,
        data=data if data is not None else {},
        options=options or dict(engine.options),
        adapters=engine.adapters,
    )


def fake_response(url: str, status: int = 200, body: bytes = b"", headers: dict[str, str] | None = None) -> HttpResponse:
    hdrs = {"Content-Type": "text/html; charset=utf-8"}
    hdrs.update(headers or {})
    return HttpResponse(
        request_url=url,
        url=url,
        status=status,
        reason="OK" if status == 200 else "",
        headers=list(hdrs.items()),
        body=body,
        method="GET",
    )


class FakeDns:
    """测试用伪 DnsClient（避免外部 DNS 依赖）。"""

    def __init__(self, *, wildcard: SubdomainAnswer | None = None, records: dict[tuple[str, str], list[str]] | None = None, subdomains: dict[str, SubdomainAnswer] | None = None, ptr: dict[str, list[str]] | None = None):
        self.wildcard = wildcard if wildcard is not None else SubdomainAnswer(name="wildcard")
        self.records = records or {}
        self.subdomains = subdomains or {}
        self.ptr_map = ptr or {}
        self.calls: list[tuple[str, str]] = []

    def resolve(self, name: str, rdtype: str, *, check_scope: bool = True) -> DnsAnswer:
        self.calls.append((name, rdtype))
        values = list(self.records.get((name, rdtype), []))
        return DnsAnswer(name=name, rdtype=rdtype, records=values, rcode=0, ttl=60)

    def resolve_subdomain(self, name: str) -> SubdomainAnswer:
        self.calls.append((name, "SUBDOMAIN"))
        return self.subdomains.get(name, SubdomainAnswer(name=name))

    def wildcard_probe(self, domain: str) -> SubdomainAnswer:
        self.calls.append((domain, "WILDCARD"))
        return self.wildcard

    def ptr(self, ip: str) -> DnsAnswer:
        self.calls.append((ip, "PTR"))
        return DnsAnswer(name=ip, rdtype="PTR", records=list(self.ptr_map.get(ip, [])))

    def resolve_ips(self, name: str, *, allow_public: bool | None = None) -> list[str]:
        return [ip for (n, t), vals in self.records.items() if n == name for ip in vals if t in {"A", "AAAA"}]
