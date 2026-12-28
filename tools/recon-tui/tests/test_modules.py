"""内置侦察模块与目录发现适配器测试。"""
from __future__ import annotations

import json
import re
import stat
from pathlib import Path

import pytest

from tests.conftest import (
    HTML_PAGE,
    JS_PAGE,
    FakeDns,
    build_engine,
    fast_rate,
    fake_response,
    make_ctx,
)
from recon_tui.core.dns_client import DnsAnswer, SubdomainAnswer
from recon_tui.core.errors import (
    AuthorizationError,
    BudgetPreflightError,
    ScopeViolation,
    ToolUnavailable,
)
from recon_tui.core.http_client import WhoisResult
from recon_tui.core.model import RateConfig, Target
from recon_tui.modules.active import http_probe, manifest, robots, sitemap, tls_cert
from recon_tui.modules.directory import builtin_dir_enum
from recon_tui.modules.dns import records, subdomain_brute, takeover_hints
from recon_tui.modules.fingerprint import tech, waf
from recon_tui.modules.js import collector, endpoint_extractor, secret_patterns, sourcemap_check
from recon_tui.modules.notes import (
    aggregator,
    data_attr_extractor,
    error_leak_extractor,
    header_note_extractor,
    hidden_field_extractor,
    html_comment_extractor,
    inline_config_extractor,
    js_comment_extractor,
    meta_extractor,
    sensitive_file_probe,
    sensitive_pattern_matcher,
)
from recon_tui.modules.passive import crtsh, ptr_lookup, wayback, whois_lookup


# --------------------------------------------------------------------- passive
def test_passive_sources_parse_and_mark_confidence(tmp_path):
    engine, target = build_engine(
        tmp_path,
        domain="example.com",
        in_scope=["example.com", "*.example.com"],
        out_scope=["admin.example.com"],
        authorized=False,
    )

    def fake_request(url, *, method="GET", **kwargs):
        if "crt.sh" in url:
            rows = [
                {
                    "name_value": "*.www.example.com\napi.example.com\nadmin.example.com\nmail.other.com",
                    "issuer_name": "CN=Test CA",
                    "not_before": "2026-01-01",
                    "not_after": "2027-01-01",
                }
            ]
            return fake_response(url, 200, json.dumps(rows).encode(), {"Content-Type": "application/json"})
        if "web.archive.org" in url:
            rows = [
                ["original", "timestamp", "statuscode", "mimetype"],
                ["https://example.com/a", "20240101000000", "200", "text/html"],
                ["https://example.com/a", "20240102000000", "200", "text/html"],
                ["https://admin.example.com/secret", "20240101000000", "200", "text/html"],
                ["https://evil.invalid/x", "20240101000000", "200", "text/html"],
            ]
            return fake_response(url, 200, json.dumps(rows).encode(), {"Content-Type": "application/json"})
        raise AssertionError(f"unexpected public request {url}")

    engine.public_http.request = fake_request
    engine.public_http.whois = lambda domain: WhoisResult(
        query=domain,
        server="whois.example",
        raw="Registrar: Example Registrar\nCreation Date: 2020-01-01T00:00:00Z\nName Server: NS1.EXAMPLE.COM\n",
    )
    fake_dns = FakeDns(
        records={("example.com", "A"): ["93.184.216.34"]},
        ptr={"93.184.216.34": ["example.com"]},
    )
    engine.public_dns = fake_dns

    engine.run_stage("passive")

    domains = [f for f in engine.findings if f.category == "domain"]
    assert {f.title for f in domains} == {"www.example.com", "api.example.com"}
    for f in domains:
        assert f.source_stage == "passive"
        assert f.source_module == "crtsh"
        assert f.confidence == "high"
        assert "CT 日志" in f.detail
    assert not any("admin.example.com" == f.title for f in engine.findings)

    wayback_findings = [f for f in engine.findings if f.source_module == "wayback"]
    assert len(wayback_findings) == 1
    assert wayback_findings[0].category == "url"
    assert wayback_findings[0].confidence == "medium"
    assert wayback_findings[0].title == "https://example.com/a"
    assert engine.stage_states["passive"]["status"] == "done"
    assert any(f.category == "whois" for f in engine.findings)
    assert any(f.category == "dns_record" and "ptr" in f.tags for f in engine.findings)

    # 未授权目标仍允许被动阶段；记录不应该来自目标请求。
    assert engine.scope.blocked == []


# ------------------------------------------------------------------------- DNS
def _dns_fixture(wildcard: bool = False) -> FakeDns:
    records_data = {
        ("example.com", "A"): ["93.184.216.34"],
        ("example.com", "AAAA"): ["2606:2800:220:1:248:1893:25c8:1946"],
        ("example.com", "MX"): ["10 mail.example.com"],
        ("example.com", "NS"): ["ns1.example.com"],
        ("example.com", "TXT"): ["v=spf1 -all"],
        ("example.com", "SOA"): ["ns1.example.com hostmaster.example.com serial=1"],
        ("example.com", "CAA"): ["0 issue exampleca.com"],
    }
    subdomains = {
        "www.example.com": SubdomainAnswer(name="www.example.com", a=["93.184.216.34"]),
        "api.example.com": SubdomainAnswer(name="api.example.com", a=["93.184.216.34"]),
        "cdn.example.com": SubdomainAnswer(
            name="cdn.example.com",
            cname=["foo.s3.amazonaws.com"],
        ),
        "admin.example.com": SubdomainAnswer(name="admin.example.com", a=["203.0.113.9"]),
    }
    wildcard_answer = (
        SubdomainAnswer(name="recon-wildcard-x.example.com", a=["198.51.100.7"]) if wildcard else None
    )
    return FakeDns(records=records_data, subdomains=subdomains, wildcard=wildcard_answer)


def test_dns_enum_records_brute_scope_filter_and_takeover(tmp_path):
    wordlist = tmp_path / "subs.txt"
    wordlist.write_text("www\napi\ncdn\nadmin\nmissing\n", encoding="utf-8")
    engine, target = build_engine(
        tmp_path,
        domain="example.com",
        in_scope=["example.com", "*.example.com"],
        out_scope=["admin.example.com"],
        authorized=True,
        subdomain_wordlist=wordlist,
    )
    fake_dns = _dns_fixture(wildcard=False)
    engine.dns = fake_dns

    engine.run_stage("dns_enum")

    dns_records = [f for f in engine.findings if f.category == "dns_record" and f.source_module == "dns_records"]
    assert {f.title.split()[0] for f in dns_records} >= {"A", "AAAA", "MX", "NS", "TXT", "SOA", "CAA"}
    assert all(f.confidence == "high" for f in dns_records)

    found_domains = [f for f in engine.findings if f.source_module == "subdomain_brute" and f.category == "domain"]
    titles = {f.title for f in found_domains}
    assert "www.example.com" in titles and "api.example.com" in titles and "cdn.example.com" in titles
    assert "admin.example.com" not in titles
    assert all(f.confidence == "high" for f in found_domains)
    assert all("source=字典" in f.tags for f in found_domains)
    assert ("admin.example.com", "SUBDOMAIN") not in fake_dns.calls
    assert any(b.url == "dns://admin.example.com" for b in engine.scope.blocked)
    assert "字典枚举" in next(f for f in found_domains if f.title == "www.example.com").detail

    takeover = [f for f in engine.findings if f.source_module == "takeover_hints"]
    assert len(takeover) == 1
    assert takeover[0].title == "cdn.example.com"
    assert takeover[0].confidence == "low"
    assert "takeover" in takeover[0].tags
    assert "未自动访问" in takeover[0].detail

    # 接管线索不生成额外网络请求/发现来源。
    assert all(f.source_stage == "dns_enum" for f in engine.findings)


def test_dns_enum_wildcard_downgrades_dictionary_findings(tmp_path):
    wordlist = tmp_path / "subs.txt"
    wordlist.write_text("www\napi\nadmin\n", encoding="utf-8")
    engine, _ = build_engine(
        tmp_path,
        domain="example.com",
        in_scope=["example.com", "*.example.com"],
        authorized=True,
        subdomain_wordlist=wordlist,
    )
    engine.dns = _dns_fixture(wildcard=True)
    engine.run_stage("dns_enum")
    brute = [f for f in engine.findings if f.source_module == "subdomain_brute" and f.category == "domain"]
    assert brute and all(f.confidence == "low" for f in brute)
    assert all("目标存在泛解析" in f.detail for f in brute)
    wildcard_finding = [f for f in engine.findings if "wildcard" in f.tags]
    assert wildcard_finding and wildcard_finding[0].title == "泛解析检测"
    assert any("目标存在泛解析" in l["message"] for l in engine.logs)


# ---------------------------------------------------------- active + TLS + fp
def test_http_probe_redirect_scope_and_headers(tmp_path, target_server):
    engine, _ = build_engine(
        tmp_path,
        urls=[target_server.base_url + "/", target_server.base_url + "/redir"],
        in_scope=["127.0.0.1"],
        authorized=True,
    )
    engine.run_stage("active")
    svc = [f for f in engine.findings if f.category == "http_service"]
    root = next(f for f in svc if f.title.startswith("HTTP 200"))
    assert root.source_module == "http_probe" and root.confidence == "high"
    assert "标题: Demo 1.2.3" in root.detail
    assert "X-Powered-By: Express" in root.detail
    assert "Server: DemoServer/1.2" in root.detail
    redir = next(f for f in svc if "重定向目标超出范围" in f.detail)
    assert redir.confidence == "high"
    assert redir.tags and "blocked_redirect=1" in redir.tags
    assert any(b.url == "http://evil.invalid/landing" for b in engine.scope.blocked)
    assert any(f.source_module == "robots" and f.category == "path" for f in engine.findings)
    sitemap_urls = [f for f in engine.findings if f.source_module == "sitemap"]
    assert len(sitemap_urls) == 1
    assert sitemap_urls[0].title.endswith("/from-sitemap")
    # robots.txt Disallow /admin/ -> path Finding high
    disallow = next(f for f in engine.findings if f.source_module == "robots" and "Disallow /admin/" in f.title)
    assert disallow.category == "path" and disallow.confidence == "high"
    # Set-Cookie 值只进原始输出时也必须脱敏
    raw_text = "\n".join(r["text"] for r in engine.raw_outputs)
    assert "SUPERSECRETCOOKIEVALUE" not in raw_text
    assert "session=<redacted>" in raw_text


def test_tls_certificate_san_expiring_and_low_finding(tmp_path, tls_server):
    engine, _ = build_engine(
        tmp_path,
        domain="127.0.0.1",
        urls=[tls_server.base_url + "/"],
        in_scope=["127.0.0.1", "*.127.0.0.1"],
        authorized=True,
    )
    engine.run_stage("active")
    certs = [f for f in engine.findings if f.category == "tls_cert"]
    assert len(certs) == 1
    cert = certs[0]
    assert "剩余天数" in cert.detail
    assert cert.severity == "low"  # 10 天内到期
    assert cert.confidence == "high"
    san_domains = [f for f in engine.findings if f.category == "domain" and f.source_module == "tls_cert"]
    assert [f.title for f in san_domains] == ["extra.127.0.0.1"]
    assert san_domains[0].confidence == "high"
    assert "来自证书 SAN" in san_domains[0].detail


def test_fingerprint_express_react_and_waf(tmp_path, target_server):
    engine, _ = build_engine(
        tmp_path,
        domain="127.0.0.1",
        urls=[target_server.base_url + "/"],
        in_scope=["127.0.0.1"],
        authorized=True,
    )
    engine.run_stage("active")
    engine.run_stage("fingerprint")
    techs = {f.title: f for f in engine.findings if f.category == "technology"}
    assert techs["Express"].confidence == "high"
    assert techs["React"].confidence == "high"
    assert "Flask" not in techs
    assert techs["Express"].source_module == "tech"
    waf_findings = [f for f in engine.findings if f.category == "waf"]
    assert len(waf_findings) == 1
    assert waf_findings[0].title == "WAF: Cloudflare"
    assert waf_findings[0].severity == "low"
    assert "不做绕过" in waf_findings[0].detail
    assert waf_findings[0].source_stage == "fingerprint"


# -------------------------------------------------------------------------- JS
def test_js_collection_endpoints_secrets_and_sourcemap(tmp_path, target_server):
    engine, _ = build_engine(
        tmp_path,
        domain="127.0.0.1",
        urls=[target_server.base_url + "/"],
        in_scope=["127.0.0.1"],
        authorized=True,
    )
    engine.run_stage("active")
    engine.run_stage("js_analysis")
    endpoints = [f for f in engine.findings if f.category == "js_endpoint"]
    api = next(f for f in endpoints if "api/users" in f.title)
    assert api.confidence == "high" and api.source_stage == "js_analysis"
    assert "fetch" in api.detail or "fetch" in api.evidence or "/api/users" in api.title
    sm = [f for f in endpoints if "sourcemap" in f.tags]
    assert sm and "不下载" in sm[0].detail
    secrets = [f for f in engine.findings if f.category == "js_secret"]
    raw_key = re.search(r"AKIA[0-9A-Z]{16}", JS_PAGE).group(0)
    assert len(secrets) == 1
    secret = secrets[0]
    assert secret.severity == "high"
    redacted = raw_key[:4] + "****" + raw_key[-4:]
    assert redacted in secret.detail
    assert raw_key not in secret.detail
    assert raw_key not in secret.evidence
    assert secret.full_value == raw_key
    assert "AWS Access Key" in secret.title


# ----------------------------------------------------------------------- notes
ERROR_PAGE = """<html><body>
UNIQUE_FULL_PAGE_MARKER_SHOULD_NOT_BE_STORED
<input type="hidden" name="err_token" value="ERRPAGESECRET123">
<h1>Server Error</h1>
Traceback (most recent call last):
  File "/var/www/app/main.py", line 9, in handler
RuntimeError: boom
</body></html>"""


def _make_notes_data(base: str = "https://example.com") -> dict:
    html = HTML_PAGE.replace(
        "</body>",
        "<script>// inline script for notes\nvar x = 1;</script></body>",
    )
    js = JS_PAGE + "\n// TODO: remove debug endpoint /api/internal\n"
    return {
        "pages": [
            {
                "url": base + "/",
                "final_url": base + "/",
                "status": 200,
                "headers": [
                    ("Server", "DemoServer/1.2"),
                    ("X-Powered-By", "Express"),
                    ("X-Backend", "10.0.1.5"),
                    ("X-Debug", "true"),
                    ("Via", "1.1 demo"),
                    ("Set-Cookie", "session=SUPERSECRETCOOKIEVALUE; HttpOnly; Secure; SameSite=Lax"),
                ],
                "html": html,
            },
            {
                "url": base + "/err",
                "final_url": base + "/err",
                "status": 500,
                "headers": [("Content-Type", "text/html; charset=utf-8")],
                "html": ERROR_PAGE,
            },
        ],
        "js_files": [{"url": base + "/app.js", "page": base + "/", "content": js, "size": len(js)}],
        "manifests": [
            {
                "url": base + "/manifest.json",
                "page": base + "/",
                "data": {
                    "name": "Demo App",
                    "description": "Demo manifest",
                    "start_url": "/",
                    "display": "",
                },
            }
        ],
    }


def test_notes_extraction_aggregation_redaction_and_persistence(tmp_path):
    engine, _ = build_engine(tmp_path, domain="example.com", in_scope=["example.com", "*.example.com"], authorized=True)
    engine.artifact_data.update(_make_notes_data())
    engine.run_stage("notes")

    by_cat: dict[str, list] = {}
    for f in engine.findings:
        by_cat.setdefault(f.category, []).append(f)

    # HTML TODO + JS TODO 同内容合并成一条，出现 2 次并列出两个来源位置。
    todo = [f for f in by_cat.get("dev_marker", []) if f.title == "开发者残留标记: TODO"]
    assert len(todo) == 1
    assert "TODO: remove debug endpoint /api/internal" in todo[0].detail
    assert todo[0].occurrences == 2
    assert "[聚合]" in todo[0].detail
    assert len(todo[0].locations) == 2
    assert any("example.com/:" in loc for loc in todo[0].locations)
    assert any("app.js" in loc for loc in todo[0].locations)
    assert "html_comment_extractor" in todo[0].detail and "js_comment_extractor" in todo[0].detail

    assert any(f.title == "HTML 注释: 版本/构建信息" and "build: 2024-03-11" in f.detail for f in by_cat["page_comment"])
    assert any("FIXME" in f.detail and f.title == "开发者残留标记: FIXME" for f in by_cat["dev_marker"])

    # meta / manifest
    gen = next(f for f in by_cat["meta_info"] if f.title.startswith("Meta: generator"))
    assert gen.confidence == "high" and "6.4.2" in gen.detail and "WordPress" in gen.detail
    manifest_finding = next(f for f in by_cat["meta_info"] if f.title == "Web App Manifest")
    assert "Demo App" in manifest_finding.detail and "start_url=/" in manifest_finding.detail
    assert any(f.title.startswith("Meta: generator") for f in by_cat["meta_info"])

    # hidden field：值已脱敏
    hidden = next(f for f in by_cat["hidden_field"] if "csrf_token" in f.title)
    assert "CSRF****3456" in hidden.detail
    assert "CSRFTOKEN123456" not in hidden.detail
    assert "CSRFTOKEN123456" not in hidden.evidence
    assert hidden.full_value == "CSRFTOKEN123456"
    assert hidden.confidence == "medium"

    # data-* 属性，键名含 api/role -> medium
    attrs = {f.title.split("=")[0]: f for f in by_cat["data_attr"]}
    assert "data-api" in attrs and "data-role" in attrs
    assert attrs["data-api"].confidence == "medium"
    assert attrs["data-role"].confidence == "medium"

    # 内联配置 + 调试开关
    inline = next(f for f in by_cat["inline_config"] if "window.__CONFIG__" in f.title)
    assert "apiBase=https://api.internal.corp" in inline.detail
    assert "debug=true" in inline.detail
    debug_flag = next(f for f in by_cat["dev_marker"] if "调试开关" in f.title)
    assert "debug = true" in debug_flag.detail
    assert debug_flag.confidence == "medium"

    # 响应头备注
    header_notes = by_cat["header_note"]
    assert any("X-Backend" in f.title and "10.0.1.5" in f.detail for f in header_notes)
    assert any("X-Debug" in f.title for f in header_notes)
    cookie_notes = [f for f in header_notes if "Set-Cookie" in f.title]
    assert cookie_notes
    assert all("SUPERSECRETCOOKIEVALUE" not in f.detail for f in cookie_notes)
    assert all("SUPERSECRETCOOKIEVALUE" not in f.evidence for f in cookie_notes)
    assert "HttpOnly" in cookie_notes[0].detail and "Secure" in cookie_notes[0].detail
    assert "session" in cookie_notes[0].detail
    assert any("版本泄露" in f.title and "Server" in f.title for f in header_notes)

    # 敏感模式：邮箱本地部分保留前 2、内网 IP 保留、AWS Key 前后 4。
    raw_email = re.search(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}", HTML_PAGE).group(0)
    raw_aws = re.search(r"AKIA[0-9A-Z]{16}", JS_PAGE).group(0)
    sens = by_cat["sensitive_pattern"]
    assert not any(raw_email in f.detail for f in sens)
    assert not any(raw_aws in f.detail for f in sens)
    assert not any(raw_aws in f.evidence for f in sens)
    assert not any(raw_email in f.evidence for f in sens)
    local_part, domain_part = raw_email.split("@", 1)
    email_f = next(f for f in sens if "邮箱" in f.title)
    assert f"{local_part[:2]}****@{domain_part}" in email_f.detail
    assert email_f.confidence == "medium"
    ip_f = next(f for f in sens if "内网 IP" in f.title)
    assert "10.0.1.5" in ip_f.detail  # 内网 IP 保留
    aws_f = next(f for f in sens if "AWS Access Key" in f.title)
    assert raw_aws[:4] + "****" + raw_aws[-4:] in aws_f.detail
    assert aws_f.confidence == "high" and aws_f.severity == "high"
    assert aws_f.full_value == raw_aws
    assert raw_aws not in aws_f.detail

    # 错误页泄露：匹配片段而非完整错误页；路径泄露严重度 high。
    errs = by_cat["error_leak"]
    assert errs
    path_err = next(f for f in errs if "路径泄露" in f.title)
    assert path_err.confidence == "high" and path_err.severity == "high"
    assert "/var/www/app/main.py" in path_err.evidence
    assert all("UNIQUE_FULL_PAGE_MARKER_SHOULD_NOT_BE_STORED" not in f.evidence for f in errs)
    assert all("仅保留匹配片段" in f.detail for f in errs)

    # 所有备注类 Finding 均带聚合尾部；不应把原始敏感值写入会话文件。
    for cat in ("dev_marker", "meta_info", "hidden_field", "data_attr", "inline_config", "header_note", "sensitive_pattern", "error_leak"):
        assert all("[聚合]" in f.detail for f in by_cat[cat]), cat
    session_file = engine.store.session_file(engine.target.id)
    saved = session_file.read_text(encoding="utf-8")
    assert "SUPERSECRETCOOKIEVALUE" not in saved
    assert "CSRFTOKEN123456" not in saved
    assert raw_aws not in saved
    assert raw_email not in saved
    assert "ERRPAGESECRET123" not in saved
    assert "UNIQUE_FULL_PAGE_MARKER_SHOULD_NOT_BE_STORED" not in saved
    assert "CSRF****3456" in saved
    assert saved.count("TODO: remove debug endpoint /api/internal") >= 1


# ---------------------------------------------------------------- sensitive file
def test_sensitive_file_probe_authorized_confirms_and_never_reads_body(tmp_path, target_server):
    engine, _ = build_engine(
        tmp_path,
        urls=[target_server.base_url + "/"],
        in_scope=["127.0.0.1"],
        authorized=True,
        options={"sensitive_file_probe": True},
    )
    previews: list[list[dict]] = []

    def confirm(preview):
        previews.append(preview)
        return True

    engine.run_stage("notes", sensitive_confirm=confirm)
    assert previews and any(item["path"] == ".env" for item in previews[0])
    assert any(item["path"] == ".git/HEAD" for item in previews[0])
    hits = [f for f in engine.findings if f.category == "sensitive_file"]
    by_title = {f.title: f for f in hits}
    assert "敏感文件存在: /.env" in by_title
    assert "敏感文件存在: /.git/HEAD" in by_title
    env = by_title["敏感文件存在: /.env"]
    assert env.severity == "high"
    assert "仅探测存在性，未读取内容" in env.detail
    assert env.source_stage == "notes"
    git = by_title["敏感文件存在: /.git/HEAD"]
    assert git.severity == "high"
    # HEAD 成功，不需要降级 GET；没有对 .git/objects 的请求。
    assert ("HEAD", "/.env") in target_server.requests
    assert ("GET", "/.env") not in target_server.requests
    assert not any(".git/objects" in path for _m, path in target_server.requests)
    # 服务端返回的 .env 内容不得出现在任何 Finding/日志/原始输出中。
    blob = json.dumps([f.to_dict(include_transient=True) for f in engine.findings], ensure_ascii=False) + json.dumps(engine.logs)
    assert "SECRET_SHOULD_NOT_BE_STORED" not in blob


def test_sensitive_file_probe_denied_confirmation_and_unauthorized(tmp_path, target_server):
    engine, _ = build_engine(
        tmp_path,
        urls=[target_server.base_url + "/"],
        in_scope=["127.0.0.1"],
        authorized=True,
        options={"sensitive_file_probe": True},
    )
    called = []
    engine.run_stage("notes", sensitive_confirm=lambda preview: called.append(preview) or False)
    assert called and not [f for f in engine.findings if f.category == "sensitive_file"]

    engine_unauth, _ = build_engine(
        tmp_path / "u",
        urls=[target_server.base_url + "/"],
        in_scope=["127.0.0.1"],
        authorized=False,
        options={"sensitive_file_probe": True},
    )
    before = list(target_server.requests)
    with pytest.raises(AuthorizationError):
        engine_unauth.run_stage("notes", sensitive_confirm=lambda preview: True)
    assert list(target_server.requests) == before
    assert not [f for f in engine_unauth.findings if f.category == "sensitive_file"]


# -------------------------------------------------------------- directory tools
def _write_wordlist(path: Path, entries: list[str]) -> Path:
    path.write_text("\n".join(entries) + "\n", encoding="utf-8")
    return path


def test_dirsearch_missing_does_not_silently_fallback(tmp_path, target_server):
    engine, _ = build_engine(
        tmp_path,
        urls=[target_server.base_url + "/"],
        in_scope=["127.0.0.1"],
        authorized=True,
    )
    adapter = engine.adapters.get("dirsearch")
    adapter.available = lambda: False  # type: ignore[method-assign]
    called = []
    with pytest.raises(ToolUnavailable) as excinfo:
        engine.run_stage("directory", tool_confirm=lambda cmd, a, d: called.append(cmd) or True)
    assert "dirsearch 不可用" in str(excinfo.value)
    assert "--fallback-dir" in str(excinfo.value)
    assert called == []
    assert not [f for f in engine.findings if f.category == "path"]
    assert engine.stage_states["directory"]["status"] == "error"


def test_directory_preflight_budget_rejects_without_running(tmp_path, target_server):
    engine, _ = build_engine(
        tmp_path,
        urls=[target_server.base_url + "/"],
        in_scope=["127.0.0.1"],
        authorized=True,
        rate=fast_rate(max_total_requests=50, max_rps=5, per_host_rps=5),
    )
    called = []
    with pytest.raises(BudgetPreflightError) as excinfo:
        engine.run_stage("directory", tool_confirm=lambda cmd, a, d: called.append(cmd) or True)
    assert "预计请求数超出预算上限" in str(excinfo.value)
    assert called == []
    assert engine.budget.used == 0
    assert not [f for f in engine.findings if f.category == "path"]


def test_directory_scope_check_rejects_out_of_scope_url(tmp_path, target_server):
    engine, _ = build_engine(
        tmp_path,
        urls=[target_server.base_url + "/"],
        in_scope=["example.com"],
        domain="127.0.0.1",
        authorized=True,
    )
    called = []
    with pytest.raises(ScopeViolation):
        engine.run_stage("directory", tool_confirm=lambda cmd, a, d: called.append(cmd) or True)
    assert called == []
    assert any(b.url == target_server.base_url for b in engine.scope.blocked)


def test_builtin_directory_fallback(tmp_path, target_server):
    wordlist = _write_wordlist(tmp_path / "dirs.txt", ["admin", "api", "forbidden", "missing"])
    engine, _ = build_engine(
        tmp_path,
        urls=[target_server.base_url + "/"],
        in_scope=["127.0.0.1"],
        authorized=True,
        wordlist=wordlist,
        options={"directory_tool": "builtin"},
    )
    engine.run_stage("directory")
    paths = [f for f in engine.findings if f.category == "path"]
    by_url = {f.title.rsplit("/", 1)[-1]: f for f in paths}
    assert set(by_url) == {"admin", "api", "forbidden"}
    assert by_url["admin"].source_module == "builtin_dir_enum"
    assert by_url["admin"].confidence == "high"
    assert _tag(by_url["forbidden"], "status=") == "403"
    assert _tag(by_url["admin"], "status=") == "200"
    assert "降级模式" in by_url["admin"].detail
    assert all(f.source_stage == "directory" for f in paths)
    # 200/404/403 均计入请求预算，404 不生成 Finding。
    assert engine.budget.used == 4
    assert any("降级模式" in l["message"] for l in engine.logs)


def _tag(finding, prefix: str) -> str:
    for tag in finding.tags:
        if tag.startswith(prefix):
            return tag.split("=", 1)[1]
    return ""


def _dirsearch_installed() -> bool:
    import shutil
    import sys

    return (Path(sys.executable).parent / "dirsearch").is_file() or bool(shutil.which("dirsearch"))


@pytest.mark.skipif(not _dirsearch_installed(), reason="dirsearch 未安装")
def test_dirsearch_default_end_to_end(tmp_path, target_server):
    wordlist = _write_wordlist(tmp_path / "dirs.txt", ["admin", "api", "forbidden", "missing"])
    engine, _ = build_engine(
        tmp_path,
        urls=[target_server.base_url + "/"],
        in_scope=["127.0.0.1"],
        authorized=True,
        wordlist=wordlist,
        rate=fast_rate(max_total_requests=100, max_rps=50, per_host_rps=50),
    )
    commands: list[tuple] = []

    def confirm(cmd, adapter, desc):
        commands.append((adapter.id, list(cmd)))
        return True

    engine.run_stage("directory", tool_confirm=confirm)
    assert commands and commands[0][0] == "dirsearch"
    cmd = commands[0][1]
    assert "-u" in cmd and target_server.base_url in cmd
    assert "-w" in cmd and str(wordlist) in cmd
    # 不再用 -e 追加扩展名（会让默认字典请求量膨胀约 18 倍并导致超时）。
    assert "-e" not in cmd
    assert "--format=json" in cmd or ("-O" in cmd and "json" in cmd)
    assert any(part.startswith("--max-rate=") for part in cmd)
    assert any(part.startswith("--timeout=") for part in cmd)
    paths = [f for f in engine.findings if f.category == "path"]
    by_tail = {f.title.rsplit("/", 1)[-1]: f for f in paths}
    assert set(by_tail) >= {"admin", "api", "forbidden"}
    assert all(f.source_module == "dirsearch" for f in paths)
    assert _tag(by_tail["admin"], "status=") == "200"
    assert _tag(by_tail["forbidden"], "status=") == "403"
    assert not any(k.endswith("/missing") for k in by_tail)
    assert engine.budget.used == 4


def test_ffuf_is_used_only_when_explicitly_selected(tmp_path, target_server):
    wordlist = _write_wordlist(tmp_path / "dirs.txt", ["x", "y"])
    engine, _ = build_engine(
        tmp_path,
        urls=[target_server.base_url + "/admin"],
        in_scope=["127.0.0.1"],
        authorized=True,
        wordlist=wordlist,
        rate=fast_rate(max_total_requests=100, max_rps=50, per_host_rps=50),
    )
    fake = tmp_path / "ffuf"
    fake.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        "argv = sys.argv\n"
        "out = argv[argv.index('-o') + 1]\n"
        "target = argv[argv.index('-u') + 1]\n"
        "base = target[:-4].rstrip('/')\n"
        "results = [\n"
        "  {'url': base + '/admin', 'status': 200, 'length': 2, 'content-type': 'text/html'},\n"
        "  {'url': base + '/forbidden', 'status': 403, 'length': 2, 'content-type': 'text/html'},\n"
        "]\n"
        "json.dump({'results': results}, open(out, 'w'))\n",
        encoding="utf-8",
    )
    fake.chmod(fake.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    engine.app_cfg.tool_paths["ffuf"] = str(fake)
    adapter = engine.adapters.get("ffuf")
    adapter.refresh()
    assert adapter.available()
    engine.options["directory_tool"] = "ffuf"
    commands: list[tuple] = []
    engine.run_stage("directory", tool_confirm=lambda cmd, a, d: commands.append((a.id, list(cmd))) or True)
    assert commands and commands[0][0] == "ffuf"
    assert "FUZZ" in " ".join(commands[0][1])
    paths = [f for f in engine.findings if f.category == "path"]
    assert paths and all(f.source_module == "ffuf" for f in paths)
    assert {_tag(f, "status=") for f in paths} == {"200", "403"}
    assert not any(f.source_module == "dirsearch" for f in engine.findings)


def test_builtin_directory_appends_extra_user_wordlist(tmp_path, target_server):
    wordlist = _write_wordlist(tmp_path / "dirs.txt", ["admin", "api"])
    extra = _write_wordlist(tmp_path / "extra.txt", ["forbidden", "login"])
    engine, _ = build_engine(
        tmp_path,
        urls=[target_server.base_url + "/"],
        in_scope=["127.0.0.1"],
        authorized=True,
        wordlist=wordlist,
        options={"directory_tool": "builtin"},
    )
    engine.app_cfg.extra_wordlist = extra
    engine.run_stage("directory")
    paths = [f for f in engine.findings if f.category == "path"]
    by_tail = {f.title.rsplit("/", 1)[-1]: f for f in paths}
    assert {"admin", "api", "forbidden", "login"} <= set(by_tail)
    assert any(tag == "source=用户字典" for tag in by_tail["forbidden"].tags)
    assert any(tag == "source=用户字典" for tag in by_tail["login"].tags)
    assert any(tag == "source=内置字典" for tag in by_tail["admin"].tags)
    assert engine.budget.used == 4
