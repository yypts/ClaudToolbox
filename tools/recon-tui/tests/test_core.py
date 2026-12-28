"""核心范围、预算、HTTP 安全约束、报告脱敏测试。"""
from __future__ import annotations

import json

import pytest

from tests.conftest import build_engine
from recon_tui.core.errors import (
    AuthorizationError,
    BudgetExceeded,
    ScopeViolation,
    StageCancelled,
)
from recon_tui.core.http_client import HttpClient
from recon_tui.core.model import Finding, RateConfig
from recon_tui.core.ratelimit import RateLimiter, RequestBudget
from recon_tui.core.safety import assert_non_destructive_method, target_is_authorized
from recon_tui.core.scope import ScopeChecker
from recon_tui.core.storage import SessionStore
from recon_tui.report.markdown import build_report


def test_scope_domains_wildcards_cidr_and_url_prefix():
    scope = ScopeChecker(
        ["example.com", "*.example.com", "10.0.0.0/8", "https://portal.example.net/app"],
        ["admin.example.com", "secret.example.com", "*.secret.example.com"],
    )
    allowed = [
        "http://example.com/",
        "https://example.com:8443/x",
        "https://api.example.com/v1",
        "http://a.b.example.com/",
        "http://10.1.2.3/",
        "https://portal.example.net/app",
        "https://portal.example.net/app/page",
    ]
    denied = [
        "https://admin.example.com/",
        "https://secret.example.com/",
        "https://x.secret.example.com/",
        "https://example.org/",
        "https://notexample.com/",
        "https://portal.example.net/application",
        "http://portal.example.net/app",
        "https://portal.example.net/other",
    ]
    for url in allowed:
        assert scope.check(url, record=False).allowed, url
    for url in denied:
        assert not scope.check(url, record=False).allowed, url


def test_scope_out_of_scope_priority_blocked_records_and_bad_input():
    scope = ScopeChecker(["*.example.com"], ["admin.example.com"])
    assert scope.check("https://api.example.com/").allowed
    decision = scope.check("https://admin.example.com/login")
    assert not decision.allowed and "out_of_scope" in decision.reason
    assert [(b.url, "out_of_scope" in b.reason) for b in scope.blocked] == [
        ("https://admin.example.com/login", True)
    ]
    host_decision = scope.check_host("admin.example.com", record=True, url_hint="dns://admin.example.com")
    assert not host_decision.allowed
    assert scope.blocked[-1].url == "dns://admin.example.com"

    plain = ScopeChecker(["example.com"])
    assert not plain.check("ftp://example.com/").allowed
    assert not plain.check("https://user:pw@example.com/").allowed
    assert plain.check("https://example.com/").allowed


def test_budget_reservation_and_settlement():
    budget = RequestBudget(10)
    reservation = budget.reserve(5)
    assert budget.used == 5 and budget.remaining == 5
    reservation.settle(3)
    assert budget.used == 3 and budget.remaining == 7
    reservation.settle(9)
    assert budget.used == 3
    with pytest.raises(BudgetExceeded):
        budget.reserve(8)
    assert budget.used == 3
    budget.increase(20)
    assert budget.limit == 30 and budget.remaining == 27


def test_rate_limiter_budget_and_cancel():
    budget = RequestBudget(1)
    limiter = RateLimiter(RateConfig(max_rps=100, per_host_rps=100, max_concurrency=2, max_total_requests=1), budget)
    limiter.acquire("example.com")
    limiter.release()
    assert budget.used == 1
    with pytest.raises(BudgetExceeded):
        limiter.acquire("example.com")

    budget2 = RequestBudget(5)
    limiter2 = RateLimiter(RateConfig(max_rps=1, per_host_rps=1, max_total_requests=5), budget2)
    limiter2.request_cancel()
    with pytest.raises(StageCancelled):
        limiter2.acquire("example.com")


def test_budget_default_is_unlimited():
    cfg = RateConfig()
    assert cfg.max_total_requests == 0
    assert cfg.validate().max_total_requests == 0
    budget = RequestBudget(cfg.max_total_requests)
    assert budget.unlimited and budget.limit == 0
    reservation = budget.reserve(50_000)
    budget.consume(20_000)
    reservation.settle(12_000)
    assert budget.used == 32_000
    assert budget.remaining > 1_000_000
    assert not budget.near_limit()
    # Validate no longer caps at 10_000_000.
    big = RateConfig(max_total_requests=50_000_000).validate()
    assert big.max_total_requests == 50_000_000
    budget.set_limit(0)
    assert budget.unlimited


def test_http_client_redacts_set_cookie_and_blocks_out_of_scope_redirect(tmp_path, target_server):
    engine, _ = build_engine(
        tmp_path,
        urls=[target_server.base_url + "/redir"],
        in_scope=["127.0.0.1"],
        authorized=True,
    )
    ok = engine.http.request(target_server.base_url + "/")
    assert ok.status == 200
    raw = HttpClient.sanitized_raw_headers(ok)
    assert "SUPERSECRETCOOKIEVALUE" not in raw
    assert "session=<redacted>" in raw
    assert "HttpOnly" in raw and "Secure" in raw

    blocked = engine.http.request(target_server.base_url + "/redir")
    assert blocked.status == 302
    assert blocked.blocked_redirect == "http://evil.invalid/landing"
    assert blocked.blocked_reason
    assert any(b.url == "http://evil.invalid/landing" for b in engine.scope.blocked)

    allowed = engine.http.request(target_server.base_url + "/redir-ok")
    assert allowed.status == 200 and allowed.url.endswith("/ok")


def test_http_client_initial_scope_violation_and_method_gate(tmp_path, target_server):
    engine, _ = build_engine(tmp_path, urls=[target_server.base_url + "/"], in_scope=["example.com"], authorized=True)
    with pytest.raises(ScopeViolation):
        engine.http.request(target_server.base_url + "/")
    assert engine.scope.blocked
    engine2, _ = build_engine(tmp_path, urls=[target_server.base_url + "/"], in_scope=["127.0.0.1"], authorized=True)
    with pytest.raises(AuthorizationError):
        engine2.http.request(target_server.base_url + "/", method="POST")
    with pytest.raises(AuthorizationError):
        engine2.http.request(target_server.base_url + "/", method="PUT")
    assert assert_non_destructive_method("get") == "GET"
    assert assert_non_destructive_method("HEAD") == "HEAD"


def test_active_stages_refused_without_authorization(tmp_path):
    engine, target = build_engine(tmp_path, authorized=False)
    assert not target_is_authorized(target)
    for stage in ("dns_enum", "active", "fingerprint", "directory", "js_analysis", "port_scan"):
        with pytest.raises(AuthorizationError):
            engine.run_stage(stage)
    assert engine.findings == []
    assert engine.scope.blocked == []


def test_sensitive_probe_option_requires_authorization(tmp_path):
    engine, _ = build_engine(tmp_path, authorized=False, options={"sensitive_file_probe": True})
    with pytest.raises(AuthorizationError):
        engine.run_stage("notes")


def test_report_and_session_do_not_leak_full_secret(tmp_path, target_server):
    engine, target = build_engine(tmp_path, urls=[target_server.base_url + "/"], in_scope=["127.0.0.1"], authorized=True)
    full = "FULLSECRET_ABCDEFGHIJKLMNOPQRSTUVWXYZ_9876543210"
    f = Finding.create(
        target_id=target.id,
        category="sensitive_pattern",
        title="敏感模式: 测试",
        detail="模式类型: 测试；脱敏值: FULL****3210",
        source_module="sensitive_pattern_matcher",
        source_stage="notes",
        confidence="high",
        evidence="FULL****3210",
        full_value=full,
        severity="high",
        locations=[target_server.base_url + "/:1"],
    )
    err = Finding.create(
        target_id=target.id,
        category="error_leak",
        title="错误页泄露: 栈追踪",
        detail="HTTP 500 错误页命中错误特征「栈追踪」；仅保留匹配片段。",
        source_module="error_leak_extractor",
        source_stage="notes",
        confidence="high",
        evidence='Traceback ... File "/var/www/app/main.py", line 9',
        severity="high",
        locations=[target_server.base_url + "/err:1"],
    )
    engine.findings = [f, err]
    redacted_report = build_report(target, engine.findings, include_full=False)
    assert "# recon-tui 侦察报告" in redacted_report
    assert "仅限授权测试" in redacted_report
    assert full not in redacted_report
    assert "FULL****3210" in redacted_report
    complete_report = build_report(target, engine.findings, include_full=True)
    assert full in complete_report
    assert "导出完整" in complete_report
    d = f.to_dict()
    assert "full_value" not in d
    assert full not in json.dumps(d)

    store = SessionStore(tmp_path / "sessions")
    path = store.save(
        target=target,
        findings=engine.findings,
        stage_state={},
        blocked_requests=[],
        raw_outputs=[],
        logs=[],
    )
    text = path.read_text(encoding="utf-8")
    assert full not in text
    assert "FULL****3210" in text
    data = store.load(target.id)
    assert data is not None
    restored = [Finding.from_dict(x) for x in data["findings"]]
    assert restored[0].full_value is None
    assert restored[0].detail == f.detail
