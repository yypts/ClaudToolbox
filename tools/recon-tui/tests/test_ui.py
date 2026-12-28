"""Qt 6 界面冒烟与交互测试（offscreen）。"""
from __future__ import annotations

import os
import time

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest

from tests.conftest import build_engine, fast_rate
from recon_tui.core.config import load_config
from recon_tui.core.engine import ReconEngine
from recon_tui.core.model import Finding
from recon_tui.core.storage import SessionStore
from recon_tui.gui.app import ReconGuiApp


def wait_until(app: ReconGuiApp, predicate, timeout: float = 20.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        app._qapp.processEvents()
        if predicate():
            app._qapp.processEvents()
            return True
        time.sleep(0.02)
    app._qapp.processEvents()
    return False


def _fresh_engine(tmp_path):
    cfg = load_config()
    cfg.rate = fast_rate()
    cfg.rules_dir = tmp_path / "rules"
    cfg.session_dir = tmp_path / "sessions"
    return ReconEngine(cfg, SessionStore(cfg.session_dir))


def test_ui_quick_url_enter_runs_web_stages_without_auth_prompts(tmp_path, target_server):
    app = ReconGuiApp(engine=_fresh_engine(tmp_path))
    try:
        app._qapp.processEvents()
        for selector in (
            "#left-tabs", "#center-tabs", "#right-tabs", "#top-line1",
            "#stage-labels", "#status-bar",
        ):
            assert app.query_one(selector) is not None
        assert app.query_one("#btn-run-passive").disabled is True
        assert app.query_one("#top-line1").text().startswith("recon-tui")
        assert "授权" not in app.query_one("#top-line1").text()

        quick = app.query_one("#quick-url")
        quick.value = target_server.base_url + "/"
        app._on_input_submitted("quick-url")

        assert wait_until(app, lambda: app.engine.target is not None)
        target = app.engine.target
        assert target.authorized is True
        assert "确认" in target.authorization_note
        assert target.in_scope == ["127.0.0.1"]
        assert target.urls == [target_server.base_url + "/"]
        assert app.query_one("#target-name").value == "127.0.0.1"
        assert app.query_one("#target-domain").value == "127.0.0.1"
        assert app.query_one("#target-urls").text.strip() == target_server.base_url + "/"
        assert "127.0.0.1" in app.query_one("#in-scope").text
        assert app._stage_running or app.engine.stage_states["active"]["status"] != "idle"

        assert wait_until(
            app,
            lambda: not app._stage_running
            and not app._sequence
            and all(app.engine.stage_states[s]["status"] == "done" for s in ("active", "fingerprint", "js_analysis", "notes")),
            timeout=40,
        )
        assert app._dialog is None
        for stage in ("active", "fingerprint", "js_analysis", "notes"):
            assert app.engine.stage_states[stage]["status"] == "done", stage
        assert any(f.source_stage == "active" for f in app.engine.findings)
        assert any(f.category == "technology" for f in app.engine.findings)
        assert any(f.category == "js_endpoint" for f in app.engine.findings)
        assert any(f.category == "header_note" for f in app.engine.findings)
        assert app.query_one("#btn-run-active").disabled is False
        assert app.query_one("#chk-sensitive-probe").disabled is False
    finally:
        app.close()
        app._qapp.processEvents()


def test_ui_manual_add_auto_authorizes_and_stage_confirmation_is_short(tmp_path):
    app = ReconGuiApp(engine=_fresh_engine(tmp_path))
    try:
        app._qapp.processEvents()
        app.query_one("#target-name").value = "Demo Target"
        app.query_one("#target-domain").value = "example.com"
        app.query_one("#target-urls").load_text("http://example.com/")
        app.query_one("#in-scope").load_text("example.com\n*.example.com")
        app.query_one("#btn-add-target").press()
        app._qapp.processEvents()
        assert app.engine.target is not None
        assert app.engine.target.authorized is True
        assert app.engine.target.authorization_note
        assert app.query_one("#target-name").value == "Demo Target"
        assert app.query_one("#target-domain").value == "example.com"
        assert app.query_one("#btn-run-passive").disabled is False
        assert app.query_one("#btn-run-active").disabled is False
        assert app.query_one("#btn-run-port_scan").disabled is False
        assert app.query_one("#chk-sensitive-probe").disabled is False
        assert app.engine.scope.blocked == []
        assert "blocked: 0" in app.query_one("#status-bar").text()

        app.query_one("#btn-run-active").press()
        app._qapp.processEvents()
        assert app._dialog is not None
        assert "确认执行阶段" in app._dialog_title
        body = app._dialog_body
        assert "主动探测" in body and "example.com" in body
        assert "预计请求数" in body and "范围" in body
        assert "授权" not in body
        app.reject_dialog()
        assert wait_until(app, lambda: app._dialog is None)
        assert app._stage_running is False
        assert not any(f.source_stage == "active" for f in app.engine.findings)
    finally:
        app.close()
        app._qapp.processEvents()


def test_ui_loaded_target_is_auto_authorized(tmp_path):
    engine, target = build_engine(
        tmp_path,
        urls=["http://example.com/"],
        domain="example.com",
        in_scope=["example.com"],
        authorized=False,
    )
    app = ReconGuiApp(engine=engine)
    try:
        app._qapp.processEvents()
        assert app.engine.target.authorized is True
        assert app.engine.target.authorization_note
        assert app.query_one("#btn-run-passive").disabled is False
        assert app.query_one("#btn-run-active").disabled is False
        for stage in ("dns_enum", "fingerprint", "directory", "js_analysis", "port_scan"):
            assert app.query_one(f"#btn-run-{stage}").disabled is False
        assert app.query_one("#chk-sensitive-probe").disabled is False
        assert app.query_one("#btn-abort").disabled is True
        assert app.engine.scope.blocked == []
    finally:
        app.close()
        app._qapp.processEvents()


def test_ui_dirsearch_missing_explicit_fallback_flow(tmp_path):
    engine, target = build_engine(
        tmp_path,
        urls=["http://127.0.0.1:9/"],
        domain="example.com",
        in_scope=["example.com"],
        authorized=True,
    )
    adapter = engine.adapters.get("dirsearch")
    adapter.available = lambda: False  # type: ignore[method-assign]
    app = ReconGuiApp(engine=engine)
    try:
        app._qapp.processEvents()
        hint = app.query_one("#dirsearch-hint").text()
        assert "dirsearch 不可用" in hint and "--fallback-dir" in hint
        app.query_one("#btn-run-directory").press()
        app._qapp.processEvents()
        assert app._dialog is not None and "确认执行阶段" in app._dialog_title
        app.accept_dialog()
        assert wait_until(app, lambda: app._dialog_title == "dirsearch 不可用" and app._dialog is not None, timeout=10)
        body = app._dialog_body
        assert "dirsearch 不可用，请检查安装或使用 --fallback-dir 切换到内置字典模式" in body
        assert app.engine.options["directory_tool"] == "dirsearch"
        assert app._stage_running is False
        app.accept_dialog()
        assert wait_until(app, lambda: app._dialog is not None and "确认执行阶段" in app._dialog_title, timeout=5)
        assert app.engine.options["directory_tool"] == "builtin"
        assert "目录发现降级模式" in app.query_one("#top-line1").text()
        assert app.query_one("#dir-tool-select").value == "builtin"
        app.reject_dialog()
        assert wait_until(app, lambda: app._dialog is None)
        assert not app.engine.findings
    finally:
        app.close()
        app._qapp.processEvents()


def test_ui_budget_pause_prompt_decline_keeps_findings(tmp_path, target_server):
    wordlist = tmp_path / "dirs.txt"
    wordlist.write_text("admin\napi\nforbidden\n", encoding="utf-8")
    engine, target = build_engine(
        tmp_path,
        urls=[target_server.base_url + "/"],
        in_scope=["127.0.0.1"],
        authorized=True,
        wordlist=wordlist,
        rate=fast_rate(max_total_requests=2, max_rps=200, per_host_rps=200, max_concurrency=1),
        options={"directory_tool": "builtin"},
    )
    app = ReconGuiApp(engine=engine)
    try:
        app._qapp.processEvents()
        app.query_one("#btn-run-directory").press()
        app._qapp.processEvents()
        assert app._dialog is not None and "确认执行阶段" in app._dialog_title
        app.accept_dialog()
        assert wait_until(app, lambda: app._dialog is not None and "已达请求预算上限" in app._dialog_title, timeout=15)
        assert len(app.engine.findings) >= 1
        assert app._stage_running is False
        body = app._dialog_body
        assert "2/2" in body and "拒绝则中止当前阶段" in body
        app.reject_dialog()
        assert wait_until(app, lambda: app._dialog is None)
        app._qapp.processEvents()
        assert app.engine.stage_states["directory"]["status"] == "cancelled"
        assert len(app.engine.findings) >= 1
        assert engine.budget.used == 2
    finally:
        app.close()
        app._qapp.processEvents()


def test_ui_sensitive_full_value_requires_second_confirmation(tmp_path):
    engine, target = build_engine(tmp_path, authorized=True)
    full = "ACCOUNT_SECRET_VIEW_12345"
    finding = Finding.create(
        target_id=target.id,
        category="sensitive_pattern",
        title="敏感模式: 测试凭据",
        detail="模式类型: 测试凭据；脱敏值: ACCO****2345",
        source_module="sensitive_pattern_matcher",
        source_stage="notes",
        confidence="high",
        severity="high",
        evidence="ACCO****2345",
        full_value=full,
        tags=["sensitive_pattern", "redacted=1"],
        locations=["https://example.com/:1"],
    )
    engine.findings = [finding]
    engine.persist()
    assert full not in engine.store.session_file(target.id).read_text(encoding="utf-8")

    app = ReconGuiApp(engine=engine)
    try:
        app._qapp.processEvents()
        assert full not in app.query_one("#detail-view").text()
        app.query_one("#center-tabs").active = "center-tech-tab"
        app.query_one("#tech-tabs").active = "sensitive-tab"
        app._qapp.processEvents()
        table = app.query_one("#sensitive-table")
        assert table.row_count == 1
        table.select_row(0)
        app._qapp.processEvents()
        assert app._selected_sensitive_id == finding.id
        assert app.query_one("#btn-sensitive-full").disabled is False

        app.query_one("#btn-sensitive-full").press()
        app._qapp.processEvents()
        assert app._dialog is not None and "二次确认：显示完整敏感值" in app._dialog_title
        assert full not in app._dialog_body
        app.reject_dialog()
        assert wait_until(app, lambda: app._dialog is None)
        app._qapp.processEvents()
        assert app._full_display is None
        assert full not in app.query_one("#sensitive-full-display").text()

        app.query_one("#btn-sensitive-full").press()
        app._qapp.processEvents()
        assert app._dialog is not None and "二次确认：显示完整敏感值" in app._dialog_title
        app.accept_dialog()
        assert wait_until(app, lambda: app._full_display is not None)
        app._qapp.processEvents()
        display = app.query_one("#sensitive-full-display").text()
        assert full in display and "仅本地查看，勿外传" in display
        assert full not in app.query_one("#report-text").text
        assert full not in engine.store.session_file(target.id).read_text(encoding="utf-8")
    finally:
        app.close()
        app._qapp.processEvents()


def test_ui_ctrl_q_exits_when_idle(tmp_path):
    app = ReconGuiApp(engine=_fresh_engine(tmp_path))
    try:
        app._qapp.processEvents()
        app.action_quit_action()
        app._qapp.processEvents()
        assert app.return_code == 0
    finally:
        app.close()
        app._qapp.processEvents()
