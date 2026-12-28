"""Headless tests for the UI-independent ManualSQLi GUI controller."""
from __future__ import annotations

import json

import httpx

from config.settings import Settings
from core.history import HistoryStore
from gui_controller import GuiController, parse_header_lines, parse_field_lines
from gui_app import ManualSQLiApp  # import must not create a Tk root


def _controller(tmp_path) -> GuiController:
    settings = Settings(
        history_db=str(tmp_path / "history.db"),
        custom_rules_dir=str(tmp_path / "transforms"),
    )
    settings_path = tmp_path / "settings.json"
    ctrl = GuiController(
        settings=settings,
        settings_path=settings_path,
        history=HistoryStore(settings, tmp_path / "history.db"),
    )
    return ctrl


def test_template_form_structured_and_raw(tmp_path):
    ctrl = _controller(tmp_path)
    template = ctrl.build_template(
        raw_mode=False, method="GET", url="https://example.com/search?id=1&keep=unchanged",
        inject="id", location="url_param", headers_text="X-Test: yes\n",
        cookies_text="session=abc\n", body_type="none", form_text="", json_text="{}",
        multipart_text="", raw_text="", raw_marker="{{INJECT}}", raw_scheme="https",
    )
    assert template.url == "https://example.com/search"
    assert [p.name for p in template.params] == ["id", "keep"]
    assert template.headers == {"X-Test": "yes"}
    assert template.cookies == {"session": "abc"}

    trace = ctrl.compute_trace("1' OR 1=1#")
    assert trace is not None
    prepared = ctrl.preview_request(trace)
    assert prepared is not None
    assert "id=1%27%20OR%201%3D1%23" in prepared.url
    assert "keep=unchanged" in prepared.url
    assert "x-test" in dict(prepared.headers)

    raw = ctrl.build_template(
        raw_mode=True, method="GET", url="", inject="id", location="url_param",
        headers_text="", cookies_text="", body_type="none", form_text="",
        json_text="{}", multipart_text="",
        raw_text="POST /raw HTTP/1.1\r\nHost: example.com\r\nContent-Type: text/plain\r\n\r\nline1\r\n{{INJECT}}\r\n",
        raw_marker="{{INJECT}}", raw_scheme="http",
    )
    assert raw.is_raw
    prepared2 = ctrl.preview_request(ctrl.compute_trace("payload"))
    assert prepared2 is not None
    assert "line1\r\npayload" in prepared2.body_text
    assert prepared2.url.startswith("http://example.com/raw")


def test_rules_management(tmp_path):
    ctrl = _controller(tmp_path)
    assert ctrl.add_rule("space", {})
    assert ctrl.add_rule("case", {"mode": "lower"})
    rows = ctrl.rule_rows()
    assert [r["name"] for r in rows] == ["space", "case"]
    assert ctrl.move_rule(2, 1)
    assert [r["name"] for r in ctrl.rule_rows()] == ["case", "space"]
    assert ctrl.toggle_rule(1, False)
    assert ctrl.rule_rows()[0]["enabled"] is False
    assert ctrl.update_rule_params(1, {"mode": "upper"})
    assert ctrl.rule_rows()[0]["params"]["mode"] == "upper"
    assert ctrl.remove_rule(2)
    assert [r["name"] for r in ctrl.rule_rows()] == ["case"]
    assert not ctrl.add_rule("no-such-rule", {})
    assert json.loads(json.dumps(ctrl.describe_rule_params("replace")))["new"] == ""


def test_pipeline_and_rule_preview(tmp_path):
    ctrl = _controller(tmp_path)
    ctrl.build_template(
        raw_mode=False, method="GET", url="https://example.com/search?id=1",
        inject="id", location="url_param", headers_text="", cookies_text="",
        body_type="none", form_text="", json_text="{}", multipart_text="",
        raw_text="", raw_marker="{{INJECT}}", raw_scheme="https",
    )
    ctrl.add_rule("space", {})
    trace = ctrl.compute_trace("1' AND 1=1#")
    assert trace is not None
    assert trace.final == "1'/**/AND/**/1=1#"
    assert "变换前" in ctrl.format_trace(trace)
    prepared = ctrl.preview_request(trace)
    assert prepared is not None
    assert "%27%2F%2A%2A%2FAND" in prepared.url
    assert "请求头:" in ctrl.format_prepared(prepared)


def test_send_history_and_response_helpers(tmp_path):
    ctrl = _controller(tmp_path)
    ctrl.build_template(
        raw_mode=False, method="GET", url="https://example.com/search?id=1",
        inject="id", location="url_param", headers_text="", cookies_text="",
        body_type="none", form_text="", json_text="{}", multipart_text="",
        raw_text="", raw_marker="{{INJECT}}", raw_scheme="https",
    )
    trace = ctrl.compute_trace("1' OR 1=1#")
    prepared = ctrl.preview_request(trace)
    assert ctrl.needs_authorization(prepared)
    ctrl.approve_host(prepared)
    assert not ctrl.needs_authorization(prepared)

    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["query"] = request.url.query.decode("ascii")
        return httpx.Response(200, headers={"Content-Type": "application/json"}, content=b'{"ok": true}')

    from core.request import HttpSender

    ctrl.sender = HttpSender(ctrl.settings, transport=httpx.MockTransport(handler))
    response = ctrl.send_prepared(prepared, trace)
    assert response is not None and response.status_code == 200
    assert captured["query"].startswith("id=1%27%20OR%201%3D1%23")
    assert ctrl.responses and ctrl.responses[0][0] is not None
    text = ctrl.format_response(response)
    assert "HTTP 200" in text and '"ok": true' in text
    assert "未找到" in ctrl.search_response(response, "nope")
    assert "ok" in ctrl.search_response(response, "ok")
    assert "---" in ctrl.diff_responses(response, response) or ctrl.diff_responses(response, response) == ""

    rows = ctrl.history_rows()
    assert rows
    loaded = GuiController(
        settings=ctrl.settings,
        history=HistoryStore(ctrl.settings, tmp_path / "history.db"),
        settings_path=tmp_path / "settings.json",
    )
    loaded.template = None
    assert loaded.load_history(rows[0].id)
    assert loaded.template is not None
    assert loaded.last_trace is not None
    assert loaded.last_trace.original == "1' OR 1=1#"


def test_settings_update_and_helpers(tmp_path):
    ctrl = _controller(tmp_path)
    assert ctrl.update_settings(
        timeout="5", verify_tls=False, follow_redirects=True, proxy="",
        max_response_bytes="1000", max_display_chars="2000", store_sensitive_history=True,
    )
    assert ctrl.settings.timeout == 5.0
    assert ctrl.settings.follow_redirects is True
    assert ctrl.settings.proxy is None
    assert not ctrl.update_settings(
        timeout="bad", verify_tls=True, follow_redirects=False, proxy="",
        max_response_bytes="1000", max_display_chars="2000", store_sensitive_history=False,
    )
    assert parse_header_lines("X-A: 1\n") == {"X-A": "1"}
    assert parse_field_lines("a=1\nb=2")[1].value == "2"
    assert ManualSQLiApp is not None
