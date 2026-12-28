from __future__ import annotations

from pathlib import Path
from urllib.parse import urlsplit

from ssrf_tui.controller import (
    DEFAULT_BASE,
    WorkbenchController,
    next_placeholder_span,
    placeholder_spans,
)
from ssrf_tui.registry import Registry

NO_CUSTOM = Path("/nonexistent/ssrf-tui-transforms.yaml")


def make_controller(custom_path: Path | None = NO_CUSTOM) -> WorkbenchController:
    return WorkbenchController(Registry(custom_path=custom_path))


def rec_names(controller: WorkbenchController) -> list[str]:
    return [
        item.transform.name for item in controller.recommendation_display_items()
    ]


def test_initial_state_and_defaults() -> None:
    controller = make_controller()
    assert controller.base_text == DEFAULT_BASE
    assert controller.preview_text == DEFAULT_BASE
    assert controller.copy_value == DEFAULT_BASE
    assert controller.chain == []
    assert controller.mode == "url"
    assert controller.protocol == "any"
    assert controller.mode in ("url", "param")
    line, warning = controller.status_lines()
    assert "技术 0 项" in line
    assert warning == ""
    assert "尚未勾选" in controller.rationale_text()
    assert "变换" not in controller.trace_text() or "尚未选择" in controller.trace_text()


def test_acceptance_decimal_then_at_userinfo() -> None:
    controller = make_controller()
    assert controller.add_transform("decimal_ip")
    assert controller.chain == ["decimal_ip"]
    assert controller.preview_text == "http://2130706433:8080/admin"

    assert controller.add_transform("at_userinfo")
    assert controller.chain == ["decimal_ip", "at_userinfo"]
    assert controller.preview_text == "http://2130706433:8080@example.com/admin"
    parsed = urlsplit(controller.preview_text)
    assert parsed.hostname == "example.com"
    assert parsed.username == "2130706433"
    assert parsed.path == "/admin"
    trace = controller.trace_text()
    assert "decimal_ip" in trace and "at_userinfo" in trace
    assert controller.chain_labels() == [
        "1. 十进制整数 IP  ✕",
        "2. @ 用户信息混淆  ✕",
    ]
    # Adding a duplicate is refused with feedback.
    assert controller.add_transform("decimal_ip") is False
    assert "已在技术链中" in controller.feedback


def test_private_ip_assumption_recommends_and_applies() -> None:
    controller = make_controller()
    assert controller.set_assumption("private_ip_blocked", True)
    names = rec_names(controller)
    top = names[:8]
    assert "十进制整数 IP" in top
    assert "八进制 IP" in top
    assert "十六进制 IP" in top
    assert "IPv6 映射 IPv4" in top
    assert "省略点短地址" in top
    assert any("@" in name for name in top)
    assert "内网 IP 被禁止" in controller.rationale_text()
    assert "未应用推荐" in controller.recommendation_summary()

    assert controller.add_transform("decimal_ip")
    assert controller.preview_text == "http://2130706433:8080/admin"


def test_scheme_whitelist_and_gopher_conflict() -> None:
    controller = make_controller()
    assert controller.set_assumption("scheme_whitelist_http", True)
    names = rec_names(controller)
    assert "协议相对 URL" in names[:8]
    assert "协议大小写混合" in names[:8]
    assert any("编码" in name for name in names[:8])
    assert any("跳转" in name or "302" in name for name in names[:8])

    assert controller.add_transform("scheme_gopher")
    assert controller.chain == ["scheme_gopher"]
    assert controller.preview_text.startswith("gopher://")
    line, warning = controller.status_lines()
    assert "冲突" in warning and "gopher" in warning
    assert "技术 1 项" in line


def test_param_mode_variants_and_preset() -> None:
    controller = make_controller()
    controller.set_base_text("http://127.0.0.1/")
    assert controller.set_mode("param")
    assert controller.mode == "param"
    preview = controller.preview_text
    assert "?url=http://127.0.0.1/" in preview
    assert "?url=http%3A%2F%2F127.0.0.1%2F" in preview
    assert "?url=//127.0.0.1/" in preview
    assert '{"url":"http://127.0.0.1/"}' in preview
    assert controller.copy_value == "?url=http://127.0.0.1/"

    controller.set_param_name("callback")
    assert "?callback=http://127.0.0.1/" in controller.preview_text
    controller.set_param_name("url")
    assert "?url=http://127.0.0.1/" in controller.preview_text

    assert controller.set_mode("url")
    assert controller.preview_text == "http://127.0.0.1/"
    assert controller.set_mode("bogus") is False


def test_strategy_presets_include_acceptance_chains() -> None:
    controller = make_controller()
    assert controller.apply_strategy("internal_ip_basic")
    assert controller.chain == ["decimal_ip", "at_reverse_confusion"]
    assert controller.preview_text == "http://example.com@2130706433:8080/admin"
    assert urlsplit(controller.preview_text).hostname == "2130706433"
    labels = controller.chain_labels()
    assert labels[0].startswith("1. 十进制整数 IP")
    assert "@ 混淆" in labels[1]

    assert controller.apply_strategy("metadata_basic")
    assert controller.chain == ["preset_aws_imdsv1", "decimal_ip"]
    assert controller.preview_text == "http://2852039166/latest/meta-data/"
    trace = controller.trace_text()
    assert "AWS IMDSv1" in trace
    assert "169.254.169.254" in trace
    assert "十进制整数 IP" in trace

    assert controller.apply_strategy("param_encoding_chain")
    assert controller.mode == "param"
    assert controller.param_name == "url"
    assert "?url=" in controller.preview_text


def test_template_and_placeholder_navigation() -> None:
    controller = make_controller()
    template = controller.insert_template("param_http")
    assert template is not None
    assert controller.base_text == "?{PARAM}=http://{HOST}:{PORT}/"
    spans = placeholder_spans(controller.base_text)
    assert len(spans) == 3
    assert controller.base_text[spans[0][0] : spans[0][1]] == "{PARAM}"

    # Simulate Tab / Shift+Tab cycling through placeholder spans.
    selection = spans[0]
    selection = next_placeholder_span(spans, selection[0], selection[1], 1)
    assert controller.base_text[selection[0] : selection[1]] == "{HOST}"
    selection = next_placeholder_span(spans, selection[0], selection[1], 1)
    assert controller.base_text[selection[0] : selection[1]] == "{PORT}"
    selection = next_placeholder_span(spans, selection[0], selection[1], 1)
    assert controller.base_text[selection[0] : selection[1]] == "{PARAM}"
    selection = next_placeholder_span(spans, selection[0], selection[1], -1)
    assert controller.base_text[selection[0] : selection[1]] == "{PORT}"
    assert next_placeholder_span([], 0, 0, 1) is None
    assert controller.insert_template("no-such-template") is None


def test_middle_step_removal_recomputes_following_steps() -> None:
    controller = make_controller()
    assert controller.add_transform("decimal_ip")
    assert controller.add_transform("at_reverse_confusion")
    assert controller.add_transform("single_url_encode")
    assert controller.chain == [
        "decimal_ip",
        "at_reverse_confusion",
        "single_url_encode",
    ]
    assert (
        controller.preview_text
        == "http%3A%2F%2Fexample.com%402130706433%3A8080%2Fadmin"
    )

    assert controller.remove_chain_step(1)
    assert controller.chain == ["decimal_ip", "single_url_encode"]
    assert controller.preview_text == "http%3A%2F%2F2130706433%3A8080%2Fadmin"
    trace = controller.trace_text()
    assert trace.count("→") == 2
    assert "反向 @ 混淆" not in trace
    assert "已移除第 2 步「反向 @ 混淆」" in controller.status_lines()[0]
    assert len(controller.chain_labels()) == 2

    assert controller.clear_chain()
    assert controller.chain == []
    assert controller.clear_chain() is False
    assert "已经为空" in controller.feedback


def test_quick_reference_panel_and_search() -> None:
    controller = make_controller()
    transforms = controller.search_quickref("")
    assert len(transforms) == 102
    detail = controller.quickref_detail_text()
    assert "十进制整数 IP" in detail
    assert "示例:" in detail and "原理:" in detail and "限制:" in detail
    assert "适用假设:" in detail

    controller.select_quickref("octal_ip")
    assert "八进制 IP" in controller.quickref_detail_text()
    label, enabled = controller.quickref_apply_state()
    assert enabled is True
    assert "八进制 IP" in label

    transforms = controller.search_quickref("gopher")
    assert len(transforms) > 0
    names = [transform.name for transform in transforms]
    assert "gopher:// 协议" in names
    assert len(names) < 102

    transforms = controller.search_quickref("definitely-no-such-transform")
    assert len(transforms) == 0
    assert controller.quickref_apply_state() == ("应用所选技术", False)
    assert "未找到" in controller.quickref_detail_text()

    controller.search_quickref("")
    controller.select_quickref("decimal_ip")
    assert controller.apply_quickref_selection()
    assert controller.chain == ["decimal_ip"]
    assert controller.preview_text == "http://2130706433:8080/admin"
    assert controller.quickref_apply_state()[1] is False


def test_copy_helper_success_empty_and_failure() -> None:
    controller = make_controller()
    copied: list[str] = []

    assert controller.copy_current_variant(copied.append) == "ok"
    assert copied[-1] == DEFAULT_BASE
    assert "已复制到剪贴板" in controller.status_lines()[0]

    assert controller.add_transform("decimal_ip")
    assert controller.copy_current_variant(copied.append) == "ok"
    assert copied[-1] == "http://2130706433:8080/admin"

    controller.set_base_text("")
    count_before = len(copied)
    assert controller.copy_current_variant(copied.append) == "empty"
    assert len(copied) == count_before
    assert "没有可复制的变体" in controller.status_lines()[0]

    controller.set_base_text(DEFAULT_BASE)

    def broken(_value: str) -> None:
        raise RuntimeError("clipboard unavailable")

    assert controller.copy_current_variant(broken) == "failed"
    controller.set_copy_failed_feedback()
    assert "剪贴板不可用" in controller.status_lines()[0]


def test_custom_yaml_is_visible_in_panel_recommendation_and_search() -> None:
    custom_file = Path(__file__).resolve().parents[1] / "examples" / "transforms.yaml"
    controller = make_controller(custom_file)
    total = sum(
        len(transforms)
        for _, _, transforms in controller.registry.grouped_transforms()
    )
    assert total == 104
    assert controller.registry.get("custom_userinfo_example_net") is not None
    assert controller.registry.get("custom_probe_suffix") is not None

    names = rec_names(controller)
    assert any("自定义 @ 前缀" in name for name in names[:3])
    assert any("自定义查询前探针后缀" in name for name in names[:3])

    assert controller.set_assumption("regex_waf", True)
    names = rec_names(controller)
    assert any("自定义查询前探针后缀" in name for name in names)
    assert "自定义 2 项" in controller.status_lines()[0]

    transforms = controller.search_quickref("custom")
    assert len(transforms) == 2
    assert "transforms.yaml" in controller.quickref_detail_text()

    assert controller.add_transform("custom_userinfo_example_net")
    assert controller.preview_text == "http://example.net@127.0.0.1:8080/admin"
