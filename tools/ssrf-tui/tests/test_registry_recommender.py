from __future__ import annotations

from pathlib import Path

from ssrf_tui.catalog import ASSUMPTIONS, PARAM_NAMES, STRATEGIES, TEMPLATES
from ssrf_tui.pipeline import TransformPipeline
from ssrf_tui.recommender import evaluate_conflicts, recommend
from ssrf_tui.registry import Registry


def registry() -> Registry:
    return Registry(custom_path=Path("/nonexistent/transforms.yaml"))


def rec_names(result) -> list[str]:
    return [item.transform.name for item in result.items]


def test_catalog_sizes_and_uniqueness() -> None:
    assert len(ASSUMPTIONS) >= 25
    assert len({item.id for item in ASSUMPTIONS}) == len(ASSUMPTIONS)
    assert len(STRATEGIES) >= 15
    assert len({item.id for item in STRATEGIES}) == len(STRATEGIES)
    assert len(TEMPLATES) >= 40
    assert len({item.id for item in TEMPLATES}) == len(TEMPLATES)
    assert len(PARAM_NAMES) >= 30
    assert {"url", "callback", "redirect_uri", "webhook", "preview", "download"} <= set(PARAM_NAMES)


def test_registry_indexes_every_transform() -> None:
    reg = registry()
    assert len(reg.transforms) == 102
    assert set(reg.transforms) == {
        transform.id for items in reg.by_category.values() for transform in items
    }
    assert all(reg.by_assumption[assumption.id] for assumption in reg.assumptions.values())
    assert set(reg.by_protocol) >= {"http", "https", "gopher", "any"}
    assert reg.warnings == []
    for strategy in reg.strategies.values():
        assert all(transform_id in reg.transforms for transform_id in strategy.chain)
    for assumption in reg.assumptions.values():
        assert all(transform_id in reg.transforms for transform_id in assumption.highlights)


def test_templates_cover_requested_shapes() -> None:
    templates = {template.id: template.template for template in TEMPLATES}
    assert templates["param_json"] == '{"{PARAM}":"http://{HOST}:{PORT}/"}'
    assert templates["param_header"] == "X-Forwarded-For: {HOST}"
    assert templates["param_array"] == "?{PARAM}[]=http://{HOST}:{PORT}/"
    assert templates["param_object"] == "?{PARAM}[0]=http://{HOST}:{PORT}/"
    assert templates["aws_token_header"] == "X-aws-ec2-metadata-token: {TOKEN}"
    assert "gopher://127.0.0.1:6379/_PING" in templates.values()
    assert "http://127.0.0.1:2379/version" in templates.values()
    assert all(template.template for template in TEMPLATES)


def test_private_ip_recommendations_cover_acceptance() -> None:
    result = recommend(
        registry(),
        ["private_ip_blocked"],
        "any",
        [],
        "http://127.0.0.1:8080/admin",
    )
    names = rec_names(result)
    top = names[:8]
    assert "十进制整数 IP" in top
    assert "八进制 IP" in top
    assert "十六进制 IP" in top
    assert "IPv6 映射 IPv4" in top
    assert "省略点短地址" in top
    assert any("@" in name for name in top)
    assert all(item.reasons for item in result.items)
    assert result.conflicts == ()
    assert "内网 IP 被禁止" in result.rationale


def test_scheme_whitelist_recommendations_and_conflict() -> None:
    reg = registry()
    result = recommend(reg, ["scheme_whitelist_http"], "any", [], "http://127.0.0.1/")
    names = rec_names(result)
    assert "协议相对 URL" in names[:8]
    assert "协议大小写混合" in names[:8]
    assert any("编码" in name for name in names[:8])
    assert any("跳转" in name or "302" in name for name in names[:8])
    assert all(item.transform.output_protocols != ["gopher"] for item in result.items)

    conflicts = evaluate_conflicts(
        reg,
        ["scheme_whitelist_http"],
        ["scheme_gopher"],
        "gopher://127.0.0.1/",
    )
    assert conflicts
    assert any("gopher" in conflict.message for conflict in conflicts)


def test_scheme_blacklist_gopher_recommends_alternatives_not_gopher() -> None:
    result = recommend(
        registry(), ["scheme_blacklist_gopher"], "any", [], "http://127.0.0.1/"
    )
    names = rec_names(result)
    assert names[:4] == ["dict:// 协议", "file:// 协议", "http+unix:// 协议", "协议分隔符编码"]
    assert "gopher:// 协议" not in names
    assert all("gopher" not in [protocol for protocol in item.transform.output_protocols] for item in result.items)


def test_assumption_conflicts_are_detected_and_excluded() -> None:
    reg = registry()
    conflicts = evaluate_conflicts(reg, ["at_filtered"], ["at_userinfo"], "http://127.0.0.1/")
    assert any("@" in conflict.assumption_name for conflict in conflicts)
    assert any("at_userinfo" == conflict.subject_id for conflict in conflicts)
    result = recommend(reg, ["at_filtered"], "any", ["at_userinfo"], "http://127.0.0.1/")
    assert all(item.transform.id != "at_userinfo" for item in result.items)
    assert all(item.transform.id not in {"at_reverse_confusion", "backslash_encoded"} for item in result.items)


def test_dot_and_question_conflicts() -> None:
    reg = registry()
    assert evaluate_conflicts(reg, ["dot_filtered"], ["at_userinfo"], "http://x@example.com/")
    assert evaluate_conflicts(
        reg, ["question_filtered"], ["query_confusion"], "http://127.0.0.1/?@example.com"
    )
    assert evaluate_conflicts(reg, ["colon_filtered"], [], "http://127.0.0.1:8080/")
    assert not evaluate_conflicts(reg, ["colon_filtered"], [], "http://127.0.0.1/")
    assert evaluate_conflicts(reg, ["length_limit"], [], "http://" + "a" * 100 + "/")


def test_protocol_scope_filtering() -> None:
    reg = registry()
    http_ids = {item.transform.id for item in recommend(reg, ["private_ip_blocked"], "http_https", [], "http://127.0.0.1/").items}
    assert "preset_redis" not in http_ids
    gopher_result = recommend(reg, ["private_ip_blocked"], "gopher", [], "gopher://127.0.0.1/")
    assert {item.transform.id for item in gopher_result.items} <= {"preset_redis", "preset_mysql", "preset_fastcgi"}


def test_no_assumption_recommendations_are_bounded_but_custom_is_not_lost() -> None:
    custom = Path(__file__).resolve().parents[1] / "examples" / "transforms.yaml"
    reg = Registry(custom_path=custom)
    result = recommend(reg, [], "any", [], "http://127.0.0.1:8080/admin")
    assert len(result.items) <= 12
    custom_names = [item.transform.id for item in result.items if item.transform.is_custom]
    assert custom_names
    matched = recommend(reg, ["regex_waf"], "any", [], "http://127.0.0.1:8080/admin")
    assert any(item.transform.id == "custom_probe_suffix" for item in matched.items)


def test_pipeline_trace_and_incremental_removal() -> None:
    reg = registry()
    chain = [reg.get("decimal_ip"), reg.get("at_reverse_confusion"), reg.get("single_url_encode")]
    pipeline = TransformPipeline(chain)
    result = pipeline.run("http://127.0.0.1:8080/admin")
    assert result.output == "http%3A%2F%2Fexample.com%402130706433%3A8080%2Fadmin"
    assert len(result.steps) == 3
    assert result.steps[0].changed and result.steps[1].changed and result.steps[2].changed
    assert "十进制整数 IP" in result.trace_text()

    _, after = TransformPipeline.remove_and_recompute(
        pipeline, result, "http://127.0.0.1:8080/admin", 1
    )
    assert [step.transform_id for step in after.steps] == ["decimal_ip", "single_url_encode"]
    assert after.output == "http%3A%2F%2F2130706433%3A8080%2Fadmin"
    assert after.steps[1].input_value == "http://2130706433:8080/admin"


def test_pipeline_noop_and_error_handling() -> None:
    reg = registry()
    result = TransformPipeline([reg.get("decimal_ip")]).run("http://example.com/")
    assert result.output == "http://example.com/"
    assert result.steps[0].changed is False
    assert "无变化" in result.trace_text()


def test_custom_yaml_loading_and_warnings(tmp_path: Path) -> None:
    custom = Path(__file__).resolve().parents[1] / "examples" / "transforms.yaml"
    reg = Registry(custom_path=custom)
    assert reg.warnings == []
    assert reg.loaded_custom_ids == ["custom_userinfo_example_net", "custom_probe_suffix"]
    assert reg.get("custom_userinfo_example_net").apply("http://127.0.0.1/") == "http://example.net@127.0.0.1/"
    assert reg.get("custom_probe_suffix").apply("http://127.0.0.1/admin") == "http://127.0.0.1/admin/custom-probe"

    invalid = tmp_path / "transforms.yaml"
    invalid.write_text(
        "transforms:\n"
        "  - id: Bad-ID\n"
        "    name: invalid\n"
        "    operation:\n"
        "      op: prefix\n"
        "      value: x\n"
        "  - id: decimal_ip\n"
        "    name: duplicate\n"
        "    operation:\n"
        "      op: prefix\n"
        "      value: x\n",
        encoding="utf-8",
    )
    broken = Registry(custom_path=invalid)
    assert not broken.loaded_custom_ids
    assert any("id 非法" in warning for warning in broken.warnings)
    assert any("重名" in warning for warning in broken.warnings)

    broken_yaml = tmp_path / "broken.yaml"
    broken_yaml.write_text("transforms:\n  - id: [unclosed\n", encoding="utf-8")
    broken_registry = Registry(custom_path=broken_yaml)
    assert any("解析失败" in warning for warning in broken_registry.warnings)


def test_yaml_subset_supports_operations(tmp_path: Path) -> None:
    path = tmp_path / "transforms.yaml"
    path.write_text(
        "transforms:\n"
        "  - id: custom_upper_probe\n"
        "    name: 自定义大写探针\n"
        "    category: custom\n"
        "    description: 将 http 前缀替换为大写，用于大小写敏感测试。\n"
        "    applicable_when: [case_sensitive]\n"
        "    protocol_scope: [http, https]\n"
        "    risk_note: 仅字符串替换。\n"
        "    example: HTTP://127.0.0.1/\n"
        "    operation:\n"
        "      op: replace\n"
        "      old: 'http://'\n"
        "      new: 'HTTP://'\n"
        "  - id: custom_prefix_probe\n"
        "    name: 自定义前缀\n"
        "    operation:\n"
        "      op: prefix\n"
        "      value: 'probe-'\n",
        encoding="utf-8",
    )
    reg = Registry(custom_path=path)
    assert reg.warnings == []
    assert reg.get("custom_upper_probe").apply("http://127.0.0.1/") == "HTTP://127.0.0.1/"
    assert reg.get("custom_prefix_probe").apply("x") == "probe-x"
    assert reg.get("custom_prefix_probe").category == "custom"
    assert any(
        item.transform.id == "custom_upper_probe"
        for item in recommend(reg, ["case_sensitive"], "any", [], "http://127.0.0.1/").items
    )


def test_every_strategy_chain_runs_without_errors() -> None:
    reg = registry()
    base = "http://127.0.0.1:8080/admin"
    for strategy in reg.strategies.values():
        transforms = [reg.get(transform_id) for transform_id in strategy.chain]
        assert all(transforms)
        result = TransformPipeline(transforms).run(base)
        assert result.error is None, strategy.name
        assert result.output, strategy.name
        assert len(result.steps) == len(strategy.chain)
    assert reg.get_strategy("internal_ip_basic").chain == (
        "decimal_ip",
        "at_reverse_confusion",
    )
    assert reg.get_strategy("metadata_basic").chain == ("preset_aws_imdsv1", "decimal_ip")
    for strategy in reg.strategies.values():
        assert all(transform_id in reg.transforms for transform_id in strategy.chain)
