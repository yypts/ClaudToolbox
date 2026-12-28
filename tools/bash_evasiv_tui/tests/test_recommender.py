from __future__ import annotations

from bash_evasiv_tui.recommender import Recommender
from bash_evasiv_tui.registry import Registry


def test_space_filter_recommendations(registry: Registry, recommender: Recommender) -> None:
    result = recommender.recommend(["space_filtered"], "bash", "cat /etc/passwd")
    ids = [item.technique_id for item in result.items]
    required = [
        "space_ifs_braces", "space_ifs_dollar9", "space_tab_ansi",
        "brace_expand", "space_redirect", "space_xargs",
    ]
    assert ids[:6] == required
    for technique_id in required:
        assert ids.count(technique_id) == 1
    assert all(item.shell_ok for item in result.items)
    assert all("space_filtered" in item.reasons for item in result.items)
    assert any("IFS" in caveat for caveat in result.caveats)


def test_single_quote_filter_recommendations(registry: Registry, recommender: Recommender) -> None:
    result = recommender.recommend(["single_quote_filtered"], "bash", "cat /etc/passwd")
    ids = [item.technique_id for item in result.items]
    assert ids[:4] == ["quote_double", "ansi_hex", "var_string_concat", "b64_basic"]
    assert "quote_single" not in ids
    quotes = recommender.recommend(["quotes_filtered"], "bash", "cat /etc/passwd")
    quote_ids = [item.technique_id for item in quotes.items]
    assert "b64_basic" in quote_ids
    assert "ansi_hex" in quote_ids
    assert "space_ifs_braces" in quote_ids


def test_no_filters_produces_no_recommendations(recommender: Recommender) -> None:
    result = recommender.recommend([], "bash", "cat /etc/passwd")
    assert result.items == ()
    assert result.caveats == ()
    assert recommender.analyze_conflicts([], [], "cat /etc/passwd") == []


def test_shell_incompatibility_is_reported(registry: Registry, recommender: Recommender) -> None:
    result = recommender.recommend(["command_blacklist"], "dash", "cat /etc/passwd")
    by_id = {item.technique_id: item for item in result.items}
    assert by_id["b64_basic"].shell_ok
    assert not by_id["rev_herestring"].shell_ok
    assert not by_id["ansi_hex"].shell_ok
    assert not by_id["bash_process_sub"].shell_ok
    warnings = recommender.shell_warnings(
        ["rev_herestring", "ansi_unicode", "bash_process_sub", "b64_basic"], "dash"
    )
    assert len(warnings) == 3
    assert any("rev 反转 + here-string" in warning and "dash" in warning for warning in warnings)
    assert any("Unicode ANSI-C" in warning for warning in warnings)
    assert any("bash 进程替换" in warning for warning in warnings)


def test_conflict_warning_for_selected_single_quote_split(
    registry: Registry, recommender: Recommender, pipeline
) -> None:
    chain = ["quote_single"]
    result = pipeline.run("cat /etc/passwd", chain, registry)
    warnings = recommender.analyze_conflicts(chain, ["single_quote_filtered"], result.final)
    assert any("单引号拆分" in warning and "单引号被过滤" in warning for warning in warnings)
    # With no filter, the same chain has no conflict.
    assert recommender.analyze_conflicts(chain, [], result.final) == []


def test_no_conflict_for_space_keyword_strategy(
    registry: Registry, recommender: Recommender, pipeline
) -> None:
    strategy = registry.strategy_by_id["space_keyword"]
    result = pipeline.run("cat /etc/passwd", strategy.steps, registry)
    assert result.ok
    warnings = recommender.analyze_conflicts(
        list(strategy.steps), ["space_filtered", "keyword_blacklist"], result.final
    )
    assert warnings == []


def test_space_filter_conflict_when_output_still_has_spaces(
    registry: Registry, recommender: Recommender, pipeline
) -> None:
    result = pipeline.run("cat /etc/passwd", ["b64_basic"], registry)
    warnings = recommender.analyze_conflicts(["b64_basic"], ["space_filtered"], result.final)
    assert any("空格" in warning for warning in warnings)


def test_coverage_and_length_warnings(
    registry: Registry, recommender: Recommender, pipeline
) -> None:
    result = pipeline.run("cat /etc/passwd", ["glob_star"], registry)
    warnings = recommender.analyze_conflicts(
        ["glob_star"], ["command_blacklist", "keyword_blacklist", "path_blacklist"], result.final
    )
    assert sum("未声明处理" in warning for warning in warnings) >= 1
    result = pipeline.run("cat /etc/passwd", ["line_continuation_every"], registry)
    warnings = recommender.analyze_conflicts(
        ["line_continuation_every"], ["length_limit"], result.final, length_limit=20
    )
    assert any("超过上限 20" in warning for warning in warnings)


def test_conflicting_technique_is_not_recommended(
    registry: Registry, recommender: Recommender
) -> None:
    result = recommender.recommend(["single_quote_filtered"], "bash", "cat /etc/passwd")
    ids = {item.technique_id for item in result.items}
    # These rely on single quotes / ANSI-C quotes rejected by this filter.
    assert "quote_single" not in ids
    assert "ansi_octal" not in ids
    assert "b64_urlsafe" not in ids


def test_recommendation_skips_unusable_techniques(
    registry: Registry, recommender: Recommender
) -> None:
    # kwarg-only operators are rejected by tools that require simple commands
    result = recommender.recommend(["space_filtered"], "bash", "echo 'a b'")
    ids = {item.technique_id for item in result.items}
    assert "space_ifs_braces" in ids  # spaces inside quotes remain, but it's usable
    assert "space_xargs" not in ids  # quoted argument cannot be rewritten by xargs
    assert "brace_expand" not in ids
