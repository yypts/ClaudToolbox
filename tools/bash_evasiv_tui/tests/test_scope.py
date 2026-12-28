from __future__ import annotations

import pytest

from bash_evasiv_tui.filters import FILTER_IDS
from bash_evasiv_tui.registry import Registry
from bash_evasiv_tui.scope import (
    CONCRETE_FILTER_IDS,
    DEFAULT_SCOPE,
    FilterScope,
    concrete_violation,
    extract_fragments,
    get_scope,
    scope_options,
    stage_texts,
)


def test_scope_options_and_labels() -> None:
    options = scope_options()
    assert len(options) == 24
    assert len({value for _label, value in options}) == 24
    assert options[0] == ("整条命令 · 最终预览", "whole@final")
    assert DEFAULT_SCOPE.label == "整条命令 · 最终预览"
    parsed = FilterScope.parse("paths@all")
    assert parsed.fragment == "paths" and parsed.stage == "all"
    assert parsed.option_value == "paths@all"
    assert parsed.label == "路径 · 所有阶段"
    with pytest.raises(ValueError):
        FilterScope(fragment="nonsense")
    with pytest.raises(ValueError):
        FilterScope(stage="nonsense")
    with pytest.raises(ValueError):
        FilterScope.parse("only-a-fragment")


@pytest.mark.parametrize("filter_id", FILTER_IDS)
def test_every_filter_has_a_default_scope(filter_id: str) -> None:
    assert get_scope(filter_id, None) == DEFAULT_SCOPE
    assert get_scope(filter_id, {}) == DEFAULT_SCOPE
    custom = FilterScope("paths", "all")
    assert get_scope(filter_id, {filter_id: custom}) == custom


def test_fragment_extraction_uses_shell_parts() -> None:
    text = "cat /etc/passwd | grep -n 'root' > /tmp/out"
    assert extract_fragments(text, "whole") == [text]
    assert extract_fragments(text, "command_name") == ["cat", "grep"]
    assert extract_fragments(text, "arguments") == ["/etc/passwd", "-n", "'root'"]
    assert extract_fragments(text, "paths") == ["/etc/passwd", "/tmp/out"]
    assert extract_fragments(text, "operators") == ["|", ">"]
    assert extract_fragments(text, "quoted") == ["root"]


def test_fragment_extraction_handles_quotes_assignments_and_ansi_c() -> None:
    text = "FOO=bar bash -c 'cat /etc/passwd' && echo $'a b' \"$HOME\""
    assert extract_fragments(text, "command_name") == ["bash", "echo"]
    assert extract_fragments(text, "arguments")[:2] == ["-c", "'cat /etc/passwd'"]
    assert extract_fragments(text, "paths") == ["/etc/passwd"]
    assert extract_fragments(text, "operators") == ["&&"]
    quoted = extract_fragments(text, "quoted")
    assert quoted == ["cat /etc/passwd", "a b", "$HOME"]


def test_fragment_extraction_does_not_invent_separators() -> None:
    # Two command names must not be joined with a space that could then trip a
    # space filter in command-name scope.
    text = "cat /etc/passwd;whoami"
    assert extract_fragments(text, "command_name") == ["cat", "whoami"]
    assert all(" " not in part for part in extract_fragments(text, "command_name"))


def test_stage_texts() -> None:
    final = "final"
    source = "source"
    steps = ["step1", "step2"]
    original = stage_texts(FilterScope("whole", "original"), final=final, source=source, step_outputs=steps)
    assert [(s.label, s.text) for s in original] == [("原始输入", "source")]
    final_texts = stage_texts(FilterScope("whole", "final"), final=final, source=source, step_outputs=steps)
    assert [(s.label, s.text) for s in final_texts] == [("最终预览", "final")]
    each = stage_texts(FilterScope("whole", "each_step"), final=final, source=source, step_outputs=steps)
    assert [(s.label, s.text) for s in each] == [("第 1 步输出", "step1"), ("第 2 步输出", "step2")]
    all_stages = stage_texts(FilterScope("whole", "all"), final=final, source=source, step_outputs=steps)
    assert [(s.label, s.text) for s in all_stages] == [
        ("原始输入", "source"),
        ("第 1 步输出", "step1"),
        ("第 2 步输出", "step2"),
    ]
    empty_each = stage_texts(FilterScope("whole", "each_step"), final=final, source=source, step_outputs=[])
    assert empty_each == []


def test_concrete_violation_rules() -> None:
    assert concrete_violation("space_filtered", ["a b"]) == "仍包含字面空格"
    assert concrete_violation("space_filtered", ["a", "b"]) is None
    assert concrete_violation("quotes_filtered", ["'x'"]) == "仍包含引号"
    # ANSI-C's single quotes are a documented exception in this tool's model.
    assert concrete_violation("single_quote_filtered", ["$'\\x63'"]) is None
    assert concrete_violation("quotes_filtered", ["$'\\x63'", "x"]) is None
    assert concrete_violation("single_quote_filtered", ["c'a't"]) == "仍包含单引号"
    assert concrete_violation("double_quote_filtered", ['c"a"t']) == "仍包含双引号"
    assert concrete_violation("digits_filtered", ["abc1"]) == "仍包含数字"
    assert concrete_violation("uppercase_filtered", ["ABC"]) == "仍包含大写字母"
    assert concrete_violation("lowercase_filtered", ["abc"]) == "仍包含小写字母"
    assert concrete_violation("brace_filtered", ["{x}"]) == "仍包含花括号"
    assert concrete_violation("length_limit", ["12345"], length_limit=4) == "长度 5 超过上限 4"
    assert concrete_violation("length_limit", ["1234"], length_limit=4) is None
    assert concrete_violation("keyword_blacklist", ["cat"]) is None
    assert set(CONCRETE_FILTER_IDS).isdisjoint({"keyword_blacklist", "command_blacklist", "path_blacklist"})


def test_scoped_conflict_warnings(recommender, registry: Registry, pipeline) -> None:
    source = "cat /etc/passwd"
    # Default whole/final warns about spaces.
    default = recommender.analyze_conflicts([], ["space_filtered"], source)
    assert default and "整条命令 · 最终预览" in default[0]
    assert "仍包含字面空格" in default[0]
    # A filter enforced only on command names does not see the arguments' spaces.
    command_scope = recommender.analyze_conflicts(
        [],
        ["space_filtered"],
        source,
        filter_scopes={"space_filtered": FilterScope("command_name", "final")},
    )
    assert command_scope == []
    # Original-input scope checks the source itself and labels that stage.
    original_scope = recommender.analyze_conflicts(
        [],
        ["space_filtered"],
        source,
        filter_scopes={"space_filtered": FilterScope("whole", "original")},
    )
    assert original_scope and "原始输入" in original_scope[0]
    # Each-step scope inspects step outputs, not the untouched source.
    chain = ["quote_single", "space_ifs_braces"]
    result = pipeline.run(source, chain, registry)
    each_step = recommender.analyze_conflicts(
        chain,
        ["space_filtered"],
        result.final,
        source=result.source,
        step_outputs=[step.after for step in result.steps if step.ok],
        filter_scopes={"space_filtered": FilterScope("whole", "each_step")},
    )
    # Step 1 (quote splitting) still has spaces; step 2 removes them.
    assert each_step and "第 1 步输出" in each_step[0]
    assert "第 2 步输出" not in each_step[0]


def test_scope_respects_original_stage_for_technique_conflicts(recommender, registry: Registry, pipeline) -> None:
    chain = ["quote_single"]
    result = pipeline.run("cat /etc/passwd", chain, registry)
    # The final result contains quotes, but the filter only inspects the
    # original input, which had none: no conflict should be reported.
    assert (
        recommender.analyze_conflicts(
            chain,
            ["single_quote_filtered"],
            result.final,
            source=result.source,
            filter_scopes={"single_quote_filtered": FilterScope("whole", "original")},
        )
        == []
    )
    # Default final scope still reports the technique-specific conflict.
    warnings = recommender.analyze_conflicts(chain, ["single_quote_filtered"], result.final)
    assert any("单引号拆分" in warning and "冲突" in warning for warning in warnings)
    # ANSI-C quoting remains exempt from the single-quote rule.
    assert (
        recommender.analyze_conflicts(
            ["ansi_hex"],
            ["single_quote_filtered"],
            registry.get("ansi_hex").obfuscate("cat /etc/passwd"),
        )
        == []
    )


def test_scope_applies_to_length_and_abstract_coverage(recommender) -> None:
    source = "cat /etc/passwd"
    whole = recommender.analyze_conflicts([], ["length_limit"], source, length_limit=10)
    assert whole and "超过上限 10" in whole[0]
    command_only = recommender.analyze_conflicts(
        [],
        ["length_limit"],
        source,
        length_limit=10,
        filter_scopes={"length_limit": FilterScope("command_name", "final")},
    )
    assert command_only == []
    # Original-input scope does not pretend that applying techniques can change
    # the stage the rule inspects, so no coverage warning is emitted for it.
    original = recommender.analyze_conflicts(
        [],
        ["keyword_blacklist"],
        source,
        filter_scopes={"keyword_blacklist": FilterScope("whole", "original")},
    )
    assert original == []
    default = recommender.analyze_conflicts([], ["keyword_blacklist"], source)
    assert default and "未声明处理" in default[0]


def test_recommendation_caveats_include_scope(recommender) -> None:
    scopes = {
        "space_filtered": FilterScope("arguments", "final"),
        "keyword_blacklist": FilterScope("paths", "all"),
    }
    result = recommender.recommend(
        ["space_filtered", "keyword_blacklist"],
        "bash",
        "cat /etc/passwd",
        filter_scopes=scopes,
    )
    assert any("参数 · 最终预览" in caveat for caveat in result.caveats)
    assert any("路径 · 所有阶段" in caveat for caveat in result.caveats)
