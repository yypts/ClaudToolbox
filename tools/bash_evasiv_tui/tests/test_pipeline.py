from __future__ import annotations

from bash_evasiv_tui.pipeline import Pipeline
from bash_evasiv_tui.registry import Registry


def test_empty_chain_returns_source(registry: Registry, pipeline: Pipeline) -> None:
    result = pipeline.run("cat /etc/passwd", [], registry)
    assert result.ok
    assert result.final == "cat /etc/passwd"
    assert result.steps == ()
    assert result.error is None


def test_pipeline_keeps_step_trace(registry: Registry, pipeline: Pipeline) -> None:
    result = pipeline.run(
        "cat /etc/passwd", ["quote_single", "space_ifs_braces", "var_unset"], registry
    )
    assert result.ok
    assert len(result.steps) == 3
    for index, step in enumerate(result.steps):
        assert step.index == index
        assert step.ok
        assert step.before == (result.steps[index - 1].after if index else result.source)
    assert result.steps[-1].after == result.final
    assert "c'a't" in result.steps[0].after
    assert "${IFS}" in result.steps[1].after
    assert "$u" in result.steps[2].after
    assert "\n" not in result.final


def test_remove_middle_step_recomputes_suffix_from_that_step(
    registry: Registry, pipeline: Pipeline
) -> None:
    original = pipeline.run(
        "cat /etc/passwd", ["quote_single", "space_ifs_braces", "var_unset"], registry
    )
    updated = pipeline.remove_step(original, 1, registry)
    assert updated.chain == ("quote_single", "var_unset")
    assert len(updated.steps) == 2
    # The untouched prefix step object and its trace are reused.
    assert updated.steps[0] is original.steps[0]
    assert updated.steps[1].before == original.steps[0].after
    assert updated.steps[1].after == updated.final
    assert updated.final == pipeline.run(
        "cat /etc/passwd", ["quote_single", "var_unset"], registry
    ).final
    assert "${IFS}" not in updated.final
    assert "$u" in updated.final


def test_remove_first_and_last_steps(registry: Registry, pipeline: Pipeline) -> None:
    original = pipeline.run(
        "cat /etc/passwd", ["quote_single", "space_ifs_braces"], registry
    )
    without_first = pipeline.remove_step(original, 0, registry)
    assert without_first.chain == ("space_ifs_braces",)
    assert without_first.final == "cat${IFS}/etc/passwd"
    without_last = pipeline.remove_step(original, 1, registry)
    assert without_last.chain == ("quote_single",)
    assert without_last.final == original.steps[0].after
    with_empty = pipeline.remove_step(without_last, 0, registry)
    assert with_empty.chain == ()
    assert with_empty.final == "cat /etc/passwd"
    assert with_empty.steps == ()


def test_unknown_or_failing_technique_reports_error_without_crashing(
    registry: Registry, pipeline: Pipeline
) -> None:
    missing = pipeline.run("cat /etc/passwd", ["no_such_technique"], registry)
    assert not missing.ok
    assert missing.failed_index == 0
    assert "未知技术" in missing.error
    assert missing.final == "cat /etc/passwd"

    fails = pipeline.run("cat /etc/passwd", ["abs_path_wildcard"], registry)
    assert not fails.ok
    assert fails.failed_index == 0
    assert "绝对可执行文件路径" in fails.error
    assert fails.steps[0].ok is False
    assert fails.final == "cat /etc/passwd"
    recovered = pipeline.remove_step(fails, 0, registry)
    assert recovered.ok
    assert recovered.chain == ()
    assert recovered.final == "cat /etc/passwd"


def test_pipeline_stops_after_failure(registry: Registry, pipeline: Pipeline) -> None:
    result = pipeline.run(
        "cat /etc/passwd", ["glob_qmark", "abs_path_wildcard", "quote_single"], registry
    )
    # glob_qmark succeeds and rewrites the argument; abs_path_wildcard then
    # fails because the command word is still bare "cat".
    assert result.ok is False
    assert result.failed_index == 1
    assert len(result.steps) == 2
    assert result.steps[0].ok
    assert not result.steps[1].ok
    assert result.final == result.steps[0].after


def test_input_chain_is_not_mutated(registry: Registry, pipeline: Pipeline) -> None:
    chain = ["quote_single", "space_ifs_braces"]
    pipeline.run("cat /etc/passwd", chain, registry)
    assert chain == ["quote_single", "space_ifs_braces"]
