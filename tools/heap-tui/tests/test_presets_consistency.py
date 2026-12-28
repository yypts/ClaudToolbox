from __future__ import annotations

from heap_tui.analyzer.registry import analyze
from heap_tui.core import ops
from heap_tui.core.consistency import check_consistency
from heap_tui.presets import execute_steps, get_preset, load_layouts, parse_layouts, parse_step
from heap_tui.sim_templates import create_from_template


def issue_codes(state):
    return [i.code for i in check_consistency(state)]


def test_layout_yaml_has_required_presets_and_fastbin_sequence():
    presets = load_layouts()
    ids = {p.id for p in presets}
    assert {"tcache_two_free", "fastbin_dup", "unsorted_bin_leak", "off_by_null"} <= ids
    fastbin = get_preset("fastbin_dup", presets)
    assert fastbin is not None
    assert fastbin.steps == (
        "malloc(0x60)", "malloc(0x60)", "malloc(0x60)",
        "free(0)", "free(1)", "free(0)",
    )


def test_parse_layouts_quoted_and_colon_description():
    text = '''
layouts:
  - id: sample
    name: "示例: 带冒号"
    description: '单引号描述'
    steps:
      - malloc(0x20)
      - free(0)
'''
    presets = parse_layouts(text)
    assert len(presets) == 1
    assert presets[0].name == "示例: 带冒号"
    assert presets[0].description == "单引号描述"
    assert presets[0].steps == ("malloc(0x20)", "free(0)")
    assert parse_step("edit(0, ascii:AB)") == ("edit", ["0", "ascii:AB"])


def test_fastbin_preset_executes_on_223_and_updates_path():
    state = ops.new_state("2.23")
    preset = get_preset("fastbin_dup")
    results = execute_steps(state, preset.steps)
    assert all(r.ok for r in results)
    assert state.fastbin[7] == ["0", "1", "0"]
    p = next(p for p in analyze(state) if p.id == "fastbin_dup")
    assert p.feasibility == "feasible"


def test_fastbin_preset_is_intercepted_by_tcache_on_231():
    state = ops.new_state("2.31")
    results = execute_steps(state, get_preset("fastbin_dup").steps)
    # First two frees enter tcache; the third free hits tcache_key.
    assert [r.ok for r in results] == [True, True, True, True, True, False]
    assert state.tcache[7] == ["1", "0"]
    assert "double free" in results[-1].message


def test_other_presets_execute():
    state = ops.new_state("2.31")
    assert all(r.ok for r in execute_steps(state, get_preset("tcache_two_free").steps))
    assert state.tcache[5] == ["0"]

    state = ops.new_state("2.31")
    assert all(r.ok for r in execute_steps(state, get_preset("unsorted_bin_leak").steps))
    assert state.unsorted == ["0"]

    state = ops.new_state("2.31")
    assert all(r.ok for r in execute_steps(state, get_preset("off_by_null").steps))
    assert len([cid for cid in state.chunks if cid != "TOP"]) == 3
    assert state.chunks["1"].size == 0x110
    assert state.tcache[0x11] == ["1"]


def test_tcache_count_mismatch_and_overflow():
    state = ops.new_state("2.31")
    for _ in range(2):
        ops.malloc(state, 0x40)
    ops.free(state, "0")
    ops.free(state, "1")
    state.tcache_count[5] = 9
    codes = issue_codes(state)
    assert "tcache_count_mismatch" in codes
    state.tcache[5] = ["0", "1", "0", "1", "0", "1", "0", "1"]
    state.tcache_count[5] = 8
    codes = issue_codes(state)
    assert "tcache_overflow" in codes


def test_bin_in_use_mismatch_and_mislabeled_bin():
    state = ops.new_state("2.31")
    ops.malloc(state, 0x40)
    ops.free(state, "0")
    state.chunks["0"].in_use = True
    assert "bin_inuse_mismatch" in issue_codes(state)

    state = ops.new_state("2.31")
    ops.malloc(state, 0x40)
    ops.free(state, "0")  # tcache[5]
    state.chunks["0"].bin = "fastbin[5]"
    assert "chunk_bin_mismatch" in issue_codes(state)


def test_tcache_missing_key_and_top_findings():
    state = ops.new_state("2.31")
    ops.malloc(state, 0x40)
    ops.free(state, "0")
    state.chunks["0"].tcache_key = None
    assert "tcache_missing_key" in issue_codes(state)

    state = ops.new_state("2.23")
    state.top = None
    codes = issue_codes(state)
    assert "top_missing" in codes
    p = next(p for p in analyze(state) if p.id == "house_of_force")
    assert p.feasibility == "blocked"

    state = ops.new_state("2.31")
    state.chunks["TOP"].size = 0x21
    assert "top_size_abnormal" in issue_codes(state)


def test_tcache_disabled_flag_with_nonempty_chain():
    state = ops.new_state("2.31")
    ops.malloc(state, 0x40)
    ops.free(state, "0")
    state.tcache_enabled = False
    codes = issue_codes(state)
    assert "tcache_disabled_but_nonempty" in codes


def test_sim_version_mismatch_is_reported_but_not_deleted():
    state = ops.new_state("2.31")
    hook = create_from_template(state, "free_hook")
    hook.addr = "0x7f3333337000"
    ops.set_version(state, "2.34")
    issues = [i for i in check_consistency(state) if i.code == "version_hook_removed"]
    assert issues and issues[0].level == "info"
    assert state.sim_by_id("__free_hook") is not None


def test_prev_size_is_synced_and_mismatch_affects_related_paths():
    state = ops.new_state("2.31")
    ops.malloc(state, 0x500)
    ops.malloc(state, 0x20)
    ops.free(state, "0")
    # 0 is an unsorted free chunk preceding 1, so the model sets prev_size.
    assert state.chunks["1"].prev_size == 0x510
    assert "prev_size_mismatch" not in issue_codes(state)
    p = next(p for p in analyze(state) if p.id == "unsorted_bin_leak")
    assert p.feasibility == "feasible"

    state.chunks["1"].prev_size = 0x500
    codes = issue_codes(state)
    assert "prev_size_mismatch" in codes
    p = next(p for p in analyze(state) if p.id == "unsorted_bin_leak")
    assert p.feasibility == "partial"
    assert any("prev_size" in reason for reason in p.blocking_reasons)

    state.chunks["1"].prev_size = state.chunks["0"].size
    assert "prev_size_mismatch" not in issue_codes(state)


def test_prev_size_zero_for_tcache_predecessor_and_manual_nonzero_flagged():
    state = ops.new_state("2.31")
    ops.malloc(state, 0x40)
    ops.malloc(state, 0x40)
    ops.free(state, "0")  # tcache free: next prev_size stays 0 in this model
    assert state.chunks["1"].prev_size == 0
    assert "prev_size_mismatch" not in issue_codes(state)
    state.chunks["1"].prev_size = 0x50
    assert "prev_size_mismatch" in issue_codes(state)


def test_add_manual_chunk_does_not_hide_bad_prev_size():
    state = ops.new_state("2.31")
    manual = ops.add_manual_chunk(state)
    assert manual.ok
    state.chunks[manual.chunk_id].prev_size = 0x123
    codes = issue_codes(state)
    assert "prev_size_mismatch" in codes
