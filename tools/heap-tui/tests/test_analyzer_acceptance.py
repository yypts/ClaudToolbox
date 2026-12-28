from __future__ import annotations

from heap_tui.analyzer.base import FEASIBILITY_RANK
from heap_tui.analyzer.registry import analyze, feasibility_counts
from heap_tui.core import ops
from heap_tui.core.consistency import check_consistency
from heap_tui.hexedit import parse_addr
from heap_tui.safe_link import encode_u64, protect
from heap_tui.sim_templates import (
    TEMPLATES,
    create_from_template,
    fake_chunk_size_field,
    make_fake_chunk_content,
)


def path(state, path_id):
    return next(p for p in analyze(state) if p.id == path_id)


def condition_map(p):
    return {c.name: c.satisfied for c in p.required_conditions}


def make_231_uaf_cycle():
    state = ops.new_state("2.31")
    ops.malloc(state, 0x40)
    ops.malloc(state, 0x40)
    ops.free(state, "0")
    ops.free(state, "1")
    state.chunks["0"].tcache_key = None
    assert ops.free(state, "0").ok
    return state


def test_tcache_poisoning_partial_then_encoded_next_step():
    state = make_231_uaf_cycle()
    p = path(state, "tcache_poisoning")
    assert p.feasibility == "partial"
    assert "需通过 UAF 写 fd 为目标地址" in p.blocking_reasons

    state.target_info["TARGET"] = "0x7f1234500000"
    p = path(state, "tcache_poisoning")
    assert p.feasibility == "partial"
    assert p.target_hint == "目标来自 target_info 的 TARGET"
    joined = "\n".join(p.next_steps)
    assert "需将 0.fd 写为 safe-linking 编码值 (0.addr >> 12) ^ TARGET" in joined
    pos = parse_addr(state.chunks["0"].addr)
    expected = protect(pos, 0x7F1234500000)
    assert f"0x{expected:x}" in joined
    assert p.placeholders["ENCODED_FD"] == f"0x{expected:x}"


def test_tcache_poisoning_target_validation_from_fd_and_sim():
    state = make_231_uaf_cycle()
    sim = create_from_template(state, "target_write")
    sim.addr = "0x7f0000002222"
    state.chunks["0"].fd = encode_u64(parse_addr(sim.addr))
    p = path(state, "tcache_poisoning")
    assert p.feasibility == "feasible"
    assert p.target_hint == f"目标来自 simulated_addresses 的 {sim.id}"
    assert sim.id in p.uses_simulated

    sim.writable = False
    p = path(state, "tcache_poisoning")
    assert p.feasibility == "blocked"
    assert any("writable=False" in reason for reason in p.blocking_reasons)

    # An fd target that is not modeled yields partial plus the documented note.
    state2 = make_231_uaf_cycle()
    state2.chunks["0"].fd = encode_u64(0x7F0000003333)
    p2 = path(state2, "tcache_poisoning")
    assert p2.feasibility == "partial"
    assert any("目标地址未建模，无法校验可写性" in r for r in p2.blocking_reasons)


def test_fastbin_dup_223_and_tcache_not_applicable():
    state = ops.new_state("2.23")
    ops.malloc(state, 0x40)
    ops.malloc(state, 0x40)
    ops.malloc(state, 0x40)
    ops.free(state, "0")
    ops.free(state, "1")
    assert ops.free(state, "0").ok
    p = path(state, "fastbin_dup")
    assert p.feasibility == "feasible"
    t = path(state, "tcache_poisoning")
    assert t.feasibility == "not_applicable"
    assert any("2.23 无 tcache" in reason for reason in t.blocking_reasons)


def test_house_of_force_version_and_top_writable():
    state = ops.new_state("2.23")
    p = path(state, "house_of_force")
    assert p.feasibility == "feasible"
    state.target_info["top_writable"] = False
    p = path(state, "house_of_force")
    assert p.feasibility == "blocked"
    assert any("top.size 不可控" in r for r in p.blocking_reasons)

    state.target_info["top_writable"] = True
    ops.set_version(state, "2.29")
    p = path(state, "house_of_force")
    assert p.feasibility == "not_applicable"
    assert any("2.29 移除 top.size 可覆盖条件" in r for r in p.blocking_reasons)


def test_house_of_orange_versions():
    state = ops.new_state("2.23")
    stdout = create_from_template(state, "stdout")
    stdout.addr = "0x7f1111110000"
    p = path(state, "house_of_orange")
    assert p.feasibility == "feasible"
    assert stdout.id in p.uses_simulated

    ops.set_version(state, "2.27")
    p = path(state, "house_of_orange")
    assert p.feasibility == "partial"
    assert any("_IO_vtable_check 加强" in r for r in p.blocking_reasons)

    state2 = ops.new_state("2.23")
    p2 = path(state2, "house_of_orange")
    assert p2.feasibility == "partial"
    assert p2.missing_simulated == ["libc_data"]


def test_house_of_apple2_versions_and_stdout():
    state = ops.new_state("2.35")
    p = path(state, "house_of_apple2")
    assert p.feasibility == "partial"
    assert p.missing_simulated == ["libc_data"]
    stdout = create_from_template(state, "stdout")
    stdout.addr = "0x7f2222220000"
    p = path(state, "house_of_apple2")
    assert p.feasibility == "feasible"
    assert all(c.satisfied for c in p.required_conditions)

    ops.set_version(state, "2.31")
    p = path(state, "house_of_apple2")
    assert p.feasibility == "not_applicable"
    assert any("2.35" in r for r in p.blocking_reasons)

    # Existing simulated addresses are preserved on version changes.
    assert state.simulated_addresses


def test_hook_paths_version_gate_and_sim_preserved():
    state = ops.new_state("2.31")
    hook = create_from_template(state, "free_hook")
    hook.addr = "0x7f3333337000"
    assert path(state, "free_hook").feasibility == "feasible"

    ops.set_version(state, "2.33")
    assert path(state, "free_hook").feasibility == "feasible"

    ops.set_version(state, "2.34")
    p = path(state, "free_hook")
    assert p.feasibility == "not_applicable"
    assert any("2.34 移除" in r for r in p.blocking_reasons)
    assert state.sim_by_id("__free_hook") is not None
    issue_codes = [i.code for i in check_consistency(state)]
    assert "version_hook_removed" in issue_codes

    # __morecore is removed in 2.34 too (path is N/A; sim not deleted).
    morecore = create_from_template(state, "morecore")
    morecore.addr = "0x7f4444440000"
    p = path(state, "morecore")
    assert p.feasibility == "not_applicable"
    assert any("2.34 移除 __morecore" in r for r in p.blocking_reasons)
    assert state.sim_by_id("__morecore") is not None


def test_unsorted_bin_leak_and_attack_ranges():
    state = ops.new_state("2.31")
    ops.malloc(state, 0x500)
    ops.malloc(state, 0x20)
    ops.free(state, "0")
    p = path(state, "unsorted_bin_leak")
    assert p.feasibility == "feasible"
    assert any("需读出 fd/bk 为 main_arena + 0x60 附近地址" in s for s in p.next_steps)

    state.target_info["TARGET"] = "0x7f5555550000"
    a = path(state, "unsorted_bin_attack")
    assert a.feasibility == "not_applicable"
    assert any("2.29" in r for r in a.blocking_reasons)

    state2 = ops.new_state("2.23")
    ops.malloc(state2, 0x500)
    ops.free(state2, "0")
    target = create_from_template(state2, "target_write")
    target.addr = "0x7f5555550000"
    assert path(state2, "unsorted_bin_attack").feasibility == "feasible"
    assert path(state2, "unsafe_unlink").feasibility == "feasible"


def test_fastbin_dup_into_stack_requires_fake_and_encoded_fd():
    state = ops.new_state("2.31")
    ops.set_tcache_enabled(state, False)
    for _ in range(3):
        ops.malloc(state, 0x60)
    for cid in ("0", "1", "0"):
        assert ops.free(state, cid).ok
    assert state.fastbin[7] == ["0", "1", "0"]

    p = path(state, "fastbin_dup_into_stack")
    assert p.feasibility == "partial"
    assert p.missing_simulated == ["stack_fake_chunk"]
    assert p.missing_templates == {"stack_fake_chunk": "stack_fake_fastbin"}

    fake = create_from_template(state, "stack_fake_fastbin")
    assert fake.id == "STACK_FAKE_0"
    assert fake.semantic == "stack_fake_chunk"
    assert fake.size == 0x70
    assert fake.addr == ""
    assert fake_chunk_size_field(fake.content) == 0x71
    assert fake.content[8:16] == (0x71).to_bytes(8, "little")

    p = path(state, "fastbin_dup_into_stack")
    assert p.feasibility == "partial"
    assert p.uses_simulated == ["STACK_FAKE_0"]
    joined = "\n".join(p.blocking_reasons)
    assert "需填写 STACK_FAKE_0.addr" in joined
    assert "需将 1.fd 写为 STACK_FAKE_0.addr（经 safe-linking 编码" in joined

    fake.addr = "0x7fffffffe000"
    p = path(state, "fastbin_dup_into_stack")
    assert p.feasibility == "partial"
    assert any("需将 1.fd 写为 STACK_FAKE_0.addr" in r for r in p.blocking_reasons)

    # Plain fd value on 2.31 (no safe-linking) reaches the fake chunk.
    state.chunks["1"].fd = encode_u64(parse_addr(fake.addr))
    p = path(state, "fastbin_dup_into_stack")
    assert p.feasibility == "feasible"
    assert all(c.satisfied for c in p.required_conditions)


def test_house_of_spirit_good_and_bad_content():
    state = ops.new_state("2.31")
    fake = create_from_template(state, "stack_fake_spirit")
    assert fake.size == 0x60
    assert fake_chunk_size_field(fake.content) == 0x61
    fake.addr = "0x7fffffffd000"
    p = path(state, "house_of_spirit")
    assert p.feasibility == "feasible"
    assert all(c.satisfied for c in p.required_conditions)

    fake.content = fake.content[:8] + (0x60).to_bytes(8, "little") + fake.content[16:]
    p = path(state, "house_of_spirit")
    assert p.feasibility == "blocked"
    assert any("size 字段不在正确偏移" in reason for reason in p.blocking_reasons)

    fake.content = fake.content[:8] + (0x99).to_bytes(8, "little") + fake.content[16:]
    p = path(state, "house_of_spirit")
    assert p.feasibility == "blocked"
    assert any("size 字段不在正确偏移" in reason for reason in p.blocking_reasons)


def test_got_overwrite_and_full_relro():
    state = ops.new_state("2.31")
    p = path(state, "got_overwrite")
    assert p.feasibility == "partial" and p.missing_simulated == ["got_entry"]
    got = create_from_template(state, "got_free")
    got.addr = "0x555555558000"
    p = path(state, "got_overwrite")
    assert p.feasibility == "feasible"
    got.writable = False
    p = path(state, "got_overwrite")
    assert p.feasibility == "blocked"
    assert any("Full RELRO" in r for r in p.blocking_reasons)


def test_stack_leak_semantics_and_notes():
    state = ops.new_state("2.31")
    leak = create_from_template(state, "stack_argv")
    leak.addr = "0x7fffffffe100"
    p = path(state, "stack_leak")
    assert p.feasibility == "feasible"
    assert any("需通过任意读原语读取该地址内容" in s for s in p.next_steps)
    assert leak.id in p.uses_simulated
    assert "2.23–2.31" in leak.notes and "2.34+" in leak.notes
    assert "2.23–2.31" in p.risk_note and "2.34+" in p.risk_note

    ops.set_version(state, "2.34")
    p = path(state, "stack_leak")
    assert p.feasibility == "feasible"
    assert "2.34+" in p.risk_note
    leak2 = create_from_template(state, "stack_argv")
    assert "2.34+" in leak2.notes


def test_target_priority_sim_over_target_info():
    state = make_231_uaf_cycle()
    state.target_info["TARGET"] = "0x7f0000001234"
    p = path(state, "tcache_poisoning")
    assert p.target_hint == "目标来自 target_info 的 TARGET"
    sim = create_from_template(state, "target_write")
    assert sim.addr == ""
    sim.addr = "0x7f0000009999"
    p = path(state, "tcache_poisoning")
    assert p.target_hint == f"目标来自 simulated_addresses 的 {sim.id}"
    assert p.uses_simulated == [sim.id]


def test_manual_orphan_chunk_lowers_related_paths():
    state = ops.new_state("2.31")
    fake = create_from_template(state, "stack_fake_spirit")
    fake.addr = "0x7fffffffd000"
    assert path(state, "house_of_spirit").feasibility == "feasible"
    manual = ops.add_manual_chunk(state)
    assert manual.ok
    issues = check_consistency(state)
    assert any(i.code == "orphan_free_chunk" and i.level == "warning" for i in issues)
    p = path(state, "house_of_spirit")
    assert p.feasibility == "partial"
    assert any("游离" in r for r in p.blocking_reasons)


def test_safe_link_plaintext_fd_warning_232():
    state = ops.new_state("2.32")
    ops.malloc(state, 0x40)
    ops.malloc(state, 0x40)
    ops.free(state, "0")
    ops.free(state, "1")
    target = 0x7F1234500000
    state.chunks["0"].fd = encode_u64(target)
    issues = check_consistency(state)
    warn = [i for i in issues if i.code == "safe_link_unencoded"]
    assert warn and warn[0].level == "warning"
    assert "2.32+ fd 未按 safe-linking 编码，疑似手动填写" in warn[0].message
    expected = protect(parse_addr(state.chunks["0"].addr), target)
    assert f"0x{expected:x}" in warn[0].suggestion


def test_low_level_address_warnings_do_not_block_analysis():
    state = ops.new_state("2.31")
    fake = create_from_template(state, "stack_fake_spirit")
    fake.addr = "0x555555559000"  # not stack-looking
    got = create_from_template(state, "got_free")
    got.addr = "0x7f1234500000"  # not typical GOT range
    issues = check_consistency(state)
    low_codes = {i.code for i in issues if i.level == "low"}
    assert {"stack_addr_low", "got_addr_low"} <= low_codes
    assert path(state, "house_of_spirit").feasibility == "feasible"
    assert path(state, "got_overwrite").feasibility == "feasible"


def test_attack_path_inventory_sorting_and_references():
    state = ops.new_state("2.31")
    paths = analyze(state)
    assert len(paths) >= 18
    ranks = [FEASIBILITY_RANK[p.feasibility] for p in paths]
    assert ranks == sorted(ranks)
    for p in paths:
        assert p.glibc_range
        assert p.reference
        assert p.risk_note
        assert p.feasibility in FEASIBILITY_RANK
    ids = {p.id for p in paths}
    required = {
        "tcache_poisoning", "tcache_stashing_unlink", "tcache_key_bypass",
        "tcache_double_free", "fastbin_dup", "fastbin_dup_into_stack",
        "unsorted_bin_leak", "unsorted_bin_attack", "large_bin_attack",
        "small_bin_attack", "house_of_force", "house_of_spirit",
        "house_of_einherjar", "house_of_lore", "house_of_orange",
        "house_of_apple", "house_of_apple2", "house_of_cat", "house_of_emma",
        "off_by_null", "unsafe_unlink", "overlapping_via_realloc",
        "free_hook", "malloc_hook", "realloc_hook", "exit_funcs",
        "stdout_fsop", "tls_dtor_list", "got_overwrite", "stack_leak",
    }
    assert required <= ids
    counts = feasibility_counts(paths)
    assert sum(counts.values()) == len(paths)


def test_sim_templates_expected_shapes():
    assert TEMPLATES["stack_fake_fastbin"].size == 0x70
    assert TEMPLATES["stack_fake_spirit"].size == 0x60
    for key in ("stack_fake_fastbin", "stack_fake_spirit"):
        tpl = TEMPLATES[key]
        assert tpl.semantic == "stack_fake_chunk"
        assert fake_chunk_size_field(tpl.content) == ((tpl.size & ~0x7) | 1)
        assert tpl.addr if hasattr(tpl, "addr") else True
        assert tpl.content[8:16] == ((tpl.size | 1)).to_bytes(8, "little")
    assert make_fake_chunk_content(0x60)[8:16] == (0x61).to_bytes(8, "little")
    state = ops.new_state("2.31")
    created = create_from_template(state, "stack_fake_spirit")
    assert created.content == TEMPLATES["stack_fake_spirit"].content
