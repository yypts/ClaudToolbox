from __future__ import annotations

from heap_tui.core import ops
from heap_tui.core.consistency import check_consistency
from heap_tui.hexedit import parse_addr
from heap_tui.safe_link import decode_u64, encode_u64, protect, reveal


def make_231_pair():
    state = ops.new_state("2.31")
    assert ops.malloc(state, 0x40).chunk_id == "0"
    assert ops.malloc(state, 0x40).chunk_id == "1"
    return state


def test_tcache_lifo_and_key_double_free_bypass():
    state = make_231_pair()
    assert state.chunks["0"].size == 0x50
    assert state.chunks["1"].size == 0x50

    assert ops.free(state, "0").ok
    assert ops.free(state, "1").ok
    assert state.tcache == {5: ["1", "0"]}
    assert state.tcache_count == {5: 2}
    denied = ops.free(state, "0")
    assert not denied.ok
    assert "double free" in denied.message
    assert state.tcache[5] == ["1", "0"]
    assert state.chunks["0"].tcache_key is not None

    assert ops.clear_tcache_key(state, "0").ok
    allowed = ops.free(state, "0")
    assert allowed.ok and allowed.uaf
    assert state.tcache[5] == ["0", "1", "0"]
    assert state.tcache_count[5] == 3
    assert "[UAF]" in state.chunks["0"].notes
    duplicate_issues = [i for i in check_consistency(state) if i.code == "tcache_duplicate"]
    assert duplicate_issues and duplicate_issues[0].level == "info"


def test_tcache_priority_and_count_limit_on_227():
    state = ops.new_state("2.27")
    for expected in ("0", "1"):
        assert ops.malloc(state, 0x40).chunk_id == expected
    # 2.27 has no tcache_key: repeated frees go through the tcache path.
    assert ops.free(state, "0").ok
    second = ops.free(state, "0")
    assert second.ok and second.uaf
    assert state.tcache[5] == ["0", "0"]
    assert state.chunks["0"].tcache_key is None

    # Fill tcache[5] to 7 and ensure subsequent frees fall through to fastbin.
    state = ops.new_state("2.31")
    ids = [ops.malloc(state, 0x40).chunk_id for _ in range(9)]
    for cid in ids[:7]:
        assert ops.free(state, cid).ok
    assert len(state.tcache[5]) == 7
    extra = ops.free(state, ids[7])
    assert extra.ok
    # one free should go to fastbin once tcache is full
    assert state.fastbin.get(5) and "fastbin" in extra.message


def test_fastbin_dup_223():
    state = ops.new_state("2.23")
    assert state.tcache_enabled is False
    assert ops.malloc(state, 0x40).chunk_id == "0"
    assert ops.malloc(state, 0x40).chunk_id == "1"
    assert ops.free(state, "0").ok
    assert ops.free(state, "1").ok
    # direct re-free of the fastbin head is blocked (fasttop check)
    assert not ops.free(state, "1").ok
    result = ops.free(state, "0")
    assert result.ok and result.uaf
    assert state.fastbin[5] == ["0", "1", "0"]
    assert state.tcache == {}


def test_safe_linking_232_encodes_tcache_fd():
    state = ops.new_state("2.32")
    assert state.safe_linking is True
    ops.malloc(state, 0x40)
    ops.malloc(state, 0x40)
    assert ops.free(state, "0").ok
    assert ops.free(state, "1").ok
    c0 = state.chunks["0"]
    c1 = state.chunks["1"]
    pos1 = parse_addr(c1.addr)
    pos0 = parse_addr(c0.addr)
    assert decode_u64(c1.fd) == protect(pos1, pos0)
    assert reveal(pos1, int.from_bytes(c1.fd, "little")) == pos0
    assert decode_u64(c0.fd) == protect(pos0, 0)
    assert state.tcache[5] == ["1", "0"]
    assert c0.tcache_key is not None
    # No false "unencoded fd" warning after a proper free sequence.
    assert not [i for i in check_consistency(state) if i.code == "safe_link_unencoded"]


def test_version_switch_migrates_tcache_and_reencodes():
    state = make_231_pair()
    ops.free(state, "0")
    ops.free(state, "1")
    assert state.tcache[5] == ["1", "0"]
    switched = ops.set_version(state, "2.23")
    assert switched.ok
    assert state.tcache == {} and state.tcache_count == {}
    assert state.fastbin[5] == ["1", "0"]
    assert state.safe_linking is False
    # The same manual free sequence on the migrated layout creates the dup ring.
    assert ops.free(state, "0").ok
    assert state.fastbin[5] == ["0", "1", "0"]
    # Switching to 2.32 re-encodes the existing chain fd values.
    ops.set_version(state, "2.32")
    assert state.tcache_enabled is True
    assert state.safe_linking is True
    assert "tcache" not in str(state.fastbin)
    pos = parse_addr(state.chunks["0"].addr)
    raw = int.from_bytes(state.chunks["0"].fd, "little")
    # 0 is not the head here; the head's stored fd decodes to the next chunk.
    head_id = state.fastbin[5][0]
    head = state.chunks[head_id]
    head_pos = parse_addr(head.addr)
    nxt = state.chunks[state.fastbin[5][1]]
    assert reveal(head_pos, int.from_bytes(head.fd, "little")) == parse_addr(nxt.addr)


def test_edit_only_changes_data():
    state = make_231_pair()
    ops.free(state, "0")
    before = (state.chunks["0"].fd, state.chunks["0"].tcache_key, state.chunks["0"].in_use)
    result = ops.edit(state, "0", b"ABCD")
    assert result.ok
    assert state.chunks["0"].data == b"ABCD"
    assert (state.chunks["0"].fd, state.chunks["0"].tcache_key, state.chunks["0"].in_use) == before


def test_unsorted_leak_and_coalescing():
    state = ops.new_state("2.31")
    ops.malloc(state, 0x500)
    ops.free(state, "0")
    assert state.unsorted == ["0"]
    assert state.chunks["0"].bin == "unsorted"

    state = ops.new_state("2.31")
    ops.malloc(state, 0x500)
    ops.malloc(state, 0x500)
    ops.free(state, "0")
    ops.free(state, "1")
    assert state.unsorted == ["0"]
    assert "1" not in state.chunks
    assert state.chunks["0"].size == 0xA20


def test_malloc_from_tcache_and_unsorted_split():
    state = make_231_pair()
    ops.free(state, "0")
    ops.free(state, "1")
    got = ops.malloc(state, 0x40)
    assert got.ok and got.chunk_id == "1"
    assert state.tcache[5] == ["0"]
    assert state.chunks["1"].in_use is True
    assert state.chunks["1"].bin is None

    state = ops.new_state("2.31")
    ops.malloc(state, 0x500)
    ops.free(state, "0")
    small = ops.malloc(state, 0x40)
    assert small.ok and small.chunk_id == "0"
    assert state.chunks["0"].size == 0x50
    # remainder becomes a new unsorted chunk with a fresh id
    remainders = [cid for cid in state.unsorted if cid != "0"]
    assert remainders
    remainder = state.chunks[remainders[0]]
    assert remainder.size == 0x4C0
    assert remainder.in_use is False


def test_manual_chunk_and_outside_fd_consistency():
    state = ops.new_state("2.31")
    result = ops.add_manual_chunk(state)
    assert result.ok
    chunk = state.chunks[result.chunk_id]
    assert chunk.in_use is False and chunk.bin is None
    issues = check_consistency(state)
    assert any(i.code == "orphan_free_chunk" and i.level == "warning" for i in issues)

    # A free unsorted chunk whose fd points outside the simulated heap is only
    # reported as info, never as a blocking warning.
    state = ops.new_state("2.31")
    ops.malloc(state, 0x500)
    ops.free(state, "0")
    state.chunks["0"].fd = encode_u64(0x7F0000001234)
    issues = check_consistency(state)
    assert [i for i in issues if i.code == "fd_outside_heap" and i.level == "info"]
