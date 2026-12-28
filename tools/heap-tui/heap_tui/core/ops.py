"""Heap operation model: malloc / free / edit plus version switching.

This is a *model*, not a glibc emulator.  It implements the common version
branches needed for feasibility reasoning:

* tcache lookup before _int_malloc (2.26+), tcache count limit 7;
* tcache double-free key check (2.29+), absent in 2.26–2.28;
* safe-linking of tcache/fastbin fd (2.32+);
* fastbin LIFO and the fasttop double-free check;
* unsorted consolidation and exact/split allocation;
* unsorted -> small/large bin sorting, tcache stashing on smallbin (2.31+);
* top chunk splitting;
* simplified coalescing inside unsorted only (top is never merged).

Not modelled: malloc_consolidate in full, arena selection, mmap threshold,
last_remainder details, all integrity checks in _int_malloc, sysmalloc.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..hexedit import format_addr, parse_addr, parse_uint
from ..safe_link import encode_u64, protect
from .model import Chunk, HeapState
from .version import (
    DEFAULT_GLOBAL_MAX_FAST,
    MIN_CHUNK,
    TCACHE_MAX_CHUNK,
    TCACHE_MAX_COUNT,
    get_features,
)

HEAP_BASE = 0x555555559000
INITIAL_TOP_SIZE = 0x21000
TCACHE_KEY_MARK = b"TCACHEKY"
ARENA_MARK = b"<arena>"


@dataclass
class OpResult:
    ok: bool
    message: str
    chunk_id: str | None = None
    uaf: bool = False


def size_class(size: int) -> int:
    """Display-oriented size class used in the UI (e.g. 0x50 -> 5)."""
    return size >> 4


def request_to_size(request: int) -> int:
    if request <= 0:
        return MIN_CHUNK
    size = (request + 8 + 15) & ~15
    return max(size, MIN_CHUNK)


def new_state(version: str = "2.31", arch: str = "x86_64") -> HeapState:
    features = get_features(version)
    state = HeapState(
        glibc_version=version,
        arch=arch,
        safe_linking=features.safe_linking,
        tcache_enabled=features.has_tcache,
        target_info={"TARGET": "", "top_writable": True},
    )
    top = Chunk(
        id="TOP",
        addr=format_addr(HEAP_BASE),
        size=INITIAL_TOP_SIZE,
        in_use=True,
        notes="top chunk（模拟占位，初始大小 0x21000）",
    )
    state.chunks[top.id] = top
    state.top = top.id
    return state


def _features(state: HeapState):
    return get_features(state.glibc_version)


def _sync_tcache(state: HeapState, idx: int) -> None:
    ids = state.tcache.get(idx)
    if ids:
        state.tcache_count[idx] = len(ids)
    else:
        state.tcache.pop(idx, None)
        state.tcache_count.pop(idx, None)


def _next_id(state: HeapState) -> str:
    number = 0
    while str(number) in state.chunks:
        number += 1
    return str(number)


def _chunk_addr(chunk: Chunk) -> int | None:
    return parse_addr(chunk.addr)


def _relink_tcache(state: HeapState, idx: int) -> None:
    ids = state.tcache.get(idx, [])
    for i in range(len(ids) - 1, -1, -1):
        chunk = state.chunks.get(ids[i])
        if chunk is None:
            continue
        pos = _chunk_addr(chunk)
        if pos is None:
            chunk.fd = None
            continue
        next_id = ids[i + 1] if i + 1 < len(ids) else None
        next_chunk = state.chunks.get(next_id) if next_id else None
        target = _chunk_addr(next_chunk) if next_chunk else None
        if state.safe_linking:
            chunk.fd = encode_u64(protect(pos, target or 0))
        else:
            chunk.fd = encode_u64(target or 0)
    _sync_tcache(state, idx)


def _relink_fastbin(state: HeapState, idx: int) -> None:
    ids = state.fastbin.get(idx, [])
    if not ids:
        state.fastbin.pop(idx, None)
        return
    for i in range(len(ids) - 1, -1, -1):
        chunk = state.chunks.get(ids[i])
        if chunk is None:
            continue
        pos = _chunk_addr(chunk)
        if pos is None:
            chunk.fd = None
            continue
        next_id = ids[i + 1] if i + 1 < len(ids) else None
        next_chunk = state.chunks.get(next_id) if next_id else None
        target = _chunk_addr(next_chunk) if next_chunk else None
        chunk.fd = encode_u64(protect(pos, target or 0) if state.safe_linking else (target or 0))


def _relink_doubly(state: HeapState, ids: list[str], *, nextsize: bool = False) -> None:
    for i, cid in enumerate(ids):
        chunk = state.chunks.get(cid)
        if chunk is None:
            continue
        prev_chunk = state.chunks.get(ids[i - 1]) if i > 0 else None
        next_chunk = state.chunks.get(ids[i + 1]) if i + 1 < len(ids) else None
        prev_addr = _chunk_addr(prev_chunk) if prev_chunk else None
        next_addr = _chunk_addr(next_chunk) if next_chunk else None
        chunk.fd = encode_u64(next_addr) if next_addr is not None else ARENA_MARK
        chunk.bk = encode_u64(prev_addr) if prev_addr is not None else ARENA_MARK
        if nextsize:
            chunk.fd_nextsize = chunk.fd
            chunk.bk_nextsize = chunk.bk


def _relink_unsorted(state: HeapState) -> None:
    _relink_doubly(state, state.unsorted)


def _relink_small(state: HeapState, idx: int | None = None) -> None:
    keys = [idx] if idx is not None else list(state.small)
    for key in keys:
        ids = state.small.get(key, [])
        if not ids:
            state.small.pop(key, None)
            continue
        _relink_doubly(state, ids)


def _relink_large(state: HeapState, idx: int | None = None) -> None:
    keys = [idx] if idx is not None else list(state.large)
    for key in keys:
        ids = state.large.get(key, [])
        if not ids:
            state.large.pop(key, None)
            continue
        _relink_doubly(state, ids, nextsize=True)


def _relink_all(state: HeapState) -> None:
    for idx in list(state.tcache):
        _relink_tcache(state, idx)
    for idx in list(state.fastbin):
        _relink_fastbin(state, idx)
    _relink_unsorted(state)
    _relink_small(state)
    _relink_large(state)


def refresh_neighbors(state: HeapState) -> None:
    """Recompute prev/next chunk ids from physical address adjacency."""
    ordered = state.chunk_list_sorted()
    for chunk in ordered:
        chunk.prev_chunk_id = None
        chunk.next_chunk_id = None
    for left, right in zip(ordered, ordered[1:]):
        left_addr = _chunk_addr(left)
        if left_addr is None:
            continue
        if left_addr + left.size == _chunk_addr(right):
            left.next_chunk_id = right.id
            right.prev_chunk_id = left.id


def _is_consolidatable_free(state: HeapState, chunk: Chunk) -> bool:
    """True for free chunks that take part in consolidation (not tcache/fastbin).

    The tool's prev_size modelling convention is: a chunk's prev_size is the
    previous physical chunk's size when that previous chunk is in unsorted,
    small, or large; otherwise prev_size is kept at 0.  This keeps the field
    easy to validate in the UI.  Real glibc only relies on prev_size when the
    PREV_INUSE bit is clear.
    """
    if chunk.in_use:
        return False
    if chunk.id in state.unsorted:
        return True
    for mapping in (state.small, state.large):
        for ids in mapping.values():
            if chunk.id in ids:
                return True
    return False


def sync_prev_sizes(state: HeapState) -> None:
    """Auto-sync prev_size after simulated malloc/free/version operations.

    Manual edits (Chunk editor / update_chunk) call refresh_neighbors only, so
    deliberately wrong prev_size values remain visible to the consistency
    checker.
    """
    ordered = state.chunk_list_sorted()
    previous: Chunk | None = None
    for chunk in ordered:
        chunk.prev_size = 0
        if previous is not None:
            prev_addr = _chunk_addr(previous)
            cur_addr = _chunk_addr(chunk)
            if prev_addr is not None and cur_addr is not None and prev_addr + previous.size == cur_addr:
                if _is_consolidatable_free(state, previous):
                    chunk.prev_size = previous.size
        previous = chunk
    refresh_neighbors(state)


def _in_any_bin(state: HeapState, cid: str) -> bool:
    for ids in state.tcache.values():
        if cid in ids:
            return True
    for ids in state.fastbin.values():
        if cid in ids:
            return True
    if cid in state.unsorted:
        return True
    for ids in state.small.values():
        if cid in ids:
            return True
    for ids in state.large.values():
        if cid in ids:
            return True
    return False


def _pop_from_list(ids: list[str], cid: str) -> bool:
    try:
        ids.remove(cid)
        return True
    except ValueError:
        return False


def _mark_unbinned(chunk: Chunk) -> None:
    chunk.bin = None
    chunk.bin_index = None


def _take_tcache(state: HeapState, idx: int) -> Chunk | None:
    ids = state.tcache.get(idx)
    if not ids:
        return None
    cid = ids.pop(0)
    chunk = state.chunks.get(cid)
    if chunk is None:
        _sync_tcache(state, idx)
        return None
    if ids:
        _relink_tcache(state, idx)
    else:
        state.tcache.pop(idx, None)
        state.tcache_count.pop(idx, None)
    chunk.in_use = True
    _mark_unbinned(chunk)
    chunk.tcache_key = None
    # Keep fd if this chunk still occurs later in the tcache chain (dup/UAF);
    # relinking already restored the stored fd for the remaining entries.
    remaining = any(cid in lst for lst in state.tcache.values())
    if not remaining:
        chunk.fd = None
    return chunk


def _take_fastbin(state: HeapState, idx: int) -> Chunk | None:
    ids = state.fastbin.get(idx)
    if not ids:
        return None
    cid = ids.pop(0)
    chunk = state.chunks.get(cid)
    if chunk is None:
        _relink_fastbin(state, idx)
        return None
    if ids:
        _relink_fastbin(state, idx)
    else:
        state.fastbin.pop(idx, None)
    chunk.in_use = True
    _mark_unbinned(chunk)
    chunk.fd = None
    chunk.tcache_key = None
    return chunk


def _new_chunk_from_top(state: HeapState, size: int, request: int) -> OpResult:
    top_id = state.top
    if not top_id or top_id not in state.chunks:
        return OpResult(False, "top chunk 不存在：无法从 top 分配")
    top = state.chunks[top_id]
    top_addr = _chunk_addr(top)
    if top_addr is None:
        return OpResult(False, "top.addr 不是可解析的十六进制地址")
    if top.size < size:
        return OpResult(False, f"top.size={top.size:#x} 不足，无法分配 {size:#x}")
    cid = _next_id(state)
    chunk = Chunk(
        id=cid,
        addr=format_addr(top_addr),
        size=size,
        prev_size=0,
        data=b"\x00" * request,
        in_use=True,
    )
    state.chunks[cid] = chunk
    top.addr = format_addr(top_addr + size)
    top.size -= size
    top.prev_size = size
    refresh_neighbors(state)
    return OpResult(True, f"malloc({request:#x}) -> {cid} @ {chunk.addr}, chunk size={size:#x}（从 top 切分）", cid)


def _bin_unsorted_chunk(state: HeapState, cid: str) -> None:
    chunk = state.chunks.get(cid)
    if chunk is None:
        return
    cls = size_class(chunk.size)
    if chunk.size < 0x400:
        state.small.setdefault(cls, []).append(cid)
        chunk.bin = f"small[{cls}]"
        chunk.bin_index = cls
    else:
        state.large.setdefault(cls, []).append(cid)
        state.large[cls].sort(key=lambda x: state.chunks[x].size, reverse=True)
        chunk.bin = f"large[{cls}]"
        chunk.bin_index = cls


def _split_chunk(state: HeapState, chunk: Chunk, nb: int) -> None:
    """Shrink ``chunk`` to nb and put the remainder at the head of unsorted."""
    addr = _chunk_addr(chunk)
    if addr is None:
        return
    remainder_size = chunk.size - nb
    chunk.size = nb
    top_id = state.top
    top = state.chunks.get(top_id) if top_id else None
    # Reuse the address after the allocated part.  The remainder is a fresh id.
    rid = _next_id(state)
    rem = Chunk(
        id=rid,
        addr=format_addr(addr + nb),
        size=remainder_size,
        prev_size=nb,
        data=b"",
        in_use=False,
        bin="unsorted",
        tcache_key=None,
    )
    state.chunks[rid] = rem
    state.unsorted.insert(0, rid)
    _relink_unsorted(state)
    refresh_neighbors(state)
    if top is not None:
        # top's prev_size bookkeeping is not semantically important here.
        pass


def _allocate_from_chunk(state: HeapState, chunk: Chunk, nb: int, request: int) -> OpResult:
    """Common allocation path for chunks taken out of bins."""
    if chunk.size > nb and chunk.size - nb >= MIN_CHUNK:
        _split_chunk(state, chunk, nb)
    elif chunk.size > nb:
        # remainder too small: hand over the whole chunk
        pass
    chunk.in_use = True
    _mark_unbinned(chunk)
    chunk.tcache_key = None
    if len(chunk.data) != request and not chunk.data:
        chunk.data = b"\x00" * request
    refresh_neighbors(state)
    return OpResult(True, f"malloc({request:#x}) -> {chunk.id} @ {chunk.addr}, chunk size={chunk.size:#x}（来自 bin）", chunk.id)


def _try_unsorted(state: HeapState, nb: int, request: int) -> OpResult | None:
    """Scan unsorted head->tail, bin too-small entries and return a fit."""
    while state.unsorted:
        cid = state.unsorted[0]
        chunk = state.chunks.get(cid)
        if chunk is None:
            state.unsorted.pop(0)
            _relink_unsorted(state)
            continue
        if chunk.size == nb:
            state.unsorted.pop(0)
            _relink_unsorted(state)
            return _allocate_from_chunk(state, chunk, nb, request)
        if chunk.size > nb:
            remainder = chunk.size - nb
            state.unsorted.pop(0)
            _relink_unsorted(state)
            if remainder < MIN_CHUNK:
                return _allocate_from_chunk(state, chunk, nb, request)
            # _allocate_from_chunk -> _split_chunk puts the remainder at the
            # head of unsorted (simplified last_remainder behaviour).
            return _allocate_from_chunk(state, chunk, nb, request)
        # too small: sort into small/large and keep scanning
        state.unsorted.pop(0)
        _bin_unsorted_chunk(state, cid)
        _relink_unsorted(state)
        if chunk.size < 0x400:
            _relink_small(state, size_class(chunk.size))
        else:
            _relink_large(state, size_class(chunk.size))
    return None

def _try_smallbin(state: HeapState, nb: int, request: int) -> OpResult | None:
    idx = size_class(nb)
    ids = state.small.get(idx)
    if not ids:
        return None
    cid = ids.pop(0)
    chunk = state.chunks.get(cid)
    if chunk is None:
        _relink_small(state, idx)
        return None
    if ids:
        _relink_small(state, idx)
    else:
        state.small.pop(idx, None)
    result = _allocate_from_chunk(state, chunk, nb, request)
    # 2.31+: tcache stashing while servicing a smallbin request.
    features = _features(state)
    if state.tcache_enabled and features.tcache_stashing and nb <= TCACHE_MAX_CHUNK:
        t_idx = idx
        while ids and len(state.tcache.get(t_idx, [])) < TCACHE_MAX_COUNT:
            victim_id = ids.pop(0)
            victim = state.chunks.get(victim_id)
            if victim is None:
                continue
            victim.in_use = False
            victim.bin = f"tcache[{t_idx}]"
            victim.bin_index = t_idx
            if features.tcache_key:
                victim.tcache_key = TCACHE_KEY_MARK
            state.tcache.setdefault(t_idx, []).insert(0, victim_id)
            _relink_tcache(state, t_idx)
        if ids:
            _relink_small(state, idx)
        else:
            state.small.pop(idx, None)
    return result


def _try_largebin(state: HeapState, nb: int, request: int) -> OpResult | None:
    candidates: list[tuple[int, int, str]] = []
    for key in sorted(state.large):
        for cid in state.large[key]:
            chunk = state.chunks.get(cid)
            if chunk and chunk.size >= nb:
                candidates.append((chunk.size, key, cid))
    if not candidates:
        return None
    _, key, cid = min(candidates)
    ids = state.large[key]
    _pop_from_list(ids, cid)
    if ids:
        _relink_large(state, key)
    else:
        state.large.pop(key, None)
    chunk = state.chunks[cid]
    return _allocate_from_chunk(state, chunk, nb, request)


def _malloc_impl(state: HeapState, request: int) -> OpResult:
    if request < 0:
        return OpResult(False, "malloc 请求大小不能为负")
    if request > 0x100000:
        return OpResult(False, "malloc 请求大小超出模拟上限（0x100000）")
    features = _features(state)
    nb = request_to_size(request)
    idx = size_class(nb)

    # 1) tcache first (2.26+), regardless of size class if eligible.
    if state.tcache_enabled and features.has_tcache and nb <= TCACHE_MAX_CHUNK:
        chunk = _take_tcache(state, idx)
        if chunk is not None:
            if request:
                if len(chunk.data) < request:
                    chunk.data = chunk.data + b"\x00" * (request - len(chunk.data))
            refresh_neighbors(state)
            return OpResult(True, f"malloc({request:#x}) -> {chunk.id}（tcache[{idx}] LIFO）", chunk.id)

    # 2) fastbin (2.23+).  A 2.27-style refill of tcache does not happen here.
    if nb <= DEFAULT_GLOBAL_MAX_FAST:
        chunk = _take_fastbin(state, idx)
        if chunk is not None:
            refresh_neighbors(state)
            return OpResult(True, f"malloc({request:#x}) -> {chunk.id}（fastbin[{idx}] LIFO）", chunk.id)

    # 3) smallbin exact fit before unsorted (glibc checks smallbin early).
    if nb < 0x400:
        result = _try_smallbin(state, nb, request)
        if result is not None:
            return result

    # 4) unsorted bin scan.
    result = _try_unsorted(state, nb, request)
    if result is not None:
        return result

    # 5) smallbin may have been populated by unsorted sorting.
    if nb < 0x400:
        result = _try_smallbin(state, nb, request)
        if result is not None:
            return result

    # 6) largebin fit.
    result = _try_largebin(state, nb, request)
    if result is not None:
        return result

    # 7) top chunk.
    result = _new_chunk_from_top(state, nb, request)
    if result.ok:
        return result
    return OpResult(False, f"无法满足 malloc({request:#x})：{result.message}")


def malloc(state: HeapState, request: int) -> OpResult:
    """Public malloc: run the versioned model, then keep prev_size coherent."""
    result = _malloc_impl(state, request)
    if result.ok:
        sync_prev_sizes(state)
    return result


def _tcache_duplicate_count(ids: list[str], cid: str) -> int:
    return sum(1 for x in ids if x == cid)


def _add_uaf_note(chunk: Chunk) -> None:
    if "[UAF]" not in chunk.notes:
        chunk.notes = (chunk.notes + " " if chunk.notes else "") + "[UAF] 同一 chunk 在 bin 链中重复出现（可被再次分配）"


def _free_to_tcache(state: HeapState, chunk: Chunk, idx: int, features) -> OpResult:
    ids = state.tcache.setdefault(idx, [])
    if ids and features.tcache_key and chunk.tcache_key is not None and chunk.id in ids:
        return OpResult(
            False,
            f"free({chunk.id}) 非法 double free：2.29+ tcache_key 检查触发（free(): double free detected in tcache 2）。"
            f"可手动清空 {chunk.id}.tcache_key 后再试（模拟绕过）。",
            chunk.id,
        )
    if not features.tcache_key and chunk.id in ids:
        # 2.26–2.28: no tcache key, a second free is accepted.
        pass
    elif chunk.id in ids:
        # 2.29+ and key was cleared: the bypassed double free is accepted.
        pass
    if len(ids) >= TCACHE_MAX_COUNT and chunk.id not in ids:
        return OpResult(False, f"tcache[{idx}] 已满（7），不能继续放入（请检查调用路径）")
    chunk.in_use = False
    chunk.bin = f"tcache[{idx}]"
    chunk.bin_index = idx
    if features.tcache_key:
        chunk.tcache_key = TCACHE_KEY_MARK
    else:
        chunk.tcache_key = None
    ids.insert(0, chunk.id)
    _relink_tcache(state, idx)
    dup = ids.count(chunk.id) > 1
    if dup:
        _add_uaf_note(chunk)
    refresh_neighbors(state)
    uaf_text = "；同一 chunk 在链中出现多次，已标记 UAF" if dup else ""
    return OpResult(True, f"free({chunk.id}) -> tcache[{idx}]（头部插入，count={len(ids)}）{uaf_text}", chunk.id, uaf=dup)


def _free_to_fastbin(state: HeapState, chunk: Chunk, idx: int, features) -> OpResult:
    ids = state.fastbin.setdefault(idx, [])
    if ids and ids[0] == chunk.id:
        return OpResult(
            False,
            f"free({chunk.id}) 非法 double free：fastbin top 检查触发（double free or corruption (fasttop)）",
            chunk.id,
        )
    # tcache/fastbin interaction: a chunk already in tcache must not also enter fastbin.
    if any(chunk.id in lst for lst in state.tcache.values()):
        return OpResult(False, f"free({chunk.id}) 被拒绝：该 chunk 仍在 tcache 链中；请先走完分配或手动构造状态")
    chunk.in_use = False
    chunk.bin = f"fastbin[{idx}]"
    chunk.bin_index = idx
    chunk.tcache_key = None
    ids.insert(0, chunk.id)
    _relink_fastbin(state, idx)
    dup = ids.count(chunk.id) > 1
    if dup:
        _add_uaf_note(chunk)
    refresh_neighbors(state)
    uaf_text = "；同一 chunk 在 fastbin 链中出现多次，已标记 UAF" if dup else ""
    return OpResult(True, f"free({chunk.id}) -> fastbin[{idx}]（头部插入，count={len(ids)}）{uaf_text}", chunk.id, uaf=dup)


def _remove_from_unsorted(state: HeapState, cid: str) -> None:
    if cid in state.unsorted:
        state.unsorted.remove(cid)


def _consolidate_unsorted(state: HeapState, cid: str) -> str:
    """Very small subset of glibc consolidation.

    Only adjacent chunks that are themselves in unsorted are merged.  Tcache,
    fastbin and top are deliberately not merged (documented limitation).
    """
    chunk = state.chunks.get(cid)
    if chunk is None:
        return cid
    addr = _chunk_addr(chunk)
    if addr is None:
        return cid
    # backward merge
    for other in list(state.chunks.values()):
        if other.id in {"TOP", cid} or other.id not in state.unsorted:
            continue
        other_addr = _chunk_addr(other)
        if other_addr is not None and other_addr + other.size == addr:
            _remove_from_unsorted(state, cid)
            state.chunks.pop(cid, None)
            other.size += chunk.size
            other.notes = (other.notes + " " if other.notes else "") + f"[合并] 吸收 {cid}"
            cid = other.id
            chunk = other
            addr = other_addr
            break
    # forward merge
    for other in list(state.chunks.values()):
        if other.id in {"TOP", cid} or other.id not in state.unsorted:
            continue
        other_addr = _chunk_addr(other)
        if other_addr is not None and addr + chunk.size == other_addr:
            _remove_from_unsorted(state, other.id)
            state.chunks.pop(other.id, None)
            chunk.size += other.size
            chunk.notes = (chunk.notes + " " if chunk.notes else "") + f"[合并] 吸收 {other.id}"
            break
    return cid


def _free_to_unsorted(state: HeapState, chunk: Chunk) -> OpResult:
    if (
        chunk.id in state.unsorted
        or any(chunk.id in lst for lst in state.small.values())
        or any(chunk.id in lst for lst in state.large.values())
    ):
        return OpResult(False, f"free({chunk.id}) 非法 double free：chunk 已在 unsorted/small/large 链中", chunk.id)
    chunk.in_use = False
    chunk.bin = "unsorted"
    chunk.bin_index = None
    chunk.tcache_key = None
    chunk.fd_nextsize = None
    chunk.bk_nextsize = None
    state.unsorted.insert(0, chunk.id)
    _relink_unsorted(state)
    merged_id = _consolidate_unsorted(state, chunk.id)
    if merged_id != chunk.id:
        _relink_unsorted(state)
    else:
        _relink_unsorted(state)
    merged = state.chunks.get(merged_id)
    if merged is not None:
        merged.bin = "unsorted"
        merged.bin_index = None
    refresh_neighbors(state)
    suffix = f"（与相邻 unsorted 块合并后为 {merged_id}）" if merged_id != chunk.id else ""
    return OpResult(True, f"free({chunk.id}) -> unsorted{suffix}", merged_id)


def _locate_in_bins(state: HeapState, cid: str) -> str | None:
    for ids in state.tcache.values():
        if cid in ids:
            return "tcache"
    for ids in state.fastbin.values():
        if cid in ids:
            return "fastbin"
    if cid in state.unsorted:
        return "unsorted"
    for mapping in (state.small, state.large):
        for ids in mapping.values():
            if cid in ids:
                return "small/large"
    return None


def _free_impl(state: HeapState, chunk_id: str) -> OpResult:
    chunk = state.chunks.get(chunk_id)
    if chunk is None:
        return OpResult(False, f"free({chunk_id}) 失败：chunk 不存在")
    if chunk.id == "TOP" or chunk.id == state.top:
        return OpResult(False, "不能 free top chunk")
    features = _features(state)
    idx = size_class(chunk.size)
    location = _locate_in_bins(state, chunk.id)
    # A chunk in unsorted/small/large cannot be freed again in this model.
    if location in {"unsorted", "small/large"}:
        return OpResult(False, f"free({chunk.id}) 非法 double free：chunk 已在 {location} 链中", chunk.id)

    # tcache eligibility: 2.26+, enabled, chunk <= 0x410, count < 7.
    if state.tcache_enabled and features.has_tcache and chunk.size <= TCACHE_MAX_CHUNK:
        ids = state.tcache.get(idx, [])
        if len(ids) < TCACHE_MAX_COUNT:
            if location == "fastbin":
                return OpResult(False, f"free({chunk.id}) 被拒绝：chunk 仍在 fastbin 链中，不能同时进入 tcache；请先构造一致的版本/布局")
            return _free_to_tcache(state, chunk, idx, features)
        # tcache full -> fall through to fastbin/unsorted

    if chunk.size <= DEFAULT_GLOBAL_MAX_FAST:
        return _free_to_fastbin(state, chunk, idx, features)
    return _free_to_unsorted(state, chunk)


def free(state: HeapState, chunk_id: str) -> OpResult:
    """Public free: run the versioned model, then keep prev_size coherent."""
    result = _free_impl(state, chunk_id)
    if result.ok:
        sync_prev_sizes(state)
    return result


def edit_data(state: HeapState, chunk_id: str, data: bytes) -> OpResult:
    chunk = state.chunks.get(chunk_id)
    if chunk is None:
        return OpResult(False, f"edit({chunk_id}) 失败：chunk 不存在")
    chunk.data = bytes(data)
    return OpResult(True, f"edit({chunk_id}, {len(data)} 字节)：仅更新 data，不修正 fd/bk/tcache_key", chunk_id)


def edit(state: HeapState, chunk_id: str, data: bytes) -> OpResult:
    return edit_data(state, chunk_id, data)


def clear_tcache_key(state: HeapState, chunk_id: str) -> OpResult:
    chunk = state.chunks.get(chunk_id)
    if chunk is None:
        return OpResult(False, f"清空 tcache_key 失败：chunk {chunk_id} 不存在")
    chunk.tcache_key = None
    return OpResult(True, f"已清空 {chunk_id}.tcache_key（不改变 bin 链；可再次 free 以模拟 2.29+ key 绕过）", chunk_id)


def update_chunk(state: HeapState, chunk_id: str, **fields) -> OpResult:
    """Manual field editing.  Never repairs bins, keys or fd encoding."""
    chunk = state.chunks.get(chunk_id)
    if chunk is None:
        return OpResult(False, f"chunk {chunk_id} 不存在")
    allowed = {
        "id", "addr", "size", "prev_size", "data", "in_use", "bin", "bin_index",
        "fd", "bk", "fd_nextsize", "bk_nextsize", "tcache_key", "notes",
    }
    unknown = set(fields) - allowed
    if unknown:
        return OpResult(False, f"不允许编辑的字段: {', '.join(sorted(unknown))}")
    if "id" in fields and fields["id"] != chunk_id:
        new_id = str(fields.pop("id")).strip()
        if not new_id:
            return OpResult(False, "chunk id 不能为空")
        if new_id in state.chunks:
            return OpResult(False, f"chunk id {new_id} 已存在")
        old_id = chunk_id
        state.chunks[new_id] = state.chunks.pop(old_id)
        for ids in state.tcache.values():
            for i, value in enumerate(ids):
                if value == old_id:
                    ids[i] = new_id
        for ids in state.fastbin.values():
            for i, value in enumerate(ids):
                if value == old_id:
                    ids[i] = new_id
        state.unsorted[:] = [new_id if x == old_id else x for x in state.unsorted]
        for mapping in (state.small, state.large):
            for ids in mapping.values():
                for i, value in enumerate(ids):
                    if value == old_id:
                        ids[i] = new_id
        if state.top == old_id:
            state.top = new_id
        chunk = state.chunks[new_id]
        chunk_id = new_id
    for key, value in fields.items():
        setattr(chunk, key, value)
    if "bin" in fields:
        bin_text = chunk.bin
        if not bin_text or str(bin_text).lower() in {"none", "null", "-"}:
            chunk.bin = None
            chunk.bin_index = None
        else:
            import re

            match = re.search(r"\[(\d+)\]", str(bin_text))
            if match:
                chunk.bin_index = int(match.group(1))
    refresh_neighbors(state)
    return OpResult(True, f"已更新 {chunk_id} 的字段（手动编辑不自动修复 bin/fd/关联）", chunk_id)


def add_manual_chunk(
    state: HeapState,
    size: int = 0x40,
    in_use: bool = False,
    bin_name: str | None = None,
    addr: str | None = None,
) -> OpResult:
    """Manually place a chunk.  It is not inserted into any bin list."""
    if size < MIN_CHUNK:
        return OpResult(False, "手动 chunk 的 size 至少为 0x20")
    if size & 0xf:
        return OpResult(False, "手动 chunk 的 size 需 16 字节对齐（x86_64）")
    cid = _next_id(state)
    if addr is None:
        top = state.chunks.get(state.top or "")
        top_addr = _chunk_addr(top) if top else None
        if top is not None and top_addr is not None:
            addr = format_addr(top_addr + top.size)
        else:
            addr = format_addr(HEAP_BASE)
    chunk = Chunk(
        id=cid,
        addr=addr,
        size=size,
        data=b"\x00" * max(0, size - 0x10),
        in_use=in_use,
        bin=bin_name,
        notes="手动放置（不自动加入 bin 链；请自行核对一致性）",
    )
    state.chunks[cid] = chunk
    refresh_neighbors(state)
    return OpResult(True, f"已手动放置 {cid} @ {addr}（size={size:#x}, in_use={in_use}, bin={bin_name}；未加入链）", cid)


def _migrate_tcache_out(state: HeapState) -> None:
    """Move all tcache entries into legacy fastbin/unsorted bins.

    Used when switching to a version without tcache (or disabling tcache).
    Duplicate occurrences are preserved as a chain.  Head order is preserved.
    """
    if not state.tcache:
        state.tcache.clear()
        state.tcache_count.clear()
        return
    moved_tcache = {idx: list(ids) for idx, ids in state.tcache.items()}
    state.tcache.clear()
    state.tcache_count.clear()
    for idx, ids in moved_tcache.items():
        for cid in ids:
            chunk = state.chunks.get(cid)
            if chunk is None:
                continue
            chunk.tcache_key = None
            if chunk.size <= DEFAULT_GLOBAL_MAX_FAST:
                chunk.bin = f"fastbin[{idx}]"
                chunk.bin_index = idx
            else:
                chunk.bin = "unsorted"
                chunk.bin_index = None
        if ids and state.chunks.get(ids[0]) is not None and state.chunks[ids[0]].size <= DEFAULT_GLOBAL_MAX_FAST:
            state.fastbin[idx] = ids + state.fastbin.get(idx, [])
        else:
            state.unsorted = ids + state.unsorted
    _relink_all(state)
    refresh_neighbors(state)


def set_tcache_enabled(state: HeapState, enabled: bool) -> OpResult:
    features = _features(state)
    if enabled and not features.has_tcache:
        state.tcache_enabled = False
        return OpResult(False, f"glibc {state.glibc_version} 不支持 tcache（2.26 引入）")
    if enabled == state.tcache_enabled:
        return OpResult(True, f"tcache 已{'启用' if enabled else '关闭'}")
    state.tcache_enabled = enabled
    if not enabled:
        _migrate_tcache_out(state)
        sync_prev_sizes(state)
        return OpResult(True, "已关闭 tcache；原有 tcache 链已按 legacy 规则迁移到 fastbin/unsorted")
    return OpResult(True, "已启用 tcache（只影响后续 free/malloc）")


def set_version(state: HeapState, version: str) -> OpResult:
    features = get_features(version)
    old = state.glibc_version
    state.glibc_version = version
    state.safe_linking = features.safe_linking
    state.tcache_enabled = features.has_tcache
    if not features.has_tcache and state.tcache:
        _migrate_tcache_out(state)
        sync_prev_sizes(state)
    else:
        # tcache remains; 2.29+ keys are attached to tcache chunks on free.  We
        # attach keys to already-free tcache chunks when moving into 2.29+,
        # and clear them when moving below 2.29, so the model stays coherent.
        for ids in state.tcache.values():
            for cid in ids:
                chunk = state.chunks.get(cid)
                if chunk is None:
                    continue
                if features.tcache_key:
                    if chunk.tcache_key is None:
                        chunk.tcache_key = TCACHE_KEY_MARK
                else:
                    chunk.tcache_key = None
        _relink_all(state)
        sync_prev_sizes(state)
    return OpResult(
        True,
        f"glibc {old} -> {version}（safe_linking={features.safe_linking}, tcache={features.has_tcache}, "
        f"hooks={'有' if features.free_hook else '无'}）；模拟地址保持不变，仅重新评估相关路径",
    )


def set_safe_linking(state: HeapState, enabled: bool) -> OpResult:
    """Toggle the modelling flag and re-encode existing chain fd values."""
    if state.safe_linking == enabled:
        return OpResult(True, f"safe-linking 已是 {'启用' if enabled else '关闭'} 状态")
    state.safe_linking = enabled
    _relink_all(state)
    refresh_neighbors(state)
    return OpResult(
        True,
        f"safe-linking 已{'启用' if enabled else '关闭'}；现有 tcache/fastbin 的 fd 已按新编码重算（对照用，手动编辑的 fd 会被重编码）",
    )


def set_arch(state: HeapState, arch: str) -> OpResult:
    state.arch = arch
    if arch == "x86_64":
        return OpResult(True, "已切换到 x86_64（详细建模）")
    return OpResult(True, f"已切换到 {arch}（仅占位；当前详细规则按 x86_64 建模，结论仅供参考）")


def apply_layout_ops(state: HeapState, steps: list[tuple[str, tuple]]) -> list[OpResult]:
    """Execute a preset skeleton.  Only malloc/free/edit/manual ops."""
    results: list[OpResult] = []
    for op, args in steps:
        if op == "malloc":
            results.append(malloc(state, int(args[0])))
        elif op == "free":
            results.append(free(state, str(args[0])))
        elif op == "edit":
            results.append(edit(state, str(args[0]), bytes(args[1])))
        elif op == "clear_key":
            results.append(clear_tcache_key(state, str(args[0])))
        else:
            results.append(OpResult(False, f"未知预设操作: {op}"))
    return results
