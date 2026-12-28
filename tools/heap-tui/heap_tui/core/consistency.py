"""Consistency checks for manually edited / simulated heap state.

Issues are additive and never mutate the state.  ``warning`` issues can lower
feasibility of *related* attack paths; ``low`` / ``info`` issues are displayed
for the user but must not block a path.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..hexedit import parse_addr
from ..safe_link import assess_fd, encode_u64
from .model import HeapState
from .version import TCACHE_MAX_COUNT, get_features


@dataclass(frozen=True)
class ConsistencyIssue:
    code: str
    level: str  # warning / low / info
    message: str
    chunk_id: str | None = None
    sim_id: str | None = None
    suggestion: str = ""


LEVEL_LABEL = {
    "warning": "WARN",
    "low": "LOW ",
    "info": "INFO",
}

LEVEL_ORDER = {"warning": 0, "low": 1, "info": 2}


def _bin_locations(state: HeapState) -> dict[str, list[str]]:
    locations: dict[str, list[str]] = {}
    for idx, ids in state.tcache.items():
        for cid in ids:
            locations.setdefault(cid, []).append(f"tcache[{idx}]")
    for idx, ids in state.fastbin.items():
        for cid in ids:
            locations.setdefault(cid, []).append(f"fastbin[{idx}]")
    for cid in state.unsorted:
        locations.setdefault(cid, []).append("unsorted")
    for idx, ids in state.small.items():
        for cid in ids:
            locations.setdefault(cid, []).append(f"small[{idx}]")
    for idx, ids in state.large.items():
        for cid in ids:
            locations.setdefault(cid, []).append(f"large[{idx}]")
    return locations


def _known_addresses(state: HeapState) -> set[int]:
    known: set[int] = set()
    for chunk in state.chunks.values():
        value = parse_addr(chunk.addr)
        if value is not None:
            known.add(value)
    for sim in state.simulated_addresses:
        value = parse_addr(sim.addr)
        if value is not None:
            known.add(value)
    target = state.target_info.get("TARGET")
    if target:
        value = parse_addr(str(target))
        if value is not None:
            known.add(value)
    return known


def _is_consolidatable_free(state: HeapState, chunk) -> bool:
    if chunk.in_use:
        return False
    if chunk.id in state.unsorted:
        return True
    for mapping in (state.small, state.large):
        for ids in mapping.values():
            if chunk.id in ids:
                return True
    return False


def check_consistency(state: HeapState) -> list[ConsistencyIssue]:
    issues: list[ConsistencyIssue] = []
    features = get_features(state.glibc_version)
    locations = _bin_locations(state)
    chunk_ids = set(state.chunks)

    def add(code: str, level: str, message: str, *, chunk_id: str | None = None,
            sim_id: str | None = None, suggestion: str = "") -> None:
        issues.append(ConsistencyIssue(code, level, message, chunk_id, sim_id, suggestion))

    # ---- bin references to missing chunks and per-chunk membership ----
    referenced: list[str] = []
    for ids in state.tcache.values():
        referenced.extend(ids)
    for ids in state.fastbin.values():
        referenced.extend(ids)
    referenced.extend(state.unsorted)
    for ids in state.small.values():
        referenced.extend(ids)
    for ids in state.large.values():
        referenced.extend(ids)
    for cid in sorted(set(referenced)):
        if cid not in chunk_ids:
            add("bin_ref_missing", "warning", f"bin 链引用了不存在的 chunk：{cid}")

    for cid in sorted(chunk_ids):
        chunk = state.chunks[cid]
        if cid == state.top or cid == "TOP":
            continue
        locs = locations.get(cid, [])
        if not chunk.in_use and not locs:
            add(
                "orphan_free_chunk", "warning",
                f"{cid} 为 in_use=False，但不在任何 tcache/fastbin/unsorted/small/large bin 中（游离 free chunk）",
                chunk_id=cid,
                suggestion="重新 free 使其入链，或把它放入正确的 bin 后再评估相关路径。",
            )
        if chunk.in_use and locs:
            add(
                "bin_inuse_mismatch", "warning",
                f"{cid} 出现在 bin 链 {', '.join(locs)} 中，但 in_use=True",
                chunk_id=cid,
                suggestion="检查是否手动改了 in_use；bin 成员通常应 in_use=False。",
            )
        unique_locs = sorted(set(locs))
        if len(unique_locs) > 1:
            add(
                "chunk_in_multiple_bins", "warning",
                f"{cid} 同时出现在多个 bin：{', '.join(unique_locs)}",
                chunk_id=cid,
                suggestion="一个 chunk 正常只属于一个 bin；请清理重复引用。",
            )
        expected_bin = chunk.bin
        if expected_bin in {"none", "None", ""}:
            expected_bin = None
        if expected_bin is None and unique_locs:
            add(
                "chunk_bin_mismatch", "warning",
                f"{cid}.bin 为空，但实际位于 {', '.join(unique_locs)}",
                chunk_id=cid,
            )
        elif expected_bin is not None and unique_locs and expected_bin not in unique_locs:
            add(
                "chunk_bin_mismatch", "warning",
                f"{cid}.bin={expected_bin!r} 与链归属 {', '.join(unique_locs)} 不一致",
                chunk_id=cid,
                suggestion="手动修改 bin 字段不会自动移动链节点；请同步修正。",
            )

    # ---- top chunk ----
    top = state.chunks.get(state.top or "")
    if state.top is None or top is None:
        add("top_missing", "warning", "top chunk 不存在（state.top 为空或指向未知 chunk）",
            suggestion="正常堆状态应存在 top；House of Force 等路径依赖 top。")
    else:
        if top.size < 0x20 or (top.size & 0xf):
            add(
                "top_size_abnormal", "warning",
                f"top.size={top.size:#x} 异常（应 >=0x20 且 16 字节对齐）",
                chunk_id=top.id,
                suggestion="检查是否手动写入 top.size；模拟不保证该值符合真实对齐。",
            )
        if top.id in locations:
            add("top_in_bin", "warning", f"top chunk {top.id} 同时出现在 bin 链 {locations[top.id]} 中", chunk_id=top.id)

    # ---- prev_size convention ----
    # The model keeps prev_size equal to the previous physical chunk's size
    # only when that predecessor is in unsorted/small/large (a consolidatable
    # free chunk); otherwise prev_size is expected to be 0.  Normal model
    # operations auto-sync this field; manual edits deliberately do not.
    ordered = state.chunk_list_sorted()
    for index, chunk in enumerate(ordered):
        expected_prev = 0
        prev_chunk = None
        if index > 0:
            candidate = ordered[index - 1]
            c_addr = parse_addr(candidate.addr)
            cur_addr = parse_addr(chunk.addr)
            if c_addr is not None and cur_addr is not None and c_addr + candidate.size == cur_addr:
                prev_chunk = candidate
                expected_prev = candidate.size if _is_consolidatable_free(state, candidate) else 0
        if chunk.prev_size != expected_prev:
            if prev_chunk is not None:
                message = (
                    f"{chunk.id}.prev_size={chunk.prev_size:#x} 与上一物理块 {prev_chunk.id} 不一致"
                    f"（上一块 in_use={prev_chunk.in_use}, size={prev_chunk.size:#x}；"
                    f"按本工具约定应为 {expected_prev:#x}）"
                )
            else:
                message = (
                    f"{chunk.id}.prev_size={chunk.prev_size:#x} 非零，但没有物理相邻的前一个 chunk；"
                    "按本工具约定应为 0"
                )
            add(
                "prev_size_mismatch", "warning", message,
                chunk_id=chunk.id,
                suggestion="用 malloc/free 操作让工具重算 prev_size，或在块编辑器中手动修正；手工编辑不会被自动修复。",
            )

    # ---- tcache counts / keys / version ----
    for idx, count in sorted(state.tcache_count.items()):
        chain_len = len(state.tcache.get(idx, []))
        if chain_len != count:
            add(
                "tcache_count_mismatch", "warning",
                f"tcache[{idx}].count={count} 与链长度 {chain_len} 不一致",
                suggestion="保持 tcache_count 与链长度一致；本工具以链列表为准推演。",
            )
    for idx in sorted(state.tcache):
        ids = state.tcache[idx]
        if idx not in state.tcache_count:
            add(
                "tcache_count_mismatch", "warning",
                f"tcache[{idx}] 有 {len(ids)} 个节点，但缺少 tcache_count 条目",
            )
        if len(ids) > TCACHE_MAX_COUNT:
            add(
                "tcache_overflow", "warning",
                f"tcache[{idx}] 链长度 {len(ids)} 超过 7（手动添加了超过上限的节点）",
                suggestion="真实 glibc 达到 7 后会走 fastbin/unsorted；超过上限的条目仅作建模对照。",
            )
        for cid in sorted(set(ids)):
            occurrences = ids.count(cid)
            if occurrences > 1:
                add(
                    "tcache_duplicate", "info",
                    f"{cid} 在 tcache[{idx}] 中出现 {occurrences} 次（UAF/双重释放链）",
                    chunk_id=cid,
                )
    if state.tcache and not features.has_tcache:
        add(
            "tcache_in_version", "warning",
            f"当前 glibc {state.glibc_version} 无 tcache，但 tcache 链仍非空；切换版本时应迁移或清理",
            suggestion="切换版本或关闭 tcache 会将 tcache 链迁移到 fastbin/unsorted。",
        )
    if state.tcache and features.has_tcache and not state.tcache_enabled:
        add(
            "tcache_disabled_but_nonempty", "warning",
            "tcache 已禁用，但 tcache 链仍非空",
            suggestion="关闭 tcache 时应同步迁移链；可切换版本或再次开关 tcache。",
        )
    if features.has_tcache and state.tcache_enabled:
        for idx, ids in sorted(state.tcache.items()):
            for cid in sorted(set(ids)):
                chunk = state.chunks.get(cid)
                if chunk is None:
                    continue
                if features.tcache_key and chunk.tcache_key is None:
                    add(
                        "tcache_missing_key", "warning",
                        f"{cid} 位于 tcache[{idx}]，但 2.29+ 应有 tcache_key 却为空",
                        chunk_id=cid,
                        suggestion="free 回 tcache 时 glibc 会写入 tcache_key；手动清空仅用于模拟 key bypass。",
                    )

    # ---- safe-linking (2.32+) ----
    known = _known_addresses(state)
    if state.safe_linking:
        checked: set[tuple[str, int]] = set()
        for kind, mapping in (("tcache", state.tcache), ("fastbin", state.fastbin)):
            for idx, ids in mapping.items():
                for cid in ids:
                    chunk = state.chunks.get(cid)
                    if chunk is None:
                        continue
                    key = (cid, idx)
                    if key in checked:
                        continue
                    checked.add(key)
                    if chunk.fd is None:
                        continue
                    pos = parse_addr(chunk.addr)
                    if pos is None:
                        continue
                    assessment = assess_fd(pos, chunk.fd, known)
                    if not assessment.is_encoded:
                        raw_text = f"0x{assessment.raw:x}" if assessment.raw is not None else "(无法解析)"
                        expected = assessment.expected_encoded
                        suggestion = ""
                        if expected is not None:
                            suggestion = (
                                f"按 (addr >> 12) ^ 目标值 编码后应填 0x{expected:x}"
                                f"（小端 {encode_u64(expected).hex()}）"
                            )
                        add(
                            "safe_link_unencoded", "warning",
                            f"2.32+ fd 未按 safe-linking 编码，疑似手动填写：{cid}.fd={raw_text}（{kind}[{idx}]）",
                            chunk_id=cid,
                            suggestion=suggestion,
                        )

    # ---- fd/bk outside heap: legal placeholder, informational only ----
    heap_values = [v for v in (parse_addr(c.addr) for c in state.chunks.values()) if v is not None]
    if heap_values:
        heap_lo = min(heap_values)
        heap_hi = max(
            v + c.size for v, c in ((parse_addr(c.addr), c) for c in state.chunks.values()) if v is not None
        )
        for cid in sorted(chunk_ids):
            chunk = state.chunks[cid]
            locs = locations.get(cid, [])
            if chunk.in_use or not any(x in {"unsorted"} or x.startswith("small[") or x.startswith("large[") for x in locs):
                continue
            for field_name in ("fd", "bk"):
                raw = getattr(chunk, field_name)
                if raw is None or len(raw) != 8:
                    continue
                val = int.from_bytes(raw, "little")
                if val == 0:
                    continue
                if val < heap_lo or val > heap_hi:
                    add(
                        "fd_outside_heap", "info",
                        f"{cid}.{field_name}=0x{val:x} 指向堆外（合法，可能是 main_arena/libc 占位；仅标注）",
                        chunk_id=cid,
                    )

    # ---- version vs simulated addresses ----
    if features.vt >= (2, 34):
        for sim in state.simulated_addresses:
            if sim.semantic == "hook_slot" and any(name in sim.id.lower() for name in ("malloc_hook", "free_hook", "realloc_hook")):
                add(
                    "version_hook_removed", "info",
                    f"版本不一致项：模拟地址 {sim.id}（hook_slot）在 glibc {state.glibc_version} 中已移除（2.34+）；保留用于对照，相关路径标 not_applicable",
                    sim_id=sim.id,
                )

    # ---- simulated address heuristics ----
    seen_sim: set[str] = set()
    for sim in state.simulated_addresses:
        if sim.id in seen_sim:
            add("sim_duplicate_id", "warning", f"模拟地址 id 重复：{sim.id}", sim_id=sim.id)
        seen_sim.add(sim.id)
        addr_text = (sim.addr or "").strip()
        if sim.semantic == "stack_fake_chunk" and addr_text:
            if not addr_text.lower().startswith("0x7f"):
                add(
                    "stack_addr_low", "low",
                    f"{sim.id}.addr={addr_text} 看起来不像栈地址（栈地址通常以 0x7f 开头；low 级警告，不阻止分析）",
                    sim_id=sim.id,
                )
        if sim.semantic == "got_entry" and addr_text:
            value = parse_addr(addr_text)
            in_typical = value is not None and (
                0x400000 <= value < 0x600000
                or 0x550000000000 <= value < 0x650000000000
            )
            if not in_typical:
                add(
                    "got_addr_low", "low",
                    f"{sim.id}.addr={addr_text} 不在常见 GOT 区间（约 0x40.... 或 0x55....；low 级警告，不阻止分析）",
                    sim_id=sim.id,
                )

    issues.sort(key=lambda issue: (LEVEL_ORDER.get(issue.level, 9), issue.code, issue.chunk_id or "", issue.sim_id or "", issue.message))
    return issues


def issues_for(issues: list[ConsistencyIssue], codes: set[str] | list[str]) -> list[ConsistencyIssue]:
    wanted = set(codes)
    return [issue for issue in issues if issue.code in wanted]


def warning_messages(issues: list[ConsistencyIssue], codes: set[str] | list[str]) -> list[str]:
    return [issue.message for issue in issues_for(issues, codes) if issue.level == "warning"]
