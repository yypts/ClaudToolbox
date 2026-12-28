"""Plain-text presentation helpers shared by the GUI panels.

Everything here is pure string building (no GUI toolkit imports) so the
formats can be verified by headless tests.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass

from .core.consistency import ConsistencyIssue
from .core.model import HeapState, SimulatedAddress
from .hexedit import content_preview, printable_ascii

FEASIBILITY_MARK = {
    "feasible": "✔",
    "partial": "◐",
    "blocked": "✘",
    "not_applicable": "—",
}

ISSUE_LABEL = {"warning": "WARN", "low": "LOW", "info": "INFO"}


def dual_bin_members(state: HeapState) -> Counter[str]:
    counter: Counter[str] = Counter()
    for ids in state.tcache.values():
        counter.update(ids)
    for ids in state.fastbin.values():
        counter.update(ids)
    counter.update(state.unsorted)
    for ids in state.small.values():
        counter.update(ids)
    for ids in state.large.values():
        counter.update(ids)
    return counter


def is_uaf_duplicate(state: HeapState, chunk_id: str) -> bool:
    return dual_bin_members(state).get(chunk_id, 0) > 1


def ptr_display(raw: bytes | None) -> str:
    if raw is None:
        return "None"
    if len(raw) == 8:
        return f"0x{int.from_bytes(raw, 'little'):016x}"
    if raw and all(32 <= b < 127 for b in raw):
        return "ascii:" + raw.decode("ascii")
    return raw.hex()


def short_data(data: bytes, limit: int = 10) -> str:
    if not data:
        return "(空)"
    return content_preview(data, limit) + " | " + printable_ascii(data, limit)


def path_status_text(feasibility: str) -> str:
    return f"{FEASIBILITY_MARK.get(feasibility, '?')} {feasibility}"


def path_condition_map(path) -> dict[str, bool]:
    return {cond.name: cond.satisfied for cond in path.required_conditions}


def format_path_detail(path) -> str:
    """Build the plain-text detail block for the selected AttackPath."""
    f = path.feasibility
    lines: list[str] = []
    lines.append(f"{path.name}  {FEASIBILITY_MARK.get(f, '?')} {f}")
    lines.append(f"id: {path.id}  分类: {path.category}")
    lines.append(f"glibc: {path.glibc_range}")
    lines.append(f"目标: {path.target_hint}")
    lines.append("")
    lines.append("前提条件")
    if not path.required_conditions:
        lines.append("  (无显式条件)")
    for cond in path.required_conditions:
        mark = "✔" if cond.satisfied else "✘"
        detail = f" — {cond.detail}" if cond.detail else ""
        lines.append(f"  {mark} {cond.name}{detail}")
    lines.append("")
    lines.append("阻塞原因 / 还差什么")
    if path.blocking_reasons:
        for reason in path.blocking_reasons:
            lines.append(f"  • {reason}")
    else:
        lines.append("  无")
    lines.append("")
    lines.append("next_steps（操作语义，不生成代码）")
    if path.next_steps:
        for i, step in enumerate(path.next_steps, 1):
            lines.append(f"  {i}. {step}")
    else:
        lines.append("  (无)")
    lines.append("")
    lines.append("模拟地址引用")
    lines.append(f"  uses_simulated: {', '.join(path.uses_simulated) or '(无)'}")
    lines.append(f"  missing_simulated: {', '.join(path.missing_simulated) or '(无)'}")
    if path.missing_templates:
        mapping = ", ".join(f"{k}->{v}" for k, v in path.missing_templates.items())
        lines.append(f"  missing_templates: {mapping}")
    lines.append("")
    lines.append("placeholders（保持未替换）")
    if path.placeholders:
        for key, value in path.placeholders.items():
            lines.append(f"  {key} = {value}")
    else:
        lines.append("  (无)")
    lines.append("")
    lines.append(f"风险说明: {path.risk_note}")
    lines.append(f"参考: {path.reference}")
    return "\n".join(lines)


def format_issue_detail(issue: ConsistencyIssue) -> str:
    label = ISSUE_LABEL.get(issue.level, issue.level.upper())
    ref = []
    if issue.chunk_id:
        ref.append(f"chunk={issue.chunk_id}")
    if issue.sim_id:
        ref.append(f"sim={issue.sim_id}")
    ref_text = f" [{', '.join(ref)}]" if ref else ""
    line = f"[{label}] {issue.code}{ref_text}: {issue.message}"
    if issue.suggestion:
        line += f"\n    建议: {issue.suggestion}"
    return line


def format_issues(issues: list[ConsistencyIssue]) -> str:
    if not issues:
        return "✔ 当前状态没有一致性警告。"
    lines = [
        f"一致性检查（{len(issues)} 项）",
        "WARN 影响相关路径可行性；LOW/INFO 仅标注，不阻止分析。",
        "",
    ]
    lines.extend(format_issue_detail(issue) for issue in issues)
    return "\n".join(lines)


def _chain(ids: list[str]) -> str:
    return " → ".join(ids) if ids else "(空)"


def format_bins(state: HeapState) -> str:
    lines: list[str] = ["bin 链与 top", ""]
    lines.append("tcache")
    if state.tcache:
        for idx in sorted(state.tcache):
            ids = state.tcache[idx]
            count = state.tcache_count.get(idx, len(ids))
            dup = "  [重复/UAF 链]" if len(set(ids)) != len(ids) else ""
            marker = "  (count 不一致)" if count != len(ids) else ""
            lines.append(f"  tcache[{idx}] count={count}: {_chain(ids)}{dup}{marker}")
    else:
        lines.append("  (空)")
    lines.append("")
    lines.append("fastbin")
    if state.fastbin:
        for idx in sorted(state.fastbin):
            ids = state.fastbin[idx]
            dup = "  [重复/UAF 链]" if len(set(ids)) != len(ids) else ""
            lines.append(f"  fastbin[{idx}]: {_chain(ids)}{dup}")
    else:
        lines.append("  (空)")
    lines.append("")
    lines.append("unsorted")
    lines.append(f"  {_chain(state.unsorted)}")
    lines.append("")
    lines.append("small")
    if state.small:
        for idx in sorted(state.small):
            lines.append(f"  small[{idx}]: {_chain(state.small[idx])}")
    else:
        lines.append("  (空)")
    lines.append("")
    lines.append("large")
    if state.large:
        for idx in sorted(state.large):
            lines.append(f"  large[{idx}]: {_chain(state.large[idx])}")
    else:
        lines.append("  (空)")
    lines.append("")
    lines.append("top")
    top = state.chunks.get(state.top or "")
    if top is None:
        lines.append("  top 缺失")
    else:
        lines.append(
            f"  {top.id} @ {top.addr}  size={top.size:#x}  prev_size={top.prev_size:#x}"
        )
    return "\n".join(lines)


def heap_summary(state: HeapState) -> str:
    chunks = state.chunk_list_sorted()
    user_chunks = [c for c in chunks if c.id != state.top and c.id != "TOP"]
    top = state.chunks.get(state.top or "")
    top_text = f"top={top.id}@{top.addr} size={top.size:#x}" if top else "top 缺失"
    return f"{len(user_chunks)} 个 chunk（不含 top） | {top_text}"


def chunk_header_text(state: HeapState, chunk) -> str:
    uaf = is_uaf_duplicate(state, chunk.id) or "[UAF]" in chunk.notes
    if chunk.id == state.top:
        status = "TOP"
    elif chunk.in_use:
        status = "USE"
    else:
        status = "FREE"
    parts = [chunk.id, chunk.addr, f"{chunk.size:#x}", status]
    if chunk.bin:
        parts.append(chunk.bin)
    if uaf:
        parts.append("UAF")
    return " ".join(parts)


def chunk_detail_lines(state: HeapState, chunk) -> list[str]:
    lines = [
        f"prev_size={chunk.prev_size:#x}  bin_index={chunk.bin_index if chunk.bin_index is not None else '-'}",
        f"物理邻接: prev={chunk.prev_chunk_id or '-'}  next={chunk.next_chunk_id or '-'}",
        f"fd={ptr_display(chunk.fd)}  bk={ptr_display(chunk.bk)}",
        f"fd_nextsize={ptr_display(chunk.fd_nextsize)}  bk_nextsize={ptr_display(chunk.bk_nextsize)}",
        f"tcache_key={ptr_display(chunk.tcache_key)}  data={len(chunk.data)}B",
        f"data: {short_data(chunk.data, 12)}",
    ]
    if chunk.notes:
        lines.append("notes: " + chunk.notes)
    return lines


def format_sim_detail(sim: SimulatedAddress) -> str:
    content_hex = sim.content.hex() if sim.content else "(空)"
    return "\n".join([
        f"{sim.id} @ {sim.addr or '(未填)'}",
        f"region={sim.region}  size={sim.size:#x}  semantic={sim.semantic}  "
        f"writable={sim.writable}  leakable={sim.leakable}",
        f"content ({len(sim.content)} B): {content_hex}",
        f"notes: {sim.notes or '(无)'}",
    ])


def sim_content_summary(data: bytes) -> str:
    return content_preview(data, 8) if data else "(空)"


@dataclass(frozen=True)
class BinEntry:
    bin_label: str
    count_text: str
    chain_pos: str
    chunk_id: str
    addr: str
    size: str
    state: str
    note: str


def build_bin_entries(state: HeapState) -> list[BinEntry]:
    entries: list[BinEntry] = []

    def add_chain(bin_label: str, count_text: str, ids: list[str], *, show_duplicates: bool = True) -> None:
        for pos, cid in enumerate(ids, 1):
            chunk = state.chunks.get(cid)
            if chunk is None:
                entries.append(BinEntry(bin_label, count_text, f"{pos}/{len(ids)}", cid, "(缺失)", "?", "?", "链引用了不存在的 chunk"))
                continue
            note_parts: list[str] = []
            if show_duplicates and ids.count(cid) > 1:
                note_parts.append("UAF/重复")
            if chunk.prev_chunk_id:
                note_parts.append(f"prev={chunk.prev_chunk_id}")
            entries.append(BinEntry(
                bin_label=bin_label,
                count_text=count_text,
                chain_pos=f"{pos}/{len(ids)}",
                chunk_id=cid,
                addr=chunk.addr,
                size=f"{chunk.size:#x}",
                state="FREE",
                note="；".join(note_parts),
            ))

    for idx in sorted(state.tcache):
        ids = state.tcache[idx]
        count = state.tcache_count.get(idx, len(ids))
        add_chain(f"tcache[{idx}]", f"{count}/7", ids)
    for idx in sorted(state.fastbin):
        ids = state.fastbin[idx]
        add_chain(f"fastbin[{idx}]", str(len(ids)), ids)
    if state.unsorted:
        add_chain("unsorted", str(len(state.unsorted)), list(state.unsorted))
    for idx in sorted(state.small):
        ids = state.small[idx]
        add_chain(f"small[{idx}]", str(len(ids)), list(ids))
    for idx in sorted(state.large):
        ids = state.large[idx]
        add_chain(f"large[{idx}]", str(len(ids)), list(ids))

    top = state.chunks.get(state.top or "")
    if top is not None:
        entries.append(BinEntry(
            bin_label="top",
            count_text="-",
            chain_pos="-",
            chunk_id=top.id,
            addr=top.addr,
            size=f"{top.size:#x}",
            state="TOP",
            note=f"prev_size={top.prev_size:#x}",
        ))
    else:
        entries.append(BinEntry("top", "-", "-", "(缺失)", "-", "-", "?", "state.top 为空或指向未知 chunk"))
    return entries


def bin_summary(state: HeapState, entries: list[BinEntry]) -> str:
    tcache_nodes = sum(len(ids) for ids in state.tcache.values())
    fastbin_nodes = sum(len(ids) for ids in state.fastbin.values())
    small_nodes = sum(len(ids) for ids in state.small.values())
    large_nodes = sum(len(ids) for ids in state.large.values())
    top = state.chunks.get(state.top or "")
    top_text = f"{top.id}@{top.addr} size={top.size:#x}" if top else "缺失"
    return (
        f"tcache {len(state.tcache)} 类 / {tcache_nodes} 节点 ｜ "
        f"fastbin {len(state.fastbin)} 类 / {fastbin_nodes} 节点 ｜ "
        f"unsorted {len(state.unsorted)} ｜ small {small_nodes} ｜ large {large_nodes} ｜ top {top_text} ｜ "
        f"表中共 {len(entries)} 行"
    )
