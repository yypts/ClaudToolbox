"""Overlap / unlink style paths."""

from __future__ import annotations

from ..hexedit import parse_addr
from .base import (
    AttackPath,
    Condition,
    AnalysisContext,
    BIN_ISSUES,
    apply_issue_effects,
    na_path,
)


def _non_top_chunks(ctx: AnalysisContext):
    return [c for c in ctx.state.chunks.values() if c.id != ctx.state.top and c.id != "TOP"]


def _adjacent_free_pairs(ctx: AnalysisContext) -> list[tuple[str, str]]:
    chunks = sorted(_non_top_chunks(ctx), key=lambda c: (parse_addr(c.addr) or (1 << 100), c.id))
    pairs: list[tuple[str, str]] = []
    for a, b in zip(chunks, chunks[1:]):
        a_addr = parse_addr(a.addr)
        b_addr = parse_addr(b.addr)
        if a_addr is None or b_addr is None:
            continue
        if a_addr + a.size == b_addr and (not a.in_use or not b.in_use):
            pairs.append((a.id, b.id))
    return pairs


def _free_bin_ids(ctx: AnalysisContext) -> list[str]:
    out: list[str] = []
    for cid in ctx.state.unsorted:
        if cid in ctx.state.chunks and cid not in out:
            out.append(cid)
    for mapping in (ctx.state.small, ctx.state.large):
        for ids in mapping.values():
            for cid in ids:
                if cid in ctx.state.chunks and cid not in out:
                    out.append(cid)
    return out


def _off_by_null(ctx: AnalysisContext) -> AttackPath:
    path_id = "off_by_null"
    name = "Off-by-Null / Overlapping Chunk"
    glibc_range = ">= 2.23（2.29+ prev_size/unlink 检查加强）"
    reference = "how2heap: poison_null_byte.c / overlapping_chunks.c；glibc malloc.c: _int_free (prev_inuse / prev_size) / unlink_chunk"
    risk = (
        "off-by-null 通过覆盖下一个 chunk 的 prev_inuse 位与 prev_size 制造重叠；2.29+ 对 prev_size 一致性和 unlink 的检查加强。"
        "本工具不能从堆状态证明目标程序存在 off-by-null 写原语，需用户在 target_info['off_by_null'] 显式确认。"
    )
    chunks = _non_top_chunks(ctx)
    primitive = bool(ctx.state.target_info.get("off_by_null", False))
    conditions = [
        Condition("堆中至少存在 3 个非 top chunk（prev_size / 重叠布局所需）", len(chunks) >= 3, f"{len(chunks)} 个"),
        Condition("目标程序可提供 off-by-null / 单字节溢出写原语", primitive,
                  "target_info['off_by_null'] 未置 True；工具不自动推断漏洞"),
        Condition("已确认当前版本的 prev_size/unlink 检查可由布局满足",
                  primitive or len(chunks) < 3, "2.29+ 还需伪造 prev_size 与双向链一致性"),
    ]
    blocking: list[str] = []
    if len(chunks) < 3:
        blocking.append("需至少 3 个非 top chunk 才能构造 prev_size 被改写的相邻布局（可 malloc 两个小块夹住一个空闲块）")
    if not primitive:
        blocking.append("需目标程序提供 off-by-null 写原语（单字节 0 溢出）；本工具不推断目标程序漏洞")
    if len(chunks) < 3:
        feasibility = "blocked" if not chunks else "partial"
    elif not primitive:
        feasibility = "partial"
    else:
        feasibility = "feasible"
    path = AttackPath(
        id=path_id, name=name, category="overlap", glibc_range=glibc_range,
        feasibility=feasibility, required_conditions=conditions,
        blocking_reasons=blocking,
        next_steps=[
            "构造相邻布局：A、B、C 三个 chunk，B 可被 free 或与 A/C 形成可合并关系。",
            "用 off-by-null 把相邻 chunk 的 prev_inuse 清 0，并把 prev_size 改写为指向 fake chunk 的偏移（占位符）。",
            "free 相邻 chunk 触发向后合并，制造与仍在使用中的 chunk 重叠；2.29+ 需额外满足 prev_size 与 unlink 检查。",
            "通过重叠分配取得对同一内存的两个引用，再继续堆写（仅语义描述）。",
        ],
        target_hint=ctx.target.hint,
        placeholders={"PREV_SIZE": "{PREV_SIZE}", "FAKE_OFFSET": "{FAKE_OFFSET}"},
        risk_note=risk, reference=reference,
        uses_simulated=[], missing_simulated=[], missing_templates={},
    )
    apply_issue_effects(ctx, path, BIN_ISSUES + ["safe_link_unencoded"])
    return path


def _unsafe_unlink(ctx: AnalysisContext) -> AttackPath:
    path_id = "unsafe_unlink"
    name = "Unsafe Unlink"
    glibc_range = "2.23 <= version < 2.29"
    reference = "how2heap: unsafe_unlink.c；glibc malloc.c: unlink_chunk (fd->bk == P && bk->fd == P 检查)"
    risk = (
        "Unsafe Unlink 需要能改写空闲 chunk 的 fd/bk，并满足 unlink 的双向链检查；2.29+ 检查加强后该经典写法失效。"
        "本工具不提供固定 fd/bk 地址或偏移。"
    )
    if ctx.features.vt >= (2, 29):
        return na_path(
            path_id=path_id, name=name, category="overlap", glibc_range=glibc_range,
            reason=f"2.29 起 unsafe unlink 增加双向链完整性检查（fd->bk == P 且 bk->fd == P），当前 {ctx.version} 不适用",
            reference=reference, risk_note=risk, target_hint=ctx.target.hint,
            next_steps=["切换到 2.23–2.28，或改用其他写原语。"],
        )
    free_ids = _free_bin_ids(ctx)
    target = ctx.target
    conditions = [
        Condition("glibc 在 2.29 之前", True, ctx.version),
        Condition("unsorted/small/large 中存在可作 victim 的空闲 chunk", bool(free_ids), ", ".join(free_ids) or "无"),
        Condition("已指定目标地址 TARGET", not target.unset, target.hint),
        Condition("目标地址已建模且 writable=True", target.modeled and target.writable is True, target.hint),
    ]
    blocking: list[str] = []
    if not free_ids:
        blocking.append("没有可 unlink 的空闲 chunk：需先 free 并在 unsorted/small/large 中准备 victim")
    if target.unset:
        blocking.append("需先指定 TARGET（target_info 或 target_write 模拟地址）")
    elif target.modeled and target.writable is False:
        blocking.append(f"目标地址 writable=False，不可写（{target.hint}）")
    elif not target.modeled:
        blocking.append(f"目标地址未建模，无法校验可写性（{target.hint}）")
    if not free_ids:
        feasibility = "blocked"
    elif target.modeled and target.writable is False:
        feasibility = "blocked"
    elif free_ids and target.modeled and target.writable is True and not target.unset:
        feasibility = "feasible"
    else:
        feasibility = "partial"
    path = AttackPath(
        id=path_id, name=name, category="overlap", glibc_range=glibc_range,
        feasibility=feasibility, required_conditions=conditions,
        blocking_reasons=blocking,
        next_steps=[
            "准备空闲 victim（unsorted/small/large），并制造一个指向它的全局指针。",
            "改写 victim.fd / victim.bk，使 fd->bk 与 bk->fd 都回指 victim（满足 unlink 检查；具体占位符按目标地址推导，不生成代码）。",
            "触发 unlink（分配/合并）后，把目标指针写到 TARGET 附近（占位符）。",
        ],
        target_hint=target.hint,
        placeholders={"VICTIM": (free_ids[0] if free_ids else "{VICTIM}"), "TARGET": target.raw or "{TARGET}"},
        risk_note=risk, reference=reference,
        uses_simulated=[target.sim_id] if target.source == "simulated" and target.sim_id else [],
        missing_simulated=[], missing_templates={},
    )
    apply_issue_effects(ctx, path, BIN_ISSUES)
    return path


def _overlapping_via_realloc(ctx: AnalysisContext) -> AttackPath:
    path_id = "overlapping_via_realloc"
    name = "Overlapping via Realloc"
    glibc_range = ">= 2.23（布局启发式；2.29+ 合并检查加强）"
    reference = "how2heap: overlapping_chunks.c / realloc 相关章节；glibc malloc.c: _int_realloc / _int_free"
    risk = (
        "Overlapping via Realloc 依赖 realloc 扩张时对相邻空闲块的合并/搬移；需要特定大小与相邻布局。"
        "本工具不模拟 realloc 行为，只根据物理相邻与空闲状态给出布局前提的启发式判断。"
    )
    chunks = _non_top_chunks(ctx)
    pairs = _adjacent_free_pairs(ctx)
    conditions = [
        Condition("至少存在 3 个非 top chunk", len(chunks) >= 3, f"{len(chunks)} 个"),
        Condition("存在物理相邻且至少一方空闲的 chunk 对", bool(pairs),
                  ", ".join(f"{a}-{b}" for a, b in pairs) if pairs else "无"),
        Condition("目标程序存在 realloc 调用且可控制请求大小（外部前提）", True, "本工具无法从状态验证调用序列"),
    ]
    blocking: list[str] = []
    if len(chunks) < 3:
        blocking.append("需至少 3 个非 top chunk 才能形成 realloc 扩张后重叠的布局")
    if not pairs:
        blocking.append("没有物理相邻且至少一方空闲的 chunk 对：需先 free 一个与在用块相邻的 chunk")
    if len(chunks) < 3:
        feasibility = "blocked" if not chunks else "partial"
    elif pairs:
        feasibility = "feasible"
    else:
        feasibility = "partial"
    path = AttackPath(
        id=path_id, name=name, category="overlap", glibc_range=glibc_range,
        feasibility=feasibility, required_conditions=conditions,
        blocking_reasons=blocking,
        next_steps=[
            "准备相邻布局：分配 3 个 chunk，并让中间/相邻的一个进入空闲状态。",
            "对相邻 chunk 调用 realloc 请求更大的尺寸，使其吞并/搬移空闲块（具体大小临界值取决于目标 glibc）。",
            "若 realloc 返回的新 chunk 与仍被引用的旧区域重叠，即可通过两个引用读写同一块内存。",
        ],
        target_hint=ctx.target.hint,
        placeholders={"ADJACENT_PAIR": (f"{pairs[0][0]} / {pairs[0][1]}" if pairs else "{PAIR}")},
        risk_note=risk, reference=reference,
        uses_simulated=[], missing_simulated=[], missing_templates={},
    )
    apply_issue_effects(ctx, path, BIN_ISSUES + ["safe_link_unencoded"])
    return path


def analyze(ctx: AnalysisContext) -> list[AttackPath]:
    return [_off_by_null(ctx), _unsafe_unlink(ctx), _overlapping_via_realloc(ctx)]
