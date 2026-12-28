"""Unsorted / small / large bin attack paths."""

from __future__ import annotations

from ..core.model import HeapState, SimulatedAddress
from ..core.version import TCACHE_MAX_COUNT
from .base import (
    AttackPath,
    Condition,
    AnalysisContext,
    BIN_ISSUES,
    apply_issue_effects,
    dedupe,
    na_path,
    sims,
)


def _unsorted_ids(ctx: AnalysisContext) -> list[str]:
    return [cid for cid in ctx.state.unsorted if cid in ctx.state.chunks]


def _small_ids(ctx: AnalysisContext) -> list[str]:
    return dedupe([cid for ids in ctx.state.small.values() for cid in ids if cid in ctx.state.chunks])


def _large_ids(ctx: AnalysisContext) -> list[str]:
    return dedupe([cid for ids in ctx.state.large.values() for cid in ids if cid in ctx.state.chunks])


def _argv_version_note(version: str) -> str:
    return (
        "2.23–2.31：__libc_argv 残留指针路径可用；2.34+：__libc_argv 仍存在，"
        "safe-linking（2.32+）不影响该泄露路径。"
    )


def _unsorted_bin_leak(ctx: AnalysisContext) -> AttackPath:
    path_id = "unsorted_bin_leak"
    name = "Unsorted Bin Leak"
    glibc_range = ">= 2.23"
    reference = "how2heap: unsorted_bin_into_stack / unsorted_bin_attack（泄露观察）；glibc malloc.c: unsorted_chunks(av) 双链表"
    risk = (
        "free 一个大于 fastbin/tcache 范围的块（如 0x500）会进入 unsorted，fd/bk 指向 main_arena 附近，可泄露 libc。"
        "2.29+ 的 last_remainder / 大小匹配检查影响分配但通常不影响首次泄露；具体结构偏移以目标 libc 为准。"
    )
    unsorted = _unsorted_ids(ctx)
    leaks = sims(ctx, "stack_leak")
    leakable = [sim for sim in leaks if sim.leakable]
    conditions: list[Condition] = []
    blocking: list[str] = []
    missing: list[str] = []
    missing_templates: dict[str, str] = {}
    uses: list[str] = []
    next_steps: list[str] = []

    if unsorted:
        conditions.append(Condition("unsorted bin 中存在空闲块", True, ", ".join(unsorted)))
        conditions.append(Condition("fd/bk 可被读取（模拟器不检测真实可读性）", True, "需目标程序提供泄露原语"))
        feasibility = "feasible"
        next_steps.append("需读出 fd/bk 为 main_arena + 0x60 附近地址（具体偏移以目标 libc 为准），据此推算 libc 基址。")
        next_steps.append("unsorted 双向链表的 fd/bk 不使用 safe-linking；2.32+ 也不改变泄露方式。")
    elif leakable:
        conditions.append(Condition("unsorted bin 非空，或存在 leakable stack_leak 旁路", True,
                                    f"存在栈泄露旁路（无需 unsorted bin）：{', '.join(s.id for s in leakable)}"))
        leakage_ids = [s.id for s in leakable]
        uses.extend(leakage_ids)
        feasibility = "feasible"
        blocking.append("unsorted bin 为空，但存在栈泄露旁路；无需 unsorted bin")
        next_steps.append("需通过任意读原语读取该栈上残留指针内容（如 __libc_argv[0] 残留指针），据此推算栈/libc 基址。")
        next_steps.append("stack_leak 旁路不依赖 unsorted bin；若没有现成 unsorted 块，可直接采用该旁路。")
    elif leaks:
        conditions.append(Condition("unsorted bin 非空，或存在 leakable stack_leak 旁路", False,
                                    "stack_leak 存在但 leakable=False"))
        feasibility = "blocked"
        blocking.append("unsorted bin 为空，且已有 stack_leak 均 leakable=False，无法作为泄露来源")
        next_steps.append("将 STACK_LEAK 的 leakable 改为 True，或 free 一个 0x500 左右的块进入 unsorted。")
    else:
        conditions.append(Condition("unsorted bin 非空，或存在 leakable stack_leak 旁路", False,
                                    "unsorted 为空且没有任何 stack_leak"))
        feasibility = "partial"
        missing = ["stack_leak"]
        missing_templates = {"stack_leak": "stack_argv"}
        blocking.append("unsorted bin 为空；可 free 一个 >0x410 的块（如 0x500）进入 unsorted，或添加 leakable stack_leak 旁路")
        next_steps.append("free 一个大于 fastbin/tcache 范围的块（例如 malloc(0x500) 后 free）使其进入 unsorted。")
        next_steps.append("需读出 fd/bk 为 main_arena + 0x60 附近地址（具体偏移以目标 libc 为准），据此推算 libc 基址。")

    path = AttackPath(
        id=path_id, name=name, category="bins", glibc_range=glibc_range,
        feasibility=feasibility, required_conditions=conditions,
        blocking_reasons=blocking, next_steps=next_steps,
        target_hint=ctx.target.hint,
        placeholders={"UNSORTED": (unsorted[0] if unsorted else "{UNSORTED}"), "LEAK": (uses[0] if uses else "{STACK_LEAK}")},
        risk_note=risk + " " + _argv_version_note(ctx.version),
        reference=reference, uses_simulated=uses,
        missing_simulated=missing, missing_templates=missing_templates,
    )
    apply_issue_effects(ctx, path, BIN_ISSUES)
    return path


def _unsorted_bin_attack(ctx: AnalysisContext) -> AttackPath:
    path_id = "unsorted_bin_attack"
    name = "Unsorted Bin Attack"
    glibc_range = "2.23 <= version < 2.29"
    reference = "how2heap: unsorted_bin_attack.c；glibc malloc.c: _int_malloc (unsorted bin bk->fd 写回)"
    risk = (
        "2.29 之前，unsorted 解链会执行 bck->fd = victim 一类写操作；若 victim.bk 可控，可把 main_arena 附近地址写到目标。"
        "2.29 起加入完整性/大小匹配检查，本路径失效。本工具不提供固定 main_arena 偏移。"
    )
    if not ctx.features.unsorted_bin_attack:
        return na_path(
            path_id=path_id, name=name, category="bins", glibc_range=glibc_range,
            reason=f"{ctx.version} 已加强 unsorted bin 检查（2.29+），Unsorted Bin Attack 不适用",
            reference=reference, risk_note=risk, target_hint=ctx.target.hint,
            next_steps=["切换到 2.23–2.28，或改用 Large Bin Attack / Tcache 系路径。"],
        )
    unsorted = _unsorted_ids(ctx)
    target = ctx.target
    conditions = [
        Condition("glibc 在 2.29 之前", True, ctx.version),
        Condition("unsorted bin 中存在可作 victim 的块", bool(unsorted), ", ".join(unsorted) or "空"),
        Condition("已指定目标地址 TARGET", not target.unset, target.hint),
        Condition("目标地址已建模且 writable=True", target.modeled and target.writable is True, target.hint),
    ]
    blocking: list[str] = []
    if not unsorted:
        blocking.append("unsorted bin 为空：需先 free 一个超过 fastbin/tcache 范围的块（如 0x500）进入 unsorted")
    if target.unset:
        blocking.append("需先指定 TARGET（target_info 或 target_write 模拟地址）")
    elif target.modeled and target.writable is False:
        blocking.append(f"目标地址 writable=False，不可写（{target.hint}）")
    elif not target.modeled:
        blocking.append(f"目标地址未建模，无法校验可写性（{target.hint}）")
    if not unsorted:
        feasibility = "blocked"
    elif target.modeled and target.writable is False:
        feasibility = "blocked"
    elif unsorted and target.modeled and target.writable is True and not target.unset:
        feasibility = "feasible"
    else:
        feasibility = "partial"
    victim = unsorted[0] if unsorted else "{VICTIM}"
    path = AttackPath(
        id=path_id, name=name, category="bins", glibc_range=glibc_range,
        feasibility=feasibility, required_conditions=conditions,
        blocking_reasons=blocking,
        next_steps=[
            f"选 {victim} 作为 victim，把它的 bk 写为 TARGET - 0x10（占位符；具体字段偏移以目标 glibc 为准）。",
            "触发一次会处理该 unsorted 块的 malloc，让 glibc 执行 bk->fd 写回，把 main_arena 附近地址写入 TARGET。",
            "随后根据写入值进一步利用（本工具只推演前提，不生成 exploit）。",
        ],
        target_hint=target.hint,
        placeholders={"VICTIM": victim, "TARGET": target.raw or "{TARGET}", "BK": f"{target.raw or '{{TARGET}}'} - 0x10"},
        risk_note=risk, reference=reference,
        uses_simulated=[target.sim_id] if target.source == "simulated" and target.sim_id else [],
        missing_simulated=[], missing_templates={},
    )
    apply_issue_effects(ctx, path, BIN_ISSUES)
    return path


def _select_global_max_fast(ctx: AnalysisContext) -> SimulatedAddress | None:
    candidates = [sim for sim in sims(ctx, "libc_data") if "global_max_fast" in sim.id.lower()]
    return candidates[0] if candidates else None


def _large_bin_attack(ctx: AnalysisContext) -> AttackPath:
    path_id = "large_bin_attack"
    name = "Large Bin Attack"
    glibc_range = ">= 2.23（2.30+/2.34+ 内部检查与目标有变化，仅启发式）"
    reference = "how2heap: large_bin_attack.c；glibc malloc.c: _int_malloc (largebin bk_nextsize/fd_nextsize 解链)"
    risk = (
        "Large Bin Attack 依赖 largebin 排序时对 bk_nextsize 的写操作；常见目标包括 global_max_fast 等 libc 数据。"
        "2.30+/2.34+ 的检查与可利用目标有变化，本工具仅按 largebin 状态与目标可写性做启发式判断，不提供固定偏移。"
    )
    large = _large_ids(ctx)
    gmf = _select_global_max_fast(ctx)
    if gmf is not None:
        target_specified = bool((gmf.addr or "").strip())
        target_writable = gmf.writable
        target_modeled = True
        target_text = gmf.addr.strip() if target_specified else "{GLOBAL_MAX_FAST}"
        target_hint = f"目标来自 simulated_addresses 的 {gmf.id}"
        target_name = gmf.id
        uses = [gmf.id]
        target_source_sim = gmf.id
    else:
        t = ctx.target
        target_specified = not t.unset
        target_writable = t.writable
        target_modeled = t.modeled
        target_text = t.raw or "{TARGET}"
        target_hint = t.hint
        target_name = t.raw or "{TARGET}"
        uses = [t.sim_id] if t.source == "simulated" and t.sim_id else []
        target_source_sim = uses[0] if uses else None
    missing: list[str] = []
    missing_templates: dict[str, str] = {}
    if gmf is None and target_text == "{TARGET}":
        missing = ["libc_data"]
        missing_templates = {"libc_data": "global_max_fast"}
    conditions = [
        Condition("largebin 中存在空闲块", bool(large), f"{len(large)} 个"),
        Condition("largebin 中有至少两个块（victim + 用于触发排序的块）", len(large) >= 2, f"{len(large)} 个"),
        Condition("已指定目标地址（优先 libc_data global_max_fast）", target_specified, target_hint),
        Condition("目标地址已建模且 writable=True", target_modeled and target_writable is True, target_hint),
    ]
    blocking: list[str] = []
    if not large:
        blocking.append("largebin 为空：需先构造 largebin 布局（大块 free 后进入 unsorted，再由 malloc 排序进 largebin）；可手动编辑 bin/添加模拟目标做对照")
    elif len(large) < 2:
        blocking.append("largebin 至少需要两个块：一个 victim 与一个用于触发排序/解链的块")
    if not target_specified:
        blocking.append("需填写 global_max_fast 模拟地址的 addr，或在 target_info/target_write 指定 TARGET")
    elif not target_modeled:
        blocking.append(f"目标地址未建模，无法校验可写性（{target_hint}）")
    elif target_writable is False:
        blocking.append(f"目标地址 writable=False，不可写（{target_hint}）")
    if not large:
        feasibility = "blocked"
    elif target_modeled and target_writable is False:
        feasibility = "blocked"
    elif len(large) >= 2 and target_specified and target_modeled and target_writable is True:
        feasibility = "feasible"
    else:
        feasibility = "partial"
    path = AttackPath(
        id=path_id, name=name, category="bins", glibc_range=glibc_range,
        feasibility=feasibility, required_conditions=conditions,
        blocking_reasons=blocking,
        next_steps=[
            "构造 largebin 布局：准备一大一小两个 large 大小块，先 free 大块使其进入 unsorted，再触发 malloc 将其排序进 largebin。",
            f"通过 UAF/写原语覆盖 largebin victim 的 bk_nextsize 为 {target_text} - 0x20 附近（占位符，偏移以目标 glibc 为准）。",
            "再次触发 largebin 插入/排序，使 glibc 把 victim 地址写入目标；后续利用取决于目标程序。",
        ],
        target_hint=target_hint,
        placeholders={"VICTIM": (large[0] if large else "{VICTIM}"), "TARGET": target_text, "TARGET_NAME": target_name},
        risk_note=risk, reference=reference, uses_simulated=uses,
        missing_simulated=missing, missing_templates=missing_templates,
    )
    apply_issue_effects(ctx, path, BIN_ISSUES)
    return path


def _small_bin_attack(ctx: AnalysisContext) -> AttackPath:
    path_id = "small_bin_attack"
    name = "Small Bin Attack"
    glibc_range = ">= 2.30"
    reference = "how2heap: small_bin_attack.c（2.30+）；glibc malloc.c: smallbin 解链与 tcache 交互"
    risk = (
        "Small Bin Attack 依赖 smallbin 双向链与 tcache 交互，需要可控的 bk 和目标可写；"
        "2.30+ 的检查/分配顺序与 2.29 不同，本工具只做布局前提推演。"
    )
    if not ctx.features.small_bin_attack:
        return na_path(
            path_id=path_id, name=name, category="bins", glibc_range=glibc_range,
            reason=f"Small Bin Attack 需 glibc >= 2.30（当前 {ctx.version} 不支持该检查语义）",
            reference=reference, risk_note=risk, target_hint=ctx.target.hint,
            next_steps=["切换到 2.30+ 并准备 smallbin 与 tcache 布局。"],
        )
    small = _small_ids(ctx)
    target = ctx.target
    tcache_blocking = bool(ctx.features.has_tcache and ctx.state.tcache_enabled and small and
                           any(len(ctx.state.tcache.get(ctx.state.chunks[cid].size >> 4, [])) < TCACHE_MAX_COUNT for cid in small))
    conditions = [
        Condition("glibc >= 2.30", True, ctx.version),
        Condition("smallbin 中存在空闲块", bool(small), f"{len(small)} 个"),
        Condition("smallbin 中有至少两个块", len(small) >= 2, f"{len(small)} 个"),
        Condition("对应 tcache 已满（7）或已关闭", not tcache_blocking, "tcache 会优先拦截 smallbin 分配"),
        Condition("已指定目标地址 TARGET", not target.unset, target.hint),
        Condition("目标地址已建模且 writable=True", target.modeled and target.writable is True, target.hint),
    ]
    blocking: list[str] = []
    if not small:
        blocking.append("smallbin 为空：需先 free smallbin 大小范围的块并触发 unsorted→smallbin 排序")
    elif len(small) < 2:
        blocking.append("smallbin 至少需要两个块才能构造解链写")
    if tcache_blocking:
        blocking.append("对应 tcache 尚有空位：需先填满 tcache（7 个）或关闭 tcache，否则分配会先走 tcache")
    if target.unset:
        blocking.append("需先指定 TARGET（target_info 或 target_write 模拟地址）")
    elif target.modeled and target.writable is False:
        blocking.append(f"目标地址 writable=False，不可写（{target.hint}）")
    elif not target.modeled:
        blocking.append(f"目标地址未建模，无法校验可写性（{target.hint}）")
    if not small:
        feasibility = "blocked"
    elif target.modeled and target.writable is False:
        feasibility = "blocked"
    elif len(small) >= 2 and not tcache_blocking and target.modeled and target.writable is True and not target.unset:
        feasibility = "feasible"
    else:
        feasibility = "partial"
    path = AttackPath(
        id=path_id, name=name, category="bins", glibc_range=glibc_range,
        feasibility=feasibility, required_conditions=conditions,
        blocking_reasons=blocking,
        next_steps=[
            "准备至少两个 smallbin 块：先填满对应 tcache，再 free 并触发一次 malloc 让 unsorted 块排序进 smallbin。",
            "通过 UAF/写原语改写 smallbin 链尾 chunk 的 bk 为目标地址附近（占位符，偏移以目标 glibc 为准）。",
            "触发 smallbin 分配/解链，使写操作落到 TARGET（仅语义描述）。",
        ],
        target_hint=target.hint,
        placeholders={"VICTIM": (small[0] if small else "{VICTIM}"), "TARGET": target.raw or "{TARGET}"},
        risk_note=risk, reference=reference,
        uses_simulated=[target.sim_id] if target.source == "simulated" and target.sim_id else [],
        missing_simulated=[], missing_templates={},
    )
    apply_issue_effects(ctx, path, BIN_ISSUES + ["tcache_count_mismatch", "tcache_overflow"])
    return path


def analyze(ctx: AnalysisContext) -> list[AttackPath]:
    return [
        _unsorted_bin_leak(ctx),
        _unsorted_bin_attack(ctx),
        _large_bin_attack(ctx),
        _small_bin_attack(ctx),
    ]
