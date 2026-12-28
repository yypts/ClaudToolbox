"""Hook / FSOP attack paths with explicit version gates."""

from __future__ import annotations

from ..core.model import SimulatedAddress
from .base import (
    AttackPath,
    Condition,
    AnalysisContext,
    apply_issue_effects,
    na_path,
    sims,
)


def _pick_by_id(sims_list: list[SimulatedAddress]) -> SimulatedAddress | None:
    if not sims_list:
        return None
    for sim in sims_list:
        if sim.writable:
            return sim
    return sims_list[0]


def _matching(ctx: AnalysisContext, semantic: str, needle: str) -> list[SimulatedAddress]:
    return [sim for sim in sims(ctx, semantic) if needle in sim.id.lower()]


def _hook_path(
    ctx: AnalysisContext,
    *,
    path_id: str,
    name: str,
    needle: str,
    template_key: str,
    template_id: str,
    reference: str,
    risk: str,
) -> AttackPath:
    glibc_range = "2.23 <= version < 2.34"
    features = ctx.features
    if not features.free_hook:
        return na_path(
            path_id=path_id, name=name, category="hooks", glibc_range=glibc_range,
            reason=f"2.34 移除 {template_id}（当前 glibc {ctx.version}；hooks 在 2.34 已删除，相关路径不适用）",
            reference=reference, risk_note=risk, target_hint=ctx.target.hint,
            next_steps=[
                "2.34+ 不再有 malloc/free/realloc hook；可评估 FSOP、exit_funcs、tls_dtor_list 或 House of Apple 系列。",
            ],
            conditions=[Condition("glibc < 2.34（hook 仍存在）", False, ctx.version)],
        )
    matches = _matching(ctx, "hook_slot", needle)
    chosen = _pick_by_id(matches)
    missing: list[str] = []
    missing_templates: dict[str, str] = {}
    if chosen is None:
        missing = ["hook_slot"]
        missing_templates = {"hook_slot": template_key}
    writable = bool(chosen and chosen.writable)
    conditions = [
        Condition("glibc < 2.34（hook 仍存在）", True, ctx.version),
        Condition(f"已建模 semantic=hook_slot 且 id 含 {needle} 的模拟地址", chosen is not None,
                  chosen.id if chosen else "缺失"),
        Condition("hook 槽位 writable=True", writable, chosen.id if chosen else "无"),
    ]
    blocking: list[str] = []
    if chosen is None:
        blocking.append(f"缺少 hook_slot 模拟地址（id 含 {needle}）：可一键添加模板 {template_id}")
    elif not writable:
        blocking.append(f"{chosen.id}.writable=False，hook 槽位不可写")
    if chosen is None:
        feasibility = "partial"
    elif not writable:
        feasibility = "blocked"
    else:
        feasibility = "feasible"
    next_steps = [
        f"确认目标 libc 仍导出 {template_id}（2.23–2.33）；准备可写该槽位的任意写原语或分配原语。",
        f"把 {template_id} 覆盖为目标函数/one-gadget 占位地址（本工具不提供具体 gadget 或偏移）。",
        f"触发对应 hook 调用点（例如 free/malloc/realloc）以转移控制流。",
    ]
    path = AttackPath(
        id=path_id, name=name, category="hooks", glibc_range=glibc_range,
        feasibility=feasibility, required_conditions=conditions,
        blocking_reasons=blocking, next_steps=next_steps,
        target_hint=(f"目标来自 simulated_addresses 的 {chosen.id}" if chosen else ctx.target.hint),
        placeholders={
            "HOOK": template_id,
            "HOOK_ADDR": chosen.addr if chosen and chosen.addr else "{HOOK_ADDR}",
            "TARGET": ctx.target.raw or "{TARGET}",
        },
        risk_note=risk, reference=reference,
        uses_simulated=[chosen.id] if chosen else [],
        missing_simulated=missing, missing_templates=missing_templates,
    )
    apply_issue_effects(ctx, path, ["sim_duplicate_id"])
    return path


def _free_hook(ctx: AnalysisContext) -> AttackPath:
    return _hook_path(
        ctx, path_id="free_hook", name="__free_hook 覆盖",
        needle="free_hook", template_key="free_hook", template_id="__free_hook",
        reference="how2heap: tcache_poisoning / fastbin_dup_into_stack 的 hook 目标；glibc malloc.c: __free_hook 调用点（2.34 移除）",
        risk="__free_hook 在 2.34 被移除；2.33 及之前需要槽位可写且有任意写/分配原语。本工具不提供 one_gadget 或 libc 偏移。",
    )


def _malloc_hook(ctx: AnalysisContext) -> AttackPath:
    return _hook_path(
        ctx, path_id="malloc_hook", name="__malloc_hook 覆盖",
        needle="malloc_hook", template_key="free_hook", template_id="__malloc_hook",
        reference="how2heap: fastbin_dup_into_stack / house_of_force（malloc_hook 目标）；glibc malloc.c: __malloc_hook（2.34 移除）",
        risk="__malloc_hook 在 2.34 被移除；常见目标为 __malloc_hook-0x23 等错位 fake chunk，但本工具不内置该偏移，需按目标 libc 自行确认。",
    )


def _realloc_hook(ctx: AnalysisContext) -> AttackPath:
    return _hook_path(
        ctx, path_id="realloc_hook", name="__realloc_hook 覆盖",
        needle="realloc_hook", template_key="free_hook", template_id="__realloc_hook",
        reference="how2heap: house_of_botcake / realloc hook 相关章节；glibc malloc.c: __realloc_hook（2.34 移除）",
        risk="__realloc_hook 在 2.34 被移除；通常与 __malloc_hook 联动调整栈/参数，本工具只检查槽位存在与可写性。",
    )


def _morecore(ctx: AnalysisContext) -> AttackPath:
    path_id = "morecore"
    name = "__morecore 覆盖"
    glibc_range = "2.23 <= version < 2.34"
    reference = "glibc malloc/morecore.c: __morecore 函数指针（2.34 移除）；how2heap 历史章节：house_of_force / morecore"
    risk = "__morecore 在 2.34 被移除；覆盖它需要目标可写与能触发 sysmalloc/ MORECORE 调用。本工具只检查 libc_data 模拟项与版本。"
    if not ctx.features.morecore:
        return na_path(
            path_id=path_id, name=name, category="hooks", glibc_range=glibc_range,
            reason=f"2.34 移除 __morecore（当前 glibc {ctx.version}，不适用）",
            reference=reference, risk_note=risk, target_hint=ctx.target.hint,
            next_steps=["切换到 2.23–2.33 再评估 __morecore 覆盖。"],
            conditions=[Condition("glibc < 2.34（__morecore 仍存在）", False, ctx.version)],
        )
    matches = _matching(ctx, "libc_data", "morecore")
    chosen = _pick_by_id(matches)
    missing = [] if chosen else ["libc_data"]
    missing_templates = {} if chosen else {"libc_data": "morecore"}
    writable = bool(chosen and chosen.writable)
    conditions = [
        Condition("glibc < 2.34（__morecore 仍存在）", True, ctx.version),
        Condition("已建模 id 含 morecore 的 libc_data 模拟地址", chosen is not None, chosen.id if chosen else "缺失"),
        Condition("__morecore 槽位 writable=True", writable, chosen.id if chosen else "无"),
    ]
    blocking: list[str] = []
    if chosen is None:
        blocking.append("缺少 __morecore 的 libc_data 模拟地址（可用模板添加后填写 addr）")
    elif not writable:
        blocking.append(f"{chosen.id}.writable=False，__morecore 不可写")
    if chosen is None:
        feasibility = "partial"
    elif not writable:
        feasibility = "blocked"
    else:
        feasibility = "feasible"
    path = AttackPath(
        id=path_id, name=name, category="hooks", glibc_range=glibc_range,
        feasibility=feasibility, required_conditions=conditions,
        blocking_reasons=blocking,
        next_steps=[
            "确认目标 libc 仍使用 __morecore（2.34 前）；准备到该槽位的任意写。",
            "将 __morecore 覆盖为受控函数地址（占位符），并触发需要扩展堆的 malloc 以进入 MORECORE 调用。",
        ],
        target_hint=(f"目标来自 simulated_addresses 的 {chosen.id}" if chosen else ctx.target.hint),
        placeholders={"MORECORE": chosen.id if chosen else "{MORECORE}", "MORECORE_ADDR": chosen.addr if chosen and chosen.addr else "{MORECORE_ADDR}"},
        risk_note=risk, reference=reference,
        uses_simulated=[chosen.id] if chosen else [],
        missing_simulated=missing, missing_templates=missing_templates,
    )
    apply_issue_effects(ctx, path, ["sim_duplicate_id"])
    return path


def _exit_funcs(ctx: AnalysisContext) -> AttackPath:
    path_id = "exit_funcs"
    name = "exit_funcs / initial 覆盖"
    glibc_range = ">= 2.23（2.34+ 结构变化并需 pointer_guard）"
    reference = "how2heap: exit_funcs / house_of_apple 相关章节；glibc stdlib/exit.c: __exit_funcs / __run_exit_handlers（2.34+ pointer_guard）"
    risk = (
        "覆盖 exit_funcs/initial 可让 exit 时调用受控指针；2.34+ 结构变化且函数指针需 pointer_guard 解混淆，"
        "需要先泄露/绕过指针保护。本工具仅按模拟目标与标志推演，不生成伪造结构。"
    )
    matches = _matching(ctx, "libc_data", "exit_funcs")
    chosen = _pick_by_id(matches)
    missing = [] if chosen else ["libc_data"]
    missing_templates = {} if chosen else {"libc_data": "exit_funcs"}
    writable = bool(chosen and chosen.writable)
    guard_ok = bool(ctx.state.target_info.get("pointer_guard_leaked", False))
    guard_required = ctx.features.exit_funcs_pointer_guard
    conditions = [
        Condition("glibc >= 2.23", True, ctx.version),
        Condition("已建模 id 含 exit_funcs 的 libc_data 模拟地址", chosen is not None, chosen.id if chosen else "缺失"),
        Condition("exit_funcs 目标 writable=True", writable, chosen.id if chosen else "无"),
        Condition("2.34+ 的 pointer_guard 已泄露/可绕过", (guard_ok if guard_required else True),
                  f"target_info['pointer_guard_leaked']={guard_ok}" if guard_required else "2.34 之前无需 pointer_guard"),
    ]
    blocking: list[str] = []
    if chosen is None:
        blocking.append("缺少 exit_funcs 的 libc_data 模拟地址：可一键添加模板")
    elif not writable:
        blocking.append(f"{chosen.id}.writable=False，exit_funcs 目标不可写")
    if guard_required and writable and not guard_ok:
        blocking.append("2.34+ 的 exit_funcs 函数指针受 pointer_guard 保护：需先泄露/绕过 pointer_guard（可将 target_info['pointer_guard_leaked'] 置 True 表示已确认）")
    if chosen is None:
        feasibility = "partial"
    elif not writable:
        feasibility = "blocked"
    elif guard_required and not guard_ok:
        feasibility = "partial"
    else:
        feasibility = "feasible"
    path = AttackPath(
        id=path_id, name=name, category="hooks", glibc_range=glibc_range,
        feasibility=feasibility, required_conditions=conditions,
        blocking_reasons=blocking,
        next_steps=[
            "准备到 exit_funcs/initial 结构的任意写，并确认目标 libc 的结构布局与版本。",
            "2.34+：先泄露 pointer_guard，并按目标 libc 的 mangling 规则构造合法的函数指针（占位符）。",
            "让程序正常 exit 或触发 exit 路径，使 __run_exit_handlers 处理被覆盖的条目。",
        ],
        target_hint=(f"目标来自 simulated_addresses 的 {chosen.id}" if chosen else ctx.target.hint),
        placeholders={"EXIT_FUNCS": chosen.id if chosen else "{EXIT_FUNCS}", "GUARD": "{POINTER_GUARD}", "FUNC": "{MANGLED_FUNC_PTR}"},
        risk_note=risk, reference=reference,
        uses_simulated=[chosen.id] if chosen else [],
        missing_simulated=missing, missing_templates=missing_templates,
    )
    apply_issue_effects(ctx, path, ["sim_duplicate_id"])
    return path


def _stdout_fsop(ctx: AnalysisContext) -> AttackPath:
    path_id = "stdout_fsop"
    name = "_IO_2_1_stdout_ FSOP"
    glibc_range = ">= 2.23（2.27+ _IO_vtable_check 加强，降为 partial；2.35+ 参考 House of Apple）"
    reference = "how2heap: house_of_orange / house_of_apple 系列；glibc libio: _IO_2_1_stdout_ / _IO_vtable_check"
    risk = (
        "直接伪造 stdout 的 vtable 在 2.27+ 受 _IO_vtable_check 限制；需要合法 vtable 区或改用 House of Apple 系列。"
        "本工具只判断 stdout 模拟目标与版本前提。"
    )
    matches = [sim for sim in sims(ctx, "libc_data") if "stdout" in sim.id.lower()]
    chosen = _pick_by_id(matches)
    missing = [] if chosen else ["libc_data"]
    missing_templates = {} if chosen else {"libc_data": "stdout"}
    writable = bool(chosen and chosen.writable)
    vtable_open = not ctx.features.stdout_vtable_check
    conditions = [
        Condition("glibc >= 2.23", True, ctx.version),
        Condition("已建模 id 含 stdout 的 libc_data 模拟地址", chosen is not None, chosen.id if chosen else "缺失"),
        Condition("_IO_2_1_stdout_ 目标 writable=True", writable, chosen.id if chosen else "无"),
        Condition("glibc < 2.27（无 _IO_vtable_check 加强）", vtable_open, ctx.version),
    ]
    blocking: list[str] = []
    if chosen is None:
        blocking.append("缺少 _IO_2_1_stdout_ 的 libc_data 模拟地址：可一键添加模板")
    elif not writable:
        blocking.append(f"{chosen.id}.writable=False，stdout 目标不可写")
    if chosen is not None and writable and not vtable_open:
        blocking.append("_IO_vtable_check 加强（2.27+）：直接指向栈/堆上的伪造 vtable 会被拦截；本路径降为 partial，2.35+ 优先看 House of Apple 系列")
    if chosen is None:
        feasibility = "partial"
    elif not writable:
        feasibility = "blocked"
    elif vtable_open:
        feasibility = "feasible"
    else:
        feasibility = "partial"
    path = AttackPath(
        id=path_id, name=name, category="hooks", glibc_range=glibc_range,
        feasibility=feasibility, required_conditions=conditions,
        blocking_reasons=blocking,
        next_steps=[
            "准备到 _IO_2_1_stdout_ 的任意写，并伪造 vtable 指向受控函数指针（2.27+ 需落在合法 vtable 区或改用 Apple 系列）。",
            "覆盖 stdout 的 vtable 槽位与相关 FILE 字段，安排调用参数/缓冲区（占位符）。",
            "触发 puts/printf/exit/IO 刷新等路径，使 _IO_OVERFLOW/_IO_XSPUTN 等虚表调用落到受控地址。",
        ],
        target_hint=(f"目标来自 simulated_addresses 的 {chosen.id}" if chosen else ctx.target.hint),
        placeholders={"STDOUT": chosen.id if chosen else "{STDOUT}", "VTABLE": "{VTABLE}", "FUNC": "{IO_FUNC_PTR}"},
        risk_note=risk, reference=reference,
        uses_simulated=[chosen.id] if chosen else [],
        missing_simulated=missing, missing_templates=missing_templates,
    )
    apply_issue_effects(ctx, path, ["sim_duplicate_id"])
    return path


def _tls_dtor_list(ctx: AnalysisContext) -> AttackPath:
    path_id = "tls_dtor_list"
    name = "tls_dtor_list 覆盖"
    glibc_range = ">= 2.34"
    reference = "how2heap: tls_dtor_list（2.34+）；glibc stdlib/cxa_thread_atexit_impl.c / __call_tls_dtors（pointer_guard）"
    risk = (
        "2.34+ 的 tls_dtor_list 路径通过覆盖 TLS 的 dtor 列表并在线程退出时触发 __call_tls_dtors；"
        "需要 TLS 地址、pointer_guard 绕过与可写目标。本工具仅做前提推演。"
    )
    if not ctx.features.tls_dtor_list:
        return na_path(
            path_id=path_id, name=name, category="hooks", glibc_range=glibc_range,
            reason=f"tls_dtor_list 路径需 glibc >= 2.34（当前 {ctx.version} 不适用；低版本请参考 exit_funcs/__free_hook）",
            reference=reference, risk_note=risk, target_hint=ctx.target.hint,
            next_steps=["切换到 2.34+ 并准备 TLS/pointer_guard 地址后再评估。"],
            conditions=[Condition("glibc >= 2.34", False, ctx.version)],
        )
    target = ctx.target
    guard_ok = bool(ctx.state.target_info.get("pointer_guard_leaked", False))
    target_ok = (not target.unset) and target.modeled and target.writable is True
    conditions = [
        Condition("glibc >= 2.34", True, ctx.version),
        Condition("已指定 TLS dtor 目标地址（target_write 或 TARGET）", not target.unset, target.hint),
        Condition("目标地址已建模且 writable=True（通常为 target_write 模拟项）", target_ok, target.hint),
        Condition("pointer_guard 已泄露/可绕过", guard_ok, f"target_info['pointer_guard_leaked']={guard_ok}"),
    ]
    blocking: list[str] = []
    if target.unset:
        blocking.append("需指定 tls_dtor_list 目标地址（target_write 模拟地址或 target_info['TARGET']）")
    elif target.modeled and target.writable is False:
        blocking.append(f"目标地址 writable=False，不可写（{target.hint}）")
    elif not target.modeled:
        blocking.append(f"目标地址未建模，无法校验可写性（{target.hint}）")
    if not guard_ok:
        blocking.append("2.34+ 的 dtor 函数指针需 pointer_guard mangling：需先泄露/绕过 pointer_guard（target_info['pointer_guard_leaked']=True 表示已确认）")
    if target.modeled and target.writable is False:
        feasibility = "blocked"
    elif not target.unset and target_ok and guard_ok:
        feasibility = "feasible"
    else:
        feasibility = "partial"
    path = AttackPath(
        id=path_id, name=name, category="hooks", glibc_range=glibc_range,
        feasibility=feasibility, required_conditions=conditions,
        blocking_reasons=blocking,
        next_steps=[
            "获取 TLS 中 tls_dtor_list 的地址（需 TLS 泄露/线程局部地址推导；占位符）。",
            "2.34+：泄露 pointer_guard 并以 mangling 规则构造 dtor 函数指针与 obj 参数（不生成结构代码）。",
            "将 tls_dtor_list 指向受控 dtor 节点，在线程退出/exit 触发 __call_tls_dtors 时执行。",
        ],
        target_hint=target.hint,
        placeholders={"TARGET": target.raw or "{TARGET}", "GUARD": "{POINTER_GUARD}", "DTOR_NODE": "{TLS_DTOR_NODE}"},
        risk_note=risk, reference=reference,
        uses_simulated=[target.sim_id] if target.source == "simulated" and target.sim_id else [],
        missing_simulated=[], missing_templates={},
    )
    apply_issue_effects(ctx, path, ["sim_duplicate_id"])
    return path


def analyze(ctx: AnalysisContext) -> list[AttackPath]:
    return [
        _free_hook(ctx),
        _malloc_hook(ctx),
        _realloc_hook(ctx),
        _morecore(ctx),
        _exit_funcs(ctx),
        _stdout_fsop(ctx),
        _tls_dtor_list(ctx),
    ]
