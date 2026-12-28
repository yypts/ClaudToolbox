"""Direct target paths: GOT overwrite and stack leak."""

from __future__ import annotations

from .base import (
    AttackPath,
    Condition,
    AnalysisContext,
    apply_issue_effects,
    sims,
)


def _got_overwrite(ctx: AnalysisContext) -> AttackPath:
    path_id = "got_overwrite"
    name = "GOT 覆盖"
    glibc_range = ">= 2.23（取决于 RELRO/绑定方式，不依赖 glibc 版本特性）"
    reference = "ELF Partial RELRO vs Full RELRO；how2heap: tcache_poisoning / fastbin_dup（GOT 目标变体）；glibc 无关的 GOT 覆盖基础"
    risk = (
        "GOT 覆盖只在 Partial RELRO 或 GOT 页可写时成立；Full RELRO 下 GOT 为只读，路径 blocked。"
        "还需要知道目标函数地址并有堆写原语；writable 是用户建模的语义标签，本工具不验证真实页权限。"
    )
    got = sims(ctx, "got_entry")
    chosen = next((sim for sim in got if sim.writable), got[0] if got else None)
    missing = [] if chosen else ["got_entry"]
    missing_templates = {} if chosen else {"got_entry": "got_free"}
    writable = bool(chosen and chosen.writable)
    conditions = [
        Condition("已建模 semantic=got_entry 的模拟地址", chosen is not None, chosen.id if chosen else "缺失"),
        Condition("GOT 表项 writable=True（Partial RELRO 或 GOT 页可写）", writable,
                  f"{chosen.id}.writable={chosen.writable}" if chosen else "无"),
        Condition("未启用 Full RELRO（GOT 只读）", writable,
                  "Full RELRO 会阻止 GOT 覆盖" if chosen and not chosen.writable else "writable=True 表示未处于 Full RELRO 约束"),
    ]
    blocking: list[str] = []
    if chosen is None:
        blocking.append("缺少 semantic=got_entry 的模拟地址：可一键添加 GOT 模板（如 GOT_FREE）")
    elif not writable:
        blocking.append(f"GOT 覆盖 blocked：Full RELRO（{chosen.id}.writable=False，GOT 只读），需 Partial RELRO 或可写 GOT 页")
    if chosen is None:
        feasibility = "partial"
    elif not writable:
        feasibility = "blocked"
    else:
        feasibility = "feasible"
    path = AttackPath(
        id=path_id, name=name, category="targets", glibc_range=glibc_range,
        feasibility=feasibility, required_conditions=conditions,
        blocking_reasons=blocking,
        next_steps=[
            "确认目标二进制为 Partial RELRO（或对应 GOT 页可写）；Full RELRO 时放弃该路径。",
            f"获得把任意值写到 {chosen.id if chosen else 'GOT_ENTRY'} 的堆写原语（如 Tcache Poisoning / Unsorted Bin Write）。",
            "将 GOT 表项改写为目标函数地址占位符，再触发一次该 GOT 调用。",
        ],
        target_hint=(f"目标来自 simulated_addresses 的 {chosen.id}" if chosen else ctx.target.hint),
        placeholders={"GOT": chosen.id if chosen else "{GOT_ENTRY}", "GOT_ADDR": chosen.addr if chosen and chosen.addr else "{GOT_ADDR}", "FUNC": "{FUNC_ADDR}"},
        risk_note=risk, reference=reference,
        uses_simulated=[chosen.id] if chosen else [],
        missing_simulated=missing, missing_templates=missing_templates,
    )
    # Low-level GOT address warnings must not change feasibility.
    apply_issue_effects(ctx, path, ["sim_duplicate_id"])
    return path


def _argv_note(version: str) -> str:
    return (
        "2.23–2.31：__libc_argv 残留指针路径可用；2.34+：__libc_argv 仍存在，safe-linking（2.32+）不影响该泄露路径。"
    )


def _stack_leak(ctx: AnalysisContext) -> AttackPath:
    path_id = "stack_leak"
    name = "栈上残留指针泄露"
    glibc_range = ">= 2.23（__libc_argv 残留指针在 2.23–2.31 与 2.34+ 均存在；2.32+ safe-linking 不影响）"
    reference = "how2heap: 栈泄露 / __libc_argv 残留指针相关章节；glibc 启动代码: __libc_argv / __libc_stack_end（仅作知识参考）"
    risk = (
        "栈上可能残留指向 libc/栈的指针（例如 __libc_argv[0]）；需要一个任意读原语读取它。"
        "本工具只依据 semantic=stack_leak 且 leakable=True 的模拟项推演，不读取任何真实内存。"
    )
    leaks = sims(ctx, "stack_leak")
    chosen = next((sim for sim in leaks if sim.leakable), leaks[0] if leaks else None)
    missing = [] if chosen else ["stack_leak"]
    missing_templates = {} if chosen else {"stack_leak": "stack_argv"}
    leakable = bool(chosen and chosen.leakable)
    conditions = [
        Condition("已建模 semantic=stack_leak 的模拟地址", chosen is not None, chosen.id if chosen else "缺失"),
        Condition("leakable=True（可被读原语读出）", leakable,
                  f"{chosen.id}.leakable={chosen.leakable}" if chosen else "无"),
    ]
    blocking: list[str] = []
    if chosen is None:
        blocking.append("缺少 semantic=stack_leak 的模拟地址：可一键添加栈上残留 argv 指针模板（默认 leakable=True）")
    elif not leakable:
        blocking.append(f"{chosen.id}.leakable=False，无法作为泄露来源")
    if chosen is None:
        feasibility = "partial"
    elif not leakable:
        feasibility = "blocked"
    else:
        feasibility = "feasible"
    path = AttackPath(
        id=path_id, name=name, category="targets", glibc_range=glibc_range,
        feasibility=feasibility, required_conditions=conditions,
        blocking_reasons=blocking,
        next_steps=[
            "需通过任意读原语读取该地址内容（如 __libc_argv[0] 残留指针），确认读到的是栈地址还是 libc 地址。",
            "根据读出的占位值推算栈/libc 基址（本工具不提供固定偏移或实际值）。",
            "将泄露结果作为后续写原语/栈伪造的地址来源。",
        ],
        target_hint=ctx.target.hint,
        placeholders={"LEAK": chosen.id if chosen else "{STACK_LEAK}", "LEAK_ADDR": chosen.addr if chosen and chosen.addr else "{STACK_LEAK_ADDR}"},
        risk_note=risk + " " + _argv_note(ctx.version),
        reference=reference,
        uses_simulated=[chosen.id] if chosen else [],
        missing_simulated=missing, missing_templates=missing_templates,
    )
    apply_issue_effects(ctx, path, ["sim_duplicate_id"])
    return path


def analyze(ctx: AnalysisContext) -> list[AttackPath]:
    return [_got_overwrite(ctx), _stack_leak(ctx)]
