"""Input source detection from data-driven function/syscall rules."""
from __future__ import annotations

import copy
from collections import deque
from dataclasses import dataclass, field

from ..core.binary_loader import LoadedBinary, ResolvedTarget
from ..core.disasm_engine import DecodedInsn, DisasmEngine
from ..core.func_detect import build_function_cfg
from ..core.model import FunctionInfo, TaintSource, lower_confidence
from ..core.rules import ABIProfile, RulesBundle
from .locations import format_expr, format_stack_offset
from .symexec import (
    UNKNOWN,
    ExprState,
    canonical_reg,
    entry_expr_state,
    get_call_arg,
    read_operand_expr,
    step_expr,
)


@dataclass
class SourceSite:
    source: TaintSource
    trigger: str  # after_call_buffer | after_call_return | entry_arg | after_syscall_buffer
    buffer_arg: int | None = None
    size_args: list[int] = field(default_factory=list)
    target_stack_offset: int | None = None
    entry_reg: str | None = None
    rule: dict = field(default_factory=dict)
    inject_address: int = 0
    target_expr_kind: str = "unknown"


@dataclass
class SourceDetectionResult:
    sites: list[SourceSite] = field(default_factory=list)
    logs: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def sources(self) -> list[TaintSource]:
        return [s.source for s in self.sites]


def _scanf_target_arg(fmt: str) -> int | None:
    """Return the zero-based vararg index (after the format) of the buffer.

    Preference is given to the first %s / %[...] conversion; if there is none,
    the first consuming conversion is used.  Positional parameters are not
    interpreted.
    """
    n = len(fmt)
    i = 0
    arg_index = 0
    first_any: int | None = None
    while i < n:
        if fmt[i] != "%":
            i += 1
            continue
        i += 1
        if i < n and fmt[i] == "%":
            i += 1
            continue
        suppressed = False
        if i < n and fmt[i] == "*":
            suppressed = True
            i += 1
        # width
        while i < n and fmt[i].isdigit():
            i += 1
        # length modifiers
        while i < n and fmt[i] in "hljztLq":
            i += 1
        if i >= n:
            break
        conv = fmt[i]
        i += 1
        if conv == "[":
            j = i
            if j < n and fmt[j] == "^":
                j += 1
            if j < n and fmt[j] == "]":
                j += 1
            while j < n and fmt[j] != "]":
                j += 1
            if j < n:
                j += 1
            i = j
        if conv == "n":
            # %n writes an integer; it does not consume input, but it still
            # consumes a pointer argument in variadic calls.
            if not suppressed:
                arg_index += 1
            continue
        if suppressed:
            continue
        if first_any is None:
            first_any = arg_index
        if conv in ("s", "["):
            return arg_index
        arg_index += 1
    return first_any


def _format_scanf_call(callee: str, fmt_text: str | None, args: list[str]) -> str:
    if fmt_text is not None:
        shown = ['"' + fmt_text.replace("\\", "\\\\").replace('"', '\\"') + '"']
        shown.extend(args[1:])
        return f"{callee}({', '.join(shown)})"
    return f"{callee}({', '.join(args)})"


def _build_call_args(state: ExprState, abi: ABIProfile, arch: str, count: int) -> tuple[list[str], list]:
    exprs = [get_call_arg(state, abi, i, arch, abi.word_size * 8) for i in range(max(0, count))]
    return [format_expr(e, state, abi, arch) for e in exprs], exprs


def _target_description(
    expr,
    arg_index: int,
    state: ExprState,
    abi: ABIProfile,
    arch: str,
) -> tuple[str, str, int | None, str]:
    """Return (target_buffer, expr_kind, stack_offset, extra_note)."""
    if expr.is_stack:
        return format_stack_offset(expr.val, state, abi, arch), "stack", expr.val, ""
    if expr.is_const:
        if expr.val == 0:
            return "unknown", "null", None, "目标缓冲区为空指针常量或未初始化"
        return f"mem:0x{expr.val:x}", "absolute", None, "目标缓冲区为绝对/全局地址，未建模全局内存污点"
    if arg_index < len(abi.arg_regs):
        return f"reg:{abi.arg_regs[arg_index]}", "register", None, "目标缓冲区位于寄存器指向的内存（可能为堆/间接指针），未建模堆与复杂指针别名"
    return "unknown", "unknown", None, "目标缓冲区无法解析为栈槽，可能为堆/间接指针，未建模堆"


def _make_source_for_function_call(
    func: FunctionInfo,
    insn: DecodedInsn,
    callee: str,
    rt: ResolvedTarget,
    rule: dict,
    state: ExprState,
    loaded: LoadedBinary,
    abi: ABIProfile,
    arch: str,
) -> tuple[SourceSite | None, str | None]:
    kind = str(rule.get("kind", "stdin_read"))
    confidence = str(rule.get("confidence", "medium"))
    notes = str(rule.get("notes", "") or "")
    notes_list: list[str] = []

    if rule.get("return_taint"):
        ret_reg = abi.return_reg
        call_expr = f"{callee}({', '.join(_build_call_args(state, abi, arch, 1)[0])})"
        src = TaintSource(
            id="",
            kind=kind,
            function=func.id,
            address=insn.address,
            call_expr=call_expr,
            target_buffer=f"reg:{ret_reg} (返回值)",
            buffer_size=None,
            confidence=confidence,
            notes=notes or "返回值被标记为输入污染",
        )
        site = SourceSite(
            source=src,
            trigger="after_call_return",
            rule=rule,
            inject_address=insn.address,
            entry_reg=ret_reg,
            target_expr_kind="return",
        )
        return site, None

    fmt_text: str | None = None
    target_arg: int | None
    if rule.get("buffer_from_format"):
        fmt_arg = int(rule.get("format_arg", 0))
        fmt_expr = get_call_arg(state, abi, fmt_arg, arch, abi.word_size * 8)
        if fmt_expr.is_const:
            fmt_text = loaded.read_cstring(fmt_expr.val, 512)
        if fmt_text is None:
            target_arg = None
            confidence = lower_confidence(confidence, 1)
            notes_list.append("格式串不是可读的静态字面量，无法解析目标参数")
        else:
            rel = _scanf_target_arg(fmt_text)
            if rel is None:
                target_arg = None
                confidence = lower_confidence(confidence, 1)
                notes_list.append("格式串中没有可识别的输入转换，未解析目标参数")
            else:
                target_arg = fmt_arg + 1 + rel
    else:
        target_arg = rule.get("buffer_arg")
        if target_arg is None:
            target_arg = 0
        target_arg = int(target_arg)

    size_args: list[int] = []
    if rule.get("size_args"):
        size_args = [int(x) for x in rule.get("size_args", [])]
    elif rule.get("size_arg") is not None:
        size_args = [int(rule.get("size_arg"))]

    buffer_size: int | None = None
    if size_args:
        vals: list[int] = []
        all_const = True
        for idx in size_args:
            e = get_call_arg(state, abi, idx, arch, abi.word_size * 8)
            if e.is_const and e.val >= 0:
                vals.append(e.val)
            else:
                all_const = False
                break
        if all_const and vals:
            prod = 1
            for v in vals:
                prod *= v
            buffer_size = prod

    # fd checks for stdin-oriented rules.
    if "fd_values" in rule and "fd_arg" in rule:
        fd_expr = get_call_arg(state, abi, int(rule["fd_arg"]), arch, abi.word_size * 8)
        allowed = {int(v) for v in (rule.get("fd_values") or [])}
        if fd_expr.is_const:
            if int(fd_expr.val) not in allowed:
                return None, f"{callee} 的 fd={fd_expr.val} 不是 stdin {sorted(allowed)}，不作为标准输入源"
        else:
            confidence = lower_confidence(confidence, 1)
            notes_list.append("fd 参数不是静态常量，无法确认来自 stdin，置信度降级")

    target_desc = "unknown"
    expr_kind = "unknown"
    stack_off: int | None = None
    if target_arg is None:
        notes_list.append("目标缓冲区参数未能解析")
        confidence = lower_confidence(confidence, 1)
    else:
        target_expr = get_call_arg(state, abi, int(target_arg), arch, abi.word_size * 8)
        target_desc, expr_kind, stack_off, extra = _target_description(target_expr, int(target_arg), state, abi, arch)
        if extra:
            notes_list.append(extra)
        if expr_kind not in ("stack",):
            # Heap / globals / unknown pointer targets are not modelled, so
            # this source is inherently low confidence even if the function
            # rule itself is high confidence for a stack buffer.
            confidence = "low"

    # Build the call expression with resolved arg count.
    max_arg = 0
    for key in ("buffer_arg", "size_arg", "format_arg", "fd_arg"):
        if rule.get(key) is not None:
            max_arg = max(max_arg, int(rule[key]))
    for idx in size_args:
        max_arg = max(max_arg, idx)
    if target_arg is not None:
        max_arg = max(max_arg, int(target_arg))
    arg_strings, _ = _build_call_args(state, abi, arch, max_arg + 1)
    if fmt_text is not None and rule.get("buffer_from_format"):
        call_expr = _format_scanf_call(callee, fmt_text, arg_strings)
    else:
        call_expr = f"{callee}({', '.join(arg_strings)})"

    all_notes = [n for n in [notes, *notes_list] if n]
    src = TaintSource(
        id="",
        kind=kind,
        function=func.id,
        address=insn.address,
        call_expr=call_expr,
        target_buffer=target_desc,
        buffer_size=buffer_size,
        confidence=confidence,
        notes="；".join(all_notes),
    )
    site = SourceSite(
        source=src,
        trigger="after_call_buffer",
        buffer_arg=target_arg,
        size_args=size_args,
        target_stack_offset=stack_off,
        rule=rule,
        inject_address=insn.address,
        target_expr_kind=expr_kind,
    )
    return site, None


def _make_source_for_syscall(
    func: FunctionInfo,
    insn: DecodedInsn,
    syscall_name: str,
    rule: dict,
    profile: dict,
    state: ExprState,
    abi: ABIProfile,
    arch: str,
) -> tuple[SourceSite | None, str | None]:
    kind = str(rule.get("kind", "stdin_read"))
    confidence = str(rule.get("confidence", "medium"))
    notes_list: list[str] = []
    notes = str(rule.get("notes", "") or "")
    arg_regs = list(profile.get("arg_regs", []))

    def arg_expr(idx: int):
        if idx < len(arg_regs):
            return state.get_reg(arg_regs[idx], arch)
        return UNKNOWN

    target_arg = int(rule.get("buffer_arg", 1))
    target_expr = arg_expr(target_arg)
    target_desc, expr_kind, stack_off, extra = _target_description(target_expr, target_arg, state, abi, arch)
    if extra:
        notes_list.append(extra)
    if expr_kind != "stack":
        confidence = "low"

    size_args: list[int] = []
    if rule.get("size_args"):
        size_args = [int(x) for x in rule.get("size_args", [])]
    elif rule.get("size_arg") is not None:
        size_args = [int(rule.get("size_arg"))]
    buffer_size: int | None = None
    if size_args:
        vals: list[int] = []
        ok = True
        for idx in size_args:
            e = arg_expr(idx)
            if e.is_const and e.val >= 0:
                vals.append(e.val)
            else:
                ok = False
                break
        if ok and vals:
            buffer_size = 1
            for v in vals:
                buffer_size *= v

    if "fd_values" in rule and "fd_arg" in rule:
        fd_expr = arg_expr(int(rule["fd_arg"]))
        allowed = {int(v) for v in (rule.get("fd_values") or [])}
        if fd_expr.is_const:
            if int(fd_expr.val) not in allowed:
                return None, f"syscall {syscall_name} 的 fd={fd_expr.val} 不是 stdin {sorted(allowed)}"
        else:
            confidence = lower_confidence(confidence, 1)
            notes_list.append("syscall fd 参数不是静态常量，无法确认来自 stdin")

    args = [format_expr(arg_expr(i), state, abi, arch) for i in range(len(arg_regs))]
    call_expr = f"syscall {syscall_name}({', '.join(args)})"
    all_notes = [n for n in [notes, *notes_list] if n]
    src = TaintSource(
        id="",
        kind=kind,
        function=func.id,
        address=insn.address,
        call_expr=call_expr,
        target_buffer=target_desc,
        buffer_size=buffer_size,
        confidence=confidence,
        notes="；".join(all_notes),
    )
    site = SourceSite(
        source=src,
        trigger="after_syscall_buffer",
        buffer_arg=target_arg,
        size_args=size_args,
        target_stack_offset=stack_off,
        rule=rule,
        inject_address=insn.address,
        target_expr_kind=expr_kind,
    )
    return site, None


def _make_argv_source(
    func: FunctionInfo,
    state: ExprState,
    entry_rule: dict,
    abi: ABIProfile,
    arch: str,
) -> SourceSite | None:
    arg = int(entry_rule.get("arg", 1))
    reg = abi.arg_regs[arg] if arg < len(abi.arg_regs) else None
    if reg is None:
        return None
    confidence = str(entry_rule.get("confidence", "medium"))
    note = str(entry_rule.get("notes", "") or "")
    src = TaintSource(
        id="",
        kind=str(entry_rule.get("kind", "argv")),
        function=func.id,
        address=func.address,
        call_expr=f"argv[{arg}] (entry of {func.name})",
        target_buffer=f"reg:{reg} (argv pointer, argv[{arg}] 未展开)",
        buffer_size=None,
        confidence=confidence,
        notes=note or "argv 指向运行时参数内存；仅保守标记 argv 指针，堆/参数区未建模",
    )
    return SourceSite(
        source=src,
        trigger="entry_arg",
        entry_reg=reg,
        rule=entry_rule,
        inject_address=func.address,
        target_expr_kind="argv",
    )


def _scan_block_sources(
    loaded: LoadedBinary,
    disasm: DisasmEngine,
    func: FunctionInfo,
    insns: list[DecodedInsn],
    abi: ABIProfile,
    arch: str,
    rules: RulesBundle,
    sys_profile: dict,
    entry_rule: dict | None,
) -> tuple[list[SourceSite], list[str], list[str]]:
    sites: list[SourceSite] = []
    logs: list[str] = []
    warnings: list[str] = []
    cfg, _ = build_function_cfg(loaded, disasm, func)
    if not cfg.blocks:
        return sites, logs, warnings
    by_start = {b.start: b for b in cfg.blocks}
    entry_state = entry_expr_state(abi)
    if entry_rule is not None:
        argv_site = _make_argv_source(func, entry_state, entry_rule, abi, arch)
        if argv_site is not None:
            sites.append(argv_site)

    in_states: dict[int, ExprState] = {cfg.entry: entry_state}
    worklist = deque([cfg.entry])
    in_queue = {cfg.entry}
    iterations = 0
    max_iter = max(32, len(cfg.blocks) * 6)
    while worklist and iterations < max_iter:
        start = worklist.popleft()
        in_queue.discard(start)
        iterations += 1
        block = by_start.get(start)
        if block is None:
            continue
        state = in_states[start].clone()
        for insn in block.insns:
            # Inspect calls and syscalls before abstract state is clobbered.
            if insn.is_call():
                rt = loaded.resolve_call_target(insn)
                rule = rules.source_rule(rt.name) if rt.kind == "import" else None
                if rule is not None:
                    site, skipped = _make_source_for_function_call(
                        func, insn, rt.name, rt, rule, state, loaded, abi, arch
                    )
                    if site is not None:
                        sites.append(site)
                    if skipped:
                        logs.append(skipped)
            if insn.is_syscall():
                number_expr = state.get_reg(str(sys_profile.get("number_reg", "rax")), arch)
                if number_expr.is_const:
                    num = int(number_expr.val)
                    srule = (sys_profile.get("syscalls", {}) or {}).get(num)
                    if srule is not None:
                        sname = str(srule.get("name", f"syscall_{num}"))
                        site, skipped = _make_source_for_syscall(
                            func, insn, sname, srule, sys_profile, state, abi, arch
                        )
                        if site is not None:
                            sites.append(site)
                        if skipped:
                            logs.append(skipped)
            step_expr(state, insn, arch, abi.word_size * 8, abi)
        # Propagate post-block state to in-function successors.
        for edge in block.edges:
            if edge.target is None or edge.target not in by_start:
                continue
            old = in_states.get(edge.target)
            new = state.clone() if old is None else old.join(state)
            if old is None or new != old:
                in_states[edge.target] = new
                if edge.target not in in_queue:
                    worklist.append(edge.target)
                    in_queue.add(edge.target)
    if iterations >= max_iter and worklist:
        warnings.append(f"函数 {func.name} 的表达式抽象解释达到迭代上限，部分输入源可能未发现")
    return sites, logs, warnings


def detect_sources(
    loaded: LoadedBinary,
    disasm: DisasmEngine,
    functions: list[FunctionInfo],
    rules: RulesBundle,
) -> SourceDetectionResult:
    info = loaded.info
    arch = info.arch  # type: ignore[attr-defined]
    abi = rules.abi(arch)
    sys_profile = rules.syscall_profile(arch)
    result = SourceDetectionResult()
    all_sites: list[SourceSite] = []
    for func in functions:
        if func.size <= 0:
            continue
        entry_rule = rules.entry_rule(func.name)
        sites, logs, warnings = _scan_block_sources(
            loaded, disasm, func, [], abi, arch, rules, sys_profile, entry_rule
        )
        all_sites.extend(sites)
        result.logs.extend(logs)
        result.warnings.extend(warnings)
    # Stable ordering and IDs.
    all_sites.sort(key=lambda s: (s.source.address, s.source.kind, s.source.call_expr, s.source.function))
    for idx, site in enumerate(all_sites, 1):
        site.source.id = f"src_{idx:04d}"
        result.sites.append(site)
    if result.sites:
        result.logs.append(f"识别到 {len(result.sites)} 个输入源")
    else:
        result.logs.append("未识别到输入源（可检查 sources.yaml / syscalls.yaml 规则）")
    return result
