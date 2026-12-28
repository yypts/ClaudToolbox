"""Sink recognition.

Only controllability is reported.  The detector never decides exploitability,
computes libc offsets, or builds ROP/exploit payloads.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from ..core.binary_loader import LoadedBinary, ResolvedTarget
from ..core.disasm_engine import DecodedInsn
from ..core.model import FunctionInfo, TaintSink
from ..core.rules import ABIProfile, RulesBundle
from .locations import format_stack_offset
from .state import TaintLabel, TaintState
from .symexec import (
    UNKNOWN,
    canonical_reg,
    effective_address,
    get_call_arg,
    read_operand_expr,
)

IGNORED_UNRESOLVED = {
    "__libc_start_main",
    "__gmon_start__",
    "_start",
    "exit",
    "_exit",
    "_Exit",
    "abort",
    "__stack_chk_fail",
    "__assert_fail",
    "__fortify_fail",
    "malloc",
    "calloc",
    "realloc",
    "free",
    "__cxa_atexit",
}

MAX_LABELS_PER_SINK = 6


@dataclass
class SinkHit:
    kind: str
    address: int
    instruction: str
    detail: str
    tainted_operand: str
    offset: int | None
    label: TaintLabel
    extra_flags: frozenset[str] = field(default_factory=frozenset)


def get_call_arg_labels(state: TaintState, abi: ABIProfile, arg_index: int, arch: str, bits: int) -> list[TaintLabel]:
    word = abi.word_size
    if arg_index < len(abi.arg_regs):
        return state.get_reg_labels(abi.arg_regs[arg_index], arch)
    idx = arg_index - abi.stack_arg_start
    rsp = state.expr.get_reg(abi.stack_pointer, arch)
    if not rsp.is_stack or idx < 0:
        return []
    addr = rsp.val + abi.caller_stack_base + idx * word
    return state.query_stack(addr, word, origin_preference="source_range")


def _arg_operand_name(state: TaintState, abi: ABIProfile, arg_index: int, arch: str) -> str:
    if arg_index < len(abi.arg_regs):
        reg = abi.arg_regs[arg_index]
        canon = canonical_reg(reg, arch) or reg
        return f"reg:{canon}"
    idx = arg_index - abi.stack_arg_start
    rsp = state.expr.get_reg(abi.stack_pointer, arch)
    if rsp.is_stack and idx >= 0:
        addr = rsp.val + abi.caller_stack_base + idx * abi.word_size
        return format_stack_offset(addr, state.expr, abi, arch) + " (栈参数)"
    return f"arg{arg_index}"


def _target_operand_and_labels(
    state: TaintState, insn: DecodedInsn, op, abi: ABIProfile, arch: str, bits: int
) -> tuple[str, list[TaintLabel]]:
    if op.kind == "reg":
        canon = canonical_reg(op.reg, arch) or (op.reg or "?")
        return f"reg:{canon}", state.get_reg_labels(op.reg, arch)
    if op.kind == "mem":
        addr = effective_address(state.expr, insn, op, arch, bits)
        if addr.is_stack:
            labels = state.query_stack(addr.val, op.size or abi.word_size, origin_preference="source_range")
            return format_stack_offset(addr.val, state.expr, abi, arch) + " (间接目标)", labels
        # Unknown / aliased pointer: if the base/index register carries taint,
        # report a low-confidence alias-based target.
        labels: list[TaintLabel] = []
        for base in (op.mem_base, op.mem_index):
            if base and base not in ("rip", "eip"):
                labels.extend(state.get_reg_labels(base, arch))
        desc = f"mem:{insn.op_str}"
        if labels:
            # de-duplicate by key
            uniq = {l.key(): l for l in labels}
            labels = list(uniq.values())
        return desc, labels
    return "?", []


def detect_ret_sinks(
    state: TaintState, insn: DecodedInsn, func: FunctionInfo, abi: ABIProfile, arch: str, bits: int
) -> list[SinkHit]:
    rsp = state.expr.get_reg(abi.stack_pointer, arch)
    if not rsp.is_stack:
        return []
    word = abi.word_size
    addr = rsp.val
    labels = state.query_stack(addr, word, origin_preference="source_range")
    slot = format_stack_offset(addr, state.expr, abi, arch)
    hits: list[SinkHit] = []
    for label in labels[:MAX_LABELS_PER_SINK]:
        hits.append(
            SinkHit(
                kind="ret_overwrite",
                address=insn.address,
                instruction=insn.text,
                detail=(
                    f"ret 从栈槽 {slot} 读取返回地址，该槽被污点覆盖；"
                    "仅说明返回地址在静态上可能可控，不代表可利用（NX/Canary/ASLR 等未判断）"
                ),
                tainted_operand=f"{slot} (返回地址槽)",
                offset=label.offset,
                label=label,
            )
        )
    return hits


def detect_indirect_jmp_sinks(
    state: TaintState, insn: DecodedInsn, func: FunctionInfo, abi: ABIProfile, arch: str, bits: int
) -> list[SinkHit]:
    if not insn.operands:
        return []
    desc, labels = _target_operand_and_labels(state, insn, insn.operands[0], abi, arch, bits)
    hits: list[SinkHit] = []
    for label in labels[:MAX_LABELS_PER_SINK]:
        hits.append(
            SinkHit(
                kind="indirect_jmp",
                address=insn.address,
                instruction=insn.text,
                detail=(
                    f"间接跳转目标 {desc} 受输入污染；进入未解析函数，污染可能扩散；"
                    "控制流目标在运行时才确定，未继续深入"
                ),
                tainted_operand=desc,
                offset=label.offset,
                label=label,
                extra_flags=frozenset({"unresolved", "indirect"}),
            )
        )
    return hits


def _is_literal_format(expr, loaded: LoadedBinary) -> bool:
    if expr.is_const and expr.val:
        return loaded.read_cstring(expr.val, 512) is not None
    return False


def detect_call_sinks(
    state: TaintState,
    insn: DecodedInsn,
    rt: ResolvedTarget,
    func: FunctionInfo,
    rules: RulesBundle,
    loaded: LoadedBinary,
    abi: ABIProfile,
    arch: str,
    bits: int,
    *,
    internal_analyzed: bool = False,
) -> list[SinkHit]:
    """Return sink candidates for a call instruction using pre-call state."""
    hits: list[SinkHit] = []
    pre = state
    word = abi.word_size

    def arg_labels(idx: int) -> list[TaintLabel]:
        return get_call_arg_labels(pre, abi, idx, arch, bits)

    # Indirect target: call reg / call [mem].
    if rt.kind == "indirect":
        if insn.operands:
            desc, target_labels = _target_operand_and_labels(pre, insn, insn.operands[0], abi, arch, bits)
        else:
            desc, target_labels = "?", []
        for label in target_labels[:MAX_LABELS_PER_SINK]:
            hits.append(
                SinkHit(
                    kind="indirect_call",
                    address=insn.address,
                    instruction=insn.text,
                    detail=(
                        f"间接调用目标 {desc} 受输入污染；进入未解析函数，污染可能扩散；"
                        "仅说明调用目标可能可控，未判断可利用性"
                    ),
                    tainted_operand=desc,
                    offset=label.offset,
                    label=label,
                    extra_flags=frozenset({"unresolved", "indirect"}),
                )
            )
        # Also report tainted arguments entering an unparsed callee (when the
        # target itself is clean or when the ABI carries data arguments).
        for idx in range(min(6, len(abi.arg_regs) + 2)):
            labels = arg_labels(idx)
            if not labels or idx == 0 and target_labels:
                # When the target register itself is tainted and also happens
                # to be an argument register, avoid a duplicate indirect path.
                continue
            for label in labels[:2]:
                hits.append(
                    SinkHit(
                        kind="unresolved_call",
                        address=insn.address,
                        instruction=insn.text,
                        detail=(
                            f"间接调用进入未解析函数，参数 {_arg_operand_name(pre, abi, idx, arch)} 携带污点，"
                            "污染可能扩散；不继续深入被调函数"
                        ),
                        tainted_operand=_arg_operand_name(pre, abi, idx, arch),
                        offset=label.offset,
                        label=label,
                        extra_flags=frozenset({"unresolved", "indirect"}),
                    )
                )
            if len([h for h in hits if h.kind == "unresolved_call"]) >= MAX_LABELS_PER_SINK:
                break
        return hits

    if rt.kind == "import" and not internal_analyzed:
        sink_rules = rules.sink_rules(rt.name)
        if sink_rules:
            for rule in sink_rules:
                try:
                    arg_idx = int(rule.get("arg", 0))
                except (TypeError, ValueError):
                    arg_idx = 0
                labels = arg_labels(arg_idx)
                if not labels:
                    continue
                if rule.get("require_non_literal"):
                    fmt_expr = get_call_arg(pre.expr, abi, arg_idx, arch, bits)
                    if _is_literal_format(fmt_expr, loaded):
                        continue
                kind = str(rule.get("kind", "unresolved_call"))
                desc = str(rule.get("description", kind))
                operand = _arg_operand_name(pre, abi, arg_idx, arch)
                # If the tainted argument is a stack slot, expose that slot in
                # the operand description too (helps the UI).
                arg_expr = get_call_arg(pre.expr, abi, arg_idx, arch, bits)
                if arg_expr.is_stack and rule.get("require_non_literal"):
                    operand = format_stack_offset(arg_expr.val, pre.expr, abi, arch) + " (格式串)"
                for label in labels[:MAX_LABELS_PER_SINK]:
                    hits.append(
                        SinkHit(
                            kind=kind,
                            address=insn.address,
                            instruction=insn.text,
                            detail=desc + "；仅说明静态可控性，不判断可利用性",
                            tainted_operand=operand,
                            offset=label.offset,
                            label=label,
                        )
                    )
            return hits
        if rules.source_rule(rt.name) is not None:
            # Input functions are handled as sources; the data they return is
            # not automatically tainted (except rules with return_taint).
            return hits
        if rt.name in IGNORED_UNRESOLVED:
            return hits

    # External/unknown/internal-but-not-analyzed calls with no sink rule.
    if rt.kind in ("import", "unresolved", "direct_unknown") or (rt.kind == "internal" and not internal_analyzed):
        if rt.kind == "import" and rt.name in IGNORED_UNRESOLVED:
            return hits
        for idx in range(min(6, len(abi.arg_regs) + 2)):
            labels = arg_labels(idx)
            if not labels:
                continue
            operand = _arg_operand_name(pre, abi, idx, arch)
            for label in labels[:2]:
                hits.append(
                    SinkHit(
                        kind="unresolved_call",
                        address=insn.address,
                        instruction=insn.text,
                        detail=(
                            f"调用 {rt.name} 时参数 {operand} 携带污点；进入未解析函数，污染可能扩散；"
                            "不继续深入被调函数"
                        ),
                        tainted_operand=operand,
                        offset=label.offset,
                        label=label,
                        extra_flags=frozenset({"unresolved"}),
                    )
                )
            if len([h for h in hits if h.kind == "unresolved_call"]) >= MAX_LABELS_PER_SINK:
                break
    return hits


def hit_to_sink(hit: SinkHit, sink_id: str, function_id: str, confidence: str) -> TaintSink:
    return TaintSink(
        id=sink_id,
        kind=hit.kind,
        function=function_id,
        address=hit.address,
        instruction=hit.instruction,
        detail=hit.detail,
        tainted_operand=hit.tainted_operand,
        offset_from_source=hit.offset,
        confidence=confidence,
    )
