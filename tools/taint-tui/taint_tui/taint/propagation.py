"""Intraprocedural taint propagation over capstone instructions and CFGs.

The engine tracks taint on registers and on statically resolvable stack slots.
It deliberately does not model heap memory or complex pointer aliases; those
cases are marked with explicit limitation flags.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field, replace
from typing import Callable, Iterable

from ..core.binary_loader import LoadedBinary, ResolvedTarget
from ..core.cfg import BasicBlock, CFGEdge, FunctionCFG
from ..core.config import AppConfig
from ..core.disasm_engine import DecodedInsn, DisasmEngine, Operand
from ..core.func_detect import build_function_cfg
from ..core.model import FunctionInfo, PropagationStep, lower_confidence
from ..core.rules import ABIProfile, RulesBundle
from .confidence import FLAG_ORDER
from .locations import format_delta, format_expr, format_stack_offset
from .sink_detect import (
    SinkHit,
    detect_call_sinks,
    detect_indirect_jmp_sinks,
    detect_ret_sinks,
    get_call_arg_labels,
)
from .source_detect import SourceDetectionResult, SourceSite
from .state import (
    TaintLabel,
    TaintState,
    add_branch,
    append_step,
    apply_flag,
    prefer_label,
)
from .symexec import (
    UNKNOWN,
    Expr,
    ExprState,
    callee_param_location,
    canonical_reg,
    effective_address,
    entry_expr_state,
    get_call_arg,
    read_operand_expr,
    step_expr,
)

MOV_MNEMONICS = {"mov", "movabs", "movq", "movl", "movw", "movb", "move", "mv", "li"}
MOVEXT_MNEMONICS = {
    "movzx", "movsx", "movsxd", "movzb", "movzw", "movsb", "movsw",
    "uxtb", "uxth", "sxtb", "sxth", "sxtw", "uxtw", "ldrsw",
}
ADD_MNEMONICS = {
    "add", "addq", "addi", "addiu", "adds", "dadd", "daddu", "daddiu",
    "sub", "subq", "subs", "subi", "subiu", "subu", "dsub", "dsubu",
}
BITWISE_MNEMONICS = {
    "xor", "xori", "xorq", "or", "ori", "orq", "and", "andi", "andq", "ands",
    "pxor", "vpxor", "xorps", "xorpd", "andps", "andpd", "orps", "orpd",
}
SHIFT_MNEMONICS = {
    "shl", "shlq", "sal", "salq", "shr", "shrq", "sar", "sarq", "sll", "slli",
    "srl", "srli", "sra", "srai", "lsl", "lsls", "lsr", "lsrs", "asr", "asrs",
    "sllv", "srlv", "srav", "rol", "ror", "rolq", "rorq",
}
CMP_MNEMONICS = {
    "cmp", "cmpq", "cmpl", "cmpw", "cmpb", "test", "testq", "testl", "testw", "testb",
    "tst", "teq", "cmn", "comisd", "comiss", "ucomisd", "ucomiss", "fcmp", "ccmp",
}
NOP_MNEMONICS = {
    "nop", "endbr64", "endbr32", "bti", "pause", "hint", "yield", "wfe", "wfi",
    "isb", "dsb", "dmb", "sev", "sevl", "clrex", "prefetch", "prefetcht0",
}
RISC_LOAD = {"lb", "lbu", "lh", "lhu", "lw", "lwu", "ld", "lq", "ll", "sc"}
RISC_STORE = {"sb", "sh", "sw", "sd", "sq"}
ARM_LOAD = {"ldr", "ldrb", "ldrh", "ldrsb", "ldrsh", "ldrsw", "ldur", "ldurb", "ldurh"}
ARM_STORE = {"str", "strb", "strh", "stur", "sturb", "sturh"}


@dataclass
class CallEffect:
    callee_id: str
    callee_name: str
    callsite_addr: int
    instruction: str
    arg_labels: dict[int, list[TaintLabel]] = field(default_factory=dict)


@dataclass
class FunctionRunResult:
    function_id: str
    sink_hits: list[SinkHit] = field(default_factory=list)
    call_effects: list[CallEffect] = field(default_factory=list)
    return_labels: list[TaintLabel] = field(default_factory=list)
    logs: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    overflow: bool = False
    visits: int = 0
    instructions: int = 0


class PropagationEngine:
    def __init__(
        self,
        loaded: LoadedBinary,
        disasm: DisasmEngine,
        functions: list[FunctionInfo],
        rules: RulesBundle,
        sources: SourceDetectionResult,
        config: AppConfig,
        *,
        analyzed_ids: set[str] | None = None,
        callee_returns: dict[str, list[TaintLabel]] | None = None,
    ) -> None:
        self.loaded = loaded
        self.disasm = disasm
        self.functions = functions
        self.functions_by_addr = {f.address: f for f in functions}
        self.functions_by_id = {f.id: f for f in functions}
        self.rules = rules
        self.sources = sources
        self.config = config
        self.arch = loaded.info.arch  # type: ignore[attr-defined]
        self.bits = loaded.info.bits  # type: ignore[attr-defined]
        self.abi = rules.abi(self.arch)
        self.analyzed_ids = analyzed_ids if analyzed_ids is not None else {f.id for f in functions}
        self.callee_returns = callee_returns or {}
        self.max_trace = max(8, int(config.max_propagation_depth))
        self.max_hits_per_function = max(64, int(config.max_paths) * 4)
        self._sites_by_function: dict[str, dict[int, list[SourceSite]]] = {}
        for site in sources.sites:
            self._sites_by_function.setdefault(site.source.function, {}).setdefault(site.source.address, []).append(site)
        self._current_run: FunctionRunResult | None = None

    # ------------------------------------------------------------------
    def run_function(
        self,
        func: FunctionInfo,
        entry_seeds: dict[int, list[TaintLabel]] | None = None,
    ) -> FunctionRunResult:
        run = FunctionRunResult(function_id=func.id)
        self._current_run = run
        try:
            cfg, insns = build_function_cfg(self.loaded, self.disasm, func)
            if not cfg.blocks:
                run.warnings.append(f"函数 {func.name} 没有可反汇编的指令，跳过污点传播")
                return run
            if len(cfg.blocks) > self.config.max_blocks_per_function:
                run.warnings.append(
                    f"函数 {func.name} 基本块数 {len(cfg.blocks)} 超过上限 {self.config.max_blocks_per_function}，部分路径可能未分析"
                )
            state = TaintState(expr=entry_expr_state(self.abi), max_trace=self.max_trace)
            # Tainted arguments passed from callers (already transformed by cross_func).
            for pidx, labels in (entry_seeds or {}).items():
                kind, val = callee_param_location(self.abi, int(pidx), self.bits)
                if kind == "reg":
                    state.add_reg_labels(str(val), labels, self.arch)
                else:
                    off = int(val)
                    for lab in labels:
                        state.add_stack_interval(off, off + self.abi.word_size, lab, origin="copy")
            # Entry-level sources (e.g. argv in main).
            for site in self._sites_by_function.get(func.id, {}).get(func.address, []):
                if site.trigger == "entry_arg":
                    self._inject_entry_site(state, site, func, run)
            by_start = {b.start: b for b in cfg.blocks}
            in_states: dict[int, TaintState] = {cfg.entry: state}
            queue: deque[int] = deque([cfg.entry])
            queued = {cfg.entry}
            max_visits = max(128, min(self.config.max_blocks_per_function * 6, len(cfg.blocks) * 12))
            loops_seen = False
            while queue:
                if run.visits >= max_visits:
                    run.warnings.append(f"函数 {func.name} 达到基本块访问上限，后续传播被截断")
                    run.overflow = True
                    break
                start = queue.popleft()
                queued.discard(start)
                block = by_start.get(start)
                if block is None:
                    continue
                run.visits += 1
                cur = in_states[start].clone()
                for insn in block.insns:
                    if run.instructions >= self.config.max_instructions_per_function:
                        run.warnings.append(f"函数 {func.name} 达到指令数上限，后续传播被截断")
                        run.overflow = True
                        break
                    run.instructions += 1
                    cur = self._step_insn(cur, insn, func, block, run)
                if run.overflow and run.instructions >= self.config.max_instructions_per_function:
                    break
                # Filter blocks exceeding the configured cap (keep entry and early blocks).
                if block.id >= self.config.max_blocks_per_function:
                    continue
                if not block.edges:
                    continue
                term = block.terminator
                for edge in block.edges:
                    if edge.target is None or edge.target not in by_start:
                        continue
                    if by_start[edge.target].id >= self.config.max_blocks_per_function:
                        run.warnings.append(f"函数 {func.name} 跳过超过上限的基本块 0x{edge.target:x}")
                        continue
                    out = cur
                    if term is not None and term.is_conditional_jump():
                        summary = self._branch_summary(term, edge)
                        back = edge.target <= block.start
                        def decorate(label: TaintLabel, _summary=summary, _back=back) -> TaintLabel:
                            nl = add_branch(label, _summary)
                            if _back:
                                nl = apply_flag(nl, "loop")
                            return nl
                        out = cur.clone().map_labels(decorate)
                        if back:
                            loops_seen = True
                    elif edge.target <= block.start:
                        out = cur.clone().map_labels(lambda label: apply_flag(label, "loop"))
                        loops_seen = True
                    old = in_states.get(edge.target)
                    new = out.clone() if old is None else old.join(out)
                    if old is None or new.semantic_key() != old.semantic_key():
                        in_states[edge.target] = new
                        if edge.target not in queued:
                            queue.append(edge.target)
                            queued.add(edge.target)
            if loops_seen and not any("循环" in w for w in run.warnings):
                run.warnings.append(f"函数 {func.name} 存在循环/回边，采用有限固定点保守传播")
            run.overflow = run.overflow or any(s.overflow for s in in_states.values())
            self._inject_missing_source_warnings(func, run)
        finally:
            self._current_run = None
        return run

    def _branch_summary(self, term: DecodedInsn, edge: CFGEdge) -> str:
        direction = "taken" if edge.kind == "branch_taken" else "fallthrough"
        target = f"0x{edge.target:x}" if edge.target is not None else "?"
        return f"0x{term.address:x}: {term.text} -> {direction} {target}"

    def _inject_missing_source_warnings(self, func: FunctionInfo, run: FunctionRunResult) -> None:
        for site in self.sources.sites:
            if site.source.function != func.id:
                continue
            if site.trigger in ("after_call_buffer", "after_syscall_buffer") and site.target_stack_offset is None:
                key = f"非栈目标 {site.source.id}"
                self._warn_once(run, key, self._nonstack_source_warning(site))

    @staticmethod
    def _nonstack_source_warning(site: SourceSite) -> str:
        return (
            f"输入源 {site.source.id} ({site.source.call_expr}) 的目标缓冲区为 {site.source.target_buffer}，"
            "不是可解析栈槽；堆/间接内存污点未建模，不生成该源的 TaintPath"
        )

    # ------------------------------------------------------------------
    def _warn_once(self, run: FunctionRunResult, key: str, message: str) -> None:
        if key not in run.warnings:
            run.warnings.append(key + "::" + message)

    def _add_hits(self, run: FunctionRunResult, state: TaintState, hits: Iterable[SinkHit]) -> None:
        existing = {(h.kind, h.address, h.tainted_operand, h.label.key()): h for h in run.sink_hits}
        for hit in hits:
            label = hit.label
            if state.overflow:
                label = apply_flag(label, "state_truncated")
            if label is not hit.label:
                hit = replace(hit, label=label)
            key = (hit.kind, hit.address, hit.tainted_operand, hit.label.key())
            if key in existing:
                existing[key] = hit if len(hit.label.trace) > len(existing[key].label.trace) else existing[key]
                continue
            if len(existing) >= self.max_hits_per_function:
                run.overflow = True
                self._warn_once(run, "sink-hits-cap", "sink 命中数量达到上限，部分路径可能被截断")
                continue
            existing[key] = hit
        run.sink_hits = list(existing.values())

    def _derive(
        self,
        labels: Iterable[TaintLabel],
        insn: DecodedInsn,
        effect: str,
        location: str,
        *,
        transform: Callable[[TaintLabel], TaintLabel] | None = None,
        flags: Iterable[str] = (),
        conf_limit: str | None = None,
    ) -> list[TaintLabel]:
        out: dict[tuple, TaintLabel] = {}
        flags_tuple = tuple(flags)
        for label in labels:
            nl = label
            for flag in flags_tuple:
                nl = apply_flag(nl, flag)
            if transform is not None:
                nl = transform(nl)
            if conf_limit is not None and FLAG_ORDER is not None:
                if {"low": 1, "medium": 2, "high": 3}.get(nl.confidence, 1) > {"low": 1, "medium": 2, "high": 3}.get(conf_limit, 3):
                    nl = replace(nl, confidence=conf_limit)
            old_off = label.offset
            new_off = nl.offset
            if old_off is not None and new_off is not None:
                delta: int | None = new_off - old_off
            elif new_off is not None:
                delta = new_off
            else:
                delta = None
            eff = effect + (f" (source byte +0x{new_off:x})" if new_off is not None and new_off >= 0 else "")
            step = PropagationStep(
                address=insn.address,
                mnemonic=insn.mnemonic,
                op_str=insn.op_str,
                effect=eff,
                location=location,
                offset_delta=delta,
                confidence=nl.confidence,
            )
            nl = append_step(nl, step, self.max_trace)
            k = nl.key()
            out[k] = prefer_label(out.get(k, nl), nl)
        return list(out.values())

    def _union_labels(self, *groups: Iterable[TaintLabel]) -> list[TaintLabel]:
        out: dict[tuple, TaintLabel] = {}
        for group in groups:
            for label in group:
                k = label.key()
                if k in out:
                    out[k] = prefer_label(out[k], label)
                else:
                    out[k] = label
        return list(out.values())

    # -- operand helpers -------------------------------------------------
    def _reg_loc(self, op: Operand) -> str:
        return "reg:" + (canonical_reg(op.reg, self.arch) or (op.reg or "?"))

    def _stack_loc(self, addr: int, expr: ExprState) -> str:
        return "stack:" + format_stack_offset(addr, expr, self.abi, self.arch)

    def _mem_loc(self, state: TaintState, insn: DecodedInsn, op: Operand) -> str:
        addr = effective_address(state.expr, insn, op, self.arch, self.bits)
        if addr.is_stack:
            return self._stack_loc(addr.val, state.expr)
        return f"mem:{insn.op_str}"

    def _op_loc(self, state: TaintState, insn: DecodedInsn, op: Operand) -> str:
        if op.kind == "reg":
            return self._reg_loc(op)
        if op.kind == "mem":
            return self._mem_loc(state, insn, op)
        if op.kind == "imm":
            return f"imm:{format_expr(read_operand_expr(state.expr, insn, op, self.arch, self.bits), state.expr, self.abi, self.arch)}"
        return "?"

    def _read_op(self, state: TaintState, insn: DecodedInsn, op: Operand) -> list[TaintLabel]:
        if op.kind == "imm":
            return []
        if op.kind == "reg":
            labels = state.get_reg_labels(op.reg, self.arch)
            # A register can hold the address of a tainted stack buffer (for
            # example clang -O1 keeps the buffer pointer in rbx across read()
            # and later does `mov rdi, rbx; call system`).  Using such a
            # register value carries "address of tainted data" taint, just
            # like lea does.
            expr = state.expr.get_reg(op.reg, self.arch)
            if expr.is_stack:
                addr_labels = state.query_stack(expr.val, 1)
                if addr_labels:
                    labels = self._union_labels(labels, addr_labels)
            return labels
        if op.kind == "mem":
            addr = effective_address(state.expr, insn, op, self.arch, self.bits)
            if addr.is_stack:
                labels = state.query_stack(addr.val, op.size or self.abi.word_size)
                if labels:
                    return labels
            base_labels: list[TaintLabel] = []
            for reg in (op.mem_base, op.mem_index):
                if reg and reg not in ("rip", "eip"):
                    base_labels.extend(state.get_reg_labels(reg, self.arch))
            if base_labels:
                if self._current_run is not None:
                    self._warn_once(
                        self._current_run,
                        f"alias-load-{insn.address:x}",
                        f"0x{insn.address:x}: 通过被污染指针读取内存（{insn.text}），未建模指针别名；按保守污点传播",
                    )
                return [apply_flag(l, "alias") for l in self._union_labels(base_labels)]
        return []

    def _write_op(self, state: TaintState, insn: DecodedInsn, op: Operand, labels: list[TaintLabel]) -> None:
        if op.kind == "reg":
            state.write_reg_labels(op.reg, labels, self.arch, self.bits, access_bits=op.size * 8 if op.size else None)
            return
        if op.kind == "mem":
            addr = effective_address(state.expr, insn, op, self.arch, self.bits)
            if addr.is_stack:
                state.write_stack_labels(addr.val, labels, op.size or self.abi.word_size, origin="copy")
            elif labels and self._current_run is not None:
                self._warn_once(
                    self._current_run,
                    f"unmodeled-store-{insn.address:x}",
                    f"0x{insn.address:x}: 污点写入未建模内存（{insn.text}），可能为堆/全局/别名目标，后续不可追踪",
                )

    def _clear_op(self, state: TaintState, insn: DecodedInsn, op: Operand) -> None:
        if op.kind == "reg":
            state.clear_reg(op.reg, self.arch)
        elif op.kind == "mem":
            addr = effective_address(state.expr, insn, op, self.arch, self.bits)
            if addr.is_stack:
                size = op.size or self.abi.word_size
                # Remove only copy intervals fully inside the cleared range;
                # source ranges are kept conservative.
                state.stack = [
                    i for i in state.stack
                    if not (i.origin == "copy" and addr.val <= i.start and i.end <= addr.val + size)
                ]

    def _lea_labels(self, state: TaintState, insn: DecodedInsn, mem: Operand) -> list[TaintLabel]:
        if mem.kind != "mem":
            return []
        addr = effective_address(state.expr, insn, mem, self.arch, self.bits)
        out: list[TaintLabel] = []
        if addr.is_stack:
            out.extend(state.query_stack(addr.val, 1))
        has_index = bool(mem.mem_index)
        disp = mem.mem_disp
        for reg in (mem.mem_base, mem.mem_index):
            if not reg or reg in ("rip", "eip"):
                continue
            base_labels = state.get_reg_labels(reg, self.arch)
            if not base_labels:
                continue
            for label in base_labels:
                if not has_index and label.offset is not None:
                    nl = label.with_offset(label.offset + disp)
                else:
                    nl = apply_flag(label, "alias")
                out.append(apply_flag(nl, "alias") if has_index else nl)
        if not addr.is_stack:
            # Address computation from an already-tainted pointer (no deref).
            for label in list(out):
                pass
        return self._union_labels(out)

    # ------------------------------------------------------------------
    def _inject_entry_site(self, state: TaintState, site: SourceSite, func: FunctionInfo, run: FunctionRunResult) -> None:
        src = site.source
        reg = site.entry_reg
        if not reg:
            return
        location = "reg:" + (canonical_reg(reg, self.arch) or reg)
        step = PropagationStep(
            address=src.address,
            mnemonic="entry",
            op_str=src.call_expr,
            effect="argv 参数视为输入指针（仅指针级污点，argv/参数区未展开）",
            location=location,
            offset_delta=0,
            confidence=lower_confidence(src.confidence, 1),
        )
        label = TaintLabel(
            source_id=src.id,
            offset=0,
            confidence=lower_confidence(src.confidence, 1),
            trace=(step,),
            chain=(func.name,),
            flags=frozenset({"argv", "alias"}),
        )
        state.add_reg_label(reg, label, self.arch)

    def _inject_site(self, state: TaintState, site: SourceSite, func: FunctionInfo, run: FunctionRunResult) -> None:
        src = site.source
        word = self.abi.word_size
        if site.trigger in ("after_call_buffer", "after_syscall_buffer"):
            if site.target_stack_offset is None:
                return
            if src.buffer_size == 0:
                return
            flags = set()
            notes = (src.notes or "")
            kind = src.kind
            special_pointer = kind == "getline" or "iovec" in notes.lower() or "msghdr" in notes.lower()
            if special_pointer:
                flags.update({"heap", "alias"})
                origin = "copy"
                extent = word
                effect = f"输入指针/描述符写入 {src.target_buffer}（堆缓冲区未展开）"
            else:
                origin = "source_range"
                if src.buffer_size is None:
                    flags.add("unknown_size")
                    extent = word
                else:
                    extent = max(1, int(src.buffer_size))
                effect = f"输入写入 {src.target_buffer}（大小 {('0x%x' % extent) if src.buffer_size is not None else '未知'}）"
            start = int(site.target_stack_offset)
            location = "stack:" + src.target_buffer if not src.target_buffer.startswith("stack:") else src.target_buffer
            step = PropagationStep(
                address=src.address,
                mnemonic="source",
                op_str=src.call_expr,
                effect=effect,
                location=location,
                offset_delta=0,
                confidence=src.confidence,
            )
            label = TaintLabel(
                source_id=src.id,
                offset=0,
                confidence=src.confidence,
                trace=(step,),
                chain=(func.name,),
                flags=frozenset(flags),
            )
            state.add_stack_interval(start, start + extent, label, origin=origin)
            return
        if site.trigger == "after_call_return":
            reg = site.entry_reg or self.abi.return_reg
            location = "reg:" + (canonical_reg(reg, self.arch) or reg)
            step = PropagationStep(
                address=src.address,
                mnemonic="source",
                op_str=src.call_expr,
                effect="返回值被标记为输入污点",
                location=location,
                offset_delta=0,
                confidence=src.confidence,
            )
            label = TaintLabel(
                source_id=src.id,
                offset=0,
                confidence=src.confidence,
                trace=(step,),
                chain=(func.name,),
            )
            state.write_reg_labels(reg, [label], self.arch, self.bits)
            return

    # ------------------------------------------------------------------
    def _inject_sites_at(self, state: TaintState, func: FunctionInfo, address: int, triggers: set[str], run: FunctionRunResult) -> None:
        for site in self._sites_by_function.get(func.id, {}).get(address, []):
            if site.trigger in triggers:
                self._inject_site(state, site, func, run)

    # ------------------------------------------------------------------
    def _handle_call(self, state: TaintState, insn: DecodedInsn, func: FunctionInfo, run: FunctionRunResult) -> None:
        rt = self.loaded.resolve_call_target(insn)
        callee = self.functions_by_addr.get(rt.address) if rt.kind == "internal" and rt.address is not None else None
        analyzed = bool(callee is not None and callee.id in self.analyzed_ids)
        hits = detect_call_sinks(
            state, insn, rt, func, self.rules, self.loaded, self.abi, self.arch, self.bits,
            internal_analyzed=analyzed,
        )
        self._add_hits(run, state, hits)
        if callee is not None and analyzed:
            args: dict[int, list[TaintLabel]] = {}
            max_args = len(self.abi.arg_regs) + 4
            for idx in range(max_args):
                labels = get_call_arg_labels(state, self.abi, idx, self.arch, self.bits)
                if labels:
                    args[idx] = self._union_labels(labels)[:12]
            if args:
                run.call_effects.append(
                    CallEffect(
                        callee_id=callee.id,
                        callee_name=callee.name,
                        callsite_addr=insn.address,
                        instruction=insn.text,
                        arg_labels=args,
                    )
                )
        # Generic call clobber: caller-saved registers lose taint and values.
        state.clobber_caller_saved(self.abi, self.arch)
        step_expr(state.expr, insn, self.arch, self.bits, self.abi)
        # Return value taint from the callee summary (cross-function).
        if analyzed and callee is not None:
            ret_labels = self.callee_returns.get(callee.id, [])
            if ret_labels:
                new_returns: list[TaintLabel] = []
                for label in ret_labels[:32]:
                    nl = label
                    chain = list(nl.chain)
                    if not chain or chain[-1] != func.name:
                        chain.append(func.name)
                    nl = replace(
                        nl,
                        chain=tuple(chain),
                        cross_count=nl.cross_count + 1,
                    )
                    nl = apply_flag(nl, "cross_func")
                    nl = apply_flag(nl, "return_merged")
                    loc = "reg:" + (canonical_reg(self.abi.return_reg, self.arch) or self.abi.return_reg)
                    new_returns.extend(
                        self._derive(
                            [nl], insn,
                            f"返回值 {self.abi.return_reg} <- 来自被调函数 {callee.name} 的污点（粗粒度合并）",
                            loc,
                        )
                    )
                if new_returns:
                    state.write_reg_labels(self.abi.return_reg, new_returns, self.arch, self.bits)
        # Input source produced by this call (buffer write or return taint).
        self._inject_sites_at(state, func, insn.address, {"after_call_buffer", "after_call_return"}, run)

    def _handle_syscall(self, state: TaintState, insn: DecodedInsn, func: FunctionInfo, run: FunctionRunResult) -> None:
        state.clobber_caller_saved(self.abi, self.arch)
        step_expr(state.expr, insn, self.arch, self.bits, self.abi)
        self._inject_sites_at(state, func, insn.address, {"after_syscall_buffer"}, run)

    # ------------------------------------------------------------------
    def _step_insn(self, state: TaintState, insn: DecodedInsn, func: FunctionInfo, block: BasicBlock, run: FunctionRunResult) -> TaintState:
        mn = insn.mnemonic
        ops = insn.operands
        arch = self.arch
        bits = self.bits
        abi = self.abi
        word = abi.word_size

        if insn.is_call():
            self._handle_call(state, insn, func, run)
            return state
        if insn.is_syscall():
            self._handle_syscall(state, insn, func, run)
            return state
        if insn.is_ret():
            hits = detect_ret_sinks(state, insn, func, abi, arch, bits)
            self._add_hits(run, state, hits)
            ret_reg = canonical_reg(abi.return_reg, arch) or abi.return_reg
            ret_labels = state.get_reg_labels(abi.return_reg, arch)
            if ret_labels:
                derived = self._derive(ret_labels, insn, "ret 返回值携带污点", f"reg:{ret_reg}")
                existing = {l.key(): l for l in run.return_labels}
                for lab in derived:
                    existing[lab.key()] = prefer_label(existing.get(lab.key(), lab), lab)
                if len(existing) > 128:
                    run.overflow = True
                run.return_labels = list(existing.values())[:128]
            return state
        if insn.is_jump():
            if insn.is_indirect_jump():
                hits = detect_indirect_jmp_sinks(state, insn, func, abi, arch, bits)
                self._add_hits(run, state, hits)
                step_expr(state.expr, insn, arch, bits, abi)
                return state
            # Conditional/unconditional direct jumps don't modify taint state.
            return state

        if mn in NOP_MNEMONICS:
            return state

        # leave: pop saved frame pointer (return address stays on stack for ret).
        if mn == "leave":
            fr = state.expr.get_reg(abi.frame_pointer, arch)
            if fr.is_stack:
                saved = state.query_stack(fr.val, word, origin_preference="source_range")
                if saved:
                    loc = "reg:" + (canonical_reg(abi.frame_pointer, arch) or abi.frame_pointer)
                    derived = self._derive(saved, insn, f"leave 从 {format_stack_offset(fr.val, state.expr, abi, arch)} 恢复帧指针", loc)
                    state.write_reg_labels(abi.frame_pointer, derived, arch, bits)
                else:
                    state.clear_reg(abi.frame_pointer, arch)
            else:
                state.clear_reg(abi.frame_pointer, arch)
            step_expr(state.expr, insn, arch, bits, abi)
            return state

        # push / pop
        if mn in ("push", "pushq") and ops:
            sp = state.expr.get_reg(abi.stack_pointer, arch)
            if not sp.is_stack:
                step_expr(state.expr, insn, arch, bits, abi)
                return state
            if arch == "arm":
                regs = [o for o in ops if o.kind == "reg"]
                new_sp = sp.val - len(regs) * word
                for i, op in enumerate(regs):
                    labels = self._read_op(state, insn, op)
                    addr = new_sp + i * word
                    loc = self._stack_loc(addr, state.expr)
                    derived = self._derive(labels, insn, f"push 将 {self._op_loc(state, insn, op)} 写入 {loc}", loc)
                    if derived:
                        state.write_stack_labels(addr, derived, word)
            else:
                op = ops[0]
                new_sp = sp.val - word
                loc = self._stack_loc(new_sp, state.expr)
                labels = self._read_op(state, insn, op)
                derived = self._derive(labels, insn, f"push 将 {self._op_loc(state, insn, op)} 写入 {loc}", loc)
                state.write_stack_labels(new_sp, derived, word)
            step_expr(state.expr, insn, arch, bits, abi)
            return state

        if mn in ("pop", "popq") and ops:
            sp = state.expr.get_reg(abi.stack_pointer, arch)
            if arch == "arm":
                regs = [o for o in ops if o.kind == "reg"]
                if sp.is_stack:
                    for i, op in enumerate(regs):
                        addr = sp.val + i * word
                        labels = state.query_stack(addr, word)
                        loc = self._op_loc(state, insn, op)
                        derived = self._derive(labels, insn, f"pop 从 {self._stack_loc(addr, state.expr)} 读取污点", loc)
                        self._write_op(state, insn, op, derived)
                else:
                    for op in regs:
                        self._clear_op(state, insn, op)
            elif sp.is_stack:
                addr = sp.val
                labels = state.query_stack(addr, word)
                dest = ops[0]
                loc = self._op_loc(state, insn, dest)
                derived = self._derive(labels, insn, f"pop 从 {self._stack_loc(addr, state.expr)} 读取污点", loc)
                self._write_op(state, insn, dest, derived)
            else:
                self._clear_op(state, insn, ops[0])
            step_expr(state.expr, insn, arch, bits, abi)
            return state

        # mov / movabs / move / mv / li
        if mn in MOV_MNEMONICS and len(ops) >= 2:
            dst, src = ops[0], ops[1]
            labels = self._read_op(state, insn, src)
            dst_loc = self._op_loc(state, insn, dst)
            src_loc = self._op_loc(state, insn, src)
            derived = self._derive(labels, insn, f"{dst_loc} <- {src_loc} 的污点", dst_loc)
            self._write_op(state, insn, dst, derived)
            step_expr(state.expr, insn, arch, bits, abi)
            return state

        if mn in MOVEXT_MNEMONICS and len(ops) >= 2:
            dst, src = ops[0], ops[1]
            labels = self._read_op(state, insn, src)
            dst_loc = self._op_loc(state, insn, dst)
            derived = self._derive(labels, insn, f"{dst_loc} <- 扩展后的污点", dst_loc)
            self._write_op(state, insn, dst, derived)
            step_expr(state.expr, insn, arch, bits, abi)
            return state

        if mn in ("lea", "leaq", "leal") and len(ops) >= 2 and ops[1].kind == "mem":
            dst = ops[0]
            labels = self._lea_labels(state, insn, ops[1])
            dst_loc = self._op_loc(state, insn, dst)
            derived = self._derive(labels, insn, f"{dst_loc} <- 被污染数据的地址", dst_loc)
            self._write_op(state, insn, dst, derived)
            step_expr(state.expr, insn, arch, bits, abi)
            return state

        if mn in ("adr", "adrp") and len(ops) >= 2:
            # Address constants are never tainted by themselves.
            self._clear_op(state, insn, ops[0])
            step_expr(state.expr, insn, arch, bits, abi)
            return state

        if mn in ("xchg", "xchgq") and len(ops) >= 2:
            a, b = ops[0], ops[1]
            la, lb = self._read_op(state, insn, a), self._read_op(state, insn, b)
            loc_a, loc_b = self._op_loc(state, insn, a), self._op_loc(state, insn, b)
            da = self._derive(lb, insn, f"xchg: {loc_a} <- {loc_b} 的污点", loc_a)
            db = self._derive(la, insn, f"xchg: {loc_b} <- {loc_a} 的污点", loc_b)
            self._write_op(state, insn, a, da)
            self._write_op(state, insn, b, db)
            step_expr(state.expr, insn, arch, bits, abi)
            return state

        if mn.startswith("cmov") and len(ops) >= 2:
            dst = ops[0]
            old = self._read_op(state, insn, dst)
            src = self._read_op(state, insn, ops[1])
            labels = self._union_labels(old, src)
            loc = self._op_loc(state, insn, dst)
            derived = self._derive(labels, insn, f"cmov 条件合并污点到 {loc}", loc, flags=("conservative_op",))
            self._write_op(state, insn, dst, derived)
            step_expr(state.expr, insn, arch, bits, abi)
            return state
        if mn in ("csel", "csinc", "csinv", "csneg") and len(ops) >= 3:
            dst = ops[0]
            labels = self._union_labels(self._read_op(state, insn, ops[1]), self._read_op(state, insn, ops[2]))
            loc = self._op_loc(state, insn, dst)
            derived = self._derive(labels, insn, f"条件选择保守合并污点到 {loc}", loc, flags=("conservative_op",))
            self._write_op(state, insn, dst, derived)
            step_expr(state.expr, insn, arch, bits, abi)
            return state

        # zeroing idioms (xor/sub reg, reg) clear the destination.
        if len(ops) == 2 and ops[0].kind == "reg" and ops[1].kind == "reg" and mn in ("xor", "xorq", "sub", "subq", "pxor", "vpxor", "xorps"):
            if canonical_reg(ops[0].reg, arch) == canonical_reg(ops[1].reg, arch):
                size = ops[0].size or word
                if size >= 4 or arch not in ("x86_64", "x86"):
                    state.clear_reg(ops[0].reg, arch)
                else:
                    # Partial zeroing: keep the (possibly tainted) upper part
                    # conservatively, but mark the approximation.
                    old = self._read_op(state, insn, ops[0])
                    loc = self._op_loc(state, insn, ops[0])
                    derived = self._derive(old, insn, f"部分寄存器清零，保留高位的保守污点", loc, flags=("conservative_op",))
                    self._write_op(state, insn, ops[0], derived)
                step_expr(state.expr, insn, arch, bits, abi)
                return state

        # add / sub / inc / dec (offset arithmetic)
        if mn in ADD_MNEMONICS and len(ops) >= 2:
            dst = ops[0]
            is_sub = mn.startswith(("sub", "dsub"))
            dst_loc = self._op_loc(state, insn, dst)
            if len(ops) >= 3:
                a_labels = self._read_op(state, insn, ops[1])
                b_labels = self._read_op(state, insn, ops[2])
                b_expr = read_operand_expr(state.expr, insn, ops[2], arch, bits)
                src_labels = []
            else:
                a_labels = self._read_op(state, insn, dst)
                b_labels = self._read_op(state, insn, ops[1])
                b_expr = read_operand_expr(state.expr, insn, ops[1], arch, bits)
                src_labels = b_labels
            shift: int | None = None
            if b_expr.is_const:
                shift = (-b_expr.val if is_sub else b_expr.val)
            if shift is not None:
                transform = lambda lab, _s=shift: lab.with_offset(lab.offset + _s) if lab.offset is not None else lab
                derived = self._derive(a_labels, insn, f"{dst_loc} <- 偏移运算", dst_loc, transform=transform)
                if b_labels:
                    derived = self._union_labels(
                        derived,
                        self._derive(b_labels, insn, f"{dst_loc} <- 来自操作数的污点", dst_loc, flags=("conservative_op",)),
                    )
            else:
                labels = self._union_labels(a_labels, b_labels)
                derived = self._derive(labels, insn, f"{dst_loc} <- 非常量偏移算术（保守保持污点）", dst_loc, flags=("conservative_op",))
            self._write_op(state, insn, dst, derived)
            step_expr(state.expr, insn, arch, bits, abi)
            return state

        if mn in ("inc", "incq", "dec", "decq", "neg", "negq", "not", "notq") and ops:
            dst = ops[0]
            old = self._read_op(state, insn, dst)
            loc = self._op_loc(state, insn, dst)
            if mn.startswith("inc"):
                transform = lambda lab: lab.with_offset(lab.offset + 1) if lab.offset is not None else lab
            elif mn.startswith("dec"):
                transform = lambda lab: lab.with_offset(lab.offset - 1) if lab.offset is not None else lab
            else:
                transform = None
            derived = self._derive(old, insn, f"{loc} <- 一元算术（保守传播）", loc, transform=transform, flags=("conservative_op",))
            self._write_op(state, insn, dst, derived)
            step_expr(state.expr, insn, arch, bits, abi)
            return state

        # bitwise / shifts (conservative)
        if mn in (BITWISE_MNEMONICS | SHIFT_MNEMONICS) and len(ops) >= 2:
            dst = ops[0]
            if len(ops) >= 3:
                labels = self._union_labels(self._read_op(state, insn, ops[1]), self._read_op(state, insn, ops[2]))
            else:
                labels = self._union_labels(self._read_op(state, insn, dst), self._read_op(state, insn, ops[1]))
            loc = self._op_loc(state, insn, dst)
            derived = self._derive(labels, insn, f"{loc} <- 位运算/移位（保守传播污点）", loc, flags=("conservative_op",))
            self._write_op(state, insn, dst, derived)
            step_expr(state.expr, insn, arch, bits, abi)
            return state

        # multiply / divide
        if mn in ("imul", "imulq", "mul", "mulq", "mull", "mult", "div", "divq", "idiv", "idivq") and ops:
            locs = [self._read_op(state, insn, o) for o in ops if o.kind in ("reg", "mem")]
            if len(ops) >= 3:
                labels = self._union_labels(*[self._read_op(state, insn, o) for o in ops[1:]])
                loc = self._op_loc(state, insn, ops[0])
                derived = self._derive(labels, insn, f"{loc} <- 乘除运算（保守传播）", loc, flags=("conservative_op",))
                self._write_op(state, insn, ops[0], derived)
            elif len(ops) == 2:
                labels = self._union_labels(self._read_op(state, insn, ops[0]), self._read_op(state, insn, ops[1]))
                loc = self._op_loc(state, insn, ops[0])
                derived = self._derive(labels, insn, f"{loc} <- 乘除运算（保守传播）", loc, flags=("conservative_op",))
                self._write_op(state, insn, ops[0], derived)
            else:
                labels = self._union_labels(*locs, self._read_op(state, insn, Operand(kind="reg", reg=abi.return_reg)))
                loc = "reg:" + (canonical_reg(abi.return_reg, arch) or abi.return_reg)
                derived = self._derive(labels, insn, f"{loc} <- 隐式乘除结果（保守传播）", loc, flags=("conservative_op",))
                self._write_op(state, insn, Operand(kind="reg", reg=abi.return_reg), derived)
                if arch in ("x86", "x86_64"):
                    self._write_op(state, insn, Operand(kind="reg", reg="rdx" if arch == "x86_64" else "edx"), derived)
            step_expr(state.expr, insn, arch, bits, abi)
            return state

        if mn.startswith("set") and ops and ops[0].kind in ("reg", "mem"):
            # Flags are not tracked as taint in this version; setcc is not
            # marked tainted and any stale destination taint is cleared.
            self._clear_op(state, insn, ops[0])
            step_expr(state.expr, insn, arch, bits, abi)
            return state

        if mn in CMP_MNEMONICS:
            step_expr(state.expr, insn, arch, bits, abi)
            return state

        # AArch64 / ARM load/store family.
        if arch in ("aarch64", "arm") and ops and ops[-1].kind == "mem" and len(ops) >= 2:
            mem = ops[-1]
            addr = effective_address(state.expr, insn, mem, arch, bits)
            if mn == "stp" and arch == "aarch64":
                regs = [o for o in ops[:-1] if o.kind == "reg"]
                for i, rop in enumerate(regs[:2]):
                    labels = self._read_op(state, insn, rop)
                    loc = self._stack_loc(addr.val + i * word, state.expr) if addr.is_stack else f"mem:{insn.op_str}"
                    derived = self._derive(labels, insn, f"stp 将 {self._op_loc(state, insn, rop)} 写入 {loc}", loc)
                    if addr.is_stack:
                        state.write_stack_labels(addr.val + i * word, derived, word)
                    elif derived and run is not None:
                        self._warn_once(run, f"unmodeled-store-{insn.address:x}", f"0x{insn.address:x}: 污点写入未建模内存（{insn.text}）")
                step_expr(state.expr, insn, arch, bits, abi)
                return state
            if mn == "ldp" and arch == "aarch64":
                regs = [o for o in ops[:-1] if o.kind == "reg"]
                for i, rop in enumerate(regs[:2]):
                    labels = state.query_stack(addr.val + i * word, word) if addr.is_stack else []
                    loc = self._op_loc(state, insn, rop)
                    derived = self._derive(labels, insn, f"ldp 从栈槽读取污点", loc)
                    self._write_op(state, insn, rop, derived)
                step_expr(state.expr, insn, arch, bits, abi)
                return state
            if mn in ARM_STORE:
                rop = ops[0]
                labels = self._read_op(state, insn, rop)
                loc = self._stack_loc(addr.val, state.expr) if addr.is_stack else f"mem:{insn.op_str}"
                derived = self._derive(labels, insn, f"store 将 {self._op_loc(state, insn, rop)} 写入 {loc}", loc)
                if addr.is_stack:
                    state.write_stack_labels(addr.val, derived, mem.size or word)
                elif derived:
                    self._warn_once(run, f"unmodeled-store-{insn.address:x}", f"0x{insn.address:x}: 污点写入未建模内存（{insn.text}）")
                step_expr(state.expr, insn, arch, bits, abi)
                return state
            if mn in ARM_LOAD:
                labels = state.query_stack(addr.val, mem.size or word) if addr.is_stack else []
                rop = ops[0]
                loc = self._op_loc(state, insn, rop)
                derived = self._derive(labels, insn, f"load 从 {self._stack_loc(addr.val, state.expr) if addr.is_stack else '内存'} 读取污点", loc)
                self._write_op(state, insn, rop, derived)
                step_expr(state.expr, insn, arch, bits, abi)
                return state

        # MIPS / RISC-V loads and stores.
        if arch in ("mips", "riscv") and len(ops) >= 2 and ops[1].kind == "mem" and (mn in RISC_LOAD or mn in RISC_STORE):
            mem = ops[1]
            addr = effective_address(state.expr, insn, mem, arch, bits)
            if mn in RISC_LOAD:
                labels = state.query_stack(addr.val, mem.size or word) if addr.is_stack else []
                loc = self._op_loc(state, insn, ops[0])
                derived = self._derive(labels, insn, "load 从栈槽读取污点", loc)
                self._write_op(state, insn, ops[0], derived)
            else:
                labels = self._read_op(state, insn, ops[0])
                loc = self._stack_loc(addr.val, state.expr) if addr.is_stack else f"mem:{insn.op_str}"
                derived = self._derive(labels, insn, f"store 将 {self._op_loc(state, insn, ops[0])} 写入 {loc}", loc)
                if addr.is_stack:
                    state.write_stack_labels(addr.val, derived, mem.size or word)
                elif derived:
                    self._warn_once(run, f"unmodeled-store-{insn.address:x}", f"0x{insn.address:x}: 污点写入未建模内存（{insn.text}）")
            step_expr(state.expr, insn, arch, bits, abi)
            return state

        # Generic conservative fallback for remaining instructions.
        if not ops:
            step_expr(state.expr, insn, arch, bits, abi)
            return state
        dest: Operand | None = None
        is_store = mn.startswith("st") or mn in ("stosb", "stosq", "stosd", "str")
        if is_store:
            mem_ops = [o for o in ops if o.kind == "mem"]
            dest = mem_ops[-1] if mem_ops else None
            src_ops = [o for o in ops if o is not dest]
            labels = self._union_labels(*[self._read_op(state, insn, o) for o in src_ops])
            if dest is not None:
                loc = self._op_loc(state, insn, dest)
                derived = self._derive(labels, insn, f"store 将污点写入 {loc}", loc)
                self._write_op(state, insn, dest, derived)
        else:
            if ops[0].kind not in ("reg", "mem"):
                step_expr(state.expr, insn, arch, bits, abi)
                return state
            dest = ops[0]
            labels = self._union_labels(*[self._read_op(state, insn, o) for o in ops])
            loc = self._op_loc(state, insn, dest)
            derived = self._derive(labels, insn, "未建模指令：保守合并操作数污点", loc, flags=("conservative_op",))
            self._write_op(state, insn, dest, derived)
        step_expr(state.expr, insn, arch, bits, abi)
        return state
