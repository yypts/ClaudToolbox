"""Natural-loop discovery and static loop-bound extraction.

`iterations` is only set when the induction variable, its initial value, its
stride and the comparison bound are all static constants.  A bound held in a
register or loaded from memory is reported as ``None`` with low confidence,
even if a caller happens to pass a constant: the loop itself is analysed
intraprocedurally.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..core.cfg import FunctionCFG, Loop, build_cfg, find_loops
from ..core.dataflow import FunctionDataflow, canon_reg
from ..core.disasm_engine import Disassembly, Instruction, MemRef, Operand
from ..core.rules import Rules


@dataclass
class DetectedLoop:
    function: str
    function_start: int
    cfg: FunctionCFG
    loop: Loop
    iterations: int | None
    stride: int | None
    data_unit: int | None
    bound_kind: str  # immediate / runtime / unknown
    confidence: str
    induction_key: str | None = None
    induction_init: int | None = None
    compare_address: int | None = None
    notes: list[str] = field(default_factory=list)

    @property
    def header(self) -> int:
        return self.loop.header.start

    @property
    def start(self) -> int:
        return self.loop.start

    @property
    def end(self) -> int:
        return self.loop.end

    @property
    def loop_start(self) -> int:
        return self.loop.start

    @property
    def loop_end(self) -> int:
        return self.loop.end

    def loop_info(self) -> dict[str, Any]:
        info: dict[str, Any] = {
            "loop_start": self.loop.start,
            "loop_end": self.loop.end,
            "iterations": self.iterations,
            "stride": self.stride,
            "data_unit": self.data_unit,
        }
        return info


_COND_INVERT = {
    "je": "jne", "jz": "jnz", "jne": "je", "jnz": "jz",
    "jl": "jge", "jle": "jg", "jg": "jle", "jge": "jl",
    "jb": "jae", "jbe": "ja", "ja": "jbe", "jae": "jb",
    "js": "jns", "jns": "js", "jo": "jno", "jno": "jo",
    "b.eq": "b.ne", "b.ne": "b.eq", "b.lt": "b.ge", "b.le": "b.gt",
    "b.gt": "b.le", "b.ge": "b.lt", "b.lo": "b.hs", "b.ls": "b.hi",
    "b.hi": "b.ls", "b.hs": "b.lo", "beq": "bne", "bne": "beq",
    "blt": "bge", "ble": "bgt", "bgt": "ble", "bge": "blt",
    "cbz": "cbnz", "cbnz": "cbz",
}

_COND_NORMALIZE = {
    "jz": "je", "jnz": "jne", "jc": "jb", "jnc": "jae",
    "b.eq": "je", "b.ne": "jne", "b.lt": "jl", "b.le": "jle",
    "b.gt": "jg", "b.ge": "jge", "b.lo": "jb", "b.ls": "jbe",
    "b.hi": "ja", "b.hs": "jae", "beq": "je", "bne": "jne",
    "blt": "jl", "ble": "jle", "bgt": "jg", "bge": "jge",
    "jnae": "jb", "jnb": "jae", "jna": "jbe", "jnbe": "ja",
    "jnge": "jl", "jnl": "jge", "jng": "jle", "jnle": "jg",
}


def normalize_condition(mnemonic: str) -> str:
    m = mnemonic.lower()
    return _COND_NORMALIZE.get(m, m)


def invert_condition(mnemonic: str) -> str:
    m = mnemonic.lower()
    if m in _COND_INVERT:
        return _COND_INVERT[m]
    norm = normalize_condition(m)
    rev = {"je": "jne", "jne": "je", "jl": "jge", "jle": "jg", "jg": "jle", "jge": "jl",
           "jb": "jae", "jbe": "ja", "ja": "jbe", "jae": "jb"}
    inv = rev.get(norm, "jne")
    return _COND_INVERT.get(inv, inv)


def condition_holds(cond: str, lhs: int, rhs: int) -> bool:
    cond = normalize_condition(cond)
    # x86 signed comparisons are sufficient for the small static bounds here;
    # unsigned forms are handled separately.
    if cond == "je":
        return lhs == rhs
    if cond == "jne":
        return lhs != rhs
    if cond == "jl":
        return lhs < rhs
    if cond == "jle":
        return lhs <= rhs
    if cond == "jg":
        return lhs > rhs
    if cond == "jge":
        return lhs >= rhs
    if cond == "jb":
        return (lhs & 0xFFFFFFFFFFFFFFFF) < (rhs & 0xFFFFFFFFFFFFFFFF)
    if cond == "jbe":
        return (lhs & 0xFFFFFFFFFFFFFFFF) <= (rhs & 0xFFFFFFFFFFFFFFFF)
    if cond == "ja":
        return (lhs & 0xFFFFFFFFFFFFFFFF) > (rhs & 0xFFFFFFFFFFFFFFFF)
    if cond == "jae":
        return (lhs & 0xFFFFFFFFFFFFFFFF) >= (rhs & 0xFFFFFFFFFFFFFFFF)
    return False


def _mem_key(ref: MemRef) -> str:
    base = canon_reg(ref.base)
    if base in {"rbp", "rsp"} and ref.index is None:
        return f"[{base}{ref.disp:+#x}]"
    return f"[{ref.text}]"


def _lvalue_key(insn: Instruction) -> str | None:
    if not insn.operands:
        return None
    op = insn.operands[0]
    if op.kind == "reg" and op.reg:
        return "reg:" + canon_reg(op.reg)
    if op.kind == "mem" and op.mem:
        return "mem:" + _mem_key(op.mem)
    return None


def _cmp_var_key(insn: Instruction) -> str | None:
    if insn.mnemonic not in {"cmp", "test", "subs", "tst"}:
        return None
    if not insn.operands:
        return None
    op = insn.operands[0]
    if op.kind == "reg" and op.reg:
        return "reg:" + canon_reg(op.reg)
    if op.kind == "mem" and op.mem:
        return "mem:" + _mem_key(op.mem)
    return None


def _write_kind(insn: Instruction) -> tuple[str | None, int | None]:
    """Return (lvalue key, immediate delta) for an induction-variable update."""
    if insn.mnemonic in {"inc", "dec"} and insn.operands:
        key = _lvalue_key(insn)
        return key, (1 if insn.mnemonic == "inc" else -1)
    if insn.mnemonic in {"add", "sub"} and len(insn.operands) >= 2:
        op0, op1 = insn.operands[0], insn.operands[1]
        if op1.kind == "imm" and op1.imm is not None:
            key = _lvalue_key(insn)
            delta = int(op1.imm) if insn.mnemonic == "add" else -int(op1.imm)
            return key, delta
    return None, None


def _find_inductions(insns: list[Instruction]) -> list[tuple[str, int]]:
    candidates: dict[str, list[int]] = {}
    for insn in insns:
        key, delta = _write_kind(insn)
        if key and delta:
            candidates.setdefault(key, []).append(delta)
    if not candidates:
        return []
    ranked = sorted(candidates.items(), key=lambda kv: (-len(kv[1]), abs(kv[1][0])))
    result: list[tuple[str, int]] = []
    for key, deltas in ranked:
        if len(set(deltas)) > 1:
            continue
        result.append((key, deltas[0]))
    return result


def _find_induction(insns: list[Instruction]) -> tuple[str | None, int | None]:
    found = _find_inductions(insns)
    return found[0] if found else (None, None)


def _preloop_reg_value(func_insns: list[Instruction], stop: int, reg_key: str):
    """Best-effort pre-loop value of a register: ("stack", base, off) / ("const", value)."""
    if not reg_key.startswith("reg:"):
        return None
    reg = reg_key.split(":", 1)[1]
    last = None
    for insn in func_insns:
        if insn.address >= stop:
            break
        if not insn.operands:
            continue
        dest = insn.operands[0]
        if dest.kind != "reg" or canon_reg(dest.reg) != reg:
            continue
        ops = insn.operands
        if insn.mnemonic in {"lea", "leaq"} and len(ops) >= 2 and ops[1].kind == "mem" and ops[1].mem:
            ref = ops[1].mem
            base = canon_reg(ref.base)
            if base in {"rbp", "rsp"} and ref.index is None:
                last = ("stack", base, ref.disp)
            else:
                last = None
        elif insn.mnemonic in {"mov", "movabs"} and len(ops) >= 2 and ops[1].kind == "imm" and ops[1].imm is not None:
            last = ("const", int(ops[1].imm))
        elif insn.mnemonic in {"xor", "sub"} and len(ops) >= 2 and ops[1].kind == "reg" and canon_reg(ops[1].reg) == reg:
            last = ("const", 0)
        elif insn.mnemonic in {"add", "sub"} and len(ops) >= 2 and ops[1].kind == "imm" and ops[1].imm is not None:
            delta = int(ops[1].imm) * (1 if insn.mnemonic == "add" else -1)
            if last and last[0] == "const":
                last = ("const", (last[1] + delta) & 0xFFFFFFFFFFFFFFFF)
            elif last and last[0] == "stack":
                last = ("stack", last[1], last[2] + delta)
            else:
                last = None
        else:
            last = None
    return last


def _find_init(func_insns: list[Instruction], loop_start: int, key: str, horizon: int | None = None) -> int | None:
    """Find the last constant write to `key` before the loop/compare."""
    stop = horizon if horizon is not None else loop_start
    init = None
    for insn in func_insns:
        if insn.address >= stop:
            break
        if _lvalue_key(insn) != key:
            continue
        if insn.mnemonic == "mov" and len(insn.operands) >= 2 and insn.operands[1].kind == "imm":
            init = int(insn.operands[1].imm)
        elif insn.mnemonic == "xor" and len(insn.operands) >= 2 and insn.operands[0].kind == "reg" and insn.operands[1].kind == "reg" and canon_reg(insn.operands[0].reg) == canon_reg(insn.operands[1].reg):
            init = 0
        elif insn.mnemonic == "mov" and len(insn.operands) >= 2 and insn.operands[1].kind == "reg":
            init = None
    return init


def _compare_operands(insn: Instruction, key: str | None, key_cmp: str | None) -> tuple[str, int | str | None, bool] | None:
    """Return (condition, imm-or-'reg', is_imm) for a cmp/test feeding a branch."""
    if insn.mnemonic == "test":
        if len(insn.operands) >= 2 and insn.operands[0].kind == "reg" and insn.operands[1].kind == "reg":
            if canon_reg(insn.operands[0].reg) == canon_reg(insn.operands[1].reg):
                return ("jne", 0, True)  # test x,x + jne => x != 0
        return None
    if insn.mnemonic not in {"cmp", "subs"} or len(insn.operands) < 2:
        return None
    a, b = insn.operands[0], insn.operands[1]
    a_key = _cmp_var_key(insn)
    if a_key is None:
        return None
    if b.kind == "imm" and b.imm is not None:
        return (a_key, int(b.imm), True)
    return (a_key, "reg", False)


def _simulate_iterations(cond: str, init: int, stride: int, bound: int, limit: int = 4096) -> int | None:
    if stride == 0:
        return None
    cond = normalize_condition(cond)
    # The condition passed in is the *continue* predicate.
    value = init
    count = 0
    while count <= limit:
        if not condition_holds(cond, value, bound):
            return count if count > 0 else None
        count += 1
        value += stride
    return None


def _data_unit(loop: Loop) -> int | None:
    sizes: dict[int, int] = {}
    for insn in loop.instructions:
        if insn.mnemonic in {"cmp", "test", "add", "sub", "inc", "dec", "jmp", "call", "lea", "push", "pop"}:
            # stack counters and loop bookkeeping are not data units, but an
            # add to a buffer byte still is; look at dest below.
            pass
        if not insn.operands:
            continue
        dest = insn.operands[0]
        if dest.kind != "mem" or not dest.mem:
            continue
        ref = dest.mem
        # Ignore local stack scalar counters.
        if canon_reg(ref.base) in {"rbp", "rsp"} and ref.index is None:
            continue
        if insn.mnemonic in {"xor", "add", "sub", "rol", "ror", "shl", "shr", "sar", "mov", "movzx", "movsx", "not", "neg", "inc", "dec"}:
            if ref.size:
                sizes[ref.size] = sizes.get(ref.size, 0) + 1
    if sizes:
        return max(sizes.items(), key=lambda kv: (kv[1], -kv[0]))[0]
    # Fallback: memory reads in arithmetic instructions (e.g. lookup loops).
    reads: dict[int, int] = {}
    for insn in loop.instructions:
        if insn.is_call or insn.is_jump:
            continue
        for op in insn.operands:
            if op.kind == "mem" and op.mem and op.mem.size:
                base = canon_reg(op.mem.base)
                if base in {"rbp", "rsp", "rip"}:
                    continue
                reads[op.mem.size] = reads.get(op.mem.size, 0) + 1
    return max(reads.items(), key=lambda kv: kv[1])[0] if reads else None


def analyze_loop(
    view: Disassembly,
    rules: Rules,
    function_start: int,
    function_end: int,
    cfg: FunctionCFG,
    loop: Loop,
) -> DetectedLoop:
    func_name = cfg.name
    func_insns = view.instructions_in_range(function_start, function_end)
    loop_blocks = loop.blocks
    loop_insns = loop.instructions
    start = loop.start
    end = loop.end
    in_loop_addrs = {i.address for i in loop_insns}
    block_by_start = {b.start: b for b in loop_blocks}
    header_start = loop.header.start

    inductions = _find_inductions(loop_insns)
    induction_key, stride = inductions[0] if inductions else (None, None)
    init = _find_init(func_insns, start, induction_key) if induction_key else None
    max_static = int(rules.pattern("loop", "max_iterations_static", default=4096) or 4096)

    comparisons: list[tuple[Instruction, Instruction, str, int | str, bool, bool]] = []
    # (cmp_insn, branch_insn, continue_cond, bound, is_imm, is_backward)
    for block in loop_blocks:
        block_insns = block.instructions
        for idx, insn in enumerate(block_insns):
            if not insn.is_cond_jump:
                continue
            # Find the nearest preceding cmp/test in this block.
            cmp_insn = None
            for prev in reversed(block_insns[:idx]):
                if prev.mnemonic in {"cmp", "test", "subs", "tst"}:
                    cmp_insn = prev
                    break
                if prev.is_call or prev.mnemonic in {"mov", "lea", "add", "sub", "xor"}:
                    # A flag-clobbering instruction between cmp and branch is
                    # rare at -O0; stop looking to avoid mismatches.
                    if prev.mnemonic in {"add", "sub", "xor", "and", "or"}:
                        break
            if cmp_insn is None:
                continue
            target_inside = insn.branch_target is not None and (
                any(b.start <= insn.branch_target < b.end for b in loop_blocks)
            )
            is_backward = insn.branch_target is not None and insn.branch_target <= insn.address
            continue_cond = insn.mnemonic if (is_backward or target_inside) else invert_condition(insn.mnemonic)
            parsed = _compare_operands(cmp_insn, induction_key, induction_key)
            if parsed is None:
                continue
            cmp_key, bound, is_imm = parsed
            # ignore the branch if it's a break/continue not tied to counter,
            # unless no counter was found at all.
            comparisons.append((cmp_insn, insn, continue_cond, bound, is_imm, is_backward))
    iterations: int | None = None
    bound_kind = "unknown"
    confidence = "low"
    notes: list[str] = []
    compare_address = None
    chosen = None
    # Nested loops can contain several induction variables.  Prefer a compare
    # whose conditional branch jumps directly back to this loop's header
    # (the outer loop's latch), then a compare matching the most frequent
    # induction variable, then any backward branch.
    comparable = []
    for item in comparisons:
        cmp_insn, branch_insn, cond, bound, is_imm, is_back = item
        cmp_key = _cmp_var_key(cmp_insn)
        direct_back = branch_insn.branch_target in {header_start, start}
        for idx, (cand_key, cand_stride) in enumerate(inductions):
            if cand_key == cmp_key:
                comparable.append((direct_back, idx, item, cand_key, cand_stride))
                break
    if comparable:
        # direct_back first, then induction rank (update frequency).
        comparable.sort(key=lambda x: (not x[0], x[1]))
        _direct, _idx, chosen, induction_key, stride = comparable[0]
        init = _find_init(func_insns, start, induction_key, horizon=chosen[0].address) if induction_key else None
    elif comparisons:
        # No induction variable matched; keep the compare but leave the
        # induction unknown so iterations stays None.
        backs = [c for c in comparisons if c[5]]
        chosen = backs[0] if backs else comparisons[0]
        induction_key, stride, init = None, None, None
    if chosen is not None:
        cmp_insn, branch_insn, cond, bound, is_imm, _back = chosen
        compare_address = cmp_insn.address
        if induction_key and _cmp_var_key(cmp_insn) != induction_key:
            # A different variable controls the loop; do not attribute the
            # bound to our incidental induction variable.
            induction_key = None
            init = None
        static_bound = None
        if is_imm and not isinstance(bound, str):
            static_bound = int(bound)
        elif induction_key and induction_key.startswith("reg:") and len(cmp_insn.operands) >= 2:
            # Optimised compiler output often compares two pointers/registers
            # (e.g. `cmp rax, rdx; jne`) where both were derived from the same
            # stack base before the loop.  Resolve that finite difference when
            # possible; a bound depending on runtime data stays unresolved.
            a_key = _cmp_var_key(cmp_insn)
            other = cmp_insn.operands[1] if a_key == induction_key else cmp_insn.operands[0]
            if init is None:
                pre_init = _preloop_reg_value(func_insns, start, induction_key)
                if pre_init and pre_init[0] == "const":
                    init = int(pre_init[1])
            if other.kind == "reg" and other.reg:
                pre_init = _preloop_reg_value(func_insns, start, induction_key) if init is None else None
                if init is not None:
                    pre_init = ("const", init)
                pre_bound = _preloop_reg_value(func_insns, start, "reg:" + canon_reg(other.reg))
                if pre_init and pre_bound:
                    if pre_init[0] == "const" and pre_bound[0] == "const":
                        static_bound = int(pre_bound[1])
                        init = int(pre_init[1])
                    elif pre_init[0] == "stack" and pre_bound[0] == "stack" and pre_init[1] == pre_bound[1]:
                        static_bound = int(pre_bound[2])
                        init = int(pre_init[2])
        if static_bound is None:
            bound_kind = "runtime"
            notes.append(f"循环边界由寄存器/运行时值决定（{branch_insn.address:#x}）；iterations=None")
        elif induction_key is None or init is None or stride is None:
            bound_kind = "unknown"
            notes.append("未能恢复归纳变量的初值/步长；iterations=None")
        else:
            count = _simulate_iterations(cond, init, stride, int(static_bound), max_static)
            if count is None:
                bound_kind = "unknown"
                notes.append(f"静态模拟超过 {max_static} 次或条件不收敛；iterations=None")
            else:
                iterations = count
                bound_kind = "immediate" if is_imm else "static_diff"
                confidence = "high"
    else:
        notes.append("未找到可解析的循环比较/条件跳转；iterations=None")
    if chosen is None and loop_insns:
        confidence = "low"
    # Shape tests for counted loops: if the loop counter does not control the
    # exit, it may be a data loop with a runtime bound.
    if bound_kind == "runtime":
        confidence = "low"
    if iterations is None:
        # A known static compare on a non-induction variable (e.g. strlen) is
        # still a runtime bound; make sure the flag and confidence agree.
        confidence = "low"

    # If no comparison was found, try a simple `sub counter, 1; jne` pattern.
    if iterations is None and bound_kind != "runtime":
        for insn in loop_insns:
            if insn.mnemonic in {"sub", "add"} and len(insn.operands) >= 2 and insn.operands[1].kind == "imm":
                key, delta = _write_kind(insn)
                if not key or delta not in {1, -1}:
                    continue
                for branch in loop_insns:
                    if branch.is_cond_jump and normalize_condition(branch.mnemonic) in {"je", "jne"} and branch.address > insn.address:
                        init_v = _find_init(func_insns, start, key)
                        if init_v is not None:
                            cond = normalize_condition(branch.mnemonic)
                            count = _simulate_iterations(cond, init_v, delta, 0, max_static)
                            if count:
                                induction_key, stride, init = key, delta, init_v
                                iterations, bound_kind, confidence = count, "immediate", "high"
                                notes.clear()
                                break
                if iterations is not None:
                    break

    unit = _data_unit(loop)
    return DetectedLoop(
        function=func_name, function_start=function_start, cfg=cfg, loop=loop,
        iterations=iterations, stride=stride, data_unit=unit, bound_kind=bound_kind,
        confidence=confidence, induction_key=induction_key, induction_init=init,
        compare_address=compare_address, notes=notes,
    )


def detect_loops(
    view: Disassembly,
    rules: Rules,
    flows: dict[int, FunctionDataflow] | None = None,
) -> list[DetectedLoop]:
    result: list[DetectedLoop] = []
    for entry in view.function_entries:
        cfg = build_cfg(view, entry.start, entry.end, entry.name)
        loops = find_loops(cfg)
        # Keep innermost loops out of duplicate outer wrappers: a loop whose
        # block set strictly contains another loop is still returned but
        # marked with lower priority by callers that classify loops.
        for loop in loops:
            result.append(analyze_loop(view, rules, entry.start, entry.end, cfg, loop))
    return result
