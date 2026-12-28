"""Small intraprocedural abstract value tracker.

This is deliberately bounded: registers and stack slots, constants, LEA
addresses, simple copies and arithmetic.  It does not model the heap, alias
analysis across arbitrary pointers or indirect jumps.  Its purpose is to
resolve call arguments (which buffer, which literal, which length) and to
support the taint trace, not to be a general decompiler.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Iterable

from .cfg import BasicBlock, FunctionCFG, build_cfg
from .disasm_engine import Disassembly, Instruction, Operand

_CANON = {}
for _base, _aliases in {
    "rax": ["rax", "eax", "ax", "al", "ah"],
    "rbx": ["rbx", "ebx", "bx", "bl", "bh"],
    "rcx": ["rcx", "ecx", "cx", "cl", "ch"],
    "rdx": ["rdx", "edx", "dx", "dl", "dh"],
    "rsi": ["rsi", "esi", "si", "sil"],
    "rdi": ["rdi", "edi", "di", "dil"],
    "rbp": ["rbp", "ebp", "bp", "bpl"],
    "rsp": ["rsp", "esp", "sp", "spl"],
    "r8": ["r8", "r8d", "r8w", "r8b", "r8l"],
    "r9": ["r9", "r9d", "r9w", "r9b", "r9l"],
    "r10": ["r10", "r10d", "r10w", "r10b", "r10l"],
    "r11": ["r11", "r11d", "r11w", "r11b", "r11l"],
    "r12": ["r12", "r12d", "r12w", "r12b", "r12l"],
    "r13": ["r13", "r13d", "r13w", "r13b", "r13l"],
    "r14": ["r14", "r14d", "r14w", "r14b", "r14l"],
    "r15": ["r15", "r15d", "r15w", "r15b", "r15l"],
    "xmm0": ["xmm0", "ymm0"], "xmm1": ["xmm1", "ymm1"], "xmm2": ["xmm2", "ymm2"],
    "xmm3": ["xmm3", "ymm3"], "xmm4": ["xmm4", "ymm4"], "xmm5": ["xmm5", "ymm5"],
    "xmm6": ["xmm6", "ymm6"], "xmm7": ["xmm7", "ymm7"],
}.items():
    for _alias in _aliases:
        _CANON[_alias] = _base

CALLER_SAVED = ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"]
ARG_REGS = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"]


def canon_reg(name: str | None) -> str:
    if not name:
        return ""
    return _CANON.get(name.lower(), name.lower())


@dataclass
class Value:
    kind: str = "unknown"  # unknown / const / addr / stack / arg / ptr
    const: int | None = None
    addr: int | None = None
    base: str | None = None
    offset: int = 0
    index: str | None = None
    text: str = "unknown"
    tainted: bool = False
    taint_origin: str | None = None
    size: int | None = None

    @classmethod
    def unknown(cls) -> "Value":
        return cls()

    @classmethod
    def constant(cls, value: int) -> "Value":
        return cls(kind="const", const=value, text=hex(value & 0xFFFFFFFFFFFFFFFF))

    @classmethod
    def address(cls, value: int) -> "Value":
        return cls(kind="addr", addr=value, const=value, text=hex(value))

    @classmethod
    def stack(cls, base: str, offset: int, index: str | None = None) -> "Value":
        bits = f"{base}{offset:+#x}" if offset else base
        if index:
            bits += f"+{index}"
        return cls(kind="stack", base=base, offset=offset, index=index, text=bits)

    def with_taint(self, origin: str | None, tainted: bool = True) -> "Value":
        return replace(self, tainted=tainted, taint_origin=origin or self.taint_origin)

    def pretty(self) -> str:
        if self.kind == "const" and self.const is not None:
            return f"{self.const:#x}"
        if self.kind == "addr" and self.addr is not None:
            return f"0x{self.addr:x}"
        return self.text


@dataclass
class DataflowState:
    regs: dict[str, Value]
    slots: dict[str, Value]

    def clone(self) -> "DataflowState":
        return DataflowState(regs=dict(self.regs), slots=dict(self.slots))

    def reg(self, name: str | None) -> Value:
        if not name:
            return Value.unknown()
        return self.regs.get(canon_reg(name), Value.unknown())

    def set_reg(self, name: str | None, value: Value) -> None:
        if name:
            self.regs[canon_reg(name)] = value

    def slot(self, key: str) -> Value:
        return self.slots.get(key, Value.unknown())

    def set_slot(self, key: str, value: Value) -> None:
        self.slots[key] = value


def _slot_key(ref) -> str | None:
    base = canon_reg(ref.base)
    if base in {"rbp", "rsp"} and ref.index is None:
        return f"{base}{ref.disp:+#x}"
    return None


def _operand_value(operand: Operand, state: DataflowState) -> Value:
    if operand.kind == "imm" and operand.imm is not None:
        return Value.constant(operand.imm)
    if operand.kind == "reg":
        return state.reg(operand.reg)
    if operand.kind == "mem" and operand.mem:
        ref = operand.mem
        key = _slot_key(ref)
        if key:
            return state.slot(key)
        if ref.absolute is not None:
            return Value.address(ref.absolute)
        base = canon_reg(ref.base)
        index = canon_reg(ref.index) if ref.index else None
        if base in {"rbp", "rsp"}:
            return Value.stack(base, ref.disp, index)
        if base or index:
            base_val = state.reg(base) if base else Value.unknown()
            text = f"*({ref.text})"
            if base_val.kind == "stack" and index is None:
                return Value.stack(base_val.base or "stack", (base_val.offset or 0) + ref.disp, base_val.index)
            if base_val.kind == "addr" and ref.disp == 0 and index is None:
                return base_val
            value = Value(kind="ptr", base=base or None, offset=ref.disp, index=index, text=text)
            if base_val.tainted:
                value = value.with_taint(base_val.taint_origin)
            return value
        return Value.unknown()
    return Value.unknown()


def _is_memory_write(insn: Instruction) -> bool:
    return bool(insn.operands and insn.operands[0].kind == "mem")


def _is_reg_write(insn: Instruction) -> bool:
    return bool(insn.operands and insn.operands[0].kind == "reg")


def apply_instruction(insn: Instruction, state: DataflowState) -> None:
    mnemonic = insn.mnemonic
    ops = insn.operands
    if mnemonic in {"nop", "endbr64", "endbr32", "bti", "hint", "cmp", "test", "ucomiss", "ucomisd", "comiss", "comisd"}:
        return
    if mnemonic in {"push", "pop"}:
        if mnemonic == "pop" and _is_reg_write(insn):
            state.set_reg(ops[0].reg, Value.unknown())
        return
    if insn.is_call:
        for reg in CALLER_SAVED:
            state.regs[reg] = Value.unknown()
        if "rax" in state.regs:
            state.regs["rax"] = Value(kind="ptr", text="call_return")
        return
    if insn.is_ret or mnemonic in {"leave", "jmp"} or insn.is_jump:
        return
    if mnemonic in {"cdqe", "cdq", "cqo", "cltd", "cwde", "cbw", "movsxd", "movzx", "movsx", "movsxd"}:
        # Sign/zero-extension of a constant: keep const, otherwise unknown.
        if len(ops) >= 2 and ops[0].kind == "reg":
            src = _operand_value(ops[1], state)
            if mnemonic in {"movzx", "movsx", "movsxd"} and ops[1].kind == "reg" and src.kind == "const":
                state.set_reg(ops[0].reg, src)
            elif mnemonic in {"cdqe", "cwde", "cbw"}:
                src = state.reg("rax")
                if src.kind != "const":
                    state.set_reg("rax", Value.unknown())
            else:
                state.set_reg(ops[0].reg, Value.unknown())
        return
    if mnemonic in {"xor", "sub"} and len(ops) >= 2 and ops[0].kind == "reg" and ops[1].kind == "reg" and canon_reg(ops[0].reg) == canon_reg(ops[1].reg):
        state.set_reg(ops[0].reg, Value.constant(0))
        return
    if mnemonic in {"xor", "pxor", "xorpd", "xorps", "sub", "add", "and", "or", "imul", "shl", "sal", "shr", "sar", "rol", "ror"}:
        if _is_reg_write(insn):
            dest = ops[0].reg
            src = _operand_value(ops[1], state) if len(ops) > 1 else Value.unknown()
            dst = state.reg(dest)
            if dst.kind == "const" and src.kind == "const":
                a, b = dst.const or 0, src.const or 0
                result = None
                if mnemonic in {"add"}:
                    result = (a + b) & 0xFFFFFFFFFFFFFFFF
                elif mnemonic in {"sub"}:
                    result = (a - b) & 0xFFFFFFFFFFFFFFFF
                elif mnemonic in {"xor", "pxor", "xorpd", "xorps"}:
                    result = a ^ b
                elif mnemonic in {"and"}:
                    result = a & b
                elif mnemonic in {"or"}:
                    result = a | b
                elif mnemonic == "imul":
                    result = (a * b) & 0xFFFFFFFFFFFFFFFF
                elif mnemonic in {"shl", "sal"}:
                    result = (a << (b & 63)) & 0xFFFFFFFFFFFFFFFF
                elif mnemonic in {"shr", "sar"}:
                    result = (a >> (b & 63)) & 0xFFFFFFFFFFFFFFFF
                if result is not None:
                    state.set_reg(dest, Value.constant(result))
                    return
            if mnemonic == "xor" and dst.tainted:
                # A tainted value combined with something remains tainted.
                state.set_reg(dest, Value(kind="ptr", text=f"({dst.pretty()} xor {src.pretty()})", tainted=True, taint_origin=dst.taint_origin))
                return
            if dst.kind == "stack" and src.kind == "const" and mnemonic in {"add", "sub"}:
                delta = src.const if mnemonic == "add" else -(src.const or 0)
                state.set_reg(dest, Value.stack(dst.base or "stack", (dst.offset or 0) + delta, dst.index))
                return
            state.set_reg(dest, Value(kind="ptr", text=f"({dst.pretty()} {mnemonic} {src.pretty()})",
                                      tainted=dst.tainted or src.tainted, taint_origin=dst.taint_origin or src.taint_origin))
        elif _is_memory_write(insn):
            # Byte/word increments of stack counters are not pointer values we
            # resolve; keep the slot but mark the numeric value unknown.
            key = _slot_key(ops[0].mem)
            if key:
                old = state.slot(key)
                if old.kind == "const":
                    state.set_slot(key, Value.unknown())
        return
    if mnemonic == "lea" and _is_reg_write(insn) and len(ops) >= 2 and ops[1].kind == "mem":
        ref = ops[1].mem
        dest = ops[0].reg
        if ref.base in {"rip", "eip"}:
            if ref.absolute is not None:
                state.set_reg(dest, Value.address(ref.absolute))
            return
        base = canon_reg(ref.base)
        index = canon_reg(ref.index) if ref.index and ref.index not in {"riz", "eiz"} else None
        if base in {"rbp", "rsp"} and not index:
            state.set_reg(dest, Value.stack(base, ref.disp))
            return
        if base in {"rbp", "rsp"} and index:
            state.set_reg(dest, Value.stack(base, ref.disp, index))
            return
        if not base and index:
            if ref.disp:
                # Table base as an absolute address.
                state.set_reg(dest, Value(kind="ptr", base=None, offset=ref.disp, index=index, text=ref.text))
            return
        base_val = state.reg(base) if base else Value.unknown()
        if base_val.kind == "stack" and not index:
            state.set_reg(dest, Value.stack(base_val.base or "stack", (base_val.offset or 0) + ref.disp,
                                            base_val.index))
        elif base_val.kind == "addr" and not index:
            state.set_reg(dest, Value.address((base_val.addr or 0) + ref.disp))
        else:
            state.set_reg(dest, Value(kind="ptr", base=base or None, offset=ref.disp, index=index, text=ref.text,
                                      tainted=base_val.tainted, taint_origin=base_val.taint_origin))
        return
    if mnemonic.startswith("mov") or mnemonic in {"movabs", "movq", "movd", "movl"}:
        if len(ops) < 2:
            return
        src = _operand_value(ops[1], state)
        if _is_reg_write(insn):
            # Preserve source metadata for copies.
            state.set_reg(ops[0].reg, src)
        elif _is_memory_write(insn):
            key = _slot_key(ops[0].mem)
            if key:
                state.set_slot(key, src)
        return
    if mnemonic in {"xchg", "xadd", "cmpxchg", "stosb", "stosd", "stosq", "rep", "rep movsb", "movsb"}:
        if _is_reg_write(insn):
            state.set_reg(ops[0].reg, Value.unknown())
        return
    # Any other instruction with a register destination invalidates it.
    if _is_reg_write(insn):
        dest = ops[0].reg
        if dest in {"rax", "eax"} and mnemonic in {"div", "idiv", "mul"}:
            state.set_reg("rax", Value.unknown())
        state.set_reg(dest, Value.unknown())


class FunctionDataflow:
    """Forward abstract state through a function CFG (bounded to 3 rounds)."""

    def __init__(self, view: Disassembly, cfg: FunctionCFG) -> None:
        self.view = view
        self.cfg = cfg
        self.before: dict[int, DataflowState] = {}
        self.after_call: dict[int, DataflowState] = {}
        self.block_entry: dict[int, DataflowState] = {}
        self._run()

    def _initial(self) -> DataflowState:
        regs = {r: Value.unknown() for r in ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]}
        # x86-64 SysV arguments; on x86 the same names are used for the first
        # few registers in practice, otherwise argument recovery simply fails
        # closed (unknown args).
        for idx, reg in enumerate(ARG_REGS):
            regs[reg] = Value(kind="arg", const=idx, text=f"arg{idx}")
        state = DataflowState(regs=regs, slots={})
        return state

    def _run(self) -> None:
        if not self.cfg.blocks:
            return
        entry_id = self.cfg.blocks[0].id
        self.block_entry[entry_id] = self._initial()
        changed = True
        rounds = 0
        while changed and rounds < 4:
            changed = False
            rounds += 1
            for block in self.cfg.blocks:
                state = self.block_entry.get(block.id)
                if state is None:
                    continue
                current = state.clone()
                for insn in block.instructions:
                    self.before[insn.address] = current.clone()
                    apply_instruction(insn, current)
                    if insn.is_call:
                        self.after_call[insn.address] = current.clone()
                for succ_id in block.successors:
                    succ = next((b for b in self.cfg.blocks if b.id == succ_id), None)
                    if succ is None:
                        continue
                    if succ_id not in self.block_entry:
                        self.block_entry[succ_id] = current.clone()
                        changed = True
                    else:
                        merged = merge_states(self.block_entry[succ_id], current)
                        if merged != self.block_entry[succ_id]:
                            self.block_entry[succ_id] = merged
                            changed = True

    def state_before(self, insn: Instruction) -> DataflowState:
        return self.before.get(insn.address, self._initial())

    def call_args(self, insn: Instruction, count: int = 3) -> list[Value]:
        state = self.before.get(insn.address)
        if state is None:
            return [Value.unknown() for _ in range(count)]
        return [state.reg(reg) for reg in ARG_REGS[:count]]


def merge_states(a: DataflowState, b: DataflowState) -> DataflowState:
    regs: dict[str, Value] = {}
    for key in set(a.regs) | set(b.regs):
        va, vb = a.regs.get(key, Value.unknown()), b.regs.get(key, Value.unknown())
        regs[key] = va if va == vb else Value.unknown()
    slots: dict[str, Value] = {}
    for key in set(a.slots) | set(b.slots):
        va, vb = a.slots.get(key, Value.unknown()), b.slots.get(key, Value.unknown())
        slots[key] = va if va == vb else Value.unknown()
    return DataflowState(regs=regs, slots=slots)


def analyze_function(view: Disassembly, entry) -> FunctionDataflow | None:
    cfg = build_cfg(view, entry.start, entry.end, entry.name)
    if not cfg.blocks:
        return None
    return FunctionDataflow(view, cfg)
