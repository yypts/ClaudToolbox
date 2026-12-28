"""Lightweight abstract values (stack pointers, frame pointers, constants).

This is not a symbolic executor.  It only tracks enough values to resolve
stack-slot addresses and literal pointers so the taint rules can be
data-driven.  Unknown or aliased values become ``unknown``.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..core.disasm_engine import DecodedInsn, Operand
from ..core.rules import ABIProfile


@dataclass(frozen=True)
class Expr:
    kind: str = "unknown"  # unknown | const | stack
    val: int = 0

    @property
    def is_unknown(self) -> bool:
        return self.kind == "unknown"

    @property
    def is_const(self) -> bool:
        return self.kind == "const"

    @property
    def is_stack(self) -> bool:
        return self.kind == "stack"


UNKNOWN = Expr("unknown", 0)


def const(v: int) -> Expr:
    return Expr("const", int(v))


def stack(v: int) -> Expr:
    return Expr("stack", int(v))


def join_expr(a: Expr, b: Expr) -> Expr:
    return a if a == b else UNKNOWN


X86_64_ALIASES: dict[str, str] = {}
for _r, _subs in {
    "rax": ("eax", "ax", "al", "ah"),
    "rbx": ("ebx", "bx", "bl", "bh"),
    "rcx": ("ecx", "cx", "cl", "ch"),
    "rdx": ("edx", "dx", "dl", "dh"),
    "rsi": ("esi", "si", "sil"),
    "rdi": ("edi", "di", "dil"),
    "rbp": ("ebp", "bp", "bpl"),
    "rsp": ("esp", "sp", "spl"),
    "rip": ("eip", "ip"),
}.items():
    X86_64_ALIASES[_r] = _r
    for _s in _subs:
        X86_64_ALIASES[_s] = _r
for _n in range(8, 16):
    X86_64_ALIASES[f"r{_n}"] = f"r{_n}"
    for _suf in ("d", "w", "b"):
        X86_64_ALIASES[f"r{_n}{_suf}"] = f"r{_n}"

X86_32_ALIASES: dict[str, str] = {}
for _r, _subs in {
    "eax": ("ax", "al", "ah"),
    "ebx": ("bx", "bl", "bh"),
    "ecx": ("cx", "cl", "ch"),
    "edx": ("dx", "dl", "dh"),
    "esi": ("si", "sil"),
    "edi": ("di", "dil"),
    "ebp": ("bp", "bpl"),
    "esp": ("sp", "spl"),
    "eip": ("ip",),
}.items():
    X86_32_ALIASES[_r] = _r
    for _s in _subs:
        X86_32_ALIASES[_s] = _r

AARCH64_ALIASES: dict[str, str] = {"fp": "x29", "lr": "x30", "wzr": "xzr", "xzr": "xzr"}
for _n in range(31):
    AARCH64_ALIASES[f"x{_n}"] = f"x{_n}"
    AARCH64_ALIASES[f"w{_n}"] = f"x{_n}"
AARCH64_ALIASES["sp"] = "sp"
AARCH64_ALIASES["wsp"] = "sp"

ARM_ALIASES: dict[str, str] = {"sp": "sp", "lr": "lr", "pc": "pc", "fp": "r11", "ip": "r12", "sl": "r10", "sb": "r9"}
for _n in range(13):
    ARM_ALIASES[f"r{_n}"] = f"r{_n}"
for _n, _r in zip(range(13, 16), ("sp", "lr", "pc")):
    ARM_ALIASES[f"r{_n}"] = _r
for _i, _n in enumerate(range(4)):
    ARM_ALIASES[f"a{_i + 1}"] = f"r{_n}"
for _i in range(1, 9):
    ARM_ALIASES[f"v{_i}"] = f"r{_i + 3}"

MIPS_ALIASES: dict[str, str] = {name: name for name in ["zero", "at", "v0", "v1", "gp", "sp", "fp", "ra", "pc", "hi", "lo"]}
for _prefix, _count in (("a", 4), ("t", 10), ("s", 8), ("k", 2)):
    for _i in range(_count):
        MIPS_ALIASES[f"{_prefix}{_i}"] = f"{_prefix}{_i}"

_RISCV_REGS = [
    "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3",
    "a4", "a5", "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11",
    "t3", "t4", "t5", "t6",
]
_RISCV_ALIASES: dict[str, str] = {"zero": "zero", "ra": "ra", "sp": "sp", "gp": "gp", "tp": "tp", "fp": "s0"}
for _i in range(12):
    _RISCV_ALIASES[f"s{_i}"] = f"s{_i}"
for _i in range(8):
    _RISCV_ALIASES[f"a{_i}"] = f"a{_i}"
for _i in range(7):
    _RISCV_ALIASES[f"t{_i}"] = f"t{_i}"
for _i, _name in enumerate(_RISCV_REGS):
    _RISCV_ALIASES[f"x{_i}"] = _name

_ALIASES_BY_ARCH = {
    "x86_64": X86_64_ALIASES,
    "x86": X86_32_ALIASES,
    "aarch64": AARCH64_ALIASES,
    "arm": ARM_ALIASES,
    "mips": MIPS_ALIASES,
    "riscv": _RISCV_ALIASES,
}

ZERO_REGISTERS = {"xzr", "zero", "wzr", "$zero"}


def canonical_reg(name: str | None, arch: str) -> str | None:
    if not name:
        return None
    raw = name.lower().strip()
    if raw.startswith("%"):
        raw = raw[1:]
    table = _ALIASES_BY_ARCH.get(arch, {})
    if raw in table:
        return table[raw]
    if raw.lstrip("$") in table:
        return table[raw.lstrip("$")]
    return raw


def reg_width(name: str, arch: str, bits: int) -> int:
    raw = (name or "").lower()
    base = canonical_reg(raw, arch) or raw
    if arch == "x86_64":
        if base in ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "rip") or re.fullmatch(r"r(8|9|1[0-5])", base):
            # Distinguish 32/16/8-bit aliases.
            if raw.startswith("e") or re.fullmatch(r"r\d+d", raw):
                return 32
            if raw in ("ax", "bx", "cx", "dx", "si", "di", "bp", "sp") or re.fullmatch(r"r\d+w", raw):
                return 16
            if raw in ("al", "ah", "bl", "bh", "cl", "ch", "dl", "dh", "sil", "dil", "bpl", "spl") or re.fullmatch(r"r\d+b", raw):
                return 8
            return 64
        return bits
    if arch == "x86":
        if raw.startswith("e") or raw in ("eip", "eflags"):
            return 32
        if raw in ("ax", "bx", "cx", "dx", "si", "di", "bp", "sp", "ip"):
            return 16
        if raw in ("al", "ah", "bl", "bh", "cl", "ch", "dl", "dh"):
            return 8
        return bits
    if arch == "aarch64":
        if raw.startswith("w"):
            return 32
        return 64 if base not in ("xzr", "wzr") or raw.startswith("w") else 64
    return bits


@dataclass
class ExprState:
    regs: dict[str, Expr] = field(default_factory=dict)
    stack: dict[tuple[int, int], Expr] = field(default_factory=dict)

    def clone(self) -> "ExprState":
        return ExprState(dict(self.regs), dict(self.stack))

    def get_reg(self, reg: str | None, arch: str) -> Expr:
        c = canonical_reg(reg, arch)
        if c is None or c in ZERO_REGISTERS:
            return const(0)
        return self.regs.get(c, UNKNOWN)

    def set_reg(self, reg: str | None, value: Expr, arch: str, bits: int, access_bits: int | None = None) -> None:
        c = canonical_reg(reg, arch)
        if c is None or c in ZERO_REGISTERS:
            return
        width = reg_width(reg or c, arch, bits)
        ab = access_bits if access_bits else width
        zero_ext = arch == "x86_64" and ab == 32
        if ab >= width or zero_ext:
            if value.is_unknown:
                self.regs.pop(c, None)
            else:
                self.regs[c] = value
        else:
            # Partial-register write: preserve nothing unless the old value is
            # fully unknown.  Keep unknown rather than inventing a value.
            self.regs.pop(c, None)

    def join(self, other: "ExprState") -> "ExprState":
        regs: dict[str, Expr] = {}
        for k in set(self.regs) | set(other.regs):
            v = join_expr(self.regs.get(k, UNKNOWN), other.regs.get(k, UNKNOWN))
            if not v.is_unknown:
                regs[k] = v
        stack: dict[tuple[int, int], Expr] = {}
        for k in set(self.stack) | set(other.stack):
            v = join_expr(self.stack.get(k, UNKNOWN), other.stack.get(k, UNKNOWN))
            if not v.is_unknown:
                stack[k] = v
        return ExprState(regs, stack)


def entry_expr_state(abi: ABIProfile) -> ExprState:
    st = ExprState()
    st.regs[abi.stack_pointer] = stack(0)
    return st


def effective_address(state: ExprState, insn: DecodedInsn, mem: Operand, arch: str, bits: int) -> Expr:
    if mem.kind != "mem":
        return UNKNOWN
    word = bits // 8
    base = mem.mem_base
    # x86 RIP-relative is always a fixed virtual address.
    if base in ("rip", "eip") and arch in ("x86_64", "x86"):
        return const(insn.address + insn.size + mem.mem_disp)
    base_expr: Expr
    if base is None:
        base_expr = const(0)
    else:
        base_expr = state.get_reg(base, arch)
    idx_expr = const(0)
    if mem.mem_index:
        idx_expr = state.get_reg(mem.mem_index, arch)
    disp = mem.mem_disp
    if mem.mem_index and idx_expr.is_unknown and base_expr.is_unknown:
        return UNKNOWN
    if mem.mem_index and idx_expr.is_unknown:
        return UNKNOWN
    idx_val = idx_expr.val if idx_expr.is_const else 0
    if mem.mem_index and not idx_expr.is_const and not idx_expr.is_stack:
        return UNKNOWN
    if base_expr.is_stack:
        return stack(base_expr.val + disp + idx_val * mem.mem_scale)
    if base_expr.is_const:
        return const(base_expr.val + disp + idx_val * mem.mem_scale)
    return UNKNOWN


def _read_mem(state: ExprState, insn: DecodedInsn, op: Operand, arch: str, bits: int) -> Expr:
    addr = effective_address(state, insn, op, arch, bits)
    if addr.is_stack:
        return state.stack.get((addr.val, op.size or bits // 8), UNKNOWN)
    return UNKNOWN


def _write_mem(state: ExprState, insn: DecodedInsn, op: Operand, value: Expr, arch: str, bits: int) -> None:
    addr = effective_address(state, insn, op, arch, bits)
    if addr.is_stack:
        key = (addr.val, op.size or bits // 8)
        if value.is_unknown:
            state.stack.pop(key, None)
        else:
            state.stack[key] = value


def read_operand_expr(state: ExprState, insn: DecodedInsn, op: Operand, arch: str, bits: int) -> Expr:
    if op.kind == "imm":
        return const(op.imm or 0)
    if op.kind == "reg":
        return state.get_reg(op.reg, arch)
    if op.kind == "mem":
        return _read_mem(state, insn, op, arch, bits)
    return UNKNOWN


def write_operand_expr(state: ExprState, insn: DecodedInsn, op: Operand, value: Expr, arch: str, bits: int) -> None:
    if op.kind == "reg":
        state.set_reg(op.reg, value, arch, bits, access_bits=op.size * 8 if op.size else None)
    elif op.kind == "mem":
        _write_mem(state, insn, op, value, arch, bits)


def _add_expr(a: Expr, b: Expr, subtract: bool = False) -> Expr:
    if a.is_const and b.is_const:
        return const(a.val - b.val if subtract else a.val + b.val)
    if a.is_stack and b.is_const:
        return stack(a.val - b.val if subtract else a.val + b.val)
    if subtract and a.is_const and b.is_stack:
        return UNKNOWN
    return UNKNOWN


def _mask(width: int) -> int:
    return (1 << width) - 1 if width > 0 else 0


def clobber_caller_saved(state: ExprState, abi: ABIProfile, arch: str) -> None:
    for reg in abi.caller_saved:
        state.regs.pop(canonical_reg(reg, arch) or reg, None)
    state.regs.pop(canonical_reg(abi.return_reg, arch) or abi.return_reg, None)


def get_call_arg(state: ExprState, abi: ABIProfile, arg_index: int, arch: str, bits: int) -> Expr:
    word = abi.word_size
    if arg_index < len(abi.arg_regs):
        return state.get_reg(abi.arg_regs[arg_index], arch)
    idx = arg_index - abi.stack_arg_start
    rsp = state.get_reg(abi.stack_pointer, arch)
    if not rsp.is_stack or idx < 0:
        return UNKNOWN
    addr = rsp.val + abi.caller_stack_base + idx * word
    return state.stack.get((addr, word), UNKNOWN)


def callee_param_location(abi: ABIProfile, arg_index: int, bits: int) -> tuple[str, str | int]:
    if arg_index < len(abi.arg_regs):
        return "reg", abi.arg_regs[arg_index]
    idx = arg_index - abi.stack_arg_start
    return "stack", abi.callee_stack_first_offset + max(0, idx) * (bits // 8)


_POST_INDEX_RE = re.compile(r"\]\s*,\s*#?\s*(-?(?:0x[0-9a-fA-F]+|\d+))\s*$")


def _parse_int_token(tok: str) -> int:
    tok = tok.strip().replace("#", "")
    try:
        return int(tok, 0)
    except ValueError:
        return 0


def _post_index_delta(insn: DecodedInsn) -> int | None:
    # Examples: "[sp], #0x10", "[x0], 8"
    m = _POST_INDEX_RE.search(insn.op_str)
    if not m:
        return None
    return _parse_int_token(m.group(1))


def _pre_index(insn: DecodedInsn) -> bool:
    return insn.op_str.rstrip().endswith("!")


def _writeback_base(state: ExprState, base_reg: str | None, new_value: Expr, arch: str, bits: int) -> None:
    if not base_reg or base_reg in ("rip", "eip"):
        return
    state.set_reg(base_reg, new_value, arch, bits, access_bits=bits)


def step_expr(state: ExprState, insn: DecodedInsn, arch: str, bits: int, abi: ABIProfile) -> None:
    """Update abstract expression state for one instruction (in place)."""
    mn = insn.mnemonic
    ops = insn.operands
    word = bits // 8
    word_reg = abi.stack_pointer

    # Control transfer / kernel entry.
    if insn.is_call() or insn.is_syscall():
        clobber_caller_saved(state, abi, arch)
        return
    if insn.is_ret():
        return
    if mn == "leave":
        fr = state.get_reg(abi.frame_pointer, arch)
        if fr.is_stack:
            state.set_reg(abi.stack_pointer, fr, arch, bits, access_bits=bits)
            saved = state.stack.get((fr.val, word), UNKNOWN)
            state.set_reg(abi.frame_pointer, saved, arch, bits, access_bits=bits)
            state.set_reg(abi.stack_pointer, stack(fr.val + word), arch, bits, access_bits=bits)
        else:
            state.regs.pop(abi.frame_pointer, None)
            state.regs.pop(abi.stack_pointer, None)
        return

    if mn in ("push", "pushq") and ops:
        if arch == "arm":  # push {reglist}
            regs = [op for op in ops if op.kind == "reg"]
            sp_expr = state.get_reg(word_reg, arch)
            if not sp_expr.is_stack:
                state.regs.pop(word_reg, None)
                return
            new_sp = sp_expr.val - len(regs) * word
            for i, op in enumerate(regs):
                val = read_operand_expr(state, insn, op, arch, bits)
                if val.is_unknown:
                    state.stack.pop((new_sp + i * word, word), None)
                else:
                    state.stack[(new_sp + i * word, word)] = val
            state.set_reg(word_reg, stack(new_sp), arch, bits, access_bits=bits)
            return
        sp_expr = state.get_reg(word_reg, arch)
        if not sp_expr.is_stack:
            state.regs.pop(word_reg, None)
            return
        new_sp = sp_expr.val - word
        val = read_operand_expr(state, insn, ops[0], arch, bits)
        if val.is_unknown:
            state.stack.pop((new_sp, word), None)
        else:
            state.stack[(new_sp, word)] = val
        state.set_reg(word_reg, stack(new_sp), arch, bits, access_bits=bits)
        return

    if mn in ("pop", "popq") and ops:
        sp_expr = state.get_reg(word_reg, arch)
        if not sp_expr.is_stack:
            for op in ops:
                write_operand_expr(state, insn, op, UNKNOWN, arch, bits)
            state.regs.pop(word_reg, None)
            return
        if arch == "arm":
            regs = [op for op in ops if op.kind == "reg"]
            for i, op in enumerate(regs):
                val = state.stack.get((sp_expr.val + i * word, word), UNKNOWN)
                write_operand_expr(state, insn, op, val, arch, bits)
            state.set_reg(word_reg, stack(sp_expr.val + len(regs) * word), arch, bits, access_bits=bits)
            return
        val = state.stack.get((sp_expr.val, word), UNKNOWN)
        write_operand_expr(state, insn, ops[0], val, arch, bits)
        state.set_reg(word_reg, stack(sp_expr.val + word), arch, bits, access_bits=bits)
        return

    # AArch64 load/store pair with pre/post indexing.
    if mn in ("stp", "ldp") and arch == "aarch64" and len(ops) >= 3:
        reg_ops = [o for o in ops if o.kind == "reg"]
        mem = next((o for o in ops if o.kind == "mem"), None)
        if mem is not None and len(reg_ops) >= 2:
            post = _post_index_delta(insn)
            pre = _pre_index(insn)
            base_expr_before = state.get_reg(mem.mem_base, arch)
            addr = effective_address(state, insn, mem, arch, bits)
            unit = mem.size if mem.size and mem.size < word else word
            # stp/ldp always transfer two pointer-sized registers on AArch64.
            unit = word
            if mn == "stp":
                for i, rop in enumerate(reg_ops[:2]):
                    _store_stack_expr(state, addr, i * unit, unit, read_operand_expr(state, insn, rop, arch, bits))
            else:
                for i, rop in enumerate(reg_ops[:2]):
                    val = _load_stack_expr(state, addr, i * unit, unit)
                    write_operand_expr(state, insn, rop, val, arch, bits)
            if pre:
                _writeback_base(state, mem.mem_base, addr, arch, bits)
            elif post is not None:
                _writeback_base(state, mem.mem_base, _add_expr(base_expr_before, const(post)), arch, bits)
            return

    if mn in ("ldr", "ldrb", "ldrh", "ldrsb", "ldrsh", "ldrsw", "ldur", "ldurb", "ldurh", "str", "strb", "strh", "stur", "sturb", "sturh") and arch in ("aarch64", "arm") and len(ops) >= 2 and ops[-1].kind == "mem":
        mem = ops[-1]
        dst = ops[0]
        post = _post_index_delta(insn)
        pre = _pre_index(insn)
        base_before = state.get_reg(mem.mem_base, arch)
        addr = effective_address(state, insn, mem, arch, bits)
        if mn.startswith("ldr"):
            val = _load_stack_expr(state, addr, 0, mem.size or word)
            write_operand_expr(state, insn, dst, val, arch, bits)
        else:
            val = read_operand_expr(state, insn, dst, arch, bits)
            _store_stack_expr(state, addr, 0, mem.size or word, val)
        if pre:
            _writeback_base(state, mem.mem_base, addr, arch, bits)
        elif post is not None:
            _writeback_base(state, mem.mem_base, _add_expr(base_before, const(post)), arch, bits)
        return

    if mn in ("lea", "leaq", "leal") and len(ops) >= 2 and ops[1].kind == "mem":
        addr = effective_address(state, insn, ops[1], arch, bits)
        write_operand_expr(state, insn, ops[0], addr, arch, bits)
        return
    if mn in ("adr", "adrp") and len(ops) >= 2:
        val = read_operand_expr(state, insn, ops[1], arch, bits)
        write_operand_expr(state, insn, ops[0], val, arch, bits)
        return

    if mn in ("mov", "movabs", "movq", "movl", "movw", "movb", "move", "mv", "li") and len(ops) >= 2:
        val = read_operand_expr(state, insn, ops[1], arch, bits)
        write_operand_expr(state, insn, ops[0], val, arch, bits)
        return
    if mn in ("lui",) and len(ops) >= 2:
        imm = read_operand_expr(state, insn, ops[1], arch, bits)
        if imm.is_const:
            write_operand_expr(state, insn, ops[0], const((imm.val & 0xFFFF) << 16), arch, bits)
        else:
            write_operand_expr(state, insn, ops[0], UNKNOWN, arch, bits)
        return
    if mn in ("movz", "movn") and len(ops) >= 2:
        imm = read_operand_expr(state, insn, ops[1], arch, bits)
        shift = 0
        if len(ops) >= 3 and ops[2].kind == "imm":
            shift = int(ops[2].imm or 0)
        if imm.is_const:
            v = (imm.val & 0xFFFF) << shift
            if mn == "movn":
                v = (~v) & _mask(64 if bits == 64 else 32)
            write_operand_expr(state, insn, ops[0], const(v), arch, bits)
        else:
            write_operand_expr(state, insn, ops[0], UNKNOWN, arch, bits)
        return
    if mn == "movk" and len(ops) >= 2:
        dst = ops[0]
        cur = read_operand_expr(state, insn, dst, arch, bits)
        imm = read_operand_expr(state, insn, ops[1], arch, bits)
        shift = int(ops[2].imm or 0) if len(ops) >= 3 and ops[2].kind == "imm" else 0
        if cur.is_const and imm.is_const:
            width = 64 if bits == 64 else 32
            newv = (cur.val & ~(0xFFFF << shift)) | ((imm.val & 0xFFFF) << shift)
            write_operand_expr(state, insn, dst, const(newv & _mask(width)), arch, bits)
        else:
            write_operand_expr(state, insn, dst, UNKNOWN, arch, bits)
        return

    if mn in ("movzx", "movsx", "movsxd", "movzb", "movzw", "movsb", "movsw", "uxtb", "uxth", "sxtb", "sxth", "sxtw", "uxtw") and len(ops) >= 2:
        val = read_operand_expr(state, insn, ops[1], arch, bits)
        write_operand_expr(state, insn, ops[0], val, arch, bits)
        return
    if mn in ("cbw", "cwde", "cdqe", "cwd", "cdq", "cqo") and arch in ("x86", "x86_64"):
        if mn in ("cwde", "cdqe"):
            val = state.get_reg("eax" if arch == "x86" else "eax", arch)
            # sign extension of a tracked constant
            if val.is_const:
                src_bits = 16 if mn == "cwde" else 32
                v = val.val & ((1 << src_bits) - 1)
                if v & (1 << (src_bits - 1)):
                    v -= 1 << src_bits
                state.set_reg("eax" if arch == "x86" else "rax", const(v), arch, bits, access_bits=bits)
            else:
                state.regs.pop("rax" if arch == "x86_64" else "eax", None)
        return

    if mn in ("xchg", "xchgq") and len(ops) >= 2:
        a = read_operand_expr(state, insn, ops[0], arch, bits)
        b = read_operand_expr(state, insn, ops[1], arch, bits)
        write_operand_expr(state, insn, ops[0], b, arch, bits)
        write_operand_expr(state, insn, ops[1], a, arch, bits)
        return

    if mn.startswith("cmov") and len(ops) >= 2:
        dst = read_operand_expr(state, insn, ops[0], arch, bits)
        src = read_operand_expr(state, insn, ops[1], arch, bits)
        write_operand_expr(state, insn, ops[0], join_expr(dst, src), arch, bits)
        return
    if mn in ("csel", "csinc", "csinv", "csneg") and len(ops) >= 3:
        a = read_operand_expr(state, insn, ops[1], arch, bits)
        b = read_operand_expr(state, insn, ops[2], arch, bits)
        write_operand_expr(state, insn, ops[0], join_expr(a, b), arch, bits)
        return

    if mn in ("xor", "pxor", "vpxor", "sub", "subq", "subs", "xorps", "pxor") and len(ops) >= 2:
        a, b = ops[0], ops[1]
        if a.kind == "reg" and b.kind == "reg" and canonical_reg(a.reg, arch) == canonical_reg(b.reg, arch) and len(ops) == 2 and mn in ("xor", "pxor", "vpxor", "sub", "subq", "subs"):
            wr = reg_width(a.reg or "", arch, bits)
            if mn in ("pxor", "vpxor") or wr >= 32 or (arch == "x86_64" and wr == 32):
                write_operand_expr(state, insn, a, const(0), arch, bits)
                return
        # three-operand XOR forms on RISC-V/MIPS are handled below.
    if mn in ("xor", "xori", "or", "ori", "and", "ands", "andi") and len(ops) >= 2:
        dst = ops[0]
        if len(ops) >= 3:
            a = read_operand_expr(state, insn, ops[1], arch, bits)
            b = read_operand_expr(state, insn, ops[2], arch, bits)
        else:
            a = read_operand_expr(state, insn, dst, arch, bits)
            b = read_operand_expr(state, insn, ops[1], arch, bits)
        if a.is_const and b.is_const:
            if mn.startswith("xor"):
                v = a.val ^ b.val
            elif mn.startswith("or"):
                v = a.val | b.val
            else:
                v = a.val & b.val
            write_operand_expr(state, insn, dst, const(v), arch, bits)
        elif mn.startswith("and") and a.is_stack and b.is_const and dst.kind == "reg":
            # Stack alignment: and rsp, -16.
            write_operand_expr(state, insn, dst, stack(a.val & b.val), arch, bits)
        elif mn in ("or", "ori") and a.is_stack and b.is_const:
            write_operand_expr(state, insn, dst, stack(a.val | b.val), arch, bits)
        else:
            # A zeroing idiom with non-equal spellings (e.g. eax/eax) is above.
            write_operand_expr(state, insn, dst, UNKNOWN, arch, bits)
        return

    if mn in ("add", "addq", "addi", "addiu", "adds", "daddiu", "daddu", "dadd", "sub", "subq", "subs", "subi", "subiu", "subu", "dsubu", "dsub") and len(ops) >= 2:
        is_sub = mn.startswith("sub") or mn.startswith("dsub")
        dst = ops[0]
        if len(ops) >= 3:
            a = read_operand_expr(state, insn, ops[1], arch, bits)
            b = read_operand_expr(state, insn, ops[2], arch, bits)
        else:
            a = read_operand_expr(state, insn, dst, arch, bits)
            b = read_operand_expr(state, insn, ops[1], arch, bits)
        res = _add_expr(a, b, subtract=is_sub)
        write_operand_expr(state, insn, dst, res, arch, bits)
        return

    if mn in ("inc", "incq", "dec", "decq", "neg", "negq") and ops:
        cur = read_operand_expr(state, insn, ops[0], arch, bits)
        if mn.startswith("inc"):
            res = _add_expr(cur, const(1))
        elif mn.startswith("dec"):
            res = _add_expr(cur, const(1), subtract=True)
        else:
            res = const(-cur.val) if cur.is_const else UNKNOWN
        write_operand_expr(state, insn, ops[0], res, arch, bits)
        return

    if mn in ("shl", "shlq", "sal", "salq", "shr", "shrq", "sar", "sarq", "sll", "slli", "srl", "srli", "sra", "srai", "lsl", "lsls", "lsr", "lsrs", "asr", "asrs", "sllv", "srlv", "srav") and len(ops) >= 2:
        dst = ops[0]
        if len(ops) >= 3:
            a = read_operand_expr(state, insn, ops[1], arch, bits)
            b = read_operand_expr(state, insn, ops[2], arch, bits)
        else:
            a = read_operand_expr(state, insn, dst, arch, bits)
            b = read_operand_expr(state, insn, ops[1], arch, bits)
        if a.is_const and b.is_const:
            sh = b.val & (63 if bits == 64 else 31)
            if mn.startswith(("shl", "sal", "sll", "lsl")):
                v = a.val << sh
            elif mn.startswith(("sar", "sra", "asr")):
                v = a.val >> sh
            else:
                v = (a.val & _mask(64)) >> sh
            width = 64 if bits == 64 else 32
            write_operand_expr(state, insn, dst, const(v & _mask(width)), arch, bits)
        else:
            write_operand_expr(state, insn, dst, UNKNOWN, arch, bits)
        return

    if mn in ("imul", "imulq", "mul", "mulq", "mull", "mult") and ops:
        if len(ops) >= 3:
            a = read_operand_expr(state, insn, ops[1], arch, bits)
            b = read_operand_expr(state, insn, ops[2], arch, bits)
            dst = ops[0]
            res = const(a.val * b.val) if a.is_const and b.is_const else UNKNOWN
            write_operand_expr(state, insn, dst, res, arch, bits)
        elif len(ops) == 2:
            a = read_operand_expr(state, insn, ops[0], arch, bits)
            b = read_operand_expr(state, insn, ops[1], arch, bits)
            res = const(a.val * b.val) if a.is_const and b.is_const else UNKNOWN
            write_operand_expr(state, insn, ops[0], res, arch, bits)
        elif arch in ("x86", "x86_64"):
            state.regs.pop(canonical_reg(abi.return_reg, arch) or abi.return_reg, None)
            state.regs.pop("rdx" if arch == "x86_64" else "edx", None)
        return

    if mn in ("div", "divq", "idiv", "idivq") and arch in ("x86", "x86_64"):
        state.regs.pop(canonical_reg(abi.return_reg, arch) or abi.return_reg, None)
        state.regs.pop("rdx" if arch == "x86_64" else "edx", None)
        return

    if mn in ("cmp", "cmpq", "cmpl", "test", "testq", "testl", "tst", "teq", "cmpw", "cmpb") or mn.startswith("cmp."):
        return
    if mn in ("nop", "endbr64", "endbr32", "bti", "pause", "hint", "yield", "wfe", "wfi", "isb", "dsb", "dmb"):
        return

    # Store-only instructions (mov to memory is handled above via write_operand).
    if mn in ("stosb", "stosq", "stosd", "movs", "movsb", "movsq", "movsw", "rep movsb", "rep stosb", "rep stosq") and arch in ("x86", "x86_64"):
        state.regs.pop("rdi" if arch == "x86_64" else "edi", None)
        if mn.startswith("mov") or "movs" in mn:
            state.regs.pop("rsi" if arch == "x86_64" else "esi", None)
        state.regs.pop("rcx" if arch == "x86_64" else "ecx", None)
        return

    # Integer loads/stores on MIPS / RISC-V (capstone operand order: rt, mem).
    if arch in ("mips", "riscv") and len(ops) >= 2 and ops[1].kind == "mem":
        if mn in ("lb", "lbu", "lh", "lhu", "lw", "lwu", "ld", "lq"):
            addr = effective_address(state, insn, ops[1], arch, bits)
            val = _load_stack_expr(state, addr, 0, ops[1].size or word)
            write_operand_expr(state, insn, ops[0], val, arch, bits)
            return
        if mn in ("sb", "sh", "sw", "sd", "sq"):
            addr = effective_address(state, insn, ops[1], arch, bits)
            val = read_operand_expr(state, insn, ops[0], arch, bits)
            _store_stack_expr(state, addr, 0, ops[1].size or word, val)
            return

    # Generic fallback: if the first operand is a register and is not a
    # branch target, treat it as a clobbered destination.
    if ops and ops[0].kind == "reg" and not insn.is_jump() and mn not in ("push", "pop", "syscall", "svc", "ecall"):
        # Calls are already handled.  Stores keep their first operand as a
        # source register; only true destination-first ALU ops reach here.
        if mn in ("str", "strb", "strh", "stur", "sturb", "sturh", "stp"):
            return
        write_operand_expr(state, insn, ops[0], UNKNOWN, arch, bits)


def _store_stack_expr(state: ExprState, base: Expr, disp: int, size: int, value: Expr) -> None:
    if not base.is_stack:
        return
    key = (base.val + disp, size)
    if value.is_unknown:
        state.stack.pop(key, None)
    else:
        state.stack[key] = value


def _load_stack_expr(state: ExprState, base: Expr, disp: int, size: int) -> Expr:
    if not base.is_stack:
        return UNKNOWN
    return state.stack.get((base.val + disp, size), UNKNOWN)
