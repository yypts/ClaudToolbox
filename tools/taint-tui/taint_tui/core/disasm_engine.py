"""Capstone wrapper.

This module only decodes bytes.  It never executes, maps or loads the target
binary.  Every instruction is decoded with ``detail=True`` so the taint engine
can inspect registers, immediates and memory operands.
"""
from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Iterable

import capstone
from capstone import Cs, CsError, CS_OP_IMM, CS_OP_MEM, CS_OP_REG

_GROUP_NAMES = {
    capstone.CS_GRP_INVALID: "invalid",
    capstone.CS_GRP_JUMP: "jump",
    capstone.CS_GRP_CALL: "call",
    capstone.CS_GRP_RET: "ret",
    capstone.CS_GRP_INT: "int",
    capstone.CS_GRP_IRET: "iret",
    capstone.CS_GRP_BRANCH_RELATIVE: "branch_relative",
    getattr(capstone, "CS_GRP_PRIVILEGE", 6): "privilege",
}

CALL_GROUPS = {"call"}
RET_GROUPS = {"ret", "iret"}
JUMP_GROUPS = {"jump"}
INT_GROUPS = {"int"}

SYSCALL_MNEMONICS = {"syscall", "sysenter", "svc", "swi", "ecall", "syscall"}
NOP_MNEMONICS = {"nop", "endbr64", "endbr32", "bti", "hint", "pause"}


@dataclass(frozen=True)
class Operand:
    kind: str  # reg | imm | mem | invalid
    reg: str | None = None
    imm: int | None = None
    mem_base: str | None = None
    mem_index: str | None = None
    mem_scale: int = 1
    mem_disp: int = 0
    size: int = 0


@dataclass(frozen=True)
class DecodedInsn:
    address: int
    size: int
    raw: bytes
    mnemonic: str
    op_str: str
    operands: tuple[Operand, ...] = field(default_factory=tuple)
    groups: frozenset[str] = field(default_factory=frozenset)

    @property
    def hex_bytes(self) -> str:
        return self.raw.hex()

    @property
    def text(self) -> str:
        return f"{self.mnemonic} {self.op_str}".strip()

    @property
    def next_address(self) -> int:
        return self.address + self.size

    def is_call(self) -> bool:
        if self.is_ret():
            return False
        return "call" in self.groups or self.mnemonic in {"call", "bl", "blr", "blx", "jal", "jalr"}

    def is_ret(self) -> bool:
        if "ret" in self.groups or self.mnemonic in {"ret", "retq", "eret", "rfe"}:
            return True
        if self.mnemonic == "jr" and self.op_str.strip() in ("$ra", "ra"):
            return True
        if self.mnemonic in ("bx", "blx") and self.op_str.strip() in ("lr", "r14"):
            return True
        return False

    def is_jump(self) -> bool:
        return "jump" in self.groups and not self.is_call() and not self.is_ret()

    def is_syscall(self) -> bool:
        return self.mnemonic.lower() in SYSCALL_MNEMONICS

    def is_conditional_jump(self) -> bool:
        if not self.is_jump():
            return False
        if self.mnemonic.lower() in {"jmp", "b", "br", "jr"}:
            return False
        return True

    def is_indirect_jump(self) -> bool:
        if not self.is_jump():
            return False
        return not self.operands or self.operands[0].kind != "imm"

    def is_direct_call(self) -> bool:
        return self.is_call() and bool(self.operands) and self.operands[0].kind == "imm"


class DisasmEngine:
    """Small architecture-aware capstone facade."""

    def __init__(self, arch: str, bits: int, endianness: str = "little") -> None:
        self.arch = arch
        self.bits = bits
        self.endianness = endianness
        self._cache: "OrderedDict[tuple[int, int], tuple[DecodedInsn, ...]]" = OrderedDict()
        self._cache_limit = 512
        self.cs = self._make_cs()

    def _make_cs(self) -> Cs:
        endian = capstone.CS_MODE_BIG_ENDIAN if self.endianness == "big" else capstone.CS_MODE_LITTLE_ENDIAN
        arch = self.arch
        if arch == "x86_64":
            md = Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64 | endian)
        elif arch == "x86":
            md = Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32 | endian)
        elif arch == "aarch64":
            md = Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM | endian)
        elif arch == "arm":
            md = Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM | endian)
        elif arch == "mips":
            mode = capstone.CS_MODE_MIPS64 if self.bits == 64 else capstone.CS_MODE_MIPS32
            md = Cs(capstone.CS_ARCH_MIPS, mode | endian)
        elif arch == "riscv":
            mode = capstone.CS_MODE_RISCV64 if self.bits == 64 else capstone.CS_MODE_RISCV32
            md = Cs(capstone.CS_ARCH_RISCV, mode | endian)
        else:
            raise ValueError(f"unsupported architecture for capstone: {arch}")
        md.detail = True
        md.skipdata = True
        return md

    def _convert(self, insn) -> DecodedInsn:
        operands: list[Operand] = []
        for op in insn.operands:
            if op.type == CS_OP_REG:
                operands.append(Operand(kind="reg", reg=self.cs.reg_name(op.reg), size=op.size))
            elif op.type == CS_OP_IMM:
                operands.append(Operand(kind="imm", imm=int(op.imm), size=op.size))
            elif op.type == CS_OP_MEM:
                mem = op.mem
                base = self.cs.reg_name(mem.base) if mem.base else None
                index = self.cs.reg_name(mem.index) if mem.index else None
                # Capstone reports segment 0 as invalid; reg_name(0) can return "".
                base = base or None
                index = index or None
                operands.append(
                    Operand(
                        kind="mem",
                        mem_base=base,
                        mem_index=index,
                        mem_scale=int(mem.scale or 1),
                        mem_disp=int(mem.disp),
                        size=op.size,
                    )
                )
            else:
                operands.append(Operand(kind="invalid", size=getattr(op, "size", 0)))
        group_set = {_GROUP_NAMES.get(g, "") for g in insn.groups}
        group_set.discard("")
        groups = frozenset(group_set)
        return DecodedInsn(
            address=int(insn.address),
            size=int(insn.size),
            raw=bytes(insn.bytes),
            mnemonic=insn.mnemonic.lower(),
            op_str=insn.op_str,
            operands=tuple(operands),
            groups=groups,
        )

    def decode(self, code: bytes, base_address: int) -> list[DecodedInsn]:
        key = (base_address, len(code))
        cached = self._cache.get(key)
        if cached is not None:
            self._cache.move_to_end(key)
            return list(cached)
        result: list[DecodedInsn] = []
        try:
            for insn in self.cs.disasm(code, base_address):
                result.append(self._convert(insn))
        except CsError:
            pcode = code.hex()
            return [
                DecodedInsn(
                    address=base_address,
                    size=max(1, min(8, len(code))),
                    raw=code[: max(1, min(8, len(code)))],
                    mnemonic=".byte",
                    op_str="invalid instruction bytes: " + pcode[:32],
                    operands=(),
                    groups=frozenset(),
                )
            ] if code else []
        self._cache[key] = tuple(result)
        if len(self._cache) > self._cache_limit:
            self._cache.popitem(last=False)
        return result

    def decode_one(self, code: bytes, address: int) -> DecodedInsn | None:
        insns = self.decode(code, address)
        return insns[0] if insns else None

    def clear_cache(self) -> None:
        self._cache.clear()


def instruction_is_nop(insn: DecodedInsn) -> bool:
    return insn.mnemonic in NOP_MNEMONICS
