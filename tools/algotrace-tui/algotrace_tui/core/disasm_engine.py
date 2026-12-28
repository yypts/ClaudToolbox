"""Capstone wrapper and instruction-level helpers.

Linear sweep over executable sections.  No target code is executed.  All
semantic helpers (operand shapes, memory references, call resolution) live
here so the tracing/fingerprinting layers never touch Capstone directly.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable

import capstone
from capstone import Cs, CS_ARCH_ARM, CS_ARCH_ARM64, CS_ARCH_MIPS, CS_ARCH_PPC, CS_ARCH_RISCV, CS_ARCH_X86

from .binary_loader import BinaryImage, BinaryLoadError


@dataclass
class MemRef:
    base: str | None = None
    index: str | None = None
    scale: int = 1
    disp: int = 0
    size: int = 0
    absolute: int | None = None
    text: str = ""


@dataclass
class Operand:
    kind: str  # reg / imm / mem / other
    reg: str | None = None
    imm: int | None = None
    mem: MemRef | None = None
    text: str = ""


@dataclass
class Instruction:
    address: int
    size: int
    raw: bytes
    mnemonic: str
    op_str: str
    operands: list[Operand] = field(default_factory=list)
    groups: set[str] = field(default_factory=set)
    regs_read: list[str] = field(default_factory=list)
    regs_write: list[str] = field(default_factory=list)
    call_target: int | None = None
    branch_target: int | None = None
    is_call: bool = False
    is_jump: bool = False
    is_cond_jump: bool = False
    is_ret: bool = False
    is_syscall: bool = False
    is_indirect_call: bool = False
    target_name: str | None = None  # resolved call/jump symbol (PLT/import/function)
    section: str = ""

    @property
    def text(self) -> str:
        return f"{self.mnemonic} {self.op_str}".strip()

    @property
    def mem_refs(self) -> list[MemRef]:
        return [o.mem for o in self.operands if o.kind == "mem" and o.mem is not None]

    @property
    def imm_values(self) -> list[int]:
        return [o.imm for o in self.operands if o.kind == "imm" and o.imm is not None]

    @property
    def first_reg(self) -> str | None:
        for op in self.operands:
            if op.kind == "reg":
                return op.reg
        return None

    @property
    def dest_reg(self) -> str | None:
        return self.operands[0].reg if self.operands and self.operands[0].kind == "reg" else None

    @property
    def dest_mem(self) -> MemRef | None:
        if self.operands and self.operands[0].kind == "mem":
            return self.operands[0].mem
        return None

    @property
    def src_regs(self) -> list[str]:
        return [op.reg for op in self.operands[1:] if op.kind == "reg" and op.reg]

    @property
    def mem_size(self) -> int:
        for ref in self.mem_refs:
            if ref.size:
                return ref.size
        return 0

    def register_names(self) -> list[str]:
        names = {op.reg for op in self.operands if op.kind == "reg" and op.reg}
        for ref in self.mem_refs:
            if ref.base:
                names.add(ref.base)
            if ref.index:
                names.add(ref.index)
        return sorted(n for n in names if n)


@dataclass
class FunctionEntry:
    start: int
    end: int
    name: str
    kind: str = "func"  # func / plt / import_thunk
    size: int = 0


@dataclass
class Disassembly:
    image: BinaryImage
    instructions: list[Instruction]
    by_address: dict[int, Instruction]
    plt: dict[int, str] = field(default_factory=dict)
    function_entries: list[FunctionEntry] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def instruction_at(self, address: int) -> Instruction | None:
        return self.by_address.get(address)

    def next_instruction(self, address: int) -> Instruction | None:
        insns = self.instructions
        # Functions are small enough that a linear scan lookup is cheap; build
        # a sorted address list once for binary search-like operations.
        index = self._index_of(address)
        if index is None or index + 1 >= len(insns):
            return None
        return insns[index + 1]

    def _index_of(self, address: int) -> int | None:
        lo, hi = 0, len(self.instructions) - 1
        while lo <= hi:
            mid = (lo + hi) // 2
            current = self.instructions[mid].address
            if current == address:
                return mid
            if current < address:
                lo = mid + 1
            else:
                hi = mid - 1
        return None

    def instructions_in_range(self, start: int, end: int) -> list[Instruction]:
        return [insn for insn in self.instructions if start <= insn.address < end]

    def function_at(self, address: int) -> FunctionEntry | None:
        matches = [f for f in self.function_entries if f.start <= address < f.end]
        if matches:
            return min(matches, key=lambda f: f.end - f.start)
        return None

    def function_name(self, address: int) -> str:
        entry = self.function_at(address)
        if entry:
            return entry.name
        symbol = self.image.symbol_name(address)
        if symbol:
            return symbol
        return f"sub_{address:x}"

    def resolve_name(self, address: int | None) -> str | None:
        if address is None:
            return None
        if address in self.plt:
            return self.plt[address]
        if address in self.image.got_symbols:
            return self.image.got_symbols[address]
        name = self.image.symbol_name(address)
        if name:
            return name
        entry = self.function_at(address)
        if entry:
            return entry.name
        return None

    def call_info(self, insn: Instruction) -> tuple[int | None, str | None, bool]:
        """Return (target address, resolved symbol, indirect flag)."""
        if not insn.is_call:
            return None, None, False
        if insn.call_target is not None:
            return insn.call_target, self.resolve_name(insn.call_target), False
        for ref in insn.mem_refs:
            if ref.absolute is not None:
                name = self.image.got_symbols.get(ref.absolute)
                if name:
                    return ref.absolute, name, True
                if ref.absolute in self.plt:
                    return ref.absolute, self.plt[ref.absolute], True
        return None, None, True


def _capstone_for(image: BinaryImage) -> Cs:
    arch = image.info.arch
    bits = image.info.bits
    endian = capstone.CS_MODE_BIG_ENDIAN if image.info.endianness == "big" else capstone.CS_MODE_LITTLE_ENDIAN
    if arch == "x86_64":
        md = Cs(CS_ARCH_X86, capstone.CS_MODE_64)
    elif arch == "x86":
        md = Cs(CS_ARCH_X86, capstone.CS_MODE_32)
    elif arch == "aarch64":
        md = Cs(CS_ARCH_ARM64, capstone.CS_MODE_ARM | endian)
    elif arch == "arm":
        md = Cs(CS_ARCH_ARM, capstone.CS_MODE_ARM | endian)
    elif arch == "mips":
        mode = capstone.CS_MODE_MIPS64 if bits == 64 else capstone.CS_MODE_MIPS32
        md = Cs(CS_ARCH_MIPS, mode | endian)
    elif arch == "riscv":
        mode = capstone.CS_MODE_RISCV64 if bits == 64 else capstone.CS_MODE_RISCV32
        md = Cs(CS_ARCH_RISCV, mode | endian)
    elif arch == "ppc" or arch == "ppc64":
        mode = capstone.CS_MODE_64 if bits == 64 else capstone.CS_MODE_32
        md = Cs(CS_ARCH_PPC, mode | endian)
    else:
        raise BinaryLoadError(f"Capstone 不支持当前架构: {arch}")
    md.detail = True
    md.skipdata = True
    return md


def _reg_name(md: Cs, reg_id: int) -> str:
    try:
        name = md.reg_name(reg_id)
        return str(name).lower() if name else f"reg{reg_id}"
    except Exception:
        return f"reg{reg_id}"


def _parse_operands(md: Cs, insn: Any, instruction: Instruction) -> list[Operand]:
    result: list[Operand] = []
    for op in getattr(insn, "operands", []) or []:
        # Capstone uses 1=REG, 2=IMM, 3=MEM for all architectures used here.
        if op.type == 1:
            result.append(Operand(kind="reg", reg=_reg_name(md, op.reg), text=_reg_name(md, op.reg)))
        elif op.type == 2:
            result.append(Operand(kind="imm", imm=int(op.imm), text=hex(int(op.imm) & 0xFFFFFFFFFFFFFFFF)))
        elif op.type == 3:
            mem = op.mem
            base = _reg_name(md, mem.base) if getattr(mem, "base", 0) else None
            index = _reg_name(md, mem.index) if getattr(mem, "index", 0) else None
            disp = int(getattr(mem, "disp", 0) or 0)
            scale = int(getattr(mem, "scale", 1) or 1)
            size = int(getattr(op, "size", 0) or 0)
            absolute = None
            if base in {"rip", "eip"}:
                absolute = instruction.address + instruction.size + disp
            elif base is None:
                # Static absolute address, with or without an index register.
                absolute = disp
            parts = []
            if base:
                parts.append(base)
            if index:
                parts.append(f"{index}*{scale}" if scale != 1 else index)
            if disp and base not in {"rip", "eip"}:
                parts.append(f"{disp:+#x}" if (parts) else f"{disp:#x}")
            text = "[" + " + ".join(parts).replace("+ -", "- ") + "]" if parts else f"[{disp:#x}]"
            result.append(Operand(kind="mem", mem=MemRef(base=base, index=index, scale=scale, disp=disp,
                                                         size=size, absolute=absolute, text=text), text=text))
        else:
            result.append(Operand(kind="other", text=str(op)))
    return result


def disassemble(image: BinaryImage) -> Disassembly:
    md = _capstone_for(image)
    instructions: list[Instruction] = []
    errors: list[str] = []
    for section in image.sections:
        if not section.executable or not section.data:
            continue
        try:
            chunks = md.disasm(section.data, section.va)
            for raw_insn in chunks:
                if raw_insn.id == 0:
                    continue
                mnemonic = str(raw_insn.mnemonic).lower()
                op_str = str(raw_insn.op_str)
                groups = {raw_insn.group_name(g) for g in raw_insn.groups}
                groups = {str(g).lower() for g in groups if g}
                instruction = Instruction(
                    address=int(raw_insn.address), size=int(raw_insn.size), raw=bytes(raw_insn.bytes),
                    mnemonic=mnemonic, op_str=op_str, groups=groups, section=section.name,
                )
                instruction.operands = _parse_operands(md, raw_insn, instruction)
                try:
                    read_ids, write_ids = raw_insn.regs_access()
                    instruction.regs_read = [_reg_name(md, r) for r in read_ids]
                    instruction.regs_write = [_reg_name(md, r) for r in write_ids]
                except Exception:
                    pass
                instruction.is_call = "call" in mnemonic or ("call" in groups)
                instruction.is_jump = ("jump" in groups) or (
                    mnemonic.startswith("j") and mnemonic not in {"jmp"} and mnemonic not in {"j"} or mnemonic == "jmp"
                )
                instruction.is_cond_jump = instruction.is_jump and mnemonic not in {"jmp", "b", "br", "bx"} and "jump" in groups
                if mnemonic.startswith("j") and mnemonic != "jmp":
                    instruction.is_cond_jump = True
                if mnemonic in {"jmp", "b", "br", "bx"}:
                    instruction.is_cond_jump = False
                instruction.is_ret = mnemonic in {"ret", "retn", "retf"} or "ret" in groups
                instruction.is_syscall = mnemonic in {"syscall", "sysenter", "svc", "ecall", "syscall"} or mnemonic.startswith("svc")
                # Branch / call targets: prefer immediate operand, then memory absolute.
                if instruction.is_call or instruction.is_jump:
                    for op in instruction.operands:
                        if op.kind == "imm" and op.imm is not None:
                            if instruction.is_call:
                                instruction.call_target = op.imm
                            else:
                                instruction.branch_target = op.imm
                            break
                    if instruction.is_call and instruction.call_target is not None:
                        # A call into .plt.got / PLT is direct; indirect if
                        # the target is not in an executable section.
                        if not image.is_executable_address(instruction.call_target):
                            instruction.is_indirect_call = False
                    if instruction.is_call and instruction.call_target is None:
                        instruction.is_indirect_call = True
                instructions.append(instruction)
        except Exception as exc:  # pragma: no cover - malformed sections
            errors.append(f"{section.name}: {exc}")
    instructions.sort(key=lambda i: i.address)
    by_address = {insn.address: insn for insn in instructions}

    # Resolve import thunks (PLT / .plt.sec / PE IAT indirect jumps).
    plt: dict[int, str] = {}
    for insn in instructions:
        if insn.mnemonic not in {"jmp", "b", "br"}:
            continue
        for ref in insn.mem_refs:
            if ref.absolute is not None and ref.absolute in image.got_symbols:
                name = image.got_symbols[ref.absolute]
                plt[insn.address] = name
                prev = by_address.get(insn.address - 4)
                if prev is not None and prev.mnemonic == "endbr64":
                    plt[prev.address] = name
                break
    # Resolve direct call targets that land in PLT / IAT stubs.
    for insn in instructions:
        target, name, indirect = Disassembly(image=image, instructions=[], by_address={}, plt=plt).call_info(insn)
        if insn.is_call:
            insn.target_name = name
            if target is not None and name is None:
                # direct target into a function: keep name for convenience
                sym = image.symbol_name(target)
                if sym:
                    insn.target_name = sym
            if name is None and not insn.is_indirect_call and target is not None and target in plt:
                insn.target_name = plt[target]

    entries = _discover_functions(image, instructions, plt)
    view = Disassembly(image=image, instructions=instructions, by_address=by_address, plt=plt,
                       function_entries=entries, errors=errors)
    return view


def _discover_functions(image: BinaryImage, instructions: list[Instruction], plt: dict[int, str]) -> list[FunctionEntry]:
    exec_sections = [s for s in image.sections if s.executable]
    exec_ranges = [(s.va, s.va + max(s.vsize, s.size), s.name) for s in exec_sections]
    insn_addrs = {i.address for i in instructions}
    starts: dict[int, str] = {}
    explicit_end: dict[int, int] = {}

    for sym in image.symbols:
        if sym.kind != "func" or not sym.address:
            continue
        if sym.address in plt:
            continue
        if not any(lo <= sym.address < hi for lo, hi, _ in exec_ranges):
            continue
        if sym.address not in insn_addrs:
            continue
        starts[sym.address] = sym.name
        if sym.size:
            explicit_end[sym.address] = sym.address + sym.size

    # Entry point is a function root too; if it is _start, discovery of call
    # targets below still finds main.
    if image.info.entry_point and image.info.entry_point in insn_addrs:
        starts.setdefault(image.info.entry_point, image.symbol_name(image.info.entry_point) or "_start")

    # Direct call targets inside executable sections are function roots unless
    # they are PLT stubs or already covered by a sized symbol.
    for insn in instructions:
        if not insn.is_call or insn.call_target is None or insn.call_target in plt:
            continue
        target = insn.call_target
        if target in starts or target in plt or target not in insn_addrs:
            continue
        if not any(lo <= target < hi for lo, hi, _ in exec_ranges):
            continue
        covered = any(
            sym.kind == "func" and sym.address < target < sym.address + sym.size
            for sym in image.symbols if sym.size
        )
        if covered:
            continue
        starts[target] = image.symbol_name(target) or f"sub_{target:x}"

    # PLT stubs are not analysis functions; they are call thunks only.
    ordered = sorted(starts)
    entries: list[FunctionEntry] = []
    for idx, start in enumerate(ordered):
        section = image.section_for_va(start)
        section_end = section.va + max(section.vsize, section.size) if section else start
        next_start = ordered[idx + 1] if idx + 1 < len(ordered) else section_end
        end = explicit_end.get(start, next_start)
        # Clamp to the containing section and next root.
        end = max(start, min(end, next_start))
        if end <= start:
            end = next_start
        entries.append(FunctionEntry(start=start, end=end, name=starts[start], size=end - start))

    # If symbols overlap or sizes were wrong, normalise so the most specific
    # function owns an address.
    entries.sort(key=lambda e: (e.start, -(e.end - e.start)))
    cleaned: list[FunctionEntry] = []
    for entry in entries:
        if cleaned and entry.start < cleaned[-1].start:
            continue
        if cleaned and entry.start < cleaned[-1].end and entry.end <= cleaned[-1].end:
            continue
        if cleaned and entry.start < cleaned[-1].end:
            cleaned[-1].end = entry.start
            cleaned[-1].size = cleaned[-1].end - cleaned[-1].start
        cleaned.append(entry)
    return cleaned


def iter_calls(view: Disassembly) -> Iterable[Instruction]:
    return (i for i in view.instructions if i.is_call)


def normalize_symbol(name: str | None) -> str:
    if not name:
        return ""
    lowered = name.lower().strip()
    lowered = lowered.split("@")[0]
    if lowered.startswith("__isoc99_"):
        lowered = lowered[len("__isoc99_"):]
    if lowered.startswith("__imp_"):
        lowered = lowered[len("__imp_"):]
    if lowered.startswith("_") and lowered.count("_") == 1:
        stripped = lowered[1:]
        if stripped in {"read", "write", "gets", "fgets", "scanf", "sscanf", "strcmp", "strncmp", "memcmp", "strlen", "malloc", "free", "printf"}:
            lowered = stripped
    return lowered


def symbol_matches(name: str | None, candidates: Iterable[str]) -> bool:
    normalized = normalize_symbol(name)
    if not normalized:
        return False
    for candidate in candidates:
        c = normalize_symbol(candidate)
        if normalized == c or normalized.startswith(c + "@"):
            return True
    return False
