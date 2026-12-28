"""Binary format detection and header parsing.

Supported containers: ELF (pyelftools), PE (pefile), Mach-O (macholib header
validation + explicit load-command parsing).  Only file bytes are read; no
target code is loaded, mapped or executed.
"""
from __future__ import annotations

import hashlib
import io
import math
import struct
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from .disasm_engine import DecodedInsn, DisasmEngine

try:  # optional at import time, mandatory for the packaged tool
    from elftools.elf.elffile import ELFFile
except Exception:  # pragma: no cover
    ELFFile = None  # type: ignore[assignment]
try:
    import pefile
except Exception:  # pragma: no cover
    pefile = None  # type: ignore[assignment]
try:
    from macholib.MachO import MachO
except Exception:  # pragma: no cover
    MachO = None  # type: ignore[assignment]


class BinaryLoadError(Exception):
    """Raised when a file cannot be parsed as a supported binary."""


@dataclass
class Symbol:
    name: str
    address: int
    size: int = 0
    kind: str = "func"
    is_func: bool = False
    is_defined: bool = True
    is_exported: bool = False
    binding: str = ""
    origin: str = "symtab"


@dataclass
class Segment:
    name: str
    vaddr: int
    file_offset: int
    filesz: int
    memsz: int
    readable: bool = True
    writable: bool = False
    executable: bool = False
    flags: str = ""


@dataclass
class ResolvedTarget:
    name: str
    address: int | None
    kind: str  # import | internal | indirect | direct_unknown | unresolved
    detail: str = ""


@dataclass
class LoadedBinary:
    info: object  # BinaryInfo (kept loose to avoid an import cycle)
    data: bytes
    segments: list[Segment] = field(default_factory=list)
    symbols: list[Symbol] = field(default_factory=list)
    imports: dict[int, str] = field(default_factory=dict)
    got_names: dict[int, str] = field(default_factory=dict)
    plt_map: dict[int, str] = field(default_factory=dict)
    function_names: dict[int, str] = field(default_factory=dict)
    raw_symbols: list[Symbol] = field(default_factory=list)
    section_meta: list[dict] = field(default_factory=list)
    image_base: int = 0
    warnings: list[str] = field(default_factory=list)

    # -- address helpers -------------------------------------------------
    def is_executable_address(self, address: int) -> bool:
        return any(s.executable and s.vaddr <= address < s.vaddr + max(s.filesz, s.memsz) for s in self.segments)

    def executable_segments(self) -> list[Segment]:
        return [s for s in self.segments if s.executable and s.filesz > 0]

    def section_at(self, address: int) -> dict | None:
        for sec in self.section_meta:
            if sec.get("address", 0) <= address < sec.get("address", 0) + max(sec.get("size", 0), 1):
                return sec
        return None

    def read_vaddr(self, address: int, size: int) -> bytes:
        """Read file-backed bytes at a virtual address, zero-filling .bss."""
        if size <= 0 or address < 0:
            return b""
        for seg in self.segments:
            end = seg.vaddr + max(seg.memsz, seg.filesz)
            if seg.vaddr <= address < end:
                delta = address - seg.vaddr
                avail = max(0, min(size, seg.filesz - delta))
                out = bytearray()
                if avail > 0:
                    start = seg.file_offset + delta
                    out += self.data[start : start + avail]
                remain = min(size, max(seg.memsz, seg.filesz) - delta) - len(out)
                if remain > 0:
                    out += b"\x00" * remain
                return bytes(out[:size])
        # PE and some malformed files have gaps or header-only mappings.
        for sec in self.section_meta:
            a = sec.get("address", 0)
            if a <= address < a + max(sec.get("size", 0), 1):
                delta = address - a
                off = sec.get("file_offset", 0) + delta
                chunk = self.data[off : off + min(size, sec.get("file_size", sec.get("size", 0)) - delta)]
                return chunk + b"\x00" * (size - len(chunk))
        return b""

    def read_cstring(self, address: int, max_len: int = 256) -> str | None:
        if address <= 0:
            return None
        raw = self.read_vaddr(address, max_len + 1)
        if not raw or raw[0] == 0:
            return None
        end = raw.find(b"\x00")
        if end < 0:
            end = min(len(raw), max_len)
        return raw[:end].decode("utf-8", errors="ignore")

    def read_pointer(self, address: int, bits: int, endianness: str) -> int | None:
        size = bits // 8
        raw = self.read_vaddr(address, size)
        if len(raw) != size:
            return None
        return int.from_bytes(raw, "little" if endianness == "little" else "big")

    def get_symbol_name(self, address: int) -> str | None:
        return self.function_names.get(address) or self.raw_symbol_name(address) or self.plt_map.get(address)

    def raw_symbol_name(self, address: int) -> str | None:
        for sym in self.symbols:
            if sym.is_defined and sym.address == address and sym.name:
                return sym.name
        return None

    def _memory_effective_address(self, insn: DecodedInsn, op_index: int = 0, bits: int = 64) -> int | None:
        if not insn.operands or op_index >= len(insn.operands):
            return None
        op = insn.operands[op_index]
        if op.kind != "mem":
            return None
        if op.mem_base in ("rip", "eip") and not op.mem_index:
            return (insn.address + insn.size + op.mem_disp) & ((1 << bits) - 1)
        if op.mem_base is None and not op.mem_index:
            return op.mem_disp & ((1 << bits) - 1)
        return None

    def resolve_call_target(self, insn: DecodedInsn) -> ResolvedTarget:
        """Resolve a direct/import call.  Register/memory targets stay indirect."""
        if not insn.operands:
            return ResolvedTarget("indirect", None, "indirect", "call 无操作数")
        op = insn.operands[0]
        if op.kind == "imm":
            target = op.imm if op.imm is not None else 0
            if target in self.plt_map:
                return ResolvedTarget(self.plt_map[target], target, "import", "PLT/GOT 跳板")
            if target in self.got_names:
                return ResolvedTarget(self.got_names[target], target, "import", "IAT/GOT 槽")
            if target in self.function_names:
                return ResolvedTarget(self.function_names[target], target, "internal")
            sym = next((s for s in self.symbols if s.is_defined and s.address == target and s.name), None)
            if sym is not None:
                return ResolvedTarget(sym.name, target, "internal" if sym.is_func else "direct_unknown")
            return ResolvedTarget(f"sub_{target:x}", target, "unresolved", "直接调用目标没有符号/函数记录")
        if op.kind == "mem":
            addr = self._memory_effective_address(insn, 0, self.info.bits)  # type: ignore[attr-defined]
            if addr is not None and addr in self.got_names:
                return ResolvedTarget(self.got_names[addr], addr, "import", "间接内存调用跳转到导入槽")
            if addr is not None and addr in self.plt_map:
                return ResolvedTarget(self.plt_map[addr], addr, "import", "内存调用跳转到 PLT")
            return ResolvedTarget("indirect", None, "indirect", f"内存间接目标 {insn.op_str}")
        if op.kind == "reg":
            return ResolvedTarget("indirect", None, "indirect", f"寄存器间接目标 {insn.op_str}")
        return ResolvedTarget("indirect", None, "indirect", insn.op_str)


# ---------------------------------------------------------------------------
# Format detection


def detect_format(data: bytes) -> str | None:
    if data[:4] == b"\x7fELF":
        return "elf"
    if data[:2] == b"MZ":
        return "pe"
    if data[:4] in {
        b"\xfe\xed\xfa\xce",
        b"\xfe\xed\xfa\xcf",
        b"\xce\xfa\xed\xfe",
        b"\xcf\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe",
        b"\xca\xfe\xba\xbf",
    }:
        return "macho"
    return None


def _clean_macho_name(name: str) -> str:
    # C symbols on Darwin carry one leading underscore.
    return name[1:] if name.startswith("_") else name


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((n / length) * math.log2(n / length) for n in counts.values())


# ---------------------------------------------------------------------------
# ELF


_ELF_ARCH = {
    "EM_X86_64": "x86_64",
    "EM_386": "x86",
    "EM_AARCH64": "aarch64",
    "EM_ARM": "arm",
    "EM_MIPS": "mips",
    "EM_RISCV": "riscv",
}


def _load_elf(path: str, data: bytes, sha256: str):
    from .model import BinaryInfo

    if ELFFile is None:
        raise BinaryLoadError("pyelftools 未安装，无法解析 ELF")
    try:
        elf = ELFFile(io.BytesIO(data))
    except Exception as exc:
        raise BinaryLoadError(f"ELF 解析失败: {exc}") from exc
    eh = elf.header
    arch = _ELF_ARCH.get(eh["e_machine"])
    if arch is None:
        raise BinaryLoadError(f"不支持的 ELF 架构: {eh['e_machine']}")
    bits = int(elf.elfclass)
    endianness = "little" if elf.little_endian else "big"
    loaded = LoadedBinary.__new__(LoadedBinary)
    loaded.data = data
    loaded.segments = []
    loaded.symbols = []
    loaded.raw_symbols = []
    loaded.imports = {}
    loaded.got_names = {}
    loaded.plt_map = {}
    loaded.function_names = {}
    loaded.section_meta = []
    loaded.image_base = 0
    loaded.warnings = []
    loaded.info = None  # set below

    sections: list[dict] = []
    for sec in elf.iter_sections():
        flags = []
        if sec["sh_flags"] & 0x2:
            flags.append("ALLOC")
        if sec["sh_flags"] & 0x4:
            flags.append("EXEC")
        if sec["sh_flags"] & 0x1:
            flags.append("WRITE")
        if sec["sh_flags"] & 0x20:
            flags.append("CODE")
        rec = {
            "name": sec.name or f"section_{sec['sh_name']:x}",
            "address": int(sec["sh_addr"]),
            "size": int(sec["sh_size"]),
            "flags": "|".join(flags),
            "file_offset": int(sec["sh_offset"]),
            "file_size": int(sec["sh_size"]),
            "type": sec["sh_type"],
        }
        loaded.section_meta.append(rec)
        if sec["sh_flags"] & 0x2 and sec["sh_size"] > 0:
            sections.append({"name": rec["name"], "address": rec["address"], "size": rec["size"], "flags": rec["flags"]})

    gnu_stack = None
    gnu_relro = False
    for seg in elf.iter_segments():
        ptype = seg["p_type"]
        if ptype == "PT_LOAD":
            flags = seg["p_flags"]
            loaded.segments.append(
                Segment(
                    name="LOAD",
                    vaddr=int(seg["p_vaddr"]),
                    file_offset=int(seg["p_offset"]),
                    filesz=int(seg["p_filesz"]),
                    memsz=int(seg["p_memsz"]),
                    readable=bool(flags & 4),
                    writable=bool(flags & 2),
                    executable=bool(flags & 1),
                    flags="".join(c for c, on in (("R", flags & 4), ("W", flags & 2), ("X", flags & 1)) if on),
                )
            )
        elif ptype == "PT_GNU_STACK":
            gnu_stack = int(seg["p_flags"])
        elif ptype == "PT_GNU_RELRO":
            gnu_relro = True

    # symbols
    seen: set[tuple[int, str]] = set()
    for secname in (".symtab", ".dynsym"):
        sec = elf.get_section_by_name(secname)
        if sec is None:
            continue
        for sym in sec.iter_symbols():
            name = sym.name or ""
            try:
                st_type = sym.entry.st_info.type
                st_bind = sym.entry.st_info.bind
                shndx = sym.entry.st_shndx
            except Exception:
                continue
            defined = not (isinstance(shndx, str) and shndx == "SHN_UNDEF") and shndx != 0
            value = int(sym.entry.st_value)
            size = int(sym.entry.st_size)
            is_func = st_type == "STT_FUNC"
            if not name:
                continue
            record = Symbol(
                name=name,
                address=value,
                size=size,
                kind="func" if is_func else "other",
                is_func=is_func,
                is_defined=defined,
                is_exported=st_bind in ("STB_GLOBAL", "STB_WEAK"),
                binding=st_bind,
                origin=secname,
            )
            loaded.raw_symbols.append(record)
            if defined:
                key = (value, name)
                if key not in seen:
                    seen.add(key)
                    loaded.symbols.append(record)
            else:
                loaded.imports[value] = name

    # relocations -> imported names for GOT slots and PLT entries
    for sec in elf.iter_sections():
        if sec["sh_type"] not in ("SHT_RELA", "SHT_REL"):
            continue
        link = sec["sh_link"]
        try:
            symtab = elf.get_section(link)
        except Exception:
            continue
        if symtab is None or symtab["sh_type"] not in ("SHT_SYMTAB", "SHT_DYNSYM"):
            continue
        try:
            relocs = sec.iter_relocations()
        except Exception:
            continue
        for rel in relocs:
            sym_idx = rel["r_info_sym"]
            if not sym_idx:
                continue
            try:
                sym = symtab.get_symbol(sym_idx)
            except Exception:
                continue
            if not sym.name:
                continue
            loaded.got_names[int(rel["r_offset"])] = sym.name
            loaded.imports[int(rel["r_offset"])] = sym.name

    all_names = {s.name for s in loaded.raw_symbols} | set(loaded.got_names.values())
    protections: list[str] = []
    if arch == "x86_64":
        protections.append("x86_64")
    is_pie = eh["e_type"] == "ET_DYN"
    if is_pie:
        protections.append("PIE")
    # RELRO and BIND_NOW
    bind_now = False
    try:
        dyn_sec = elf.get_section_by_name(".dynamic")
        if dyn_sec is not None:
            for tag in dyn_sec.iter_tags():
                if tag.entry.d_tag == "DT_BIND_NOW":
                    bind_now = True
                if tag.entry.d_tag == "DT_FLAGS" and (int(tag.entry.d_val) & 0x8):
                    bind_now = True
                if tag.entry.d_tag == "DT_FLAGS_1" and (int(tag.entry.d_val) & 0x1):
                    bind_now = True
    except Exception:
        pass
    if gnu_relro:
        protections.append("Full RELRO" if bind_now else "Partial RELRO")
    if gnu_stack is not None:
        if not (gnu_stack & 1):
            protections.append("NX")
        else:
            loaded.warnings.append("GNU_STACK 标记为可执行，NX 未启用，栈上数据可能可执行")
    else:
        loaded.warnings.append("未找到 GNU_STACK，NX 状态无法确认")
    if any("__stack_chk_fail" in n or "__stack_chk_guard" in n for n in all_names):
        protections.append("Stack Canary")
    if any(n.endswith("_chk") for n in all_names):
        protections.append("FORTIFY")

    entry = int(eh["e_entry"])
    info = BinaryInfo(
        path=path,
        sha256=sha256,
        file_type="elf",
        arch=arch,
        bits=bits,
        endianness=endianness,
        is_pie=is_pie,
        entry_point=entry,
        sections=sections,
        protections=protections,
        size=len(data),
        image_base=0,
    )
    loaded.info = info
    return loaded


# ---------------------------------------------------------------------------
# PE


_PE_MACHINE = {
    0x8664: "x86_64",
    0x014C: "x86",
    0xAA64: "aarch64",
    0x01C0: "arm",
    0x01C4: "arm",
    0x01C2: "arm",
    0x5064: "riscv",
}


def _load_pe(path: str, data: bytes, sha256: str) -> LoadedBinary:
    from .model import BinaryInfo

    if pefile is None:
        raise BinaryLoadError("pefile 未安装，无法解析 PE")
    try:
        pe = pefile.PE(data=data, fast_load=False)
    except Exception as exc:
        raise BinaryLoadError(f"PE 解析失败: {exc}") from exc
    machine = int(pe.FILE_HEADER.Machine)
    arch = _PE_MACHINE.get(machine)
    if arch is None:
        raise BinaryLoadError(f"不支持的 PE 架构: 0x{machine:x}")
    opt = pe.OPTIONAL_HEADER
    bits = 64 if opt.Magic == 0x20B else 32
    loaded = LoadedBinary.__new__(LoadedBinary)
    loaded.data = data
    loaded.info = None
    loaded.segments = []
    loaded.symbols = []
    loaded.raw_symbols = []
    loaded.imports = {}
    loaded.got_names = {}
    loaded.plt_map = {}
    loaded.function_names = {}
    loaded.section_meta = []
    loaded.image_base = int(opt.ImageBase)
    loaded.warnings = []

    for sec in pe.sections:
        name = sec.Name.rstrip(b"\x00").decode("utf-8", errors="replace")
        va = loaded.image_base + int(sec.VirtualAddress)
        vsize = int(sec.Misc_VirtualSize)
        rsize = int(sec.SizeOfRawData)
        chars = int(sec.Characteristics)
        executable = bool(chars & 0x20000000)
        writable = bool(chars & 0x80000000)
        readable = bool(chars & 0x40000000)
        flags = "".join(c for c, b in (("R", readable), ("W", writable), ("X", executable)) if b)
        loaded.segments.append(
            Segment(
                name=name,
                vaddr=va,
                file_offset=int(sec.PointerToRawData),
                filesz=rsize,
                memsz=max(vsize, rsize),
                readable=readable,
                writable=writable,
                executable=executable,
                flags=flags,
            )
        )
        loaded.section_meta.append(
            {
                "name": name,
                "address": va,
                "size": max(vsize, rsize),
                "flags": flags,
                "file_offset": int(sec.PointerToRawData),
                "file_size": rsize,
                "type": "section",
            }
        )

    # imports (IAT and delay-load slots)
    for attr in ("DIRECTORY_ENTRY_IMPORT", "DIRECTORY_ENTRY_DELAY_IMPORT"):
        for entry in getattr(pe, attr, []) or []:
            dll = (entry.dll or b"").decode("utf-8", errors="ignore")
            for imp in entry.imports:
                if imp.name:
                    name = imp.name.decode("utf-8", errors="ignore")
                else:
                    name = f"ord_{imp.ordinal}"
                slot = int(imp.address)
                loaded.got_names[slot] = name
                loaded.imports[slot] = name

    # exports
    seen: set[tuple[int, str]] = set()
    try:
        for exp_entry in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            if exp_entry.name:
                name = exp_entry.name.decode("utf-8", errors="ignore")
                addr = loaded.image_base + int(exp_entry.address)
                sym = Symbol(name, addr, 0, "func", True, True, True, "export", "export")
                loaded.raw_symbols.append(sym)
                if (addr, name) not in seen:
                    seen.add((addr, name))
                    loaded.symbols.append(sym)
    except Exception:
        pass

    # COFF symbols (best effort; many PEs are stripped)
    if hasattr(pe, "COFF_SYMBOLS"):
        sec_ranges = [(s.vaddr, s.vaddr + max(s.memsz, s.filesz), s.executable) for s in loaded.segments]
        try:
            for csym in pe.COFF_SYMBOLS:
                raw_name = getattr(csym, "name", b"")
                name = raw_name.decode("utf-8", errors="ignore").lstrip("_") if isinstance(raw_name, bytes) else str(raw_name)
                if not name or name.startswith("."):
                    continue
                secidx = int(getattr(csym, "sectionNumber", 0) or 0)
                if secidx <= 0 or secidx > len(loaded.segments):
                    continue
                seg = loaded.segments[secidx - 1]
                addr = seg.vaddr + int(getattr(csym, "value", 0) or 0)
                is_exec = any(lo <= addr < hi and ex for lo, hi, ex in sec_ranges)
                if not is_exec:
                    continue
                is_func = (int(getattr(csym, "type", 0) or 0) & 0x20) != 0  # IMAGE_SYM_DTYPE_FUNCTION
                sym = Symbol(name, addr, 0, "func" if is_func else "other", is_func, True, True, "external", "coff")
                loaded.raw_symbols.append(sym)
                if is_func and (addr, name) not in seen:
                    seen.add((addr, name))
                    loaded.symbols.append(sym)
        except Exception:
            pass

    protections: list[str] = []
    dllchars = int(opt.DllCharacteristics)
    if dllchars & 0x0040:
        protections.append("ASLR")
    if dllchars & 0x0100:
        protections.append("DEP/NX")
    if dllchars & 0x0400:
        protections.append("CFG")
    if dllchars & 0x0080:
        protections.append("High-Entropy VA")
    try:
        lc = getattr(pe, "DIRECTORY_ENTRY_LOAD_CONFIG", None)
        if lc is not None:
            for field_name in ("SecurityCookie", "security_cookie"):
                cookie = getattr(lc.struct, field_name, 0)
                if cookie:
                    protections.append("Stack Canary")
                    break
            else:
                if int(getattr(lc.struct, "SecurityCookie", 0) or 0):
                    protections.append("Stack Canary")
    except Exception:
        pass
    all_names = {s.name for s in loaded.raw_symbols} | set(loaded.got_names.values())
    if "Stack Canary" not in protections and any("security_cookie" in n.lower() or "security_check_cookie" in n.lower() for n in all_names):
        protections.append("Stack Canary")

    info = BinaryInfo(
        path=path,
        sha256=sha256,
        file_type="pe",
        arch=arch,
        bits=bits,
        endianness="little",
        is_pie=bool(dllchars & 0x0040),
        entry_point=loaded.image_base + int(opt.AddressOfEntryPoint),
        sections=[dict(s) for s in loaded.section_meta],
        protections=protections,
        size=len(data),
        image_base=loaded.image_base,
    )
    loaded.info = info
    return loaded


# ---------------------------------------------------------------------------
# Mach-O


_MACHO_CPU = {
    0x01000007: "x86_64",
    7: "x86",
    0x0100000C: "aarch64",
    12: "arm",
}


def _parse_cstr(buf: bytes) -> str:
    return buf.split(b"\x00", 1)[0].decode("utf-8", errors="ignore")


def _load_macho(path: str, data: bytes, sha256: str) -> LoadedBinary:
    from .model import BinaryInfo

    if MachO is None:
        raise BinaryLoadError("macholib 未安装，无法解析 Mach-O")
    try:
        macho = MachO(path, allow_unknown_load_commands=True)
    except Exception as exc:
        raise BinaryLoadError(f"Mach-O 解析失败: {exc}") from exc
    if not macho.headers:
        raise BinaryLoadError("Mach-O 中没有可用架构")
    headers = macho.headers
    hdr0 = headers[0]
    slice_offset = int(getattr(hdr0, "offset", 0) or 0)
    header = hdr0.header
    magic_raw = data[slice_offset : slice_offset + 4]
    is64 = magic_raw in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf")
    endian = "little" if magic_raw in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe") else "big"
    e = "<" if endian == "little" else ">"
    cputype = int(getattr(header, "cputype", 0))
    arch = _MACHO_CPU.get(cputype)
    if arch is None:
        raise BinaryLoadError(f"不支持的 Mach-O CPU 类型: 0x{cputype:x}")
    bits = 64 if is64 else 32
    loaded = LoadedBinary.__new__(LoadedBinary)
    loaded.data = data
    loaded.info = None
    loaded.segments = []
    loaded.symbols = []
    loaded.raw_symbols = []
    loaded.imports = {}
    loaded.got_names = {}
    loaded.plt_map = {}
    loaded.function_names = {}
    loaded.section_meta = []
    loaded.image_base = 0
    loaded.warnings = []
    if len(headers) > 1:
        loaded.warnings.append(f"Fat/Universal Mach-O 包含 {len(headers)} 个架构，仅分析首个 slice（{arch} {bits}-bit）")

    pos = slice_offset + (32 if is64 else 28)
    ncmds = int(getattr(header, "ncmds", 0))
    filetype = int(getattr(header, "filetype", 0))
    flags = int(getattr(header, "flags", 0))
    entryoff: int | None = None
    text_vmaddr: int | None = None
    symtab_info = None
    dysymtab = None
    indirect_syms: list[int] = []
    macho_sections: list[dict] = []

    for _ in range(ncmds):
        if pos + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack_from(e + "II", data, pos)
        if cmdsize < 8 or pos + cmdsize > len(data):
            break
        if cmd in (0x19, 0x1) and cmdsize >= (72 if cmd == 0x19 else 56):
            if cmd == 0x19:
                segname = _parse_cstr(data[pos + 8 : pos + 24])
                vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, sflags = struct.unpack_from(e + "QQQQIIII", data, pos + 24)
                sect_pos = pos + 72
                sect_size = 80
            else:
                segname = _parse_cstr(data[pos + 8 : pos + 24])
                vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, sflags = struct.unpack_from(e + "IIIIIIII", data, pos + 24)
                sect_pos = pos + 56
                sect_size = 68
            readable, writable, executable = bool(initprot & 1), bool(initprot & 2), bool(initprot & 4)
            seg_flags = "".join(c for c, b in (("R", readable), ("W", writable), ("X", executable)) if b)
            if segname == "__TEXT":
                text_vmaddr = vmaddr
            if segname != "__PAGEZERO" and (filesize or vmsize):
                loaded.segments.append(
                    Segment(
                        name=segname,
                        vaddr=vmaddr,
                        file_offset=slice_offset + fileoff,
                        filesz=filesize,
                        memsz=vmsize,
                        readable=readable,
                        writable=writable,
                        executable=executable,
                        flags=seg_flags,
                    )
                )
            for si in range(nsects):
                sp = sect_pos + si * sect_size
                if sp + sect_size > pos + cmdsize:
                    break
                if cmd == 0x19:
                    sectname = _parse_cstr(data[sp : sp + 16])
                    s_segname = _parse_cstr(data[sp + 16 : sp + 32])
                    s_addr, s_size, s_offset, s_align, s_reloff, s_nreloc, s_flags, s_res1, s_res2, s_res3 = struct.unpack_from(e + "QQIIIIIIII", data, sp + 32)
                else:
                    sectname = _parse_cstr(data[sp : sp + 16])
                    s_segname = _parse_cstr(data[sp + 16 : sp + 32])
                    s_addr, s_size, s_offset, s_align, s_reloff, s_nreloc, s_flags, s_res1, s_res2 = struct.unpack_from(e + "IIIIIIIII", data, sp + 32)
                    s_res3 = 0
                sec_flags = "".join(c for c, b in (("R", readable), ("W", writable), ("X", executable)) if b)
                meta = {
                    "name": sectname,
                    "segment": s_segname,
                    "address": s_addr,
                    "size": s_size,
                    "flags": sec_flags,
                    "file_offset": slice_offset + s_offset,
                    "file_size": s_size,
                    "type": "section",
                    "section_type": s_flags & 0xFF,
                    "reserved1": s_res1,
                    "reserved2": s_res2,
                }
                loaded.section_meta.append(meta)
                macho_sections.append(meta)
                if s_segname and s_segname != "__PAGEZERO" and s_size:
                    # Sections can refine segment permissions (e.g. __TEXT,__text).
                    pass
        elif cmd == 0x2 and cmdsize >= 24:  # LC_SYMTAB
            symtab_info = struct.unpack_from(e + "IIII", data, pos + 8)
        elif cmd == 0xB and cmdsize >= 80:  # LC_DYSYMTAB
            vals = struct.unpack_from(e + "18I", data, pos + 8)
            dysymtab = vals
            indirectsymoff, nindirectsyms = vals[12], vals[13]
            indirect_syms = list(struct.unpack_from(e + f"{nindirectsyms}I", data, slice_offset + indirectsymoff)) if nindirectsyms and slice_offset + indirectsymoff + 4 * nindirectsyms <= len(data) else []
        elif cmd == 0x80000028 and cmdsize >= 24:  # LC_MAIN
            entryoff = struct.unpack_from(e + "Q", data, pos + 8)[0]
        pos += cmdsize

    # nlist symbols
    sym_entries: list[tuple[str, int, int, int]] = []  # name, n_type, n_sect, value
    if symtab_info is not None:
        symoff, nsyms, stroff, strsize = symtab_info
        str_base = slice_offset + stroff
        str_end = min(len(data), str_base + strsize)
        ent_size = 16 if is64 else 12
        for i in range(nsyms):
            p = slice_offset + symoff + i * ent_size
            if p + ent_size > len(data):
                break
            if is64:
                n_strx, n_type, n_sect, n_desc, n_value = struct.unpack_from(e + "IBBHQ", data, p)
            else:
                n_strx, n_type, n_sect, n_desc, n_value = struct.unpack_from(e + "IBBHI", data, p)
            if n_type & 0xE0:  # N_STAB debug symbol
                continue
            name = ""
            if n_strx and str_base + n_strx < str_end:
                end = data.find(b"\x00", str_base + n_strx, str_end)
                if end < 0:
                    end = str_end
                name = data[str_base + n_strx : end].decode("utf-8", errors="ignore")
            name = _clean_macho_name(name)
            if not name:
                continue
            sym_entries.append((name, n_type, n_sect, int(n_value)))
            defined = (n_type & 0x0E) == 0x0E and int(n_value) != 0
            exported = bool(n_type & 0x01)
            if defined:
                in_exec = any(s.vaddr <= n_value < s.vaddr + max(s.memsz, s.filesz) and s.executable for s in loaded.segments)
                if in_exec:
                    sym = Symbol(name, int(n_value), 0, "func", True, True, exported, "external" if exported else "local", "symtab")
                    loaded.symbols.append(sym)
                    loaded.raw_symbols.append(sym)
            elif (n_type & 0x0E) == 0x00:
                loaded.imports[0] = name
                if name not in loaded.got_names.values():
                    pass

    # indirect symbol table -> lazy/non-lazy pointers -> stubs (x86_64)
    if sym_entries and indirect_syms:
        cursor = 0
        pointer_slots: dict[int, str] = {}
        stub_ranges: list[tuple[int, int, int]] = []
        for meta in macho_sections:
            stype = meta.get("section_type", 0)
            count = 0
            if stype in (0x6, 0x7):  # NON_LAZY / LAZY symbol pointers
                count = int(meta["reserved2"]) if meta["reserved2"] else meta["size"] // (bits // 8)
                if meta["reserved1"]:
                    cursor = int(meta["reserved1"])
                for i in range(count):
                    idx_pos = cursor + i
                    if idx_pos < len(indirect_syms):
                        sym_idx = indirect_syms[idx_pos]
                        if sym_idx & 0xC0000000:
                            continue
                        if sym_idx < len(sym_entries):
                            name = sym_entries[sym_idx][0]
                            slot = meta["address"] + i * (bits // 8)
                            pointer_slots[slot] = name
                            loaded.got_names[slot] = name
                cursor += count
            elif stype == 0x8:  # S_SYMBOL_STUBS
                stub_size = int(meta["reserved1"]) or 6
                count = int(meta["reserved2"])
                start = int(meta["address"])
                # The indirect symbol entries for stubs follow pointer sections.
                for i in range(count):
                    idx_pos = cursor + i
                    if idx_pos < len(indirect_syms):
                        sym_idx = indirect_syms[idx_pos]
                        if sym_idx & 0xC0000000 or sym_idx >= len(sym_entries):
                            continue
                        name = sym_entries[sym_idx][0]
                        loaded.plt_map[start + i * stub_size] = name
                cursor += count
                stub_ranges.append((start, count, stub_size))

    is_pie = bool(flags & 0x200000)
    protections: list[str] = []
    if is_pie:
        protections.append("PIE")
    writable_exec = any(s.writable and s.executable for s in loaded.segments)
    if not writable_exec:
        protections.append("NX")
    else:
        loaded.warnings.append("存在可写且可执行段，NX 未启用")
    all_names = {s.name for s in loaded.raw_symbols} | set(loaded.got_names.values())
    if any("__stack_chk_fail" in n or "__stack_chk_guard" in n for n in all_names):
        protections.append("Stack Canary")
    if any(n.startswith("__objc_") or n in ("objc_msgSend",) for n in all_names):
        protections.append("ObjC")

    if entryoff is not None and text_vmaddr is not None:
        entry = text_vmaddr + int(entryoff)
    else:
        entry = next((s.address for s in loaded.symbols if s.name in ("main", "start", "_start")), None)
        if entry is None:
            entry = next((s.vaddr for s in loaded.segments if s.executable), None)

    info = BinaryInfo(
        path=path,
        sha256=sha256,
        file_type="macho",
        arch=arch,
        bits=bits,
        endianness=endian,
        is_pie=is_pie,
        entry_point=int(entry) if entry is not None else None,
        sections=[dict(s) for s in loaded.section_meta],
        protections=protections,
        size=len(data),
        image_base=0,
    )
    loaded.info = info
    return loaded


# ---------------------------------------------------------------------------
# Import trampoline scanning (after a capstone engine exists)


def finish_import_maps(loaded: LoadedBinary, disasm: DisasmEngine) -> None:
    """Scan PLT / PE thunk stubs to map call targets to import names."""
    info = loaded.info
    bits = info.bits  # type: ignore[attr-defined]
    plt_sections = [
        s
        for s in loaded.section_meta
        if s["name"].startswith(".plt") or s["name"] in (".iplt", ".glink")
    ]
    if info.file_type == "elf":  # type: ignore[attr-defined]
        for sec in plt_sections:
            raw = loaded.read_vaddr(sec["address"], sec["size"])
            if not raw:
                continue
            try:
                insns = disasm.decode(raw, sec["address"])
            except Exception:
                continue
            marker: int | None = None
            for insn in insns:
                if insn.mnemonic in ("endbr64", "endbr32", "bti"):
                    marker = insn.address
                    continue
                addr = loaded._memory_effective_address(insn, 0, bits)
                if insn.mnemonic in ("jmp", "b", "br") and addr is not None and addr in loaded.got_names:
                    name = loaded.got_names[addr]
                    loaded.plt_map[insn.address] = name
                    if marker is not None and insn.address - marker <= 16:
                        loaded.plt_map[marker] = name
                    marker = None
                elif insn.mnemonic == "push" or insn.mnemonic in ("jmp", "b", "br"):
                    marker = None
    elif info.file_type == "pe":  # type: ignore[attr-defined]
        # PE x64: call thunk -> jmp qword ptr [rip+iat]. PE x86: jmp dword ptr [iat].
        scanned = 0
        for seg in loaded.segments:
            if not seg.executable or not seg.filesz:
                continue
            raw = loaded.data[seg.file_offset : seg.file_offset + seg.filesz]
            if scanned + len(raw) > 4_000_000:
                raw = raw[: max(0, 4_000_000 - scanned)]
            scanned += len(raw)
            if not raw:
                continue
            try:
                insns = disasm.decode(raw, seg.vaddr)
            except Exception:
                continue
            for insn in insns:
                if insn.mnemonic not in ("jmp", "call"):
                    continue
                addr = loaded._memory_effective_address(insn, 0, bits)
                if addr is not None and addr in loaded.got_names:
                    loaded.plt_map[insn.address] = loaded.got_names[addr]
    elif info.file_type == "macho":  # type: ignore[attr-defined]
        # Stub address -> symbol mapping came from the indirect symbol table.
        # Verify x86_64 stubs through their RIP-relative pointer jump.
        for meta in loaded.section_meta:
            if meta.get("section_type") != 0x8:
                continue
            start = meta["address"]
            stubs = [a for a in loaded.plt_map if start <= a < start + meta["size"]]
            if not stubs:
                continue
            raw = loaded.read_vaddr(start, meta["size"])
            try:
                insns = disasm.decode(raw, start)
            except Exception:
                continue
            stub_starts = set(stubs)
            for insn in insns:
                if insn.mnemonic != "jmp":
                    continue
                addr = loaded._memory_effective_address(insn, 0, bits)
                # The mapped stub start is authoritative; if the pointer target
                # is a got slot, prefer its symbol name.
                name = loaded.got_names.get(addr) if addr is not None else None
                if name:
                    for candidate in sorted(stub_starts):
                        if candidate <= insn.address < candidate + 32:
                            loaded.plt_map[candidate] = name
                            break


# ---------------------------------------------------------------------------
# Packer / SMC hints


def detect_packer_hints(loaded: LoadedBinary, rules: dict) -> list[str]:
    """Return human-readable warnings; never try to unpack or bypass."""
    info = loaded.info
    warnings: list[str] = []
    patterns = rules.get("section_name_patterns", []) or []
    hits: list[str] = []
    for sec in loaded.section_meta:
        lname = sec.get("name", "").lower()
        for rule in patterns:
            pat = str(rule.get("pattern", "")).lower()
            if pat and (pat in lname):
                hits.append(f"{sec.get('name')} ({rule.get('name', 'packer')})")
                break
    if hits:
        warnings.append("疑似加壳节名: " + ", ".join(hits[:6]))
    rwx = [s for s in loaded.segments if s.writable and s.executable]
    if rwx:
        warnings.append("存在可写且可执行的内存段，可能为加壳/SMC/自修改代码")
    # High entropy sections (only meaningful for reasonably sized sections).
    entropy_threshold = float(rules.get("entropy_threshold", 7.2))
    min_size = int(rules.get("entropy_min_size", 4096))
    high_entropy: list[str] = []
    for sec in loaded.section_meta:
        if sec.get("size", 0) < min_size or sec.get("size", 0) > 64 * 1024 * 1024:
            continue
        off = sec.get("file_offset", 0)
        raw = loaded.data[off : off + sec.get("file_size", sec["size"])]
        if len(raw) < min_size:
            continue
        ent = _shannon_entropy(raw)
        if ent >= entropy_threshold:
            high_entropy.append(f"{sec.get('name')}={ent:.2f}")
    if high_entropy:
        warnings.append("高熵节（可能压缩/加密，也可能是正常资源）: " + ", ".join(high_entropy[:6]))
    entry = info.entry_point  # type: ignore[attr-defined]
    if entry is not None and loaded.segments and not loaded.is_executable_address(entry):
        warnings.append(f"入口点 0x{entry:x} 不在可执行段内，入口可能被加壳器重定向")
    if not warnings:
        return []
    return ["检测到加壳/SMC 特征，分析可能失效：" + "；".join(warnings)]


# ---------------------------------------------------------------------------
# Public loader


def load_binary(path: str, disasm: DisasmEngine | None = None) -> LoadedBinary:
    p = Path(path)
    if not p.is_file():
        raise BinaryLoadError(f"文件不存在: {path}")
    try:
        data = p.read_bytes()
    except OSError as exc:
        raise BinaryLoadError(f"无法读取文件: {exc}") from exc
    if len(data) < 16:
        raise BinaryLoadError("文件过小，无法识别为 ELF/PE/Mach-O")
    fmt = detect_format(data)
    if fmt is None:
        raise BinaryLoadError("无法识别文件格式（仅支持 ELF / PE / Mach-O）")
    sha256 = hashlib.sha256(data).hexdigest()
    if fmt == "elf":
        loaded = _load_elf(str(p), data, sha256)
    elif fmt == "pe":
        loaded = _load_pe(str(p), data, sha256)
    else:
        loaded = _load_macho(str(p), data, sha256)
    if disasm is None:
        disasm = DisasmEngine(loaded.info.arch, loaded.info.bits, loaded.info.endianness)  # type: ignore[attr-defined]
    finish_import_maps(loaded, disasm)
    return loaded


def make_disasm(loaded: LoadedBinary) -> DisasmEngine:
    info = loaded.info
    return DisasmEngine(info.arch, info.bits, info.endianness)  # type: ignore[attr-defined]
