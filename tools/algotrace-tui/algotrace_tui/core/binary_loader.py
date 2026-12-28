"""Binary format recognition and metadata extraction.

Only metadata and section bytes are read.  The loader never maps, launches or
imports anything from the target file.
"""

from __future__ import annotations

import hashlib
import math
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .model import BinaryInfo


class BinaryLoadError(ValueError):
    pass


@dataclass
class Section:
    name: str
    va: int
    vsize: int
    offset: int
    size: int
    data: bytes
    executable: bool = False
    writable: bool = False
    readable: bool = False
    entropy: float = 0.0


@dataclass
class Symbol:
    name: str
    address: int
    size: int = 0
    kind: str = "func"  # func / object / notype
    binding: str = "global"


@dataclass
class ImportSymbol:
    name: str
    address: int = 0  # IAT/GOT slot if known
    library: str = ""


@dataclass
class BinaryImage:
    path: str
    raw: bytes
    info: BinaryInfo
    sections: list[Section] = field(default_factory=list)
    symbols: list[Symbol] = field(default_factory=list)
    imports: list[ImportSymbol] = field(default_factory=list)
    got_symbols: dict[int, str] = field(default_factory=dict)
    reloc_symbols: dict[int, str] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)

    # ------------------------------------------------------------- lookups
    def section_for_va(self, va: int) -> Section | None:
        for section in self.sections:
            if section.va <= va < section.va + max(section.vsize, section.size):
                return section
        return None

    def section_name(self, va: int) -> str:
        section = self.section_for_va(va)
        return section.name if section else "?"

    def read_va(self, va: int, size: int) -> bytes | None:
        section = self.section_for_va(va)
        if section is None:
            return None
        delta = va - section.va
        if delta < 0 or delta >= len(section.data):
            # .bss / .tbss: known zero-filled range
            if size and delta < max(section.vsize, section.size):
                available = min(size, max(section.vsize, section.size) - delta)
                return b"\x00" * max(available, 0)
            return None
        return section.data[delta : delta + size]

    def read_cstring(self, va: int, max_len: int = 256) -> bytes | None:
        section = self.section_for_va(va)
        if section is None:
            return None
        delta = va - section.va
        if delta < 0 or delta >= len(section.data):
            return None
        chunk = section.data[delta : delta + max_len]
        end = chunk.find(b"\x00")
        if end >= 0:
            return chunk[:end]
        return chunk

    def section_data(self, va: int, size: int) -> bytes | None:
        return self.read_va(va, size)

    def symbols_at(self, address: int) -> list[Symbol]:
        return [s for s in self.symbols if s.address == address]

    def symbol_name(self, address: int) -> str | None:
        exact = [s for s in self.symbols if s.address == address]
        if exact:
            return min(exact, key=lambda s: (s.kind != "func", -len(s.name))).name
        return None

    def symbol_for_va(self, address: int) -> Symbol | None:
        containing = [
            s for s in self.symbols
            if s.size and s.address <= address < s.address + s.size and s.kind == "func"
        ]
        if containing:
            return max(containing, key=lambda s: s.address)
        return None

    def object_symbol_near(self, address: int, window: int = 32) -> Symbol | None:
        candidates = [
            s for s in self.symbols
            if s.kind == "object" and s.address <= address < s.address + max(s.size, window)
        ]
        if candidates:
            return max(candidates, key=lambda s: s.address)
        return None

    def is_executable_address(self, address: int) -> bool:
        section = self.section_for_va(address)
        return bool(section and section.executable)

    def is_data_address(self, address: int) -> bool:
        section = self.section_for_va(address)
        if section is None:
            return False
        return section.name in {".rodata", ".data", ".data.rel.ro", ".rdata", ".rdata$r", "__data", "__const", ".bss", "__cstring"} or (
            not section.executable and section.readable
        )


# ---------------------------------------------------------------------------
# helpers

def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    length = len(data)
    entropy = 0.0
    for count in counts:
        if count:
            p = count / length
            entropy -= p * math.log2(p)
    return entropy


def _hex_int(value: Any) -> int:
    return int(value) if value is not None else 0


def _detect_format(raw: bytes) -> str:
    if raw.startswith(b"\x7fELF"):
        return "elf"
    if raw.startswith(b"MZ"):
        try:
            offset = struct.unpack_from("<I", raw, 0x3C)[0]
            if raw[offset : offset + 4] == b"PE\x00\x00":
                return "pe"
        except Exception:
            pass
    if raw[:4] in {
        b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca", b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca",
    }:
        return "macho"
    return "unknown"


# ---------------------------------------------------------------------------
# ELF

def _load_elf(path: str, raw: bytes) -> BinaryImage:
    from elftools.elf.elffile import ELFFile
    from elftools.elf.relocation import RelocationSection
    from elftools.elf.sections import SymbolTableSection

    import io

    elf = ELFFile(io.BytesIO(raw))
    machine = {
        "EM_X86_64": "x86_64", "EM_386": "x86", "EM_ARM": "arm", "EM_AARCH64": "aarch64",
        "EM_MIPS": "mips", "EM_RISCV": "riscv", "EM_PPC": "ppc", "EM_PPC64": "ppc64",
        "EM_SPARC": "sparc",
    }.get(str(elf.header.get("e_machine", "")), "unknown")
    bits = int(elf.elfclass)
    endianness = "little" if elf.little_endian else "big"
    entry = int(elf.header.get("e_entry", 0)) or None

    sections: list[Section] = []
    for sec in elf.iter_sections():
        sh = sec.header
        name = str(sh.get("sh_name", ""))
        try:
            name = sec.name
        except Exception:
            pass
        sec_type = str(sh.get("sh_type", ""))
        flags = int(sh.get("sh_flags", 0))
        offset = int(sh.get("sh_offset", 0))
        size = int(sh.get("sh_size", 0))
        va = int(sh.get("sh_addr", 0))
        vsize = size
        data = b"" if sec_type == "SHT_NOBITS" else raw[offset : offset + size]
        section = Section(
            name=name, va=va, vsize=vsize, offset=offset, size=size, data=data,
            executable=bool(flags & 0x4), writable=bool(flags & 0x1), readable=bool(flags & 0x2),
            entropy=shannon_entropy(data[:65536]),
        )
        sections.append(section)

    info_sections = [
        {
            "name": s.name, "address": s.va, "size": s.size, "offset": s.offset,
            "executable": s.executable, "writable": s.writable, "entropy": round(s.entropy, 3),
        }
        for s in sections
        if s.name
    ]

    symbols: list[Symbol] = []
    got_symbols: dict[int, str] = {}
    reloc_symbols: dict[int, str] = {}
    imports: list[ImportSymbol] = []
    seen_imports: set[str] = set()

    for sec in elf.iter_sections():
        if isinstance(sec, SymbolTableSection):
            for sym in sec.iter_symbols():
                name = sym.name
                if not name:
                    continue
                st = sym.entry.st_info
                kind_code = st.type if hasattr(st, "type") else str(st).split(":")[-1]
                kind = {"STT_FUNC": "func", "STT_OBJECT": "object"}.get(str(kind_code), "notype")
                binding = str(st.bind) if hasattr(st, "bind") else "global"
                address = int(sym.entry.st_value)
                if kind == "func" or kind == "object":
                    symbols.append(Symbol(name=name, address=address, size=int(sym.entry.st_size), kind=kind, binding=binding))
        if isinstance(sec, RelocationSection):
            linked = sec.header.get("sh_link")
            symtab = elf.get_section(linked) if linked is not None else None
            for rel in sec.iter_relocations():
                info = int(rel.entry.get("r_info", 0))
                sym_index = info >> 32 if bits == 64 else info >> 8
                name = ""
                if isinstance(symtab, SymbolTableSection):
                    try:
                        name = symtab.get_symbol(sym_index).name
                    except Exception:
                        name = ""
                if name:
                    addr = int(rel.entry.get("r_offset", 0))
                    got_symbols[addr] = name
                    reloc_symbols[addr] = name
                    if name not in seen_imports:
                        seen_imports.add(name)
                        imports.append(ImportSymbol(name=name, address=addr))

    # Imported (undefined) symbols may exist without relocations in unusual files.
    for symtab_sec in elf.iter_sections():
        if isinstance(symtab_sec, SymbolTableSection):
            for sym in symtab_sec.iter_symbols():
                if sym.name and sym.entry.st_shndx == "SHN_UNDEF":
                    if sym.name not in seen_imports:
                        seen_imports.add(sym.name)
                        imports.append(ImportSymbol(name=sym.name))

    all_names = {s.name for s in symbols} | {i.name for i in imports}
    protections: list[str] = []
    if str(elf.header.get("e_type", "")) in {"ET_DYN", "3"}:  # ET_DYN (PIE/shared)
        protections.append("PIE")
    try:
        gnu_stack = elf.get_section_by_name(".note.GNU-stack")
        _ = gnu_stack
    except Exception:
        pass
    stack_exec = False
    has_gnu_stack = False
    has_relro = False
    for segment in elf.iter_segments():
        ptype = str(segment.header.get("p_type", ""))
        if ptype == "PT_GNU_STACK":
            has_gnu_stack = True
            stack_exec = bool(int(segment.header.get("p_flags", 0)) & 0x1)
        if ptype == "PT_GNU_RELRO":
            has_relro = True
    if has_gnu_stack and not stack_exec:
        protections.append("NX")
    if has_relro:
        full_relro = False
        try:
            dynamic = elf.get_section_by_name(".dynamic")
            if dynamic is not None:
                for tag in dynamic.iter_tags():
                    if str(tag.entry.d_tag) in {"DT_BIND_NOW"}:
                        full_relro = True
                    if str(tag.entry.d_tag) == "DT_FLAGS_1" and int(tag.entry.d_val) & 0x1:
                        full_relro = True
                    if str(tag.entry.d_tag) == "DT_FLAGS" and int(tag.entry.d_val) & 0x8:
                        full_relro = True
        except Exception:
            pass
        protections.append("Full RELRO" if full_relro else "Partial RELRO")
    if "__stack_chk_fail" in all_names or "__stack_chk_fail_local" in all_names:
        protections.append("Stack Canary")
    if not any(s.name == ".symtab" for s in sections):
        protections.append("Stripped")
    if any(s.executable and s.writable for s in sections):
        protections.append("W+X section")
    if any(s.name in {"UPX0", "UPX1", "UPX2"} or "UPX" in s.name.upper() for s in sections):
        protections.append("Packed? (UPX section)")
    if any(s.executable and s.size > 1024 and s.entropy > 7.25 for s in sections):
        protections.append("High-entropy executable section (packed/encrypted?)")

    info = BinaryInfo(
        path=path, sha256=hashlib.sha256(raw).hexdigest(), file_type="elf", arch=machine,
        bits=bits, endianness=endianness, entry_point=entry, sections=info_sections, protections=protections,
    )
    image = BinaryImage(
        path=path, raw=raw, info=info, sections=sections, symbols=symbols, imports=imports,
        got_symbols=got_symbols, reloc_symbols=reloc_symbols,
    )
    for s in sections:
        if s.name in {"UPX0", "UPX1"}:
            image.warnings.append("检测到 UPX 风格节名；工具不脱壳，变换追踪可能失效")
        if s.executable and s.writable:
            image.warnings.append(f"可写且可执行节 {s.name}（SMC/W+X 风险），静态指令可能被运行时改写")
        if s.executable and s.size > 1024 and s.entropy > 7.25:
            image.warnings.append(f"可执行节 {s.name} 熵值 {s.entropy:.2f}，疑似加壳/加密，分析可能失效")
    return image


# ---------------------------------------------------------------------------
# PE

def _load_pe(path: str, raw: bytes) -> BinaryImage:
    import pefile

    pe = pefile.PE(data=raw, fast_load=False)
    machine_map = {
        0x8664: "x86_64", 0x14C: "x86", 0xAA64: "aarch64", 0x1C0: "arm", 0x1C4: "arm",
        0x166: "mips", 0x5064: "riscv",
    }
    machine = machine_map.get(int(pe.FILE_HEADER.Machine), "unknown")
    opt = pe.OPTIONAL_HEADER
    bits = 64 if int(getattr(opt, "Magic", 0)) == 0x20B else 32
    image_base = int(opt.ImageBase)
    entry = image_base + int(opt.AddressOfEntryPoint) or None

    sections: list[Section] = []
    for sec in pe.sections:
        name = sec.Name.rstrip(b"\x00").decode("latin-1", errors="replace")
        va = image_base + int(sec.VirtualAddress)
        vsize = int(sec.Misc_VirtualSize) or int(sec.SizeOfRawData)
        data = sec.get_data()
        characteristics = int(sec.Characteristics)
        sections.append(
            Section(
                name=name, va=va, vsize=vsize, offset=int(sec.PointerToRawData), size=len(data), data=data,
                executable=bool(characteristics & 0x20000000),
                writable=bool(characteristics & 0x80000000),
                readable=bool(characteristics & 0x40000000),
                entropy=shannon_entropy(data[:65536]),
            )
        )

    got_symbols: dict[int, str] = {}
    imports: list[ImportSymbol] = []
    seen: set[str] = set()
    try:
        for entry_desc in pe.DIRECTORY_ENTRY_IMPORT:
            library = entry_desc.dll.decode("latin-1", errors="replace")
            for imp in entry_desc.imports:
                name = imp.name.decode("latin-1", errors="replace") if imp.name else f"ord_{imp.ordinal}"
                address = int(imp.address)
                got_symbols[address] = name
                if name not in seen:
                    seen.add(name)
                    imports.append(ImportSymbol(name=name, address=address, library=library))
    except Exception:
        pass
    symbols: list[Symbol] = []
    try:
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            if exp.name:
                symbols.append(Symbol(name=exp.name.decode("latin-1", errors="replace"), address=image_base + int(exp.address), kind="func"))
    except Exception:
        pass

    protections: list[str] = []
    dll_chars = int(pe.FILE_HEADER.Characteristics)
    if dll_chars & 0x20:  # IMAGE_FILE_DLL
        pass
    if int(opt.DllCharacteristics) & 0x0040:
        protections.append("ASLR")
    if int(opt.DllCharacteristics) & 0x0100:
        protections.append("NX")
    if int(opt.DllCharacteristics) & 0x8000:
        protections.append("CFG")
    if "SecurityCookie" in raw.decode("latin-1", errors="ignore") or any("security_cookie" in n.lower() for n in seen):
        protections.append("Stack Canary (GS)")
    if any(s.executable and s.writable for s in sections):
        protections.append("W+X section")
    if any("UPX" in s.name.upper() for s in sections):
        protections.append("Packed? (UPX section)")
    if any(s.executable and s.size > 1024 and s.entropy > 7.25 for s in sections):
        protections.append("High-entropy executable section (packed/encrypted?)")

    info_sections = [
        {"name": s.name, "address": s.va, "size": s.size, "offset": s.offset,
         "executable": s.executable, "writable": s.writable, "entropy": round(s.entropy, 3)}
        for s in sections
    ]
    info = BinaryInfo(path=path, sha256=hashlib.sha256(raw).hexdigest(), file_type="pe", arch=machine, bits=bits,
                      endianness="little", entry_point=entry, sections=info_sections, protections=protections)
    image = BinaryImage(path=path, raw=raw, info=info, sections=sections, symbols=symbols, imports=imports, got_symbols=got_symbols)
    for s in sections:
        if s.executable and s.writable:
            image.warnings.append(f"可写且可执行节 {s.name}（SMC/W+X 风险）")
        if s.executable and s.size > 1024 and s.entropy > 7.25:
            image.warnings.append(f"可执行节 {s.name} 熵值 {s.entropy:.2f}，疑似加壳，分析可能失效")
    return image


# ---------------------------------------------------------------------------
# Mach-O (best effort; macholib is used when available)

def _load_macho(path: str, raw: bytes) -> BinaryImage:
    from macholib.MachO import MachO
    from macholib.mach_o import LC_MAIN, LC_SEGMENT, LC_SEGMENT_64

    m = MachO(path)
    if not m.headers:
        raise BinaryLoadError("Mach-O 中没有可解析的 header")
    # Fat binaries: analyse the first slice.
    header = m.headers[0]
    hdr = header.header
    magic = raw[:4]
    is64 = magic in {b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf"}
    endian = "little" if magic in {b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"} else "big"
    cpu = int(hdr.cputype)
    arch = {0x01000007: "x86_64", 7: "x86", 0x0100000C: "aarch64", 12: "arm"}.get(cpu, "unknown")
    bits = 64 if is64 else 32
    image_base = 0
    entry = None
    sections: list[Section] = []
    symbols: list[Symbol] = []
    imports: list[ImportSymbol] = []
    for cmd in header.commands:
        lc = cmd[0]
        lc_cmd = int(getattr(lc, "cmd", 0))
        if lc_cmd in {LC_SEGMENT_64, LC_SEGMENT}:
            segname = getattr(lc, "segname", b"").decode("latin-1", errors="replace").rstrip("\x00")
            vmaddr = int(getattr(lc, "vmaddr", 0))
            vmsize = int(getattr(lc, "vmsize", 0))
            if segname == "__TEXT":
                image_base = vmaddr
            for sec in getattr(lc, "sections", []) or []:
                sectname = sec.sectname.decode("latin-1", errors="replace").rstrip("\x00")
                seg = sec.segname.decode("latin-1", errors="replace").rstrip("\x00")
                offset = int(sec.offset)
                size = int(sec.size)
                addr = int(sec.addr)
                data = raw[offset : offset + size]
                flags = int(sec.flags)
                exec_flag = bool(flags & 0x80000000) or seg == "__TEXT"
                sections.append(
                    Section(
                        name=f"{seg},{sectname}", va=addr, vsize=size, offset=offset, size=size, data=data,
                        executable=exec_flag, writable=seg in {"__DATA", "__DATA_CONST"}, readable=True,
                        entropy=shannon_entropy(data[:65536]),
                    )
                )
        elif lc_cmd == LC_MAIN:
            entry = image_base + int(getattr(lc, "entryoff", 0))
    # macholib's symbol table extraction differs between versions; use
    # nlist parsing only when readily available.
    try:
        for name, nlist in header.symbols:
            addr = int(getattr(nlist, "n_value", 0))
            if addr:
                kind = "func" if int(getattr(nlist, "n_type", 0)) & 0x0E == 0x0E else "object"
                symbols.append(Symbol(name=name, address=addr, kind=kind))
    except Exception:
        pass
    protections: list[str] = []
    if any(s.executable and s.writable for s in sections):
        protections.append("W+X section")
    if any(s.executable and s.size > 1024 and s.entropy > 7.25 for s in sections):
        protections.append("High-entropy executable section (packed/encrypted?)")
    info_sections = [
        {"name": s.name, "address": s.va, "size": s.size, "offset": s.offset,
         "executable": s.executable, "writable": s.writable, "entropy": round(s.entropy, 3)}
        for s in sections
    ]
    info = BinaryInfo(path=path, sha256=hashlib.sha256(raw).hexdigest(), file_type="macho", arch=arch, bits=bits,
                      endianness=endian, entry_point=entry, sections=info_sections, protections=protections)
    return BinaryImage(path=path, raw=raw, info=info, sections=sections, symbols=symbols, imports=imports)


def load_binary(path: str | Path) -> BinaryImage:
    resolved = Path(path).expanduser()
    if not resolved.is_file():
        raise BinaryLoadError(f"目标文件不存在: {resolved}")
    try:
        raw = resolved.read_bytes()
    except OSError as exc:
        raise BinaryLoadError(f"无法读取目标文件: {exc}") from exc
    if not raw:
        raise BinaryLoadError("目标文件为空")
    fmt = _detect_format(raw)
    if fmt == "elf":
        return _load_elf(str(resolved), raw)
    if fmt == "pe":
        return _load_pe(str(resolved), raw)
    if fmt == "macho":
        return _load_macho(str(resolved), raw)
    raise BinaryLoadError("无法识别文件格式（仅支持 ELF / PE / Mach-O）。原始 shellcode 请先放入对应格式容器。")
