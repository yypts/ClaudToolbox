from __future__ import annotations

from pathlib import Path

import pytest

from taint_tui.core.binary_loader import BinaryLoadError, load_binary, make_disasm
from taint_tui.core.func_detect import detect_functions
from tests.conftest import SAMPLES


def test_elf_metadata_and_symbols():
    loaded = load_binary(str(SAMPLES / "read_ret"))
    info = loaded.info
    assert info.file_type == "elf"
    assert info.arch == "x86_64"
    assert info.bits == 64
    assert info.endianness == "little"
    assert info.is_pie is False
    assert len(info.sha256) == 64
    assert info.entry_point and info.entry_point > 0
    assert "NX" in info.protections
    assert any("RELRO" in p for p in info.protections)
    assert any(s["name"] == ".text" for s in info.sections)
    assert loaded.read_vaddr(0x400000, 4) == b"\x7fELF"
    main = next(s for s in loaded.symbols if s.name == "main")
    assert main.is_func and main.size > 0


def test_plt_and_import_resolution():
    loaded = load_binary(str(SAMPLES / "read_ret"))
    disasm = make_disasm(loaded)
    main = next(s for s in loaded.symbols if s.name == "main")
    insns = disasm.decode(loaded.read_vaddr(main.address, main.size), main.address)
    calls = [i for i in insns if i.is_call()]
    assert calls
    rt = loaded.resolve_call_target(calls[0])
    assert rt.kind == "import"
    assert rt.name == "read"
    assert "read" in loaded.imports.values()


def test_disasm_uses_detail_operands():
    loaded = load_binary(str(SAMPLES / "system_arg"))
    disasm = make_disasm(loaded)
    main = next(s for s in loaded.symbols if s.name == "main")
    insns = disasm.decode(loaded.read_vaddr(main.address, main.size), main.address)
    mov = next(i for i in insns if i.mnemonic == "mov" and i.op_str.startswith("edx"))
    assert mov.operands[1].kind == "imm"
    assert mov.operands[1].imm == 0x100
    lea = next(i for i in insns if i.mnemonic == "lea")
    assert lea.operands[1].kind == "mem"
    assert lea.operands[1].mem_base == "rbp"
    assert lea.operands[1].mem_disp < 0


def test_function_boundaries_and_call_graph():
    loaded = load_binary(str(SAMPLES / "cross_func"))
    disasm = make_disasm(loaded)
    funcs = detect_functions(loaded, disasm)
    by_name = {f.name: f for f in funcs}
    assert "main" in by_name and "helper" in by_name
    assert by_name["main"].confidence == "high"
    assert "read" in by_name["main"].calls
    assert "helper" in by_name["main"].calls
    assert "main" in by_name["helper"].called_by
    assert by_name["helper"].address < by_name["main"].address


def test_invalid_and_unsupported_files(tmp_path):
    bad = tmp_path / "not-a-binary"
    bad.write_bytes(b"hello world, definitely not a binary")
    with pytest.raises(BinaryLoadError):
        load_binary(str(bad))
    with pytest.raises(BinaryLoadError):
        load_binary(str(tmp_path / "missing"))
