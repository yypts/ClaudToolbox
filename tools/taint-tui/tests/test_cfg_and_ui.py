from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from taint_tui.core.binary_loader import load_binary, make_disasm
from taint_tui.core.config import AppConfig
from taint_tui.core.func_detect import build_function_cfg, detect_functions
from tests.conftest import SAMPLES


def test_cfg_blocks_and_edges_for_branch():
    loaded = load_binary(str(SAMPLES / "branch"))
    disasm = make_disasm(loaded)
    funcs = detect_functions(loaded, disasm)
    main = next(f for f in funcs if f.name == "main")
    cfg, insns = build_function_cfg(loaded, disasm, main)
    assert len(cfg.blocks) >= 4
    kinds = {e.kind for b in cfg.blocks for e in b.edges}
    assert {"branch_taken", "fallthrough", "jump", "return"} <= kinds
    reachable = cfg.reachable_blocks()
    assert len(reachable) >= 4
    cond = next(b for b in cfg.blocks if b.terminator and b.terminator.is_conditional_jump())
    assert any(e.kind == "branch_taken" and e.target in {b.start for b in cfg.blocks} for e in cond.edges)
    assert any(call["name"] == "read" for b in cfg.blocks for call in b.calls)


def test_packer_hints_warning_without_unpacking():
    from types import SimpleNamespace
    from taint_tui.core.binary_loader import detect_packer_hints

    info = SimpleNamespace(entry_point=0x1234)
    loaded = SimpleNamespace(
        info=info,
        section_meta=[{"name": ".upx0", "size": 8, "file_offset": 0, "file_size": 8}],
        segments=[SimpleNamespace(writable=True, executable=True)],
        data=b"A" * 8,
        is_executable_address=lambda a: False,
    )
    warnings = detect_packer_hints(loaded, {"section_name_patterns": [{"pattern": "upx", "name": "UPX"}]})
    assert warnings and "检测到加壳/SMC 特征，分析可能失效" in warnings[0]
    assert "UPX" in warnings[0]
