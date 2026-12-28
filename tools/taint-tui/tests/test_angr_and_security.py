from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

from taint_tui.taint.angr_enhance import UNAVAILABLE_MESSAGE, AngrResult, angr_available, run_angr_enhancement
from tests.conftest import ROOT


def test_angr_missing_is_explicit_and_never_silent(analyze_sample, config):
    _, _, _, result = analyze_sample("read_ret")
    if angr_available():
        pytest.skip("angr installed; availability-absent branch is environment-specific")
    out = run_angr_enhancement(str(ROOT / "samples" / "read_ret"), result, config)
    assert isinstance(out, AngrResult)
    assert out.status == "unavailable"
    assert out.message == UNAVAILABLE_MESSAGE == "angr 不可用，仅使用静态传播模式"
    assert out.paths == []
    assert any("angr 不可用，仅使用静态传播模式" in line for line in out.logs)


def test_no_builtin_eval_exec_or_forbidden_execution_primitives():
    for path in (ROOT / "taint_tui").rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                assert node.func.id not in ("eval", "exec", "compile", "__import__"), f"{path}:{node.lineno}"
            assert not (isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value in ("shell=True", "subprocess.Popen", "os.system", "os.popen"))
        source = path.read_text(encoding="utf-8")
        assert "subprocess" not in source, f"subprocess usage in {path}"
        assert "shell=True" not in source
        assert "os.system" not in source
        assert "os.exec" not in source
        assert "requests." not in source
        assert "urllib.request" not in source
        assert "socket.socket" not in source
        # No loading target binaries as Python modules.
        assert "importlib.import_module" not in source
        assert "runpy" not in source
        assert ("ctypes.CDLL" not in source or path.name == "qt_support.py")
        assert "ptrace" not in source
        assert "QEMU" not in source


def test_no_exploit_or_rop_generation_outputs():
    forbidden_phrases = ["pwntools", "ROP(", "ELF(", "process(", "remote(", "libc.address", "one_gadget", "shellcode"]
    outputs = [
        ROOT / "taint_tui" / "taint" / "angr_enhance.py",
        ROOT / "taint_tui" / "taint" / "cross_func.py",
        ROOT / "taint_tui" / "taint" / "sink_detect.py",
        ROOT / "taint_tui" / "main.py",
    ]
    for path in outputs:
        text = path.read_text(encoding="utf-8")
        for phrase in forbidden_phrases:
            assert phrase not in text, f"{phrase!r} found in {path}"


def test_angr_module_defers_import_until_explicit_run():
    text = (ROOT / "taint_tui" / "taint" / "angr_enhance.py").read_text(encoding="utf-8")
    # The import of angr must live inside the explicit execution function, not
    # at module import time (so the default package works without angr).
    tree = ast.parse(text)
    top_level_imports = []
    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            top_level_imports.extend(alias.name for alias in node.names)
    assert not any(name == "angr" or name.startswith("angr.") for name in top_level_imports)
    assert "import angr" in text
    assert "find_spec" in text


def test_packer_warning_is_logged_by_analyzer(analyze_sample):
    _, _, _, result = analyze_sample("read_ret")
    assert result.binary.file_type == "elf"
    # Normal fixture must not be misclassified as packed.
    assert not any("检测到加壳/SMC 特征" in w for w in result.warnings)
    # Security note is always in explanations/limitations of paths, never an exploit.
    for p in result.paths:
        assert "不生成 exploit" in p.limitations[-1]
        assert "rop" not in p.explanation.lower() or "不" in p.explanation
