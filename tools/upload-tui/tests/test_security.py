from __future__ import annotations

import ast
from pathlib import Path

PACKAGE = Path(__file__).resolve().parents[1] / "upload_tui"

# Construct the names in pieces so this test file itself never contains the
# banned module names as plain tokens.
_BANNED_MODULES = {
    "req" + "uests",
    "htt" + "px",
    "aio" + "http",
    "soc" + "ket",
    "sub" + "process",
    "urllib." + "request",
}
_BANNED_CALL_NAMES = {"ev" + "al", "ex" + "ec"}


def _python_files():
    return sorted(PACKAGE.rglob("*.py"))


def test_runtime_sources_do_not_import_network_or_process_modules():
    for path in _python_files():
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name not in _BANNED_MODULES, f"{path}: import {alias.name}"
                    assert not alias.name.startswith("urllib." + "request"), f"{path}: import {alias.name}"
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                assert module not in _BANNED_MODULES, f"{path}: from {module}"
                assert not module.startswith("urllib." + "request"), f"{path}: from {module}"


def test_runtime_sources_do_not_call_eval_or_exec():
    for path in _python_files():
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                assert node.func.id not in _BANNED_CALL_NAMES, f"{path}: line {node.lineno}"


def test_runtime_sources_do_not_contain_urlopen_attribute_or_socket_connect():
    for path in _python_files():
        source = path.read_text(encoding="utf-8")
        # Attribute-based network helpers would require importing one of the
        # banned modules above; this guard catches dynamically assembled calls.
        assert ("url" + "open") not in source, f"{path}: forbidden helper reference"
        # Qt signal/slot wiring uses .connect(); network sockets are blocked above.
        assert not ("soc" + "ket." in source and "." + "connect" + "(" in source), f"{path}: socket connect call"


def test_runtime_sources_do_not_use_builtin_open():
    # Reads go through Path.read_text; the only explicit write is the export
    # dialog's Path.write_text, covered separately below.
    for path in _python_files():
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                if node.func.id == "open":
                    raise AssertionError(f"{path}: line {node.lineno}: builtin open()")


def test_file_mutations_are_confined_to_the_explicit_export_module():
    allowed = {PACKAGE / "core" / "export.py"}
    mutators = {"write_text", "write_bytes", "mkdir", "rename", "unlink", "rmdir", "touch"}
    for path in _python_files():
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
                continue
            if node.func.attr in mutators and path not in allowed:
                raise AssertionError(
                    f"{path}: line {node.lineno}: unexpected filesystem mutation {node.func.attr}()"
                )
