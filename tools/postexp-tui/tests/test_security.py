"""Static safety checks for the offline-only guarantee.

Forbidden API names are assembled from fragments so this test file itself does
not normalise their presence in a naive grep; the application package must not
contain them at all.
"""
from __future__ import annotations

import ast
import sys
from pathlib import Path

PACKAGE = Path(__file__).resolve().parents[1] / "postexp_tui"
ALLOWED_THIRD_PARTY = {"PySide6"}


def _python_files() -> list[Path]:
    return sorted(PACKAGE.rglob("*.py"))


def _source(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def test_no_network_database_or_process_imports():
    banned_roots = {
        "sub" + "process",
        "soc" + "ket",
        "req" + "uests",
        "htt" + "px",
        "aio" + "http",
        "pym" + "ongo",
        "red" + "is",
        "elastic" + "search",
        "doc" + "ker",
        "kube" + "rnetes",
        "par" + "amiko",
        "fab" + "ric",
        "smt" + "plib",
        "te" + "lnet",
        "ft" + "plib",
        "urllib3",
    }
    stdlib = set(getattr(sys, "stdlib_module_names", ()))
    errors: list[str] = []
    for path in _python_files():
        tree = ast.parse(_source(path))
        for node in ast.walk(tree):
            roots: list[str] = []
            if isinstance(node, ast.Import):
                roots = [alias.name.split(".")[0] for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                if node.level == 0 and node.module:
                    roots = [node.module.split(".")[0]]
            for root in roots:
                if root in banned_roots:
                    errors.append(f"{path}: banned import {root}")
                elif root not in stdlib and root not in ALLOWED_THIRD_PARTY:
                    errors.append(f"{path}: non-stdlib third-party import {root}")
    assert not errors, "\n".join(errors)


def test_no_dynamic_execution_or_process_calls():
    banned_builtin_calls = {"ev" + "al", "ex" + "ec", "compile", "__import__"}
    banned_attr_calls = {
        ("os", "system"), ("os", "popen"), ("os", "execv"), ("os", "spawn"),
        ("urllib.request", "urlopen"), ("urllib", "urlopen"),
    }
    errors: list[str] = []
    for path in _python_files():
        tree = ast.parse(_source(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Name) and func.id in banned_builtin_calls:
                    errors.append(f"{path}:{node.lineno}: call to {func.id}()")
                if isinstance(func, ast.Attribute):
                    attr = func.attr
                    if attr in {"system", "popen", "urlopen", "Popen", "check_output", "run_and_capture"}:
                        errors.append(f"{path}:{node.lineno}: call to .{attr}()")
    assert not errors, "\n".join(errors)


def test_no_banned_api_strings_in_package_source():
    banned_tokens = [
        "sub" + "process",
        "soc" + "ket." + "connect",
        "req" + "uests",
        "htt" + "px",
        "aio" + "http",
        "pym" + "ongo." + "MongoClient",
        "red" + "is." + "Redis",
        "elastic" + "search." + "Elasticsearch",
        "doc" + "ker." + "from_env",
        "kube" + "rnetes." + "client",
        "urllib." + "request",
    ]
    errors: list[str] = []
    for path in _python_files():
        text = _source(path)
        for token in banned_tokens:
            if token in text:
                errors.append(f"{path}: contains {token!r}")
    assert not errors, "\n".join(errors)


def test_no_automatic_execution_ui_actions():
    """Click handlers insert text / update views only; no send/run verbs exist."""
    dangerous_methods = {"send_command", "execute_on_target", "run_exploit", "callback", "scan_target"}
    for path in _python_files():
        tree = ast.parse(_source(path))
        if not any(isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in dangerous_methods
                   for node in ast.walk(tree)):
            continue
        raise AssertionError(f"{path}: dangerous method name found")
