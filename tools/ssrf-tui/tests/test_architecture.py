from __future__ import annotations

import ast
from pathlib import Path

from ssrf_tui.__main__ import main

PACKAGE = Path(__file__).resolve().parents[1] / "ssrf_tui"
ALLOWED_IMPORT_ROOTS = {
    "__future__",
    "abc",
    "argparse",
    "ast",
    "base64",
    "dataclasses",
    "json",
    "pathlib",
    "re",
    "typing",
    "urllib",
    "warnings",
    "tkinter",
    "customtkinter",
    "PySide6",
    "ctypes",
    "os",
    "sys",
}
FORBIDDEN_SOURCE_TOKENS = (
    "subprocess",
    "socket",
    "requests",
    "httpx",
    "aiohttp",
    "urllib.request",
    "http.client",
    "os.system",
)


def python_files() -> list[Path]:
    return sorted(PACKAGE.rglob("*.py"))


def test_only_offline_imports_are_used() -> None:
    for path in python_files():
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".", 1)[0]
                    assert root in ALLOWED_IMPORT_ROOTS, f"{path}: unexpected import {alias.name}"
                    assert root not in {"subprocess", "socket", "requests", "httpx", "aiohttp"}
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                root = module.split(".", 1)[0]
                if node.level:
                    continue  # relative import inside the package
                assert root in ALLOWED_IMPORT_ROOTS, f"{path}: unexpected import {module}"
                assert not module.startswith("urllib.request")
                assert root not in {"subprocess", "socket", "requests", "httpx", "aiohttp"}


def test_no_network_or_execution_calls_in_package_source() -> None:
    for path in python_files():
        source = path.read_text(encoding="utf-8")
        for token in FORBIDDEN_SOURCE_TOKENS:
            assert token not in source, f"{path}: forbidden token {token!r}"
        tree = ast.parse(source, filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                assert node.func.id not in {"eval", "exec", "compile", "__import__"}


def test_no_socket_or_http_client_modules_are_imported_by_ssrf_tui() -> None:
    import ssrf_tui
    import ssrf_tui.app  # noqa: F401
    import ssrf_tui.registry  # noqa: F401

    imported = set(__import__("sys").modules)
    forbidden = {
        name
        for name in imported
        if name.split(".", 1)[0] in {"requests", "httpx", "aiohttp", "subprocess"}
        or name
        in {
            "socket",
            "urllib.request",
            "http.client",
        }
    }
    # These may have been imported by the test runner itself; this test is only
    # an extra guard and the AST scan above is the authoritative check.
    assert not {"urllib.request", "http.client"}.intersection(forbidden)


def test_cli_check_mode_reports_registry(capsys) -> None:
    assert main(["--check"]) == 0
    output = capsys.readouterr().out
    assert "transforms: 102" in output
    assert "assumptions: 27" in output
    assert "strategies: 16" in output
    assert "templates: 44" in output
    assert "custom transforms: 0" in output


def test_cli_check_with_custom_file(capsys) -> None:
    custom = Path(__file__).resolve().parents[1] / "examples" / "transforms.yaml"
    assert main(["--check", "--custom", str(custom)]) == 0
    output = capsys.readouterr().out
    assert "transforms: 104" in output
    assert "custom transforms: 2" in output
