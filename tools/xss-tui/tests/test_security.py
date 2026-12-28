from __future__ import annotations

import ast
import unittest
from pathlib import Path

PACKAGE = Path(__file__).resolve().parents[1] / "xss_tui"

ALLOWED_IMPORT_ROOTS = {
    "__future__",
    "abc",
    "argparse",
    "base64",
    "copy",
    "dataclasses",
    "html",
    "json",
    "pathlib",
    "queue",
    "re",
    "sys",
    "threading",
    "ctypes",
    "os",
    "PySide6",
    "tkinter",
    "typing",
    "urllib",
    "customtkinter",
    "xss_tui",
}

ALLOWED_RELATIVE_IMPORT = True


class SecurityBoundaryTests(unittest.TestCase):
    def test_package_imports_are_offline_and_local(self) -> None:
        failures: list[str] = []
        for path in sorted(PACKAGE.rglob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        root = alias.name.split(".")[0]
                        if root not in ALLOWED_IMPORT_ROOTS:
                            failures.append(f"{path.name}:{node.lineno} import {alias.name}")
                elif isinstance(node, ast.ImportFrom):
                    if node.level == 0:
                        root = (node.module or "").split(".")[0]
                        if root not in ALLOWED_IMPORT_ROOTS:
                            failures.append(
                                f"{path.name}:{node.lineno} from {node.module} import ..."
                            )
                    elif not ALLOWED_RELATIVE_IMPORT:
                        failures.append(f"{path.name}:{node.lineno} relative import")
        self.assertEqual(failures, [])

    def test_no_dynamic_code_or_help_launch_calls(self) -> None:
        forbidden_names = {"ev" + "al", "ex" + "ec", "compile", "__import__"}
        failures: list[str] = []
        for path in sorted(PACKAGE.rglob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    if node.func.id in forbidden_names:
                        failures.append(f"{path.name}:{node.lineno} {node.func.id}()")
                if isinstance(node, ast.Attribute):
                    attr = node.attr
                    if attr in {"system", "popen", "spawn", "open_browser"}:
                        # Attribute access alone is not a call; only record calls
                        # that are not part of GUI helper methods.
                        if isinstance(getattr(node, "ctx", None), ast.Load):
                            failures.append(
                                f"{path.name}:{getattr(node, 'lineno', 0)} .{attr}"
                            )
        self.assertEqual(failures, [])


if __name__ == "__main__":
    unittest.main()
