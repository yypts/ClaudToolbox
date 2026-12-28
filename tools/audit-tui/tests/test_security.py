from __future__ import annotations

import ast
import hashlib
from pathlib import Path

from audit_tui.core.config import Config
from audit_tui.core.project import ProjectBuilder

PACKAGE_ROOT = Path(__file__).resolve().parents[1] / "audit_tui"
FORBIDDEN_IMPORTS = {"requests", "httpx", "aiohttp", "subprocess", "socket"}


def _walk_python_files():
    for path in sorted(PACKAGE_ROOT.rglob("*.py")):
        yield path


def test_no_forbidden_imports_or_dynamic_execution_in_tool_code():
    problems: list[str] = []
    for path in _walk_python_files():
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".")[0]
                    if root in FORBIDDEN_IMPORTS:
                        problems.append(f"{path}: import {alias.name}")
                    if alias.name == "importlib":
                        problems.append(f"{path}: import importlib")
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                if module.split(".")[0] in FORBIDDEN_IMPORTS:
                    problems.append(f"{path}: from {module}")
                if module == "importlib":
                    problems.append(f"{path}: from importlib")
            elif isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Name) and func.id in {"eval", "exec", "compile"}:
                    problems.append(f"{path}: call {func.id}")
                if isinstance(func, ast.Attribute):
                    if func.attr == "import_module":
                        problems.append(f"{path}: import_module call")
                    if isinstance(func.value, ast.Name) and func.value.id == "subprocess":
                        problems.append(f"{path}: subprocess call")
    assert not problems, "\n".join(problems)


def test_target_code_is_never_executed(tmp_path):
    project = tmp_path / "target"
    project.mkdir()
    marker = project / "EXECUTED.txt"
    (project / "evil.py").write_text(
        "from pathlib import Path\n"
        "Path(__file__).with_name('EXECUTED.txt').write_text('executed')\n"
    )
    graph = ProjectBuilder(
        project,
        Config(cache_dir=str(tmp_path / "cache"), parse_mode="auto"),
        mode="auto",
    ).build()
    assert graph.files
    assert not marker.exists()


def test_project_is_read_only(express_demo, tmp_path):
    def snapshot(root: Path):
        result = {}
        for path in sorted(root.rglob("*")):
            if not path.is_file():
                continue
            result[path.relative_to(root).as_posix()] = (
                path.stat().st_size,
                hashlib.sha256(path.read_bytes()).hexdigest(),
            )
        return result

    before = snapshot(express_demo)
    ProjectBuilder(
        express_demo,
        Config(cache_dir=str(tmp_path / "cache"), parse_mode="auto"),
        mode="auto",
    ).build()
    after = snapshot(express_demo)
    assert before == after
