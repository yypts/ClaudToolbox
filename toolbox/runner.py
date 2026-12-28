"""Build launch commands for bundled tools."""

from __future__ import annotations

import os
import sys
from pathlib import Path

from .catalog import ToolSpec, tools_root


def tool_directory(spec: ToolSpec) -> Path:
    return tools_root() / spec.directory


def build_command(spec: ToolSpec, extra_args: list[str] | None = None) -> tuple[list[str], Path, dict[str, str]]:
    """Return (argv, cwd, env) for launching a tool as a child process."""
    directory = tool_directory(spec)
    if not directory.is_dir():
        raise FileNotFoundError(f"找不到工具目录：{directory}")

    argv = [sys.executable, *spec.entry_args(), *(extra_args or [])]
    cwd = directory

    env = os.environ.copy()
    python_paths = [str(directory)]
    for rel in spec.extra_pythonpath:
        python_paths.append(str((directory / rel).resolve()))
    existing = env.get("PYTHONPATH")
    if existing:
        python_paths.append(existing)
    env["PYTHONPATH"] = os.pathsep.join(python_paths)
    env["PYTHONUNBUFFERED"] = "1"
    env["CLAUD_TOOLBOX"] = "1"
    # Make console scripts installed in the unified venv (e.g. dirsearch) visible
    # to tools such as recon-tui, and tell bundled helper launchers which Python
    # to use.
    bin_dir = str(Path(sys.executable).parent)
    env["PATH"] = bin_dir + (os.pathsep + env["PATH"] if env.get("PATH") else "")
    env.setdefault("RECON_TUI_PYTHON", sys.executable)
    return argv, cwd, env
