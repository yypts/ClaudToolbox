#!/usr/bin/env python3
"""Build a self-contained audit-tui executable with PyInstaller.

The build process uses the network to install build dependencies.  The
resulting audit-tui program itself performs no network requests and never
executes target code.
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = ROOT / "packaging" / "audit-tui.spec"


def _venv_python(venv: Path) -> Path:
    if os.name == "nt":
        return venv / "Scripts" / "python.exe"
    return venv / "bin" / "python"


def main() -> int:
    venv = Path(
        os.environ.get("AUDIT_TUI_BUILD_VENV", str(ROOT / ".venv-packaging"))
    ).expanduser()
    python = _venv_python(venv)
    if not python.exists():
        print(f"[build] creating {venv}")
        subprocess.run([sys.executable, "-m", "venv", str(venv)], check=True)
    print("[build] installing project with tree-sitter and packaging extras")
    subprocess.run(
        [str(python), "-m", "pip", "install", "--disable-pip-version-check", "-q",
         f"{ROOT}[treesitter,packaging]"],
        check=True,
    )
    pyinstaller = (
        venv / ("Scripts" if os.name == "nt" else "bin") /
        ("pyinstaller.exe" if os.name == "nt" else "pyinstaller")
    )
    print("[build] running PyInstaller (one-file, console)")
    subprocess.run(
        [str(pyinstaller), "--noconfirm", "--clean", str(SPEC)],
        cwd=ROOT,
        check=True,
    )
    binary = ROOT / "dist" / ("audit-tui.exe" if os.name == "nt" else "audit-tui")
    if not binary.exists():
        print(f"[build] expected executable not found: {binary}", file=sys.stderr)
        return 1
    print(f"[build] built {binary}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
