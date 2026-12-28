# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for taint-tui.

Default build (environment variable TAINT_TUI_WITH_ANGR != "1"):
  single-file executable `taint-tui`, angr and its large dependency tree are
  explicitly excluded.  Capstone's native shared library is collected by
  PyInstaller as part of the capstone extension package.

Angr build variant (TAINT_TUI_WITH_ANGR=1):
  output `taint-tui-angr`, collecting angr + claripy/cle/pyvex/archinfo and
  their data/dynamic libraries.  This is much larger and only works when the
  build environment actually has angr installed.
"""
import os
from pathlib import Path
from PyInstaller.utils.hooks import collect_data_files, collect_dynamic_libs, collect_submodules

ROOT = Path(SPECPATH).resolve()
WITH_ANGR = os.environ.get("TAINT_TUI_WITH_ANGR") == "1"

datas = [
    (str(ROOT / "taint_tui" / "rules"), "taint_tui/rules"),
]
hiddenimports = collect_submodules("taint_tui")
try:
    hiddenimports += collect_submodules("customtkinter")
except Exception as exc:
    print(f"[spec] collect_submodules(customtkinter) skipped: {exc}")
binaries = []
excludes = []

if WITH_ANGR:
    name = "taint-tui-angr"
    for pkg in (
        "angr", "claripy", "cle", "pyvex", "archinfo", "ailment",
        "unicorn", "z3", "cffi", "pycparser", "networkx", "sympy",
    ):
        try:
            hiddenimports += collect_submodules(pkg)
        except Exception as exc:
            print(f"[spec] collect_submodules({pkg}) skipped: {exc}")
        try:
            datas += collect_data_files(pkg)
        except Exception as exc:
            print(f"[spec] collect_data_files({pkg}) skipped: {exc}")
        try:
            binaries += collect_dynamic_libs(pkg)
        except Exception as exc:
            print(f"[spec] collect_dynamic_libs({pkg}) skipped: {exc}")
else:
    name = "taint-tui"
    # Explicitly keep the default artifact small and angr-free.
    excludes = [
        "angr", "claripy", "cle", "pyvex", "archinfo", "ailment",
        "unicorn", "z3", "triton", "miasm", "qiling",
    ]

a = Analysis(
    [str(ROOT / "scripts" / "launcher.py")],
    pathex=[str(ROOT)],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=excludes,
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name=name,
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
