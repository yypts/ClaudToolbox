# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller one-file spec for algotrace-tui.

Build from the project root (or via ./build.sh).  Includes rules, code
templates, bundled smoke-test fixtures and Capstone's native
library so the executable works in a clean environment without Python.
"""

from PyInstaller.utils.hooks import collect_all, copy_metadata

datas = [
    ("algotrace_tui/rules", "algotrace_tui/rules"),
    ("algotrace_tui/codegen/templates", "algotrace_tui/codegen/templates"),
    ("algotrace_tui/samples", "algotrace_tui/samples"),
]
binaries = []
hiddenimports = []

for package in ("customtkinter", "capstone", "elftools", "pefile", "yaml", "macholib"):
    try:
        pkg_datas, pkg_binaries, pkg_hidden = collect_all(package)
    except Exception:
        continue
    datas += pkg_datas
    binaries += pkg_binaries
    hiddenimports += pkg_hidden

for distribution in ("customtkinter", "capstone"):
    try:
        datas += copy_metadata(distribution)
    except Exception:
        pass

a = Analysis(
    ["main.py"],
    pathex=["."],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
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
    name="algotrace-tui",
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
