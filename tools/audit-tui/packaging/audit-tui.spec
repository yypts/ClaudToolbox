# -*- mode: python ; coding: utf-8 -*-
from __future__ import annotations

import sys
from pathlib import Path

from PyInstaller.utils.hooks import collect_all, collect_submodules

ROOT = Path(SPECPATH).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

datas = [
    (str(ROOT / "audit_tui" / "rules"), "audit_tui/rules"),
]
binaries = []
hiddenimports = collect_submodules("audit_tui")
# Collect CustomTkinter assets for the one-file build.
try:
    package_datas, package_binaries, package_hiddenimports = collect_all("customtkinter")
    datas += package_datas
    binaries += package_binaries
    hiddenimports += package_hiddenimports
except Exception as exc:
    print(f"[audit-tui.spec] customtkinter not collected: {exc}")

# The pinned tree-sitter-language-pack generation ships all language bindings
# in the wheel and imports three auxiliary bindings at module import time.
# Collect them explicitly so a one-file build never tries to download a
# grammar or silently falls back on the build machine.
for package in (
    "tree_sitter",
    "tree_sitter_language_pack",
    "tree_sitter_c_sharp",
    "tree_sitter_embedded_template",
    "tree_sitter_yaml",
):
    try:
        package_datas, package_binaries, package_hiddenimports = collect_all(package)
    except Exception as exc:  # package optional in source builds
        print(f"[audit-tui.spec] optional package not collected: {package}: {exc}")
        continue
    datas += package_datas
    binaries += package_binaries
    hiddenimports += package_hiddenimports

a = Analysis(
    [str(ROOT / "packaging" / "entrypoint.py")],
    pathex=[str(ROOT)],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["pytest"],
    noarchive=False,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="audit-tui",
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
