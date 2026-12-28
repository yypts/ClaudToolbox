# -*- mode: python ; coding: utf-8 -*-
"""Portable PyInstaller spec for upload-tui (run from the project root)."""

from PyInstaller.utils.hooks import collect_all, copy_metadata

datas = [
    ("upload_tui/presets", "upload_tui/presets"),
    ("upload_tui/templates", "upload_tui/templates"),
]
binaries = []
hiddenimports = []
datas += copy_metadata("customtkinter")
for package in ("customtkinter",):
    package_datas, package_binaries, package_hidden = collect_all(package)
    datas += package_datas
    binaries += package_binaries
    hiddenimports += package_hidden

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
    name="upload-tui",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
