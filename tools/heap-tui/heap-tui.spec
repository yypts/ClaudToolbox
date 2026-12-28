# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller one-file build for heap-tui.

All runtime Python dependencies (CustomTkinter and its transitive packages) are
collected into the executable.  The presets YAML is bundled under
``heap_tui/presets`` so the frozen application has no external runtime files.
"""

from pathlib import Path

from PyInstaller.utils.hooks import collect_all, copy_metadata

project_root = Path(SPECPATH)

datas = [("heap_tui/presets/layouts.yaml", "heap_tui/presets")]
binaries = []
hiddenimports = []

for package in ("customtkinter",):
    pkg_datas, pkg_binaries, pkg_hidden = collect_all(package)
    datas.extend(pkg_datas)
    binaries.extend(pkg_binaries)
    hiddenimports.extend(pkg_hidden)

# Some libraries inspect distribution metadata at runtime.
for dist_name in ("customtkinter", "darkdetect", "packaging"):
    try:
        datas.extend(copy_metadata(dist_name))
    except Exception:
        pass

a = Analysis(
    [str(project_root / "main.py")],
    pathex=[str(project_root)],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["pytest", "_pytest", "IPython"],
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
    name="heap-tui",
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
