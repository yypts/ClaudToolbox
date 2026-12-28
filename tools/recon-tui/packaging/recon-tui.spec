# -*- mode: python ; coding: utf-8 -*-
"""构建 recon-tui 单文件可执行程序，并把 dirsearch 辅助程序嵌入包内。

环境变量 DIRSEARCH_HELPER 指向已构建的 dirsearch 单文件可执行程序。
"""
from pathlib import Path
import os
import sys

from PyInstaller.utils.hooks import collect_all, collect_submodules

SPEC_DIR = Path(SPECPATH).resolve()
ROOT = SPEC_DIR.parent if (SPEC_DIR.parent / "recon_tui").is_dir() else SPEC_DIR
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

datas = [
    (str(ROOT / "recon_tui" / "rules"), "recon_tui/rules"),
]
binaries = []
hiddenimports = collect_submodules("recon_tui")

for package in [
    "PySide6",
    "yaml",
    "dns",
    "cryptography",
    "cffi",
    "markupsafe",
    "jinja2",
    "charset_normalizer",
    "idna",
]:
    try:
        d, b, h = collect_all(package)
        datas += d
        binaries += b
        hiddenimports += h
    except Exception:
        pass

helper = os.environ.get("DIRSEARCH_HELPER", "")
if helper and Path(helper).is_file():
    # 放在包内 bundle/dirsearch 下；adapters 在冻结环境中会优先查找这里。
    binaries.append((helper, "recon_tui/bundle/dirsearch"))
else:
    print("WARNING: DIRSEARCH_HELPER 未设置或不存在；打包结果不会嵌入 dirsearch。")

a = Analysis(
    [str(ROOT / "main.py")],
    pathex=[str(ROOT)],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["tkinter", "matplotlib"],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="recon-tui",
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
