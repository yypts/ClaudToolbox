# -*- mode: python ; coding: utf-8 -*-
"""构建嵌入式 dirsearch 单文件可执行程序（由 scripts/build.sh 调用）。"""
from pathlib import Path
import sys

from PyInstaller.utils.hooks import collect_all, collect_submodules, copy_metadata

SPEC_DIR = Path(SPECPATH).resolve()
ROOT = SPEC_DIR.parent if (SPEC_DIR.parent / "recon_tui").is_dir() else SPEC_DIR
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

datas, binaries, hiddenimports = [], [], []
for package in [
    "dirsearch",
    "pkg_resources",
    "setuptools",
    "requests",
    "urllib3",
    "charset_normalizer",
    "chardet",
    "bs4",
    "soupsieve",
    "colorama",
    "cryptography",
    "cffi",
    "idna",
    "jinja2",
    "markupsafe",
    "ntlm_auth",
    "OpenSSL",
    "pyparsing",
    "socks",
    "certifi",
]:
    try:
        d, b, h = collect_all(package)
        datas += d
        binaries += b
        hiddenimports += h
    except Exception:
        pass
for distribution in ["dirsearch", "requests", "urllib3", "setuptools"]:
    try:
        datas += copy_metadata(distribution)
    except Exception:
        pass

a = Analysis(
    [str(ROOT / "scripts" / "dirsearch_entry.py")],
    pathex=[str(ROOT)],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["tkinter", "recon_tui"],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="dirsearch",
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
