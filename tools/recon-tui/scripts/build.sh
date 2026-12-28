#!/usr/bin/env bash
# 构建 recon-tui 单文件可执行程序并嵌入 dirsearch（默认构建到独立 venv，避免污染运行环境）。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
PYTHON_BIN="${PYTHON_BIN:-python3}"
BUILD_VENV="${BUILD_VENV:-$ROOT/.build-venv}"
BUILD_ROOT="${BUILD_ROOT:-$ROOT/build}"

if [[ ! -x "$BUILD_VENV/bin/python" ]]; then
  "$PYTHON_BIN" -m venv "$BUILD_VENV"
fi
"$BUILD_VENV/bin/python" -m pip install --upgrade pip wheel >/dev/null
"$BUILD_VENV/bin/python" -m pip install -r requirements-build.txt

rm -rf "$BUILD_ROOT/dirsearch-dist" "$BUILD_ROOT/dirsearch-work" "$BUILD_ROOT/recon-work"
mkdir -p "$BUILD_ROOT/dirsearch-dist" dist

"$BUILD_VENV/bin/pyinstaller" --noconfirm --clean \
  --distpath "$BUILD_ROOT/dirsearch-dist" \
  --workpath "$BUILD_ROOT/dirsearch-work" \
  "$ROOT/packaging/dirsearch.spec"

HELPER="$BUILD_ROOT/dirsearch-dist/dirsearch"
if [[ ! -f "$HELPER" && -f "$BUILD_ROOT/dirsearch-dist/dirsearch.exe" ]]; then
  HELPER="$BUILD_ROOT/dirsearch-dist/dirsearch.exe"
fi
if [[ ! -f "$HELPER" ]]; then
  echo "未找到 dirsearch 辅助可执行程序，构建终止" >&2
  exit 1
fi
"$HELPER" --version

DIRSEARCH_HELPER="$HELPER" "$BUILD_VENV/bin/pyinstaller" --noconfirm --clean \
  --distpath "$ROOT/dist" \
  --workpath "$BUILD_ROOT/recon-work" \
  "$ROOT/packaging/recon-tui.spec"

echo "构建完成："
ls -lh "$ROOT/dist/"
