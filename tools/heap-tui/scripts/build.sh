#!/usr/bin/env bash
# Build a self-contained single-file heap-tui executable.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PYTHON="${PYTHON:-python3}"

if [[ ! -x .venv/bin/pyinstaller ]]; then
  echo "[build] creating .venv and installing build dependencies"
  "$PYTHON" -m venv .venv
  .venv/bin/python -m pip install --upgrade pip
  .venv/bin/python -m pip install -r requirements-dev.txt
fi

echo "[build] running PyInstaller (onefile)"
.venv/bin/pyinstaller --noconfirm --clean heap-tui.spec

echo "[build] done:"
ls -lh dist/heap-tui
