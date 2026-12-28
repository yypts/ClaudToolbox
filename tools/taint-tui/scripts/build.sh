#!/usr/bin/env bash
# Build a single-file taint-tui executable with PyInstaller.
# Usage:
#   scripts/build.sh             -> dist/taint-tui        (no angr, small)
#   scripts/build.sh --with-angr -> dist/taint-tui-angr   (requires angr installed)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

WITH_ANGR=0
for arg in "$@"; do
  case "$arg" in
    --with-angr) WITH_ANGR=1 ;;
    -h|--help)
      echo "Usage: $0 [--with-angr]"
      echo "  default      build dist/taint-tui (angr excluded)"
      echo "  --with-angr  build dist/taint-tui-angr (angr must be installed in the build env)"
      exit 0
      ;;
    *) echo "unknown argument: $arg" >&2; exit 2 ;;
  esac
done

PYTHON_BIN="${PYTHON_BIN:-python3}"
if ! "$PYTHON_BIN" -c "import PyInstaller, customtkinter, capstone, elftools, pefile, macholib, yaml" >/dev/null 2>&1; then
  echo "Missing build dependencies. Install with:" >&2
  echo "  $PYTHON_BIN -m pip install -r requirements.txt -r requirements-dev.txt" >&2
  exit 1
fi

if [ "$WITH_ANGR" -eq 1 ]; then
  if ! "$PYTHON_BIN" -c "import angr, claripy" >/dev/null 2>&1; then
    echo "--with-angr requires angr in the build environment. Install with:" >&2
    echo "  $PYTHON_BIN -m pip install -r requirements-angr.txt" >&2
    exit 1
  fi
  export TAINT_TUI_WITH_ANGR=1
  ARTIFACT="dist/taint-tui-angr"
  echo "Building angr variant: $ARTIFACT (large; includes angr/claripy/cle/pyvex)"
else
  export TAINT_TUI_WITH_ANGR=0
  ARTIFACT="dist/taint-tui"
  echo "Building default variant: $ARTIFACT (angr excluded)"
fi

rm -rf build/taint_tui_pyinstaller
"$PYTHON_BIN" -m PyInstaller --noconfirm --clean \
  --distpath "$ROOT/dist" \
  --workpath "$ROOT/build/taint_tui_pyinstaller" \
  "$ROOT/taint_tui.spec"

if [ ! -x "$ARTIFACT" ]; then
  echo "Build did not produce $ARTIFACT" >&2
  exit 1
fi
echo "Built: $ARTIFACT ($(du -h "$ARTIFACT" | cut -f1))"
"$ARTIFACT" --version
