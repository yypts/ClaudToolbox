#!/usr/bin/env bash
# Build the single-file, offline upload-tui executable.
# Usage: ./build.sh            (runs tests first)
#        SKIP_TESTS=1 ./build.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ -z "${ROOT:-}" ] || [ ! -f "$ROOT/main.py" ]; then
  echo "build.sh: refusing to run: project root was not resolved" >&2
  exit 2
fi
VENV="$ROOT/.venv"
PYTHON_BIN="${PYTHON:-python3}"

if [ ! -x "$VENV/bin/python" ]; then
  "$PYTHON_BIN" -m venv "$VENV"
fi
"$VENV/bin/python" -m pip install --disable-pip-version-check --quiet \
  -r "$ROOT/requirements.txt" -r "$ROOT/requirements-build.txt"

if [ "${SKIP_TESTS:-0}" != "1" ]; then
  "$VENV/bin/python" -m pytest -q
fi

# Both paths are resolved under the verified project root.
rm -rf "$ROOT/build" "$ROOT/dist"
cd "$ROOT"
"$VENV/bin/pyinstaller" --noconfirm --clean "$ROOT/upload-tui.spec"

echo
echo "Built: $ROOT/dist/upload-tui"
echo "Smoke check:"
"$ROOT/dist/upload-tui" --check | tail -n 3
