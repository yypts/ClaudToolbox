#!/usr/bin/env bash
# Build the single-file, offline algotrace-tui executable.
# Usage: ./build.sh              (runs tests first)
#        SKIP_TESTS=1 ./build.sh (skip pytest)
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
    (cd "$ROOT" && "$VENV/bin/python" -m pytest -q)
fi

# Both paths are resolved under the verified project root.
rm -rf "$ROOT/build" "$ROOT/dist"
cd "$ROOT"
"$VENV/bin/pyinstaller" --noconfirm --clean "$ROOT/algotrace-tui.spec"

echo
echo "Built: $ROOT/dist/algotrace-tui"
echo "Smoke check:"
"$ROOT/dist/algotrace-tui" --check | tail -n 4
