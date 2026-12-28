#!/usr/bin/env bash
# Rebuild the small static-analysis fixtures used by pytest and README examples.
# These are ordinary local C test programs; nothing is executed by taint-tui.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
mkdir -p samples
CC="${CC:-gcc}"
FLAGS=(-O0 -fno-pie -no-pie -fno-stack-protector)
for name in read_ret gets scanf syscall_read system_arg printf_fmt indirect indirect_mem cross_func branch printf_literal leak unresolved heap argv_use system_load ret_taint; do
  "$CC" "${FLAGS[@]}" -o "samples/$name" "samples/$name.c"
done
"$CC" -O0 -fPIE -pie -fstack-protector-strong -o samples/system_arg_pie samples/system_arg.c
"$CC" -O0 -fno-pie -no-pie -fstack-protector-all -o samples/leak_guard samples/leak_guard.c
echo "Samples rebuilt in samples/"
