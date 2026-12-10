#!/bin/bash
# make_gdb_log.sh —— 用 gdb 断点实证 SROP 利用链的两个关键瞬间，保存到 assets/log_gdb_srop.log
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
mkdir -p "$ROOT/assets"
cd "$ROOT"

{
  echo "=============================================================================="
  echo " SROP 利用链 gdb 实证  date=$(date '+%F %T %Z')"
  echo " 题目: src/SROP/srop   (No PIE, .text 固定从 0x400000 起)"
  echo " 断点: *0x401176 = gadget_syscall_ret (syscall; ret)"
  echo "=============================================================================="
  echo "\$ SROP_DUMP=/tmp/srop_payload.bin python3 src/exp/dump_payload.py"
  PYTHONDONTWRITEBYTECODE=1 SROP_DUMP=/tmp/srop_payload.bin python3 "$HERE/dump_payload.py"
  echo
  echo "\$ gdb -q -batch -x src/exp/srop_frame.gdb ./src/SROP/srop"
  gdb -q -batch -x "$HERE/srop_frame.gdb" "$ROOT/src/SROP/srop" 2>&1
  echo "=============================================================================="
} | tee "$ROOT/assets/run_gdb_srop.log"
