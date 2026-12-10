#!/bin/bash
# make_frame_log.sh —— 记录 pwntools 4.15.1 amd64 SigreturnFrame 的字段偏移布局
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
mkdir -p "$ROOT/assets"
{
  echo "=============================================================================="
  echo " pwntools amd64 SigreturnFrame 字段布局  date=$(date '+%F %T %Z')"
  echo " python3: $(python3 -V 2>&1)"
  echo "=============================================================================="
  echo "\$ python3 src/inspect_frame.py"
  python3 "$HERE/../inspect_frame.py"
  echo
  echo "\$ python3 src/exp/frame_defaults.py"
  python3 "$HERE/frame_defaults.py"
} | tee "$ROOT/assets/log_sigframe_layout.log"
