#!/bin/bash
# make_log.sh —— 运行 run_all.sh 并把完整真实终端输出同时保存到 assets/run_srop.log
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
mkdir -p "$ROOT/assets"
bash "$HERE/run_all.sh" 2>&1 | tee "$ROOT/assets/run_srop.log"
exit "${PIPESTATUS[0]}"
