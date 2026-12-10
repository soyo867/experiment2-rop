#!/bin/bash
# 采集原题 .bss 方案在新内核 NX 下的失败现场，写入 assets/run_ret2shellcode_bss_fail.log
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"  # 仓库内相对定位
cd "$ROOT" || exit 1
{
  echo '$ python3 src/exp/ret2shellcode_bss_fail.py'
  /usr/bin/python3 src/exp/ret2shellcode_bss_fail.py 2>&1
  echo "[exit code: $?]"
} > assets/run_ret2shellcode_bss_fail.log 2>&1
cat assets/run_ret2shellcode_bss_fail.log
