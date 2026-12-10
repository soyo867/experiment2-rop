#!/bin/bash
# 一键复现 2A 基础 ROP 题（含 ret2shellcode 原方案与等价方案）。
# 用法：bash run.sh [题名...]   不传参数则依次跑全部题目
# 退出码：0 表示全部通过；非 0 表示存在失败的题目（便于自动化验收）。
# 依赖：Ubuntu 22.04 + 32 位运行库 + gcc-multilib + python3 + pwntools
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 1
PYTHON="${PYTHON:-python3}"
mkdir -p assets

# 需要的 32 位 LD_PRELOAD 探针不存在时现场编译
if [ ! -f src/probe/libprobe_gets.so ]; then
  echo "[build] gcc -m32 -shared -fPIC -O2 -o src/probe/libprobe_gets.so src/probe/probe_gets.c -ldl"
  gcc -m32 -shared -fPIC -O2 -o src/probe/libprobe_gets.so src/probe/probe_gets.c -ldl || exit 1
fi
if [ ! -f src/probe/libbss_exec.so ]; then
  echo "[build] gcc -m32 -shared -fPIC -O2 -o src/probe/libbss_exec.so src/probe/probe_bss_exec.c"
  gcc -m32 -shared -fPIC -O2 -o src/probe/libbss_exec.so src/probe/probe_bss_exec.c || exit 1
fi

run_one() {
  local name="$1"
  local log="assets/run_${name}.log"
  local rc=0
  echo "\$ ${PYTHON} src/exp/${name}_exp.py" > "$log"
  "${PYTHON}" "src/exp/${name}_exp.py" >> "$log" 2>&1
  rc=$?
  echo "[exit code: $rc]" >> "$log"
  cat "$log"
  echo
  return "$rc"
}

if [ "$#" -gt 0 ]; then
  targets=("$@")
else
  targets=(ret2text ret2shellcode ret2shellcode_literal ret2syscall ret2libc1 ret2libc2 ret2libc3 ret2reg)
fi

fail=0
for n in "${targets[@]}"; do
  run_one "$n" || fail=1
done
if [ "$fail" -ne 0 ]; then
  echo "[!] 存在未通过的题目，退出码非 0" >&2
  exit 1
fi
echo "[+] 全部题目通过"
exit 0
