#!/bin/bash
# 一键复现 2A 五道基础 ROP 题，并把真实运行日志写入 ../assets/run_<name>.log
# 用法：bash src/run.sh [题名...]   不传参数则依次跑全部
# 依赖：Ubuntu 22.04 + 32 位运行库 + gcc-multilib + python3 + pwntools
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 1
mkdir -p assets

# ret2shellcode 的等价方案需要 32 位 LD_PRELOAD 探针，先确保已编译
if [ ! -f src/probe/libprobe_gets.so ]; then
  echo "[build] gcc -m32 -shared -fPIC -O2 -o src/probe/libprobe_gets.so src/probe/probe_gets.c -ldl"
  gcc -m32 -shared -fPIC -O2 -o src/probe/libprobe_gets.so src/probe/probe_gets.c -ldl || exit 1
fi
# 原 .bss 方案复现需要把数据页恢复为可执行的 32 位探针
if [ ! -f src/probe/libbss_exec.so ]; then
  echo "[build] gcc -m32 -shared -fPIC -O2 -o src/probe/libbss_exec.so src/probe/probe_bss_exec.c"
  gcc -m32 -shared -fPIC -O2 -o src/probe/libbss_exec.so src/probe/probe_bss_exec.c || exit 1
fi

run_one() {
  local name="$1"
  {
    echo "\$ python3 src/exp/${name}_exp.py"
    /usr/bin/python3 "src/exp/${name}_exp.py" 2>&1
    echo "[exit code: $?]"
  } | tee "assets/run_${name}.log"
  echo
}

if [ "$#" -gt 0 ]; then
  for n in "$@"; do run_one "$n"; done
else
  for n in ret2text ret2shellcode ret2shellcode_literal ret2syscall ret2libc1 ret2reg; do run_one "$n"; done
fi
