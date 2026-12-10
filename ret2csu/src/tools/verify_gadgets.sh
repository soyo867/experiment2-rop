#!/bin/bash
# 用 objdump/readelf 核实官方 level5 二进制中 __libc_csu_init 的真实布局
# 输出同时重定向到 ../assets/run_binary_recon.log（由 Makefile 调用）
echo '$ bash tools/verify_gadgets.sh'
cd "$(dirname "$0")/.." || exit 1
set -x
file level5
echo '===== checksec（pwntools） ====='
python3 - <<'PY'
from pwn import ELF
print(ELF('./level5').checksec())
PY
readelf -h level5 | head -20
readelf -sW level5 | grep -Ei ' main$|__libc_csu| write@| read@|_init'
readelf -rW level5
readelf -SW level5 | grep -E '\.(text|plt|got|got\.plt|bss|data)'
echo '===== __libc_csu_init 完整反汇编 ====='
objdump -d -M intel level5 | sed -n '/<__libc_csu_init>:/,/^$/p'
echo '===== 两个 gadget 的逐条指令 ====='
objdump -d -M intel --start-address=0x400600 --stop-address=0x400625 level5
echo '===== main / vulnerable_function ====='
objdump -d -M intel level5 | sed -n '/<vulnerable_function>:/,/^$/p'
objdump -d -M intel level5 | sed -n '/<main>:/,/^$/p'
echo '===== 常见错误地址在真实二进制中的字节/指令（验证其不成立） ====='
objdump -d -M intel --start-address=0x4005ec --stop-address=0x40060c level5
