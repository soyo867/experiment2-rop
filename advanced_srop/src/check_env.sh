#!/bin/bash
# 一次性环境自检（结果只用于确认工具链，不进入报告）
echo "== python =="
python3 -V
python3 -c 'import pwn; print("pwntools", pwn.__version__)'
echo "== tools =="
for t in gcc gdb objdump readelf file pwn ROPgadget checksec script; do
  printf '%-10s ' "$t"; command -v "$t" || echo "(missing)"
done
echo "== gcc =="
gcc --version | head -1
echo "== gdb =="
gdb --version | head -1
echo "== glibc =="
ldd --version | head -1
echo "== checksec via pwn =="
cd /root/w2a/src/SROP 2>/dev/null && pwn checksec ./srop 2>&1 | head -20 || echo "srop 尚未编译"
