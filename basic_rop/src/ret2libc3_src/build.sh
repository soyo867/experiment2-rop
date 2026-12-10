#!/bin/bash
# 构建 ret2libc3 等价题（32 位、No PIE、NX、无 canary）
set -euo pipefail
cd "$(dirname "$0")"
gcc -m32 -O0 -g -fno-stack-protector -no-pie -fno-builtin -mpreferred-stack-boundary=2 \
    -o ../bin/ret2libc3 ret2libc3.c
echo "[build] ../bin/ret2libc3"
file ../bin/ret2libc3
echo '--- 确认二进制内没有 system / /bin/sh ---'
if strings -a ../bin/ret2libc3 | grep -E '^(system|/bin/sh)$'; then
    echo '[!] 发现 system 或 /bin/sh 字符串（不应出现）'
    exit 1
else
    echo '[ok] 无 system、无 /bin/sh 字符串'
fi
echo '--- 确认 puts@plt 存在 ---'
objdump -d -M intel ../bin/ret2libc3 | grep -E '<puts@plt>|call.*puts' | head
