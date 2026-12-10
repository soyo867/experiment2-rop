#!/bin/bash
# 环境与题目侦察脚本（真实运行，输出被收集到 assets/）
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"  # 仓库内相对定位
BIN="$ROOT/src/bin"
cd "$BIN" || exit 1

echo "===== uname / glibc ====="
uname -a
ldd --version | head -2
echo
echo "===== python/pwntools ====="
/usr/bin/python3 -c 'import pwn; print("pwntools", pwn.version)'
echo
echo "===== file ====="
file ret2text ret2shellcode ret2syscall ret2libc1 ret2reg
echo
for f in ret2text ret2shellcode ret2syscall ret2libc1 ret2reg; do
  echo "##################### $f #####################"
  echo "----- readelf -h (type/machine/entry) -----"
  readelf -h "$f" | grep -E 'Class|Type|Machine|Entry'
  echo "----- checksec -----"
  checksec --file="$f" 2>&1
  echo "----- readelf -l (GNU_STACK / GNU_RELRO) -----"
  readelf -l "$f" | grep -E 'GNU_STACK|GNU_RELRO|LOAD' | sed 's/^ *//'
  echo "----- readelf -d (BIND_NOW) -----"
  readelf -d "$f" | grep -E 'BIND_NOW|FLAGS' || true
  echo
done
