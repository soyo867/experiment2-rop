#!/bin/bash
# 逐题采集 checksec / 段权限证据（真实运行，供报告引用）
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"  # 仓库内相对定位
BIN="$ROOT/src/bin"
OUT="$ROOT/assets"
cd "$BIN" || exit 1

for f in ret2text ret2shellcode ret2syscall ret2libc1 ret2reg; do
  {
    echo "\$ cd src/bin && checksec --file=./$f"
    checksec --file="./$f"
    echo
    echo "\$ readelf -lW ./$f | grep -E 'GNU_STACK|GNU_RELRO|LOAD'"
    readelf -lW "./$f" | grep -E 'GNU_STACK|GNU_RELRO|LOAD'
    echo
    echo "\$ readelf -dW ./$f | grep -E 'BIND_NOW|FLAGS'"
    readelf -dW "./$f" | grep -E 'BIND_NOW|FLAGS' || true
    echo
    echo "\$ file ./$f"
    file "./$f"
  } > "$OUT/checksec_$f.log" 2>&1
  echo "wrote assets/checksec_$f.log"
done
