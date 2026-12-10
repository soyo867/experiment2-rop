#!/bin/bash
set -u
BIN="$(cd "$(dirname "$0")/../src/bin" && pwd)"
cd "$BIN" || exit 1

echo "===== ret2text: bytes at 0x8048763 (secure 的 system 参数) 及 call system 片段 ====="
objdump -s -j .rodata ret2text
echo
echo "===== ret2libc1: .rodata 内容 ====="
objdump -s -j .rodata ret2libc1
echo
echo "===== ret2libc1: PLT 表 ====="
objdump -d -M intel -j .plt ret2libc1
echo
echo "===== ret2syscall: gadget 字节验证 ====="
for a in 0x080bb196 0x0806eb90 0x08049421; do
  echo "--- $a ---"
  RET2SYSCALL="$BIN/ret2syscall" python3 - "$a" <<'PY'
import os, sys
from pwn import *
context.arch='i386'
a=int(sys.argv[1],16)
e=ELF(os.environ['RET2SYSCALL'])
print(disasm(e.read(a,16)))
PY
done
echo "--- /bin/sh @ 0x80be408 ---"
objdump -s --start-address=0x80be3f0 --stop-address=0x80be430 ret2syscall
echo
echo "===== ret2reg: 0x804901d 处反汇编 ====="
objdump -d -M intel --start-address=0x08049000 --stop-address=0x08049060 ret2reg
echo "--- 全二进制里的 call eax / jmp eax ---"
objdump -d -M intel ret2reg | grep -E 'call +eax|jmp +eax'
echo
echo "===== ret2shellcode: .bss / buf2 位置 与 段权限 ====="
readelf -SW ret2shellcode | grep -E '\.bss|\.data|\.text|Name'
objdump -d -M intel --start-address=0x0804a070 --stop-address=0x0804a090 ret2shellcode 2>/dev/null | tail -5
echo
echo "===== ret2shellcode: main 里 buf 到 返回地址 的偏移推算（反汇编） ====="
objdump -d -M intel --disassemble=main ret2shellcode | grep -E 'lea|call|add|and|leave|ret'
