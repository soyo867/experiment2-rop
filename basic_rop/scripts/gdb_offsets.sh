#!/bin/bash
# 用 gdb + pwntools cyclic 验证每道题的溢出偏移（真实运行）
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"  # 仓库内相对定位
BIN="$ROOT/src/bin"
cd "$BIN" || exit 1

mkpat() { python3 -c "from pwn import *; import sys; sys.stdout.write(cyclic(int(sys.argv[1])).decode())" "$1"; }
off() { python3 -c "from pwn import *; import sys; print(cyclic_find(int(sys.argv[1],16)))" "$1"; }

for f in ret2text ret2shellcode ret2syscall ret2libc1; do
  echo "########## $f: gets(buf) 溢出偏移 ##########"
  mkpat 200 > /tmp/pat_$f
  LOG=/tmp/gdb_$f.log
  gdb -q -batch \
    -ex 'set pagination off' -ex 'set confirm off' \
    -ex "run < /tmp/pat_$f" \
    -ex 'bt' \
    -ex 'printf "CRASH_EIP=%#x CRASH_ESP=%#x CRASH_EBP=%#x\n", $eip, $esp, $ebp' \
    -ex 'x/8wx $esp-0x10' \
    "./$f" > "$LOG" 2>&1
  grep -E 'SIGSEGV|CRASH_|Program received' "$LOG"
  EIP=$(grep -o 'CRASH_EIP=0x[0-9a-f]*' "$LOG" | head -1 | cut -d= -f2)
  echo "cyclic_find($EIP) = $(off "$EIP")"
  echo
done

echo "########## ret2reg: argv[1] 溢出偏移（strcpy 至 [ebp-0x208]） ##########"
mkpat 800 > /tmp/pat_ret2reg
LOG=/tmp/gdb_ret2reg.log
gdb -q -batch \
  -ex 'set pagination off' -ex 'set confirm off' \
  -ex 'run "$(cat /tmp/pat_ret2reg)"' \
  -ex 'bt' \
  -ex 'printf "CRASH_EIP=%#x CRASH_ESP=%#x CRASH_EBP=%#x\n", $eip, $esp, $ebp' \
  ./ret2reg > "$LOG" 2>&1
grep -E 'SIGSEGV|CRASH_|Program received' "$LOG"
EIP=$(grep -o 'CRASH_EIP=0x[0-9a-f]*' "$LOG" | head -1 | cut -d= -f2)
echo "cyclic_find($EIP) = $(off "$EIP")"
