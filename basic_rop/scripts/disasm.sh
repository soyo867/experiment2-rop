#!/bin/bash
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"  # 仓库内相对定位
BIN="$ROOT/src/bin"
OUT="$ROOT/assets"
cd "$BIN" || exit 1

for f in ret2text ret2shellcode ret2syscall ret2libc1 ret2reg; do
  {
    echo "##################### $f #####################"
    echo "--- symbols: main / vuln / secure / gets / system ---"
    readelf -sW "$f" | grep -E ' func | FUNC ' | grep -Ei 'main|vuln|secure|gets|system|call|shell|flag|win' | head -30
    echo "--- strings of interest ---"
    strings -a -tx "$f" | grep -Ei '/bin/sh|flag|shell|system|pwn' | head -20
    echo "--- main disasm ---"
    objdump -d -M intel --disassemble=main "$f" 2>/dev/null | tail -60
    echo "--- vuln/secure disasm ---"
    objdump -d -M intel --disassemble=vuln "$f" 2>/dev/null | tail -40
    objdump -d -M intel --disassemble=secure "$f" 2>/dev/null | tail -40
    echo "--- gets call sites ---"
    objdump -d -M intel "$f" | grep -B12 -A6 '<gets@plt>' | head -80
    echo
  } > "$OUT/disasm_$f.txt" 2>&1
  echo "wrote $OUT/disasm_$f.txt"
done
