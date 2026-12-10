#!/bin/bash
# 构造并编译 32 位等价题 ret2libc2（Ubuntu 22.04 / gcc 11.4 / glibc 2.35）
# 用法：bash build.sh
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="$HERE/../bin"
mkdir -p "$OUT"

cd "$HERE"

# 课堂给定的编译命令为：
#   gcc -m32 -fno-stack-protector -no-pie -fno-builtin -o ret2libc2 ret2libc2.c
# 但在本机 gcc 11 上实测发现：该命令会为 main 生成“栈对齐还原”尾声
#   lea esp,[ebp-8]; pop ecx; pop ebx; pop ebp; lea esp,[ecx-4]; ret
# 保存的 ecx 位于 [ebp-8]，即缓冲区之后 offset 100 处；只要覆盖到返回地址
# （offset 112），就必然先把 ecx 改坏，ret 执行时 esp = ecx-4 变成非法值，
# EIP 完全不受控（真实 gdb 现场：SIGSEGV，EIP=0x08049246 停在 ret 指令）。
# 因此追加 -mpreferred-stack-boundary=2，让 main 恢复到课堂旧版编译器那种
# 「push ebp; mov ebp,esp; sub esp,...; ...; leave; ret」的经典序言/尾声，
# 从而使经典的 EIP 覆盖在 gcc 11 下依然成立。完整论证见 section_ret2libc2.md 7.1。
BASE_FLAGS=(-m32 -fno-stack-protector -no-pie -fno-builtin)
EXTRA_FLAGS=(-mpreferred-stack-boundary=2)

echo "[build] gcc ${BASE_FLAGS[*]} ${EXTRA_FLAGS[*]} -o $OUT/ret2libc2 ret2libc2.c"
gcc "${BASE_FLAGS[@]}" "${EXTRA_FLAGS[@]}" -o "$OUT/ret2libc2" ret2libc2.c
chmod +x "$OUT/ret2libc2"

echo "[build] OK -> $OUT/ret2libc2"
file "$OUT/ret2libc2"
echo "[build] strings 检查 /bin/sh（应无输出）:"
if strings -a "$OUT/ret2libc2" | grep -F '/bin/sh'; then
  echo "[build] !!! 二进制中出现了 /bin/sh，构造失败"
  exit 1
else
  echo "  (none) 二进制中不存在 \"/bin/sh\" 字符串"
fi
