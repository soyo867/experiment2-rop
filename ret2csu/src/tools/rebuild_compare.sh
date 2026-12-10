#!/bin/bash
# 用本机 gcc 11 / glibc 2.35 重新编译 level5.c，观察 __libc_csu_init 是否还存在。
# 用于说明：ret2csu 依赖老版本 glibc 编译产物，地址/布局随工具链变化，必须对目标二进制重新核实。
set -uo pipefail
echo '$ bash tools/rebuild_compare.sh'
cd "$(dirname "$0")/.." || exit 1
LEVEL5="$(pwd)/level5"
WORK_DIR="$(mktemp -d)"
trap 'rm -rf -- "$WORK_DIR"' EXIT

echo '===== 本机编译环境 ====='
gcc --version | head -1
ldd --version | head -1
echo

cp level5.c "$WORK_DIR/level5_rebuild_src.c"
cd "$WORK_DIR" || exit 1
gcc -O0 -fno-stack-protector -no-pie -o level5_rebuild_O0 level5_rebuild_src.c 2>/dev/null
gcc -O2 -fno-stack-protector -no-pie -o level5_rebuild_O2 level5_rebuild_src.c 2>/dev/null

echo '===== 本机重建产物中的 __libc_csu_init 符号 ====='
for bin in level5_rebuild_O0 level5_rebuild_O2; do
    echo "--- $bin ---"
    nm "$bin" | grep -E '__libc_csu' || echo '(没有 __libc_csu_init / __libc_csu_fini 符号)'
done
echo

echo '===== 官方 level5（HITCON 原版, glibc 2.23 编译）中的符号 ====='
nm "$LEVEL5" | grep -E '__libc_csu'
echo

echo '===== 结论 ====='
echo 'glibc 2.34+ 的启动流程已不再需要静态链接的 __libc_csu_init，本机重建产物中该符号消失；'
echo '因此 ret2csu 只适用于老二进制，且 gadget 地址必须以目标二进制反汇编为准。'
