#!/bin/bash
# 采集 ELF 装载与进程虚拟内存布局证据（readelf + /proc maps）
set -u
cd '/mnt/f/软件系统与安全/_exp2_work/2a_basic'
OUT='assets/elf_load_maps.log'
BIN='src/bin/ret2text'
L5='/mnt/f/软件系统与安全/_exp2_work/2a_ret2csu/src/level5'
{
  echo '$ bash scripts/collect_elf_load_maps.sh'
  echo
  echo '===== 1) 32 位 ret2text 的 ELF 头与程序头（LOAD / GNU_STACK / 动态段） ====='
  readelf -hW "$BIN" | grep -E 'Class|Machine|Type|Entry'
  echo
  readelf -lW "$BIN"
  echo
  echo '===== 2) 32 位 ret2text 的节头（.text/.got.plt/.data/.bss） ====='
  readelf -SW "$BIN" | grep -E 'Name|\.text|\.plt|\.got|\.data|\.bss|\.dynamic'
  echo
  echo '===== 3) 64 位 level5 的程序头与节头 ====='
  readelf -hW "$L5" | grep -E 'Class|Machine|Type|Entry'
  readelf -lW "$L5"
  readelf -SW "$L5" | grep -E 'Name|\.text|\.plt|\.got|\.data|\.bss|\.dynamic'
  echo
  echo '===== 4) 运行 ret2text 时的进程虚拟内存布局（gdb break main + info proc mappings） ====='
  echo '（ASLR 开启，每次地址不同；示例为本次真实运行）'
  gdb -q -batch \
    -ex 'set pagination off' \
    -ex 'set disassembly-flavor intel' \
    -ex 'break main' \
    -ex 'run < /dev/null' \
    -ex 'info proc mappings' \
    -ex 'info registers eip esp ebp' \
    -ex 'x/8i $eip' \
    --args "$BIN" 2>&1
  echo
  echo '===== 5) 同一二进制在 libc 中的 system/write 装载位置（用于说明 GOT/PLT 与共享库映射） ====='
  ldd "$BIN" 2>&1 | head -10
  echo
  echo '[说明] 32 位 ELF 的 LOAD 段：代码段 R E、数据段 RW；GNU_STACK=RWE 表示栈可执行；'
  echo '       /proc maps 中 [stack] 带 x 权限、共享库按 r--/r-x/r--/rw- 多段映射，'
  echo '       这就是 PIE/ASLR 与 ret2text/ret2libc 类利用需要区分"文件偏移/虚拟地址/运行时地址"的原因。'
} 2>&1 | tee "$OUT"
