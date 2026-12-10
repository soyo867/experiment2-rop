# HITCON level5 —— Ret2CSU 独立复现源码包

本目录是《实验 2A 自选题：Ret2CSU（level5）》的可复现源码与脚本。
题目：HITCON CTF 2016 `level5`（即 CTF-Wiki 中级 ROP 的 ret2csu 示例题）。

## 目录结构

```
src/
├── level5                # 官方题目二进制（HITCON 原版，非 PIE，BuildID 45a4cee8...）
├── level5.c              # 题目源码（buf[128] 却 read 512 字节）
├── exp.py                # 本实验独立编写的 pwntools 利用脚本（三阶段 csu 链）
├── run.sh                # 一键运行：bash run.sh / bash run.sh --repeat 3
├── Makefile              # make run / repeat / verify / gdb / old / env / rebuild ...
├── libc_level5.so.6      # 题目原配 libc（GLIBC 2.23），仅作参考，本机实际不用它
├── reference/
│   ├── level5_official.py  # CTF-Wiki/官方 exp 原脚本（用 LibcSearcher，本机缺该库）
│   └── Ex2B_src_old.py     # 旧报告（2023）里的脚本，地址 0x4005F0/0x400606 与官方二进制不符
│                           # （旧报告原文不随包分发，仅在本 README/报告正文中引用其结论）
└── tools/
    ├── env_report.sh       # 宿主/包内 libc 版本与符号偏移
    ├── verify_gadgets.sh   # objdump/readelf/checksec 核实真实 gadget
    ├── verify_gdb.sh       # gdb 条件断点观察寄存器与 0x38 栈平衡
    ├── probe_old_addresses.sh  # 证伪旧脚本地址，并对比官方脚本地址
    ├── rebuild_compare.sh  # 用本机 gcc/glibc 重建 level5，说明 glibc 2.34+ 已无 __libc_csu_init
    └── baseline.sh         # 原始程序基线运行
```

## 运行环境

- WSL2 Ubuntu 22.04（裸机 Linux 同理），x86-64
- 宿主 glibc 2.35（`/lib/x86_64-linux-gnu/libc.so.6`）
- Python 3.10 + pwntools 4.15.1（`from pwn import *`）
- 可选：gdb 12.1、binutils 2.38（仅证据采集脚本需要）
- **不需要** LibcSearcher：exp 直接读宿主 libc 的 `write`/`execve` 符号偏移

## 快速复现

```bash
cd src
bash run.sh                 # 运行利用，日志写入 ../assets/run_exp.log
bash run.sh --repeat 3      # 连续 3 次，验证稳定性
```

期望输出（关键行，地址随 ASLR 变化）：

```
[+] [阶段 1] 泄露 write 地址 = 0x7f...49c0
[+] [阶段 1] 计算 libc 基址 = 0x7f...0000 (write 偏移 0x1149c0)
[*] [验证] 计算基址与实际基址 一致 (差 0x0)
[+] [阶段 1] execve 地址 = 0x7f...b040 (偏移 0xeb040)
[*] [阶段 3] 已触发 execve("/bin/sh", NULL, NULL)
---------------- shell 输出开始 ----------------
uid=0(root) gid=0(root) groups=0(root)
PWNED_MARKER_2A
---------------- shell 输出结束 ----------------
[+] [结果] 成功拿到 shell, ...
```

## 证据采集（日志都在 ../assets/）

```bash
make verify    # ../assets/run_binary_recon.log   objdump/readelf/checksec
make gdb       # ../assets/run_gdb_gadgets.log    gdb 断点观察
make old       # ../assets/run_old_addr_crash.log 旧地址崩溃 + 官方地址对照
make env       # ../assets/run_libc_env.log       libc 版本与偏移
make rebuild   # ../assets/run_rebuild_compare.log 重建二进制对比
make baseline  # ../assets/run_level5_baseline.log 原始程序行为
```

## 移植到其它环境

- exp 的三个 GOT/符号地址来自二进制符号表（`ELF()` 自动获取），不随环境变化。
- libc 偏移默认用宿主 `/lib/x86_64-linux-gnu/libc.so.6`；若在别的发行版跑，
  修改 `exp.py` 顶部的 `HOST_LIBC` 为实际 libc 路径即可；`write` 偏移必须与
  进程实际加载的 libc 一致，否则第三阶段会跳到错误地址。
- 若在 glibc 2.23 环境（题目原环境）复现，可用 `src/libc_level5.so.6` 的偏移：
  `write=0xf7280`、`execve=0xcc770`，并设置 `HOST_LIBC=./libc_level5.so.6`。
- 不要用 LibcSearcher（本机未安装且离线不可靠）：泄露地址后直接以本机 libc
  符号表计算基址，并用 `/proc/<pid>/maps` 交叉验证。
