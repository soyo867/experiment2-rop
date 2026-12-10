# 陶四能_202618015059011_ex2A_src

软件与系统安全 实验 2A：基于栈溢出的 ROP 利用（源码、题目与证据）。

## 目录结构

```
basic_rop/          基础题 5 个（32 位 ELF）
  src/bin/          原始题目二进制（未修改）
  src/exp/          可复跑的 pwntools exp + 原始脚本留档
  src/probe/        ret2shellcode 等价方案使用的 32 位 LD_PRELOAD 探针
  src/run.sh        一键复现全部基础题（在 basic_rop/src 下执行）
  RUNBOOK.md        逐题复现手册（命令 + 实测输出摘要）
ret2csu/            自选题 Ret2CSU（HITCON level5，64 位）
  src/level5        题目二进制
  src/level5.c      题目源码
  src/exp.py        三阶段利用脚本（write 泄露 -> 写 bss -> execve）
  src/Makefile      构建/取证目标
  src/run.sh        复现入口（在 ret2csu/src 下执行）
  RUNBOOK.md        复现手册
evidence/
  basic_rop/        基础题运行日志、checksec、反汇编、gdb 记录
  ret2csu/          Ret2CSU 运行日志、反汇编、旧地址崩溃对照、gdb 记录
README.md
requirements.txt
```

## 环境

- Windows + WSL2，Ubuntu 22.04 LTS（glibc 2.35，x86_64）
- Python 3.10 + pwntools 4.15.1
- 32 位运行库（libc6:i386）用于基础题
- gcc / gdb / objdump / ROPgadget

## 复现

```bash
# 基础题
cd basic_rop/src && bash run.sh

# 自选题 Ret2CSU
cd ret2csu/src && bash run.sh
```

详细步骤与预期输出见各目录的 RUNBOOK.md，报告中的运行结果均来自 evidence/ 下的原始日志。

## 代码仓库

- 2A 源码仓库：https://github.com/soyo867/experiment2-rop
- 2B 源码仓库：https://github.com/soyo867/experiment2-heap
