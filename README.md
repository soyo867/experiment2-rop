# 实验 2A 源码：基础 ROP 与 Ret2CSU

《软件与系统安全》实验 2A 的可复现源码、题目与运行证据。

## 目录结构

```
basic_rop/          基础题 5 种题型（32 位 ELF）
  src/bin/          题目二进制：原始题目（未修改）+ ret2libc2/ret2libc3 等价题
  src/exp/          可复跑的 pwntools exp（含 ret2libc2/ret2libc3）+ 原始脚本留档
  src/ret2libc2_src/ ret2libc2 等价题的源码与构建脚本（原包未提供该题二进制）
  src/ret2libc3_src/ ret2libc3 等价题的源码、构建脚本与 offset 测量（原包未提供该题二进制）
  src/probe/        ret2shellcode 两个 32 位 LD_PRELOAD 探针（源码 + 已编译 .so）
  src/run.sh        一键复现全部题目（退出码非 0 表示有失败项）
  scripts/          证据采集脚本（checksec/反汇编/gdb 偏移等）
  RUNBOOK.md        逐题复现手册
ret2csu/            自选题 Ret2CSU（HITCON level5，64 位）
  src/level5        题目二进制
  src/level5.c      题目源码
  src/exp.py        三阶段利用脚本（write 泄露 -> 写 bss -> execve）
  src/reference/    官方 exp 与旧脚本（旧报告原文不随包分发）
  src/tools/        证据采集脚本（objdump/gdb/旧地址证伪/重建对比）
  RUNBOOK.md        复现手册
advanced_srop/      高级 ROP 扩展练习：SROP（额外练习，第 4 章）
  src/SROP/         srop.c、编译产物、build.sh
  src/exp/          pwntools SROP exp 与取证脚本
  RUNBOOK.md        复现手册
evidence/
  basic_rop/        基础题运行日志、checksec、反汇编、gdb 记录、ELF 装载与虚拟内存证据
  ret2csu/          Ret2CSU 运行日志、反汇编、旧地址崩溃对照、gdb 记录
  srop/             SROP 运行日志与 gdb 断点实证
SECURITY.md         故意漏洞与运行隔离说明
SHA256SUMS          题目二进制/参考 libc 的完整性清单
verify_binaries.sh  按 SHA256SUMS 校验
requirements.txt    固定 pwntools 4.15.1
```

说明：重新运行脚本会把日志写入 `assets/`（已被 `.gitignore` 忽略）；已提交的原始实验证据在 `evidence/`，
两者分开存放，避免复跑覆盖历史证据。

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

以上命令退出码为 0 表示全部通过；详细步骤与预期输出见各目录 `RUNBOOK.md`。
报告中的运行结果均来自 `evidence/` 下的原始日志。

## 代码仓库

- 2A 源码仓库：https://github.com/soyo867/experiment2-rop
- 2B 源码仓库：https://github.com/soyo867/experiment2-heap

## 安全与隐私

- 本仓库包含**故意设置漏洞**的课程题目二进制，仅用于授权的本地教学实验，详见 `SECURITY.md`。
- 建议以普通用户、在隔离环境中运行；脚本本身不要求 root。
- 题目二进制完整性见 `SHA256SUMS`；旧版 libc 仅作偏移参考，不用于替换系统 libc。
