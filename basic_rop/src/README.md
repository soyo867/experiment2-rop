# src —— 实验2A 基础 ROP 题目与 exp

## 目录结构

```text
src/
├─ bin/                 # 题目二进制：5 个原始题目（未修改）+ ret2libc2/ret2libc3 等价题（自建）
│  ├─ ret2text
│  ├─ ret2shellcode
│  ├─ ret2syscall
│  ├─ ret2libc1
│  ├─ ret2libc2              # 补充课堂题（自建等价题）
│  ├─ ret2libc3              # 补充课堂题（自建等价题）
│  └─ ret2reg
├─ exp/                 # 最终 exp，可直接运行（路径相对脚本计算，无绝对路径）
│  ├─ ret2text_exp.py
│  ├─ ret2shellcode_literal_exp.py # 原 .bss 方案复现（LD_PRELOAD 恢复数据页可执行）
│  ├─ ret2shellcode_exp.py     # 可执行栈等价方案（LD_PRELOAD 探针给栈地址）
│  ├─ ret2shellcode_bss_fail.py# 默认新内核下原 .bss 方案失败对照（仅取证）
│  ├─ ret2syscall_exp.py
│  ├─ ret2libc1_exp.py
│  ├─ ret2libc2_exp.py          # 补充课堂题（自建等价题）
│  ├─ ret2libc3_exp.py          # 补充课堂题（自建等价题，puts 泄露 libc）
│  ├─ ret2reg_exp.py
│  └─ original/                # 原始题目脚本留档（ret2reg 原脚本含 /root/lzh/... 路径）
├─ ret2libc3_src/        # ret2libc3 源码、构建脚本与 offset 测量
├─ probe/
│  ├─ probe_gets.c             # 32 位 LD_PRELOAD 探针：拦截 gets 并打印缓冲区地址
│  ├─ probe_bss_exec.c         # 32 位 LD_PRELOAD 探针：mprotect 恢复 buf2 页可执行
│  ├─ libprobe_gets.so         # 已编译供直接使用（可用 RUNBOOK 中的 gcc 命令重建）
│  └─ libbss_exec.so           # 已编译供直接使用
├─ run.sh               # 一键复现全部题目，日志写入 ../assets/run_<题目>.log
└─ README.md            # 本文件
```

## 环境要求

- WSL2 / Ubuntu 22.04，glibc 2.35，已安装 32 位运行库（可直接运行 i386 ELF）
- Python 3 + pwntools 4.x（本实验 4.15.1）
- gdb、objdump、readelf、file（分析用）
- gcc 支持 `-m32`（仅重建 ret2shellcode 探针时需要；`libprobe_gets.so` 已附带）

实验全程系统 ASLR 保持默认开启（`randomize_va_space=2`）；WSL 内为 root，所以 shell 里 `id` 显示 `uid=0(root)`。

## 一键复现

```bash
# 在提交包中进入 basic_rop/src 目录（开发目录为 _exp2_work/2a_basic）
cd 陶四能_202618015059011_ex2A_src/basic_rop
bash src/run.sh
```

等价于依次执行：

```bash
python3 src/exp/ret2text_exp.py
python3 src/exp/ret2shellcode_literal_exp.py   # 原 .bss 方案（恢复数据页可执行语义）
python3 src/exp/ret2shellcode_exp.py           # 可执行栈等价方案
python3 src/exp/ret2syscall_exp.py
python3 src/exp/ret2libc1_exp.py
python3 src/exp/ret2libc2_exp.py
python3 src/exp/ret2libc3_exp.py
python3 src/exp/ret2reg_exp.py
```

每个 exp 在成功后会把结果打印到终端（并写进 `../assets/run_<题目>.log`）：进入 shell 后执行 `id; echo PWNED; pwd; exit`，成功标志是日志中出现 `PWNED` 和 `[+] ... 拿到 shell：True`、`[exit code: 0]`。

## 各题要点

| 题目 | 偏移 | 关键地址/gadget | exp 说明 |
| --- | --- | --- | --- |
| ret2text | 112 (0x70) | 返回地址 `0x0804863a`（`secure` 中 `system("/bin/sh")` 片段） | 直接返回到后门代码 |
| ret2shellcode | 112 (0x70) | `buf2=0x804a080`（.bss，恢复页可执行后）；或栈上 buf | 原 `.bss` 方案复现成功；另有可执行栈等价方案，见下 |
| ret2syscall | 112 (0x70) | `0x080bb196` / `0x0806eb90` / `0x08049421` / `/bin/sh=0x080be408` | ROP `execve("/bin/sh",0,0)` |
| ret2libc1 | 112 (0x70) | `system@plt=0x08048460`，`"/bin/sh"=0x08048720` | `padding + system@plt + 4 + &"/bin/sh"` |
| ret2reg | 524 (0x20c) | `call eax=0x0804901d` | argv[1]=shellcode+padding+call_eax |
| ret2libc2 | 112 (0x70) | `gets@plt=0x08049050`、`system@plt=0x08049070`、`buf2=0x0804c060` | `padding + gets@plt + system@plt + buf2 + buf2`（先用 gets 写 /bin/sh 到 bss，再 system(buf2)） |
| ret2libc3 | 108 (0x6c) | `puts@plt=0x08049060`、`puts@got=0x0804c014`、`main=0x08049215` | 第一次 `puts(puts_got)` 泄露 libc，第二次 `system(binsh)`（system/binsh 都来自 libc） |

## ret2shellcode 说明（重要）

原题思路是把 shellcode 写入 `.bss` 的 `buf2=0x804a080` 并跳转执行。老教程能成功依赖的是旧内核的 `READ_IMPLIES_EXEC` 语义（可读数据页自动可执行）；本实验环境（内核 6.18 + NX）中该页默认是 `rw-p`，原方案会 SIGSEGV（见 `../assets/gdb_ret2shellcode_bss_nx.log` 与 `../assets/run_ret2shellcode_bss_fail.log`）。

本目录给出两种复现方式：

1. **原方案复现（推荐，`ret2shellcode_literal_exp.py`）**：用 32 位 `LD_PRELOAD` 探针 `probe/probe_bss_exec.c` 在程序启动前对 `buf2` 所在页调用 `mprotect(PROT_READ|PROT_WRITE|PROT_EXEC)`，恢复旧内核“可读即可执行”的页语义。题目二进制与 payload 结构均不修改，原方案原样成功，日志见 `../assets/run_ret2shellcode_literal.log`。
2. **等价方案（`ret2shellcode_exp.py`）**：题目二进制的 `GNU_STACK` 为 `RWE`（栈可执行），把 shellcode 放在 `gets` 的栈缓冲区、返回地址指向该缓冲区；栈地址由拦截 `gets` 的探针 `probe/probe_gets.c` 打印，等价于原题“已知可写可执行缓冲区地址”的前提。

重建探针：

```bash
gcc -m32 -shared -fPIC -O2 -o src/probe/libbss_exec.so  src/probe/probe_bss_exec.c
gcc -m32 -shared -fPIC -O2 -o src/probe/libprobe_gets.so src/probe/probe_gets.c -ldl
```

## ret2reg 路径修正

原始 `exp/original/ret2reg_ex.py` 中写死了别人机器的路径：

```python
io = process(argv=["/root/lzh/huancunyichu/ROP/ret2reg", payload])
```

本目录的 `ret2reg_exp.py` 改为相对路径（`cwd=src/bin`，`argv[0]='./ret2reg'`），argv[1] 仍是 payload，利用语义不变：

```python
io = process(['./ret2reg', payload], cwd=BIN)
```

## 复现证据

完整运行日志、checksec、反汇编、gdb 偏移验证等在 `../assets/`；逐条命令见 `../RUNBOOK.md`；给 lead 的说明见 `../notes.md`；报告正文见 `../section.md`。

## ret2libc2（补充课堂题）说明

原始实验包只提供了 ret2libc1 的二进制，没有 ret2libc2/ret2libc3。为补齐课堂 6 道指定题，本目录按课件对 ret2libc2 的描述
（有 `system@plt`、但二进制内没有 `/bin/sh` 字符串）构造了**等价题** `src/ret2libc2_src/ret2libc2.c`：

- 编译：`bash src/ret2libc2_src/build.sh`（32 位；`-m32 -fno-stack-protector -no-pie -fno-builtin`，并按本机 gcc 11 的栈对齐行为附加
  `-mpreferred-stack-boundary=2`，恢复经典 `leave;ret` 尾声）；
- 漏洞：`main` 中 `gets(buf)` 造成栈溢出（偏移 0x70），`secure()` 中调用 `system("echo ...")` 使 `system@plt` 存在；
- 利用：`padding + gets@plt + system@plt + buf2 + buf2`，先用 `gets` 把 `/bin/sh` 写入 `.bss` 的 `buf2`，再由 `system(buf2)` 拿 shell；
- 该题是按课堂描述构造的等价题，**不是**原始实验包中的既有二进制，正式报告 2.7 节已如实说明。

## ret2libc3（补充课堂题）说明

原始实验包没有 ret2libc3 二进制，本目录按课件第 59–67 页描述构造等价题 `src/ret2libc3_src/ret2libc3.c`：

- 有 `gets` 栈溢出（`vuln()` 中 `char buf[100]`）；
- 二进制内**没有** system 函数、也**没有** `/bin/sh` 字符串（`strings` 验证），但有 `puts@plt`；
- 利用分两次溢出：第一次 `puts(puts@got)` 泄露 puts 真实地址、返回 `main`；第二次返回 libc 中的 `system("/bin/sh")`；
- 实测偏移 `0x6c (108)`；该题是按课件描述构造的等价题，正式报告 2.8 节已如实说明。
