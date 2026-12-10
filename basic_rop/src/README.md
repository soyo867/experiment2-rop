# src —— 实验2A 基础 ROP 题目与 exp

## 目录结构

```text
src/
├─ bin/                 # 5 个原始题目二进制（从 F:\软件系统与安全\Rop 复制，未修改）
│  ├─ ret2text
│  ├─ ret2shellcode
│  ├─ ret2syscall
│  ├─ ret2libc1
│  └─ ret2reg
├─ exp/                 # 最终 exp，可直接运行（路径相对脚本计算，无绝对路径）
│  ├─ ret2text_exp.py
│  ├─ ret2shellcode_exp.py     # 可执行栈等价方案（LD_PRELOAD 探针给栈地址）
│  ├─ ret2shellcode_bss_fail.py# 原 .bss 方案失败对照（仅取证，不用于拿 shell）
│  ├─ ret2syscall_exp.py
│  ├─ ret2libc1_exp.py
│  ├─ ret2reg_exp.py
│  └─ original/                # 原始题目脚本留档（ret2reg 原脚本含 /root/lzh/... 路径）
├─ probe/
│  ├─ probe_gets.c             # 32 位 LD_PRELOAD 探针：拦截 gets 并打印缓冲区地址
│  └─ libprobe_gets.so         # 已编译供直接使用（可用 RUNBOOK 中的 gcc 命令重建）
├─ run.sh               # 一键复现 5 题，日志写入 ../assets/run_<题目>.log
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
cd "/mnt/f/软件系统与安全/_exp2_work/2a_basic"
bash src/run.sh
```

等价于依次执行：

```bash
python3 src/exp/ret2text_exp.py
python3 src/exp/ret2shellcode_exp.py
python3 src/exp/ret2syscall_exp.py
python3 src/exp/ret2libc1_exp.py
python3 src/exp/ret2reg_exp.py
```

每个 exp 在成功后会把结果打印到终端（并写进 `../assets/run_<题目>.log`）：进入 shell 后执行 `id; echo PWNED; pwd; exit`，成功标志是日志中出现 `PWNED` 和 `[+] ... 拿到 shell：True`、`[exit code: 0]`。

## 各题要点

| 题目 | 偏移 | 关键地址/gadget | exp 说明 |
| --- | --- | --- | --- |
| ret2text | 112 (0x70) | 返回地址 `0x0804863a`（`secure` 中 `system("/bin/sh")` 片段） | 直接返回到后门代码 |
| ret2shellcode | 112 (0x70) | 栈上 buf（由探针给出） | 原 `.bss` 方案在新内核 NX 下不可用，见下 |
| ret2syscall | 112 (0x70) | `0x080bb196` / `0x0806eb90` / `0x08049421` / `/bin/sh=0x080be408` | ROP `execve("/bin/sh",0,0)` |
| ret2libc1 | 112 (0x70) | `system@plt=0x08048460`，`"/bin/sh"=0x08048720` | `padding + system@plt + 4 + &"/bin/sh"` |
| ret2reg | 524 (0x20c) | `call eax=0x0804901d` | argv[1]=shellcode+padding+call_eax |

## ret2shellcode 说明（重要）

原题思路是把 shellcode 写入 `.bss` 的 `buf2=0x804a080` 并跳转过去。本实验环境（内核 6.18 + NX）中该页为 `rw-p`，会 SIGSEGV（见 `../assets/gdb_ret2shellcode_bss_nx.log` 与 `../assets/run_ret2shellcode_bss_fail.log`）。因此最终 exp 使用**等价方案**：

1. 题目二进制的 `GNU_STACK` 为 `RWE`，栈可执行（gdb 中 `[stack] rwxp`）；
2. 把 shellcode 放在 `gets` 的栈缓冲区，返回地址改为该缓冲区地址；
3. 栈地址受 ASLR 随机化，用 32 位 `LD_PRELOAD` 探针（`probe/probe_gets.c`）拦截 `gets()` 打印缓冲区真实地址——等价于原题“已知可写可执行缓冲区地址”的前提；
4. 若缓冲区地址字节中含 `0x0a`（`gets` 会截断），exp 自动重开进程重试。

重建探针：

```bash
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
