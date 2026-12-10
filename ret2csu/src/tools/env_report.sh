#!/bin/bash
# 收集运行环境与 libc 信息（宿主 glibc、包内 libc 版本、符号偏移、可复现性依赖）
echo '$ bash tools/env_report.sh'
cd "$(dirname "$0")/.." || exit 1
echo '===== 宿主系统 / 内核 / glibc ====='
uname -a
ldd --version | head -1
echo
echo '===== level5 的 ldd（实际加载宿主 libc） ====='
ldd ./level5
echo
echo '===== 宿主 libc 路径与版本 ====='
readlink -f /lib/x86_64-linux-gnu/libc.so.6
/lib/x86_64-linux-gnu/libc.so.6 | head -1
echo
echo '===== 包内 libc_level5.so.6 版本（HITCON 题目原配 libc 2.23，仅作参考） ====='
strings -a libc_level5.so.6 | grep -m1 'GNU C Library' || true
echo
echo '===== 宿主 libc 关键符号偏移 ====='
readelf -sW /lib/x86_64-linux-gnu/libc.so.6 | grep -E ' (write|read|execve|system)@@' || true
echo
echo '===== 包内 libc 关键符号偏移（若在 2.23 环境复现则用这些值） ====='
readelf -sW libc_level5.so.6 | grep -E ' (write|read|execve|system)@@' || true
echo
echo '===== pwntools / LibcSearcher 可用性 ====='
python3 -c "import pwn; print('pwntools', pwn.__version__ if hasattr(pwn,'__version__') else 'ok')"
python3 -c "from LibcSearcher import LibcSearcher; print('LibcSearcher OK')" 2>&1 | tail -1
