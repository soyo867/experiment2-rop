#!/usr/bin/env python3
# 诊断：pwntools SigreturnFrame 默认非零字段 + ROPgadget 对 syscall 的识别
import subprocess

from pwn import *

context.clear(arch='amd64')

f = SigreturnFrame()
print('== SigreturnFrame 默认非零字段 ==')
for off, name in sorted(f.registers.items()):
    try:
        val = getattr(f, name)
    except AttributeError:
        continue
    if isinstance(val, int) and val != 0:
        print('  +0x%03x %-12s = 0x%x' % (off, name, val))
    elif isinstance(val, bytes) and val != b'\x00' * len(val):
        print('  +0x%03x %-12s = %r' % (off, name, val))
print()
print('== ROPgadget 搜索 syscall 相关 gadget ==')
out = subprocess.run(['ROPgadget', '--binary', '/root/w2a/src/SROP/srop'],
                     capture_output=True, text=True).stdout
for line in out.splitlines():
    if 'syscall' in line or 'pop rax' in line:
        print(line)
print()
print('== 完整 gadget 数量 ==', len(out.splitlines()) - 2)
