#!/usr/bin/env python3
# 只用于确认 pwntools 4.15.1 amd64 SigreturnFrame 的字段布局（报告 4.4 依据）
import subprocess

import pwnlib
from pwn import *

context.clear(arch='amd64')

f = SigreturnFrame()
b = bytes(f)
print('pwntools =', pwnlib.__version__ if hasattr(pwnlib, '__version__') else 'n/a')
print('len(SigreturnFrame) =', len(b), hex(len(b)))
print()
print('内核 rt_sigframe / ucontext 视角的字段偏移表:')
for off, name in sorted(f.registers.items()):
    print('  +0x%03x  %s' % (off, name))
print()

# 设置关键字段后，检查落在 frame 中的字节位置
g = SigreturnFrame()
g.rax = 59
g.rdi = 0x404060
g.rsi = 0
g.rdx = 0
g.rip = 0x4011c9
g.rsp = 0
raw = bytes(g)
print('设置 rax=59, rdi=0x404060, rip=0x4011c9 后，frame 中的字节:')
for off, name in sorted(g.registers.items()):
    val = getattr(g, name)
    if name in ('rax', 'rdi', 'rsi', 'rdx', 'rip', 'rsp'):
        chunk = raw[off:off + 8]
        print('  +0x%03x %-6s = %s  (bytes %s)' % (off, name, hex(val), chunk.hex(' ')))
print()

# 源码位置
src = subprocess.run(['python3', '-c', 'import pwnlib.rop.srop as m; print(m.__file__)'],
                     capture_output=True, text=True).stdout.strip()
print('srop.py =', src)
