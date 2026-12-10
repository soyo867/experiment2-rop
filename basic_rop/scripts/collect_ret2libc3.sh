#!/bin/bash
set -u
cd '/mnt/f/软件系统与安全/_exp2_work/2a_basic'
python3 - <<'PY'
from pwn import *
context.log_level = 'error'
e = ELF('src/bin/ret2libc3', checksec=False)
with open('assets/checksec_ret2libc3.log', 'w') as f:
    f.write('ret2libc3 checksec / symbols\n')
    f.write(str(e.checksec()) + '\n')
    f.write('puts@plt=%#x puts@got=%#x main=%#x vuln=%#x\n' % (
        e.plt['puts'], e.got['puts'], e.symbols['main'], e.symbols['vuln']))
PY
{
  echo '$ python3 src/exp/ret2libc3_exp.py'
  python3 src/exp/ret2libc3_exp.py 2>&1
  echo "[exit code: $?]"
} | tee assets/run_ret2libc3.log
