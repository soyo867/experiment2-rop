#!/bin/bash
# 用 cyclic + gdb 实测 ret2libc2 的栈溢出偏移（可复现证据）
# 输出：cyclic 图案、gdb 崩溃现场、由崩溃 EIP 反查得到的偏移
HERE="$(cd "$(dirname "$0")" && pwd)"
BIN="$HERE/../bin/ret2libc2"
cd "$HERE" || exit 1

python3 - <<'PY'
from pwn import *
context.log_level = 'error'
pat = cyclic(200)
open('/tmp/ret2libc2_cyclic.bin', 'wb').write(pat + b'\n')
print('[*] cyclic(200) = %s...' % pat[:16].decode())
PY

echo "=== gdb: 用 200 字节 cyclic 输入触发 main 返回地址覆盖 ==="
gdb -q -batch \
  -ex 'set pagination off' \
  -ex 'run < /tmp/ret2libc2_cyclic.bin' \
  -ex 'printf "EIP = %#x\n", $eip' \
  -ex 'printf "EBP = %#x\n", $ebp' \
  -ex 'x/4wx $esp' \
  "$BIN" 2>&1 | grep -vE 'Thread debugging|libthread_db' | sed -n '1,40p'

echo
echo "=== cyclic_find：由真实崩溃 EIP 反查偏移 ==="
python3 - <<'PY'
import os, re, subprocess
from pwn import *
context.log_level = 'error'
here = os.path.dirname(os.path.abspath(__file__))
binpath = os.path.normpath(os.path.join(here, '..', 'bin', 'ret2libc2'))
out = subprocess.run(['gdb', '-q', '-batch',
                      '-ex', 'run < /tmp/ret2libc2_cyclic.bin',
                      '-ex', 'printf "EIP = %#x\\n", $eip',
                      binpath],
                     cwd=here, capture_output=True, text=True).stdout
m = re.search(r'EIP = (0x[0-9a-f]+)', out)
assert m, out
eip = int(m.group(1), 16)
off = cyclic_find(eip, n=4)
print('[*] 崩溃 EIP = %#x -> 偏移 = %d (%#x)' % (eip, off, off))
PY
