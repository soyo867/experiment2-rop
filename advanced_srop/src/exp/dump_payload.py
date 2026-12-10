#!/usr/bin/env python3
# 从 srop_exp.py 生成一次性的 payload 文件，供 gdb 断点观察使用
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from srop_exp import build_payload  # noqa: E402

payload = build_payload()
out = os.environ.get('SROP_DUMP', '/tmp/srop_payload.bin')
with open(out, 'wb') as f:
    f.write(payload)
print('payload 已写入 %s，共 %d 字节' % (out, len(payload)))
