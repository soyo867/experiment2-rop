#!/bin/bash
# 编译 SROP 题目：64 位 / No PIE / NX / 无 canary
set -e
cd "$(dirname "$0")"
gcc -O0 -g -no-pie -fno-stack-protector -z noexecstack -o srop srop.c
echo "[build] OK: $(pwd)/srop"
file srop
