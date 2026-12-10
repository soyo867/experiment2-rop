#!/bin/bash
# 原始程序基线行为：直接运行 level5，观察 Hello, World 输出与 EOF 后的正常退出
cd "$(dirname "$0")/.." || exit 1
echo '$ ./level5 < /dev/null'
./level5 < /dev/null
echo "[exit code: $?]"
echo
echo '$ echo -n "test" | ./level5'
printf 'test' | ./level5
echo "[exit code: $?]"
