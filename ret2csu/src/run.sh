#!/bin/bash
# 一键复现 Ret2CSU (level5) 利用。用法：
#   bash run.sh            # 运行 exp.py，输出同时写入 ../assets/run_exp.log
#   bash run.sh --repeat 3 # 连续运行 3 次验证稳定性，写入 ../assets/run_exp_repeat3.log
set -u
cd "$(dirname "$0")" || exit 1
ASSETS="../assets"
mkdir -p "$ASSETS"

if [ "${1:-}" = "--repeat" ]; then
    N="${2:-3}"
    LOG="$ASSETS/run_exp_repeat${N}.log"
    {
        echo "\$ cd $(pwd)"
        echo "\$ for i in \$(seq 1 $N); do python3 exp.py; done   # 连续运行 ${N} 次验证稳定性"
        echo "===== 连续 ${N} 次运行开始 ====="
        ok=0
        for i in $(seq 1 "$N"); do
            echo
            echo "########## 第 $i 次运行 ##########"
            if python3 exp.py; then
                ok=$((ok + 1))
            fi
        done
        echo
        echo "===== 连续 ${N} 次运行结束：成功 $ok / $N ====="
    } 2>&1 | tee "$LOG"
    exit 0
fi

LOG="$ASSETS/run_exp.log"
{
    echo "\$ cd $(pwd)"
    echo "\$ python3 exp.py"
    echo
    python3 exp.py
    echo
    echo "[exit code: $?]"
} 2>&1 | tee "$LOG"
