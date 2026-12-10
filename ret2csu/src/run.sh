#!/bin/bash
# 一键复现 Ret2CSU (level5) 利用。
#   bash run.sh            # 运行 exp.py，输出同时写入 ../assets/run_exp.log
#   bash run.sh --repeat 3 # 连续运行 3 次验证稳定性，写入 ../assets/run_exp_repeat3.log
# 退出码：0 表示成功；非 0 表示失败（便于自动化验收）。
set -uo pipefail
cd "$(dirname "$0")" || exit 1
PYTHON="${PYTHON:-python3}"
ASSETS="../assets"
mkdir -p "$ASSETS"

if [ "${1:-}" = "--repeat" ]; then
    N="${2:-3}"
    LOG="$ASSETS/run_exp_repeat${N}.log"
    {
        echo "\$ cd $(pwd)"
        echo "\$ for i in \$(seq 1 $N); do ${PYTHON} exp.py; done   # 连续运行 ${N} 次验证稳定性"
        echo "===== 连续 ${N} 次运行开始 ====="
        ok=0
        for i in $(seq 1 "$N"); do
            echo
            echo "########## 第 $i 次运行 ##########"
            if "${PYTHON}" exp.py; then
                ok=$((ok + 1))
            fi
        done
        echo
        echo "===== 连续 ${N} 次运行结束：成功 $ok / $N ====="
    } > "$LOG" 2>&1
    cat "$LOG"
    if [ "$ok" -ne "$N" ]; then
        echo "[!] 存在失败运行（成功 $ok / $N）" >&2
        exit 1
    fi
    exit 0
fi

LOG="$ASSETS/run_exp.log"
{
    echo "\$ cd $(pwd)"
    echo "\$ ${PYTHON} exp.py"
    echo
    "${PYTHON}" exp.py
    rc=$?
    echo
    echo "[exit code: $rc]"
} > "$LOG" 2>&1
cat "$LOG"
rc="${rc:-1}"
exit "$rc"
