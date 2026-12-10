# Ret2CSU (HITCON level5) 实验复现 Makefile
# 环境: Ubuntu 22.04 / glibc 2.35 / gcc 11 / pwntools 4.15.1 / gdb
$(shell mkdir -p ../assets)
PYTHON ?= python3

.PHONY: help run repeat baseline verify gdb old probe env rebuild all clean

help:
	@echo '用法:'
	@echo '  make run      运行 exp.py 并保存日志 assets/run_exp.log'
	@echo '  make repeat   连续运行 3 次验证稳定性 -> assets/run_exp_repeat3.log'
	@echo '  make baseline 原始程序基线运行 -> assets/run_level5_baseline.log'
	@echo '  make verify   objdump/readelf 核实 gadget -> assets/run_binary_recon.log'
	@echo '  make gdb      gdb 断点观察 gadget 链 -> assets/run_gdb_gadgets.log'
	@echo '  make old      旧脚本地址对比/证伪 -> assets/run_old_addr_crash.log'
	@echo '  make env      libc/环境信息 -> assets/run_libc_env.log'
	@echo '  make rebuild  本机重建 level5 对比 -> assets/run_rebuild_compare.log'
	@echo '  make all      依次执行 baseline/verify/gdb/old/run/repeat/env'

run:
	bash run.sh

repeat:
	bash run.sh --repeat 3

baseline:
	bash tools/baseline.sh 2>&1 | tee ../assets/run_level5_baseline.log

verify:
	bash tools/verify_gadgets.sh 2>&1 | tee ../assets/run_binary_recon.log

gdb:
	bash tools/verify_gdb.sh 2>&1 | tee ../assets/run_gdb_gadgets.log

old:
	bash tools/probe_old_addresses.sh 2>&1 | tee ../assets/run_old_addr_crash.log

env:
	bash tools/env_report.sh 2>&1 | tee ../assets/run_libc_env.log

rebuild:
	bash tools/rebuild_compare.sh 2>&1 | tee ../assets/run_rebuild_compare.log

all: baseline verify gdb old rebuild env run repeat

clean:
	rm -f ../assets/run_exp*.log
