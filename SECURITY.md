# SECURITY

本仓库是《软件与系统安全》课程实验 2A 的提交材料，**故意包含存在漏洞的题目二进制**
（如 `basic_rop/src/bin/` 与 `ret2csu/src/level5`）以及对应的利用脚本。

- 这些二进制仅用于**授权的本地教学实验**，不得部署为网络服务，也不得用于未授权目标。
- 建议在隔离的虚拟机/容器中以**非 root 普通用户**运行；本包脚本不要求 root。
- 旧版 libc（`ret2csu/src/libc_level5.so.6`，glibc 2.23）是题目参考资料，仅用于偏移对照，
  不应替换运行环境的系统 libc；其来源与用途见 `ret2csu/src/README.md`。
- 二进制完整性可用 `bash verify_binaries.sh` 按 `SHA256SUMS` 校验。
- 实验脚本会在本地启动进程并把日志写入 `assets/`（已被 `.gitignore` 忽略）；
  已提交的原始证据位于 `evidence/`。
