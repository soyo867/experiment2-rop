/*
 * srop.c —— 高级 ROP 扩展练习题（SROP / Sigreturn-Oriented Programming）
 *
 * 设计要点：
 *   1. vuln() 中 char buf[0x20]，却 read(0, buf, 0x400)：经典栈溢出；
 *   2. 编译为 64 位、No PIE、NX、无 canary，便于固定 gadget 与 "/bin/sh" 地址；
 *   3. 程序自身用顶层内联汇编提供两个 ROP gadget：
 *        gadget_syscall_ret : syscall; ret
 *        gadget_pop_rax_ret : pop rax; ret
 *      从而可以先把 rax 置为 15（SYS_rt_sigreturn）再执行 syscall，
 *      触发内核从栈上的伪造 rt_sigframe 恢复上下文，实现 SROP。
 *   4. "/bin/sh" 作为全局数组保存在 .data，No PIE 下地址固定。
 *
 * 编译：见 build.sh（gcc -O0 -g -no-pie -fno-stack-protector -z noexecstack）
 */
#include <stdio.h>
#include <unistd.h>
#include <stdlib.h>

/* No PIE 下地址固定的字符串，供 execve 使用 */
char binsh[] = "/bin/sh";

/*
 * 纯汇编 gadget（顶层 asm，避免 -O0 下 C 函数序言/尾声的 push rbp / leave
 * 干扰 ROP 链的栈布局）。
 */
__asm__(
    ".text\n"
    ".global gadget_syscall_ret\n"
    ".type   gadget_syscall_ret, @function\n"
    "gadget_syscall_ret:\n"
    "    syscall\n"
    "    ret\n"
    ".size   gadget_syscall_ret, .-gadget_syscall_ret\n"
    "\n"
    ".global gadget_pop_rax_ret\n"
    ".type   gadget_pop_rax_ret, @function\n"
    "gadget_pop_rax_ret:\n"
    "    popq %rax\n"
    "    ret\n"
    ".size   gadget_pop_rax_ret, .-gadget_pop_rax_ret\n"
);

/* 仅为让 C 侧引用到符号而声明（不参与实际调用） */
void gadget_syscall_ret(void);
void gadget_pop_rax_ret(void);

static void init(void) {
    setvbuf(stdin, NULL, _IONBF, 0);
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
}

void vuln(void) {
    char buf[0x20];

    puts("==============================================");
    puts(" SROP demo: return to rt_sigreturn and win :)");
    puts("==============================================");
    puts("Tell me your name:");
    read(0, buf, 0x400);   /* <-- 漏洞：0x20 的栈缓冲区读入 0x400 字节 */
    puts("bye~");
}

int main(void) {
    init();
    vuln();
    return 0;
}
