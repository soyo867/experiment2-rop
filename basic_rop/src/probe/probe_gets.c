// 32 位 LD_PRELOAD 探针：拦截 gets()，把目标缓冲区地址打印到 stderr。
// 用途：ret2shellcode 在默认新内核上 .bss 不可执行，改为跳转可执行栈；
// 由于栈地址受 ASLR 随机化，本探针为本地实验提供 gets 缓冲区的真实地址
// （等价于原题"已知一个可写可执行地址"的前提），不改变程序逻辑。
#define _GNU_SOURCE
#include <dlfcn.h>
#include <unistd.h>

static void put_hex(unsigned long v) {
    char buf[16];
    int i = 0;
    buf[i++] = '0';
    buf[i++] = 'x';
    for (int shift = 28; shift >= 0; shift -= 4) {
        int d = (v >> shift) & 0xf;
        buf[i++] = (char)(d < 10 ? '0' + d : 'a' + d - 10);
    }
    buf[i++] = '\n';
    write(2, buf, i);
}

char *gets(char *s) {
    static char *(*real_gets)(char *) = 0;
    if (!real_gets) {
        real_gets = (char *(*)(char *))dlsym(RTLD_NEXT, "gets");
        if (!real_gets) {
            /* 符号解析失败时安全退出，避免空指针调用 */
            const char msg[] = "[probe] dlsym(RTLD_NEXT, \"gets\") failed\n";
            write(2, msg, sizeof(msg) - 1);
            return 0;
        }
    }
    write(2, "[probe] gets buffer = ", 22);
    put_hex((unsigned long)s);
    return real_gets(s);
}
