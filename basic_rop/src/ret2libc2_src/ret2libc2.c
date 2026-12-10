/*
 * 实验2A ret2libc2 —— 32 位等价题（按课堂描述构造）
 *
 * 说明：本题按课堂幻灯片第 49~58 页对 ret2libc2 的描述自行构造（等价题），
 * 这里按课堂幻灯片（第 49~58 页）对该题的描述构造一道“等价题”。
 * 课堂描述的核心要素：
 *   1) main 中存在 gets() 栈溢出（缓冲区约 100 字节，NX 开启）；
 *   2) 程序里存在 system() 调用，因而动态导入 system@plt；
 *   3) 二进制所有段中都不存在字符串 "/bin/sh"。
 *
 * 编译方式见同目录 build.sh（gcc -m32，No PIE，无 canary）：
 *   gcc -m32 -fno-stack-protector -no-pie -fno-builtin \
 *       -mpreferred-stack-boundary=2 -o ret2libc2 ret2libc2.c
 * 其中 -mpreferred-stack-boundary=2 是本机 gcc 11 的适配项，原因见 build.sh 注释。
 */

#include <stdio.h>
#include <stdlib.h>

/* 全局缓冲区：位于 .bss，可写可读、不可执行。
 * 第二个 gets() 会把 "/bin/sh" 写到这里，system() 再从这里读取执行。
 * 课堂幻灯片“覆盖方案(2)”用的就是 addr(buf2) 作为写入地址。 */
char buf2[0x100];

/* 为了在二进制中引入 system@plt 而保留的函数：函数体里有 system 调用，
 * 但参数字符串中没有 "/bin/sh"，因此程序自身无法直接拿到 shell。 */
void secure(void)
{
    system("echo secure(): no shell here");
}

/* 显式声明 gets（glibc 2.35 的 stdio.h 默认不再声明它） */
extern char *gets(char *s);

int main(void)
{
    /* 课堂模板中的缓冲区约 100 字节；这里取 104 字节，
     * 使 gcc 11 生成的栈帧中缓冲区到返回地址的偏移恰好为 0x70（112），
     * 与课堂 ret2libc1/ret2text 模板的溢出偏移一致（实测见 section 7.5）。 */
    char buf[104];

    setvbuf(stdout, NULL, _IONBF, 0);   /* 关闭 stdout 缓冲，便于交互 */
    puts("RET2LIBC2 >_<");
    gets(buf);                          /* 漏洞点：无长度限制的读入 */
    return 0;
}
