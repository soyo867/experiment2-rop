/* ret2libc3 等价题（按课程第 59–67 页描述构造）
 * 特点：有 gets 栈溢出、有 puts@plt 可用于泄露 libc，但二进制内没有 system 函数、
 *      也没有 /bin/sh 字符串；需要先泄露 libc 基址，再返回 libc 中的 system。
 * 说明：本题按课件第 59–67 页对 ret2libc3 的描述自行构造（等价题）。
 */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static void init(void)
{
    setvbuf(stdin, NULL, _IONBF, 0);
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
}

void vuln(void)
{
    char buf[100];
    gets(buf);
}

int main(void)
{
    init();
    puts("Welcome to ret2libc3: no system, no /bin/sh, only a leak...");
    vuln();
    puts("bye bye ~");
    return 0;
}
