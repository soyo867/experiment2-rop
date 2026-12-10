/* 32 位 LD_PRELOAD 探针：在程序启动前把 ret2shellcode 的 buf2 所在页改为可执行，
   以恢复旧内核 READ_IMPLIES_EXEC 语义（新内核不再把可读数据页自动映射为可执行）。
   仅用于复现课程原 ret2shellcode 方案，不修改题目二进制。 */
#include <stdio.h>
#include <sys/mman.h>
#include <unistd.h>

#define BSS_PAGE 0x804a000UL   /* ret2shellcode 的 buf2=0x804a080 所在页 */
#define MAP_LEN  0x1000UL

__attribute__((constructor)) static void make_bss_exec(void)
{
    if (mprotect((void *)BSS_PAGE, MAP_LEN,
                 PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        perror("[probe] mprotect");
        return;
    }
    fprintf(stderr, "[probe] 0x%lx-0x%lx -> rwxp (executable data page restored)\n",
            (unsigned long)BSS_PAGE, (unsigned long)(BSS_PAGE + MAP_LEN));
}
