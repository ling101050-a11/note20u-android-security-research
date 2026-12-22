#define _GNU_SOURCE
#include <stdio.h>
#include <stdint.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <unistd.h>
#include <string.h>
int main(void) {
    size_t pg = 4096;
    unsigned char *p = mmap(0, pg, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    memset(p, 0x41, pg);
    mlock(p, pg);
    volatile unsigned char x = p[0]; (void)x;
    int fd = open("/proc/self/pagemap", O_RDONLY);
    uint64_t e = 0;
    off_t off = (off_t)(((uintptr_t)p / pg) * 8);
    ssize_t n = pread(fd, &e, 8, off);
    printf("va=%p off=%llx read=%zd entry=%016llx present=%llu pfn=%llx\n",
           p, (unsigned long long)off, n, (unsigned long long)e,
           (unsigned long long)(e >> 63),
           (unsigned long long)(e & ((1ULL<<55)-1)));
    if ((e >> 63) && (e & ((1ULL<<55)-1)))
        printf("direct_guess=%016llx\n",
               (unsigned long long)(0xffffffc000000000ULL +
                   ((e & ((1ULL<<55)-1)) << 12) - 0x80000000ULL));
    return 0;
}
