#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include <linux/filter.h>

int main() {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { perror("socket"); return 1; }
    struct sock_filter small[] = { { 0x06, 0, 0, 0xffffffffU } };  /* RET */
    struct sock_fprog sp = { .len = 1, .filter = small };
    int r = setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &sp, sizeof(sp));
    printf("small(1): ret=%d errno=%d (%s)\n", r, errno, strerror(errno));

    static struct sock_filter big[4096];
    for (int i = 0; i < 4096; i++) big[i] = (struct sock_filter){ 0x06, 0, 0, 0xffffffffU };
    struct sock_fprog bp = { .len = 4096, .filter = big };
    r = setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &bp, sizeof(bp));
    printf("big(4096): ret=%d errno=%d (%s)\n", r, errno, strerror(errno));

    static struct sock_filter mid[2048];
    for (int i = 0; i < 2048; i++) mid[i] = (struct sock_filter){ 0x06, 0, 0, 0xffffffffU };
    struct sock_fprog mp = { .len = 2048, .filter = mid };
    r = setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &mp, sizeof(mp));
    printf("mid(2048): ret=%d errno=%d (%s)\n", r, errno, strerror(errno));

    static struct sock_filter f1024[1024];
    for (int i = 0; i < 1024; i++) f1024[i] = (struct sock_filter){ 0x06, 0, 0, 0xffffffffU };
    struct sock_fprog p1024 = { .len = 1024, .filter = f1024 };
    r = setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &p1024, sizeof(p1024));
    printf("f(1024): ret=%d errno=%d (%s)\n", r, errno, strerror(errno));

    static struct sock_filter f512[512];
    for (int i = 0; i < 512; i++) f512[i] = (struct sock_filter){ 0x06, 0, 0, 0xffffffffU };
    struct sock_fprog p512 = { .len = 512, .filter = f512 };
    r = setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &p512, sizeof(p512));
    printf("f(512): ret=%d errno=%d (%s)\n", r, errno, strerror(errno));
    return 0;
}
