#include <stdio.h>
#include <fcntl.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>
#include <sys/socket.h>
#include <linux/if_alg.h>

static void try_alg(const char *type, const char *name) {
    int fd = socket(AF_ALG, SOCK_SEQPACKET, 0);
    if (fd < 0) {
        printf("AF_ALG socket: errno=%d (%s)\n", errno, strerror(errno));
        return;
    }
    struct sockaddr_alg sa;
    memset(&sa, 0, sizeof(sa));
    sa.salg_family = AF_ALG;
    strcpy((char *)sa.salg_type, type);
    strcpy((char *)sa.salg_name, name);
    int r = bind(fd, (struct sockaddr *)&sa, sizeof(sa));
    printf("AF_ALG %-8s %-36s -> r=%d errno=%d (%s)\n", type, name, r, errno, strerror(errno));
    close(fd);
}

int main(void) {
    // 1. kgsl GPU 设备
    int kg = open("/dev/kgsl-3d0", O_RDWR);
    printf("open /dev/kgsl-3d0 -> fd=%d errno=%d (%s)\n", kg, errno, strerror(errno));
    if (kg >= 0) close(kg);

    // 2. 探测 crypto 模板
    try_alg("aead", "authencesn(hmac(sha256),cbc(aes))");
    try_alg("aead", "authenc(hmac(sha256),cbc(aes))");
    try_alg("skcipher", "cbc(aes)");
    try_alg("hash", "hmac(sha256)");
    try_alg("hash", "sha256");
    return 0;
}
