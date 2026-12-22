#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include <linux/if_alg.h>

int main() {
    int fd = socket(AF_ALG, SOCK_SEQPACKET, 0);
    printf("AF_ALG socket: fd=%d errno=%d (%s)\n", fd, errno, strerror(errno));
    if (fd < 0) return 1;
    struct sockaddr_alg sa = {0};
    sa.salg_family = AF_ALG;
    strcpy((char*)sa.salg_type, "aead");
    strcpy((char*)sa.salg_name, "authencesn(hmac(sha256),cbc(aes))");
    errno = 0;
    int r = bind(fd, (struct sockaddr*)&sa, sizeof(sa));
    printf("bind aead authencesn: ret=%d errno=%d (%s)\n", r, errno, strerror(errno));

    struct sockaddr_alg sa2 = {0};
    sa2.salg_family = AF_ALG;
    strcpy((char*)sa2.salg_type, "aead");
    strcpy((char*)sa2.salg_name, "gcm(aes)");
    errno = 0;
    int fd2 = socket(AF_ALG, SOCK_SEQPACKET, 0);
    int r2 = bind(fd2, (struct sockaddr*)&sa2, sizeof(sa2));
    printf("bind aead gcm(aes): ret=%d errno=%d (%s)\n", r2, errno, strerror(errno));
    return 0;
}
