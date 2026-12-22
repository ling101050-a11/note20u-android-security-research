#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include <netinet/in.h>

int main() {
    // 需要 ESTABLISHED 的 IPv6 socket 才能 IPV6_ADDRFORM
    int ls = socket(AF_INET6, SOCK_STREAM, 0);
    if (ls < 0) { perror("socket6"); return 1; }
    int one = 1;
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    setsockopt(ls, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
    struct sockaddr_in6 a = {0};
    a.sin6_family = AF_INET6;
    a.sin6_addr = in6addr_loopback;
    a.sin6_port = htons(22222);
    if (bind(ls, (void*)&a, sizeof(a)) < 0) { perror("bind"); return 1; }
    if (listen(ls, 8) < 0) { perror("listen"); return 1; }

    int cl = socket(AF_INET6, SOCK_STREAM, 0);
    if (connect(cl, (void*)&a, sizeof(a)) < 0) { perror("connect"); return 1; }
    int sv = accept(ls, NULL, NULL);
    if (sv < 0) { perror("accept"); return 1; }
    // sv 是 established 的 ipv4-mapped ipv6 socket
    int family = AF_INET;
    errno = 0;
    int r = setsockopt(sv, IPPROTO_IPV6, IPV6_ADDRFORM, &family, sizeof(family));
    printf("IPV6_ADDRFORM: ret=%d errno=%d (%s)\n", r, errno, strerror(errno));
    return 0;
}
