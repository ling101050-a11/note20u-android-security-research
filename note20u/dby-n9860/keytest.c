#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/syscall.h>

#define KEY_SPEC_PROCESS_KEYRING -2
#define KEY_SPEC_SESSION_KEYRING -3
#define KEYCTL_UPDATE 2
#define KEYCTL_REVOKE 3
#define KEYCTL_READ 11
#define KEYCTL_SEARCH 10

static void test_type(const char *type) {
    const char *payload = "hello-keyring-test";
    size_t plen = strlen(payload);
    errno = 0;
    long ks = syscall(__NR_add_key, type, "testdesc", payload, plen, KEY_SPEC_PROCESS_KEYRING);
    printf("add_key(type=%s) -> %ld errno=%d (%s)\n", type, ks, errno, strerror(errno));
    if (ks > 0) {
        char buf[64];
        memset(buf, 0, sizeof(buf));
        errno = 0;
        long r = syscall(__NR_keyctl, KEYCTL_READ, ks, buf, sizeof(buf), 0);
        printf("  READ -> %ld errno=%d\n", r, errno);

        errno = 0;
        long u = syscall(__NR_keyctl, KEYCTL_UPDATE, ks, "np", 2, 0);
        printf("  UPDATE -> %ld errno=%d\n", u, errno);

        errno = 0;
        long s = syscall(__NR_keyctl, KEYCTL_SEARCH, KEY_SPEC_PROCESS_KEYRING, type, "testdesc", 0);
        printf("  SEARCH -> %ld errno=%d\n", s, errno);

        errno = 0;
        long v = syscall(__NR_keyctl, KEYCTL_REVOKE, ks, 0, 0, 0);
        printf("  REVOKE -> %ld errno=%d\n", v, errno);
    }
}

int main(void) {
    test_type("user");
    test_type("big_key");
    return 0;
}
