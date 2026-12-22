// Small dynamic Android binary: resolve SELinux numeric SIDs through libselinux.
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>

typedef int (*ctx_to_sid_fn)(const char *, size_t, uint32_t *, uint32_t);
typedef int (*sid_to_ctx_fn)(uint32_t, char **);

int main(int argc, char **argv) {
    void *h = dlopen("libselinux.so", RTLD_NOW);
    if (!h) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 1; }
    ctx_to_sid_fn to_sid = (ctx_to_sid_fn)dlsym(h, "security_context_to_sid");
    sid_to_ctx_fn to_ctx = (sid_to_ctx_fn)dlsym(h, "security_sid_to_context");
    (void)to_ctx;
    if (!to_sid) { fprintf(stderr, "dlsym to_sid missing\n"); return 2; }
    for (int i = 1; i < argc; i++) {
        uint32_t sid = 0xdeadbeef;
        int r = to_sid(argv[i], strlen(argv[i]), &sid, 0);
        printf("%s -> r=%d sid=%u (0x%x)\n", argv[i], r, sid, sid);
    }
    // Also ask for initial SIDs by known context strings.
    return 0;
}
