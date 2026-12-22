// Attach a perf software-clock event to a wedged same-uid process and
// histogram its kernel instruction pointer.  Diagnostic only.
#define _GNU_SOURCE
#include <linux/perf_event.h>
#include <sys/syscall.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>

#define NH 4096
static uint64_t keys[NH];
static uint32_t cnts[NH];

static void rr(uint8_t *ring, size_t rs, uint64_t pos, void *dst, size_t n)
{
    uint8_t *d = (uint8_t *)dst;
    while (n) {
        size_t chunk = (size_t)(rs - (pos & (rs - 1)));
        if (chunk > n) chunk = n;
        memcpy(d, ring + (pos & (rs - 1)), chunk);
        d += chunk; pos += chunk; n -= chunk;
    }
}

static void bump(uint64_t ip)
{
    uint32_t h = (uint32_t)((ip * 11400714819323198485ULL) >> 52) & (NH - 1);
    for (int i = 0; i < NH; i++) {
        uint32_t j = (h + i) & (NH - 1);
        if (keys[j] == 0 || keys[j] == ip) { keys[j] = ip; cnts[j]++; return; }
    }
}

int main(int argc, char **argv)
{
    if (argc < 2) { fprintf(stderr, "usage: %s pid [ms]\n", argv[0]); return 2; }
    pid_t pid = atoi(argv[1]);
    int ms = argc > 2 ? atoi(argv[2]) : 1500;
    int cc = argc > 4 && strcmp(argv[4], "cc") == 0;
    printf("[spin] target=%d uid=%d\n", pid, getuid());
    struct perf_event_attr a;
    memset(&a, 0, sizeof(a));
    int hw = argc > 3 && strcmp(argv[3], "hw") == 0;
    a.type = hw ? PERF_TYPE_HARDWARE : PERF_TYPE_SOFTWARE;
    a.size = sizeof(a);
    a.config = hw ? PERF_COUNT_HW_CPU_CYCLES : PERF_COUNT_SW_CPU_CLOCK;
    a.sample_period = hw ? 50000 : 1000;
    a.sample_type = PERF_SAMPLE_IP | (cc ? PERF_SAMPLE_CALLCHAIN : 0);
    a.disabled = 1;
    a.exclude_user = 1;
    a.exclude_hv = 1;
    a.wakeup_events = 1;
    int fd = syscall(__NR_perf_event_open, &a, pid, -1, -1, 0);
    if (fd < 0) {
        printf("[spin] attach pid failed errno=%d (%s), trying CPU3 system-wide\n", errno, strerror(errno));
        a.exclude_kernel = 0;
        fd = syscall(__NR_perf_event_open, &a, -1, 3, -1, 0);
    }
    if (fd < 0) { printf("[spin] perf open failed errno=%d (%s)\n", errno, strerror(errno)); return 1; }
    long pg = sysconf(_SC_PAGESIZE);
    size_t len = (size_t)pg * 257;
    void *b = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (b == MAP_FAILED) { printf("[spin] mmap fail errno=%d\n", errno); close(fd); return 1; }
    struct perf_event_mmap_page *meta = (struct perf_event_mmap_page *)b;
    uint8_t *ring = (uint8_t *)b + meta->data_offset;
    size_t rs = meta->data_size;
    ioctl(fd, PERF_EVENT_IOC_RESET, 0);
    ioctl(fd, PERF_EVENT_IOC_ENABLE, 0);
    usleep((useconds_t)ms * 1000);
    ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);
    __sync_synchronize();
    uint64_t head = meta->data_head, tail = meta->data_tail;
    int samples = 0, bad = 0, shown = 0;
    while (tail < head) {
        struct perf_event_header h;
        uint64_t ho = tail & (rs - 1);
        if (ho + sizeof(h) <= rs) memcpy(&h, ring + ho, sizeof(h));
        else {
            uint8_t t[sizeof(h)];
            size_t f = (size_t)(rs - ho);
            memcpy(t, ring + ho, f);
            memcpy(t + f, ring, sizeof(h) - f);
            memcpy(&h, t, sizeof(h));
        }
        if (h.size < sizeof(h) || tail + h.size > head) { bad++; break; }
        if (h.type == PERF_RECORD_SAMPLE && h.size >= 16) {
            uint64_t ip = 0, po = (tail + sizeof(h)) & (rs - 1);
            if (po + 8 <= rs) memcpy(&ip, ring + po, 8);
            else {
                uint8_t t[8]; size_t f = (size_t)(rs - po);
                memcpy(t, ring + po, f);
                memcpy(t + f, ring, 8 - f);
                memcpy(&ip, t, 8);
            }
            if (shown < 12) {
                printf("  raw[%d] rec_size=%u ip=0x%016llx\n", shown, h.size,
                       (unsigned long long)ip);
                if (cc && shown < 3) {
                    uint64_t nr = 0;
                    rr(ring, rs, tail + sizeof(h) + 8, &nr, 8);
                    if (nr > 48) nr = 48;
                    printf("    callchain nr=%llu\n", (unsigned long long)nr);
                    for (uint64_t j = 0; j < nr; j++) {
                        uint64_t ent = 0;
                        rr(ring, rs, tail + sizeof(h) + 16 + j * 8, &ent, 8);
                        printf("      cc[%llu]=0x%016llx\n",
                               (unsigned long long)j, (unsigned long long)ent);
                    }
                }
                shown++;
            }
            if ((ip >> 48) == 0xffff) { bump(ip); samples++; }
        }
        tail += h.size;
    }
    meta->data_tail = tail;
    printf("[spin] samples=%d bad=%d head=%llu tail=%llu\n", samples, bad,
           (unsigned long long)head, (unsigned long long)tail);
    // Top 24 via repeated max scan.
    uint64_t used[NH] = {0};
    for (int n = 0; n < 24; n++) {
        uint32_t bc = 0; int bi = -1;
        for (int i = 0; i < NH; i++) if (!used[i] && cnts[i] > bc) { bc = cnts[i]; bi = i; }
        if (bi < 0) break;
        used[bi] = 1;
        printf("  %6u  0x%016llx\n", bc, (unsigned long long)keys[bi]);
    }
    close(fd);
    munmap(b, len);
    return 0;
}
