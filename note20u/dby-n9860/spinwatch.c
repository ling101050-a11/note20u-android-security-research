// Stream short perf hardware-counter snapshots of a target PID to stdout so
// the final samples survive a hard kernel wedge.  Diagnostic only.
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

#define NH 16384
static uint64_t keys[NH];
static uint32_t cnts[NH];
static void bump(uint64_t ip)
{
    uint32_t h = (uint32_t)((ip * 11400714819323198485ULL) >> 50) & (NH - 1);
    for (int i = 0; i < NH; i++) {
        uint32_t j = (h + i) & (NH - 1);
        if (!keys[j] || keys[j] == ip) { keys[j] = ip; cnts[j]++; return; }
    }
}

int main(int argc, char **argv)
{
    if (argc < 2) return 2;
    pid_t pid = atoi(argv[1]);
    int ms = argc > 2 ? atoi(argv[2]) : 30000;
    struct perf_event_attr a;
    memset(&a, 0, sizeof(a));
    a.type = PERF_TYPE_HARDWARE;
    a.size = sizeof(a);
    a.config = PERF_COUNT_HW_CPU_CYCLES;
    a.sample_period = 20000;
    a.sample_type = PERF_SAMPLE_IP;
    a.disabled = 1;
    a.exclude_user = 1;
    a.exclude_hv = 1;
    int fd = syscall(__NR_perf_event_open, &a, pid, -1, -1, 0);
    if (fd < 0) { dprintf(2, "open errno=%d\n", errno); return 1; }
    long pg = sysconf(_SC_PAGESIZE);
    size_t len = (size_t)pg * 257;
    void *b = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (b == MAP_FAILED) { dprintf(2, "mmap errno=%d\n", errno); return 1; }
    struct perf_event_mmap_page *meta = (struct perf_event_mmap_page *)b;
    uint8_t *ring = (uint8_t *)b + meta->data_offset;
    size_t rs = meta->data_size;
    ioctl(fd, PERF_EVENT_IOC_RESET, 0);
    ioctl(fd, PERF_EVENT_IOC_ENABLE, 0);
    uint64_t tail = 0;
    int ticks = ms / 50;
    for (int t = 0; t < ticks; t++) {
        usleep(50000);
        memset(keys, 0, sizeof(keys));
        memset(cnts, 0, sizeof(cnts));
        uint64_t head = meta->data_head;
        __sync_synchronize();
        int n = 0;
        while (tail < head) {
            struct perf_event_header h;
            uint64_t ho = tail & (rs - 1);
            if (ho + sizeof(h) <= rs) memcpy(&h, ring + ho, sizeof(h));
            else { size_t f = (size_t)(rs - ho); memcpy(&h, ring + ho, f); memcpy((char *)&h + f, ring, sizeof(h) - f); }
            if (h.size < sizeof(h) || tail + h.size > head) break;
            if (h.type == PERF_RECORD_SAMPLE && h.size >= 16) {
                uint64_t ip = 0, po = (tail + sizeof(h)) & (rs - 1);
                if (po + 8 <= rs) memcpy(&ip, ring + po, 8);
                else { size_t f = (size_t)(rs - po); memcpy(&ip, ring + po, f); memcpy((char *)&ip + f, ring, 8 - f); }
                if ((ip >> 48) == 0xffff) { bump(ip); n++; }
            }
            tail += h.size;
        }
        meta->data_tail = tail;
        printf("t=%dms n=%d", (t + 1) * 50, n);
        uint64_t used[NH] = {0};
        for (int k = 0; k < 6; k++) {
            uint32_t bc = 0; int bi = -1;
            for (int i = 0; i < NH; i++) if (!used[i] && cnts[i] > bc) { bc = cnts[i]; bi = i; }
            if (bi < 0) break;
            used[bi] = 1;
            printf(" %llx:%u", (unsigned long long)keys[bi], bc);
        }
        printf("\n");
        fflush(stdout);
        fsync(STDOUT_FILENO);
    }
    ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);
    close(fd);
    return 0;
}
