#define _GNU_SOURCE
#include <linux/perf_event.h>
#include <sys/syscall.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sched.h>
#include <unistd.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>

#define TEXT 0xffffff8008080000ULL
#define STC_OFF 0x1907c4cULL  /* __schedule - _text (Note20U) */
#define STC_REG 27            /* current 在 x27（mrs x27, SP_EL1 @ +0x48） */
#define STC_BIAS 0x48ULL      /* mrs x27, SP_EL1 的偏移 */
#define WINLEN 0x180ULL

static long perf_open(struct perf_event_attr *a, pid_t pid, int cpu, int grp, unsigned long flags) {
    return syscall(__NR_perf_event_open, a, pid, cpu, grp, flags);
}

static uint64_t perf_text_base(void) {
    struct perf_event_attr attr;
    memset(&attr, 0, sizeof attr);
    attr.type = PERF_TYPE_SOFTWARE;
    attr.size = sizeof attr;
    attr.config = PERF_COUNT_SW_CPU_CLOCK;
    attr.sample_period = 1;
    attr.sample_type = PERF_SAMPLE_IP;
    attr.disabled = 1;
    attr.exclude_user = 1;
    attr.exclude_hv = 1;
    int fd = (int)perf_open(&attr, getpid(), 3, -1, 0);   /* 指定进程 + CPU3，强制按进程采样 */
    if (fd < 0) { printf("[perf] open errno=%d\n", errno); return 0; }
    long pg = sysconf(_SC_PAGESIZE);
    size_t len = (size_t)pg * 1025;
    void *b = mmap(NULL, len, PROT_READ|PROT_WRITE, MAP_SHARED, fd, 0);
    if (b == MAP_FAILED) { printf("[perf] mmap fail\n"); close(fd); return 0; }
    struct perf_event_mmap_page *meta = (struct perf_event_mmap_page*)b;
    char *d = (char*)b + pg;
    size_t ds = len - (size_t)pg;
    ioctl(fd, PERF_EVENT_IOC_RESET, 0);
    ioctl(fd, PERF_EVENT_IOC_ENABLE, 0);
    for (int i = 0; i < 200000; i++) sched_yield();
    ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);
    uint64_t min_ip = ~0ULL;
    uint64_t head = meta->data_head;
    __sync_synchronize();
    uint64_t tail = 0;
    while (tail < head) {
        struct perf_event_header *h = (struct perf_event_header*)(d + (tail % ds));
        if (h->size < 8 || h->size > ds) break;
        if (h->type == PERF_RECORD_SAMPLE && h->size >= 16) {
            uint64_t ip = *(uint64_t*)(h+1);
            if (ip >= 0xffffff8000000000ULL && ip < min_ip) min_ip = ip;
        }
        tail += h->size;
    }
    close(fd);
    munmap(b, len);
    if (min_ip == ~0ULL) return 0;
    return (min_ip & ~0x1fffffULL) + 0x80000;
}

// 参考 pi_attr_419.c：prctl(PR_SET_NAME) 触发 __set_task_comm，采样落在函数内读 x20(=current)
static uint64_t perf_find_task(uint64_t text) {
    struct perf_event_attr attr;
    memset(&attr, 0, sizeof attr);
    attr.type = PERF_TYPE_SOFTWARE;
    attr.size = sizeof attr;
    attr.config = PERF_COUNT_SW_CPU_CLOCK;
    attr.sample_period = 1000;  /* 纳秒，密一点抓 __schedule */
    attr.sample_type = PERF_SAMPLE_IP | PERF_SAMPLE_REGS_INTR;
    attr.sample_regs_intr = (1ULL << STC_REG);  /* 只采 x20，样本 24 字节 */
    attr.disabled = 1;
    attr.exclude_user = 1;
    attr.exclude_hv = 1;
    int fd = (int)perf_open(&attr, getpid(), 3, -1, 0);   /* 指定进程 + CPU3 */
    if (fd < 0) { printf("[task] open errno=%d\n", errno); return 0; }
    long pg = sysconf(_SC_PAGESIZE);
    size_t len = (size_t)pg * 1025;
    void *b = mmap(NULL, len, PROT_READ|PROT_WRITE, MAP_SHARED, fd, 0);
    if (b == MAP_FAILED) { printf("[task] mmap fail\n"); close(fd); return 0; }
    struct perf_event_mmap_page *meta = (struct perf_event_mmap_page*)b;
    char *d = (char*)b + pg;
    size_t ds = len - (size_t)pg;
    ioctl(fd, PERF_EVENT_IOC_RESET, 0);
    ioctl(fd, PERF_EVENT_IOC_ENABLE, 0);
    // sched_yield 每次都进 __schedule，x27 = current
    for (int i = 0; i < 20000; i++) sched_yield();
    ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);

    uint64_t lo_ip = text + STC_OFF + STC_BIAS;
    uint64_t hi_ip = lo_ip + WINLEN;
    enum { NB = 1 << 13 };
    static uint64_t key[NB];
    static uint32_t cnt[NB];
    enum { IPH = 1 << 12 };
    static uint64_t ipkey[IPH];
    static uint32_t iphb[IPH];
    memset(key, 0, sizeof key);
    memset(cnt, 0, sizeof cnt);
    memset(ipkey, 0, sizeof ipkey);
    memset(iphb, 0, sizeof iphb);

    uint64_t head = meta->data_head;
    __sync_synchronize();
    uint64_t tail = 0;
    int hits = 0, samples = 0;
    int shown_raw = 0;
    while (tail < head) {
        struct perf_event_header *h = (struct perf_event_header*)(d + (tail % ds));
        if (h->size < 8 || h->size > ds) break;
        if (!shown_raw && h->type == PERF_RECORD_SAMPLE) {
            unsigned char *rp = (unsigned char*)h;
            printf("[raw] type=%d size=%d bytes:", h->type, (int)h->size);
            for (int k = 0; k < 40 && k < h->size; k++) printf(" %02x", rp[k]);
            printf("\n");
            shown_raw = 1;
        }
        if (h->type == PERF_RECORD_SAMPLE && h->size >= 24) {
            unsigned char *p = (unsigned char*)(h + 1);
            uint64_t ip = *(uint64_t*)p;
            p += 16;   /* ip + abi */
            samples++;
            if (text && ip >= text) {
                uint64_t off = ip - text;
                uint32_t hb = (uint32_t)((off * 2654435761u) >> 21) & (IPH - 1);
                for (int k = 0; k < 16; k++) {
                    if (iphb[hb] == 0) { ipkey[hb] = off; iphb[hb] = 1; break; }
                    if (ipkey[hb] == off) { iphb[hb]++; break; }
                    hb = (hb + 1) & (IPH - 1);
                }
            }
            /* 不去过滤 ip：x27 在持有 current 的函数里才是 task，投票取 top1 */
            uint64_t reg = *(uint64_t*)p;   /* x27 = current */
            hits++;
            uint32_t hb = (uint32_t)((reg * 2654435761u) >> 21) & (NB - 1);
            for (int k = 0; k < 16; k++) {
                if (key[hb] == 0 || key[hb] == reg) { key[hb] = reg; cnt[hb]++; break; }
                hb = (hb + 1) & (NB - 1);
            }
        }
        tail += h->size;
    }
    close(fd);
    munmap(b, len);
    printf("[task] samples=%d hits=%d\n", samples, hits);
    printf("[task] top-ip-offsets:\n");
    for (int rank = 0; rank < 20; rank++) {
        uint64_t bo = 0; uint32_t bc = 0;
        for (int i = 0; i < IPH; i++) {
            if (iphb[i] > bc) { bc = iphb[i]; bo = ipkey[i]; }
        }
        if (!bc) break;
        printf("  off=0x%llx cnt=%u\n", (unsigned long long)bo, bc);
        for (int i = 0; i < IPH; i++) if (ipkey[i] == bo) { iphb[i] = 0; break; }
    }
    uint64_t best = 0; uint32_t bestc = 0;
    for (int i = 0; i < NB; i++) {
        if (cnt[i] > bestc) { bestc = cnt[i]; best = key[i]; }
    }
    printf("[task] top=0x%llx cnt=%u\n", (unsigned long long)best, bestc);
    return best;
}

int main(void) {
    cpu_set_t set; CPU_ZERO(&set); CPU_SET(3, &set);
    sched_setaffinity(0, sizeof(set), &set);
    uint64_t text = perf_text_base();
    printf("[main] text=0x%llx slide=0x%llx\n", (unsigned long long)text, (unsigned long long)(text - TEXT));
    if (!text) return 1;
    uint64_t task = perf_find_task(text);
    printf("[main] task=0x%llx\n", (unsigned long long)task);
    return 0;
}
