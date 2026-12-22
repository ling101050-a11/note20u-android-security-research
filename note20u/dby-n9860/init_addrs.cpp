#include "const.h"
#include "tools.h"
static Print print("init_addrs");
void pad_addr() {
    // Note20U SM-N9860 link-time addresses (KASLR slide is 0 on the test boot).
    LINK_BSS_STOP       = 0xffffff800c34400cUL;
    LINK_BSS_START      = 0xffffff800b34400cUL;
    // dump_skip.zeroes: 4000 字节的零填充缓冲区（仅被 seq_file 读出，从未被写入）。
    // 它是实打实的 .bss 符号（不是 .bss 节末尾的对齐 padding），可保证启动清零。
    // 从符号内 +0xc 起放 62 个 0x40 槽位，终点仍在 0x1000 缓冲区内。
    LINK_LOCK_START     = 0xffffff800b37e900UL;
    LINK_SELINUX_STATE  = 0xffffff800c54a000UL;
    STORE_PATH = "/data/local/tmp/erblk";
    print("Note20U addresses loaded");
}

void init_addrs() {
    if (getenv("PAD")) {
        print("PAD=1 device addresses");
        pad_addr();
    }
    if (auto sl = getenv("SLOT")) {
        SLOT = std::stoul(sl);
    }
    else print("no slot, default 0");

    INIT_TASK = LINK_INIT_TASK + kaslr_slide;

    static_assert(std::atomic<int>::is_always_lock_free);
    static_assert(std::atomic<bool>::is_always_lock_free);
    static_assert(std::atomic<unsigned long>::is_always_lock_free);
}
