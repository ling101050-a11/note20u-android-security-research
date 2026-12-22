# 当前状态（2026-10-31 17:55）

> 设备：**SM-N9860 / c2q / 国行 CHC / N9860ZCSDHYD1 / 4.19.113-964403 / SDK 33**
> 结论：**profile、构建链、设备侦察、payload 编译都已打通；KASLR 也已用 tracefs 只读泄露成功（slide=0）。GhostLock 仍卡在 PI 写/栈回收，writer/page prepare 处 panic。**

## 0. 最新突破（18:35）

0.1 **P0 writer 的 oracle 继承 bug（已定位/已修，但仍崩）**
   - 实测 `writer-enter` 后几何：`task=page+0x180`、`lock=page+0x4380`、`w0=page+0x43c0`，但 `parent` 仍是 gate 页（`ffffffbf...`）、`target` 仍是 pipe 页，`fake_fops=0`。
   - 原因：production FOPS 页在父进程准备，writer 在 fork 后的子进程里，子进程继承的是 slide 阶段的 gate slot oracle。
   - 已加 child 侧 override：`fake_fops=page_base+FOPS_TABLE_OFF`、`parent=fake_fops`、`target=ASHMEM_MISC_FOPS`；日志确认 override 生效（`parent=page+0x2000`）。
   - 又把 FOPS 页 bank slot 0 的 parent/target 也改成 `fake_fops/ashmem`（`p0bankprod.so`）；**仍在 pselect 内 panic**。
   - 又试了 `SLIDE_PSELECT_WORD_SHIFT=5`（`p0shift5.so`）和 `=10`（`p0shift10.so`）；5 在 writer 后崩，10 在 `nfds=320` 下放不下（global word 15 超出 3 个 fd_set），无效。
   - 又补跑了 `SLIDE_PSELECT_WORD_SHIFT=2`（`p0shift2b.so`）和 `=1`（`p0shift1b.so`，当前 oracle/bank 修复版）：2 在 `deadlock-accepted` 崩，1 仍在 `writer-enter` 后崩。
   - 静态计算：`__arm64_sys_futex` 帧 0x70 + `do_futex` 帧 0x1e0，waiter 在 `do_futex sp+0x48`；`__arm64_sys_pselect6` 帧 0xa0 + `core_sys_select` 帧 0x1c0，fd_set 在 `sp+0x50` → waiter 比 fd_set 基址晚 8 字节，候选 **shift1**。但 shift1 实测仍崩。
   - 结论：**shift 不是根因**；剩余是 fake waiter tree/pi 树几何，或 pselect 栈拷贝与 `core_sys_select` 的实际布局关系。
   - 相关产物：`out/n986/p0slot.so`、`p0oracle.so`、`p0bankprod.so`、`p0shift5.so`、`p0shift2b.so`。

0.3 **离线调试（QEMU/GDB）**
   - 通用 4.19.113 已编译成功：`/root/linux-4.19.113/arch/arm64/boot/Image`（19MB，PL011 console、4K/39-bit、FUTEX_PI、DEBUG_INFO、无 KASLR）。
   - 测试 initramfs：`/root/qemu-n986/testroot.cpio.gz`，程序先 `FUTEX_WAIT_REQUEUE_PI` 再 `pselect6`，QEMU 下正常输出。
   - GDB 实测（statically inlined 版）：
     - `rt_mutex_init_waiter` 的 waiter = `ffffff800804bcd0`；
     - `core_sys_select` 的 fd_set = `ffffff800804bc58`；
     - waiter 比 fd_set **高 0x78（shift15）**。
   - 未内联的普通版：waiter 比 fd_set **低 0xa0**，pselect 覆盖不到。
   - 结论：**pselect 能否覆盖 waiter 完全取决于 `futex_wait_requeue_pi` 是否被内联/编译器 codegen**；三星静态模型算出的 shift1 只是其中一种布局。
   - 另试 GhostSam 风格 sparse seed（`p0sparse.so`，`in[2]=value`/`in[4]=target`/task/lock）：在 `deadlock-accepted` 就崩，说明 6.12 的稀疏 seed 不能直接映射到 4.19 legacy waiter。
   - 继续用 GDB 断 `rb_erase`/`rb_erase_cached`（条件 node==waiter）观察真实 waiter 树字段：**timeout 路径没有命中**，说明清理走的是 `rt_mutex_adjust_prio_chain`/`remove_waiter` 的内联路径，不是直接 `rb_erase*`。
   - 下一步：把 QEMU 测试从“WAIT_REQUEUE_PI 超时”改成**完整 requeue/proxy lock 路径**（复刻 walk.c 的 owner/waiter/CMP_REQUEUE_PI 三线程），才能命中树删除并看到 `rb_erase` 的字段；然后再扫 sparse/full seed。
   - 已写 `requeue.c` 三线程测试（owner 锁 target、waiter 锁 chain 后 WAIT_REQUEUE_PI、main CMP_REQUEUE_PI）；`CMP_REQUEUE_PI` 返回 **EDEADLK (35)**，不是 EAGAIN——说明 PI 链死锁路径已经触发。
   - GDB 已命中：
     - `rt_mutex_start_proxy_lock`：waiter=`ffffff800ae13cd0`
     - `remove_waiter` / `rb_erase_cached`：真实 waiter 删除时 `p=1,r=0,l=0`（叶子节点），只改 root，不产生受限写。
     - 在 `rb_erase_cached` 前用 GDB 把 `l=target`、`p=value`；GDB 输出已确认字段被改写，但 watchpoint/后续断点受 QEMU gdbstub async 影响，未能稳定读到 target 的最终值。
   - 目前结论：**QEMU 已经能复现 PI 链/waiter 删除；`rb_erase` 的受限写按代码路径应成立，但还差一个稳定的观测（内核 printk 或修 GDB async）。真机仍无 root。**
   - 已给通用内核的 `rb_erase_cached` 加临时 `RBFAKE` printk（检测 `parent=0xffffff8009157980` 或 `left=0xffffff80092ffe08`，打印 before/after target）；但 QEMU `-S -s` + GDB batch 的 async/启动时序仍不稳定，串口没拿到 `RBFAKE`。
   - **QEMU 已证明受限写成立**：在内核 `remove_waiter` 强制 fake `p=init_task|1, l=refined_jiffies` 后，串口打印
     `RBFAKE after target=ffffff8009172601`，即 `rb_erase` 把 parent 值写进了 target；随后 `remove_waiter` BUG 是预期后果。
   - 真机又试了 **canonical target**（`p0canon.so`，`target=text_addr(ASHMEM_MISC_FOPS)=ffffff800ad65128`），仍在 `writer-enter` 后 panic；说明 target 的 physical-alias/canonical 不是根因。
   - 又试了 **fake parent children=NULL**（`p0parent.so`，`FOPS_LLSEEK_OFF/READ_OFF=0`），仍在 `writer-enter` 后 panic。
   - 下一步：检查三星 fake parent 页内容是否真的是合法 rb_node（`fake_fops+8/+16`），以及 child 里 `fake_fops` 是否在写时仍有效；QEMU 证明 parent 必须是已映射、字段可控的节点。

0.2 下一步（需要 fault PC 或 4.19 参考）
   - pstore/ramoops 被 SELinux 拒，拿不到 fault PC；只能靠 `writer-enter` 后的最后一条日志判断。
   - 可选：对照非 P0 的 `SLIDE_NFULNL_LOGGER_OBJECT`/`BOOT_ID` 树几何；或重写 bank slot 0 的 fake waiter/task，使它的 tree/pi 与 stack waiter 一致。
   - 目前 `P0 + shift0 + 0x80080000` 仍是最远路径。

0. **GhostSam / DirtyFrag 核对（18:10）**：
   - GhostSam 只支持 S22/S26/Z Fold8、5.10–6.18，**没有 4.19/Note20U**；`params.h` 是 6.12 布局，不能抄。
   - DirtyFrag 的 **CVE-2026-43284 由 6.5 引入**（官方 CVE 公告，commit `7da0dde…`），依赖 `MSG_SPLICE_PAGES`/`skb_splice_from_iter`；Note20U 4.19 的 `vmlinux.elf` 里**没有这些符号**，`CONFIG_AF_RXRPC` 也未开。
   - 结论：**DirtyFrag 对 4.19.113 不可行**，不要装 APK/不要移植；GhostSam 只剩 pselect 代码结构参考。
   - 详见 [`docs/ghostsam-dirtyfrag-analysis.md`](docs/ghostsam-dirtyfrag-analysis.md)。

1. **tracefs `SLIDE_ONLY` 只读泄露成功**：
   ```
   slide tracefs caller=ffffff8008257804 candidate=00000000
   slide-kaslr-ok source=tracefs base=ffffff8008080000 slide=0
   ```
   `ffffff8008257804` = `wakeup_kswapd+0x18`（offset `0x1D7804`），说明**这轮 KASLR slide 就是 0**。
   因此 **P0 不是 KASLR 的问题**，`P0_PHYS_OFFSET=0x80000000` / `P0_KERNEL_PHYS_LOAD=0x80080000` 先保留。

2. **tracefs parser 修好了**：ring buffer 的 `type_len` 包含 4 字节 header，`pos += record_len`（不是 `record+record_len`）；PRELOAD 的 `slide.c` 已改并编译通过。

3. **forced slide 0（非 P0 APP）** 能跳过 P0 扫描，但会崩在 `kernel page prepare`：
   ```
   slide forced p0 offset=00000000
   slide-kaslr-ok source=forced ... data_mode=physical-alias
   ... sk_buff reclaim sends=4/4 mode=0
   kernel page prepare mode=0 ...   ← 之后 panic
   ```
   说明非 P0 的 page 准备路径也有问题（很可能 `SKB_DATA_DELTA` 或 bank 布局）。

4. **P0 路线仍是最好的**：`P0 + shift0` 能到 `writer-enter`；`SLIDE_BANK_TASK_STRIDE` 恢复上游 `0x1c0` 后仍然在 writer panic，说明 bank 步长不是唯一原因。

**下一步优先级**：
- `SKB_DATA_DELTA` 的 4.19 真值（sk_buff 对象到 data 的偏移）
- `prepare_good_kernel_page` 的 page 布局（`LOCK_OFF/W0_OFF/FOPS_OFF/FAKE_TASK_OFF` 是否与 4.19 fake task 0x8f8 冲突）
- pselect shift 0/1/2 的正式 A/B（0 目前最远）
- 如果还不行，改走 `APP_S928_STABLE_RACE` 的 stable tracefs 路线（用 tracefs slide，不再摸 P0）

---

> 设备：**SM-N9860 / c2q / 国行 CHC / N9860ZCSDHYD1 / 4.19.113-964403 / SDK 33**
> 结论：**profile、构建链、设备侦察、payload 编译都已打通；GhostLock 已跑到 `writer-enter`，随后内核 panic/重启。**
> 这不是“完全没跑起来”，而是卡在最后一两步（栈回收/物理别名）。当前需要更多 A/B 变体，不建议在唯一主力机上无限重试。

---

## 1. 已经确认的事实

| 项 | 值 | 证据 |
|---|---|---|
| 机型/代号 | SM-N9860 / `c2q` / CHC | `getprop` |
| build | `TP1A.220624.014.N9860ZCSDHYD1` | `getprop` |
| fingerprint | `samsung/c2qzcx/c2q:13/TP1A.220624.014/N9860ZCSDHYD1:user/release-keys` | `getprop` |
| 内核 | `4.19.113-964403`，2025-04-21 | `uname -r` / Image banner |
| bootloader | locked=1，verified=green，warranty=0 | `getprop` |
| `KALLSYMS_ALL` | y | Image IKCONFIG |
| `ARM64_VA_BITS` | 39 | Image IKCONFIG |
| `ASHMEM` | y；`/dev/ashmem<boot_id>` 对 shell 可开 | 真机 |
| `sched_blocked_reason` | **存在，id=72**；`caller=worker_thread+0xa0` | tracefs 文本 |
| `mm_struct` | objsize 1024 (0x400)，32 objs/slab，8 pages | `/proc/slabinfo` |
| `MODULE_SIG_FORCE` | y | IKCONFIG；KSU LKM 不可行 |
| `STATIC_USERMODEHELPER` | not set | IKCONFIG；modprobe_path 可用 |
| `KDP_CRED/NS/DMAP`、`UH_RKP` | y | IKCONFIG |
| `HARDENED_USERCOPY` | y（FALLBACK） | IKCONFIG |
| `PANIC_ON_OOPS` | y，timeout=-1 | IKCONFIG；失败即重启 |

## 2. 已确认的偏移

见 [`targets/n9860-N9860ZCSDHYD1/README.md`](targets/n9860-N9860ZCSDHYD1/README.md) 与 `target.h`。关键：

- `KIMAGE_TEXT_BASE=0xffffff8008080000`
- `PAGE_OFFSET=0xffffffc000000000`、`VMEMMAP_START=0xffffffbf00000000`
- `configfs_buffer`: `needs_read_fill=0x60`、`read_in_progress=0x64`、`write_in_progress=0x65`、`bin_buffer=0x68`、`size=0x70`、`cb_max_size=0x74`
- `task_struct`: `usage=0x68`、`prio=0xac`、`normal_prio=0xb0`、`pi_lock=0x8c8`、`pi_waiters=0x8e0`、`pi_top_task=0x8f0`、`pi_blocked_on=0x8f8`
- `subprocess_info`: 0x20/0x28/0x30/0x38/0x40/0x48/0x4c/0x50/0x58/0x60/0x68，size 0x70
- `ashmem_area`: `file=0x120`、`size=0x128`、`prot_mask=0x130`
- `modprobe_path=0x2BB5ED0`、`core_pattern=0x2BF0238`

## 3. 构建链（已打通）

- WSL Ubuntu 26.04 + clang 21 / lld / make / pahole / dtc
- Android NDK r28c 安装在 `/usr/lib/android-ndk`（API 35 编译器）
- Root My Galaxy 源码在 `/root/rmg`（jsdelivr 逐文件下载；`su_daemon.c` 403，暂用现成 helper）
- 3 个 target：
  - `n9860-N9860ZCSDHYD1`：P0 路线
  - `n9860-N9860ZCSDHYD1-tracefs`：tracefs wrapper（禁用 `APP_PHYS_P0_ORACLE`）
  - `n9860-N9860ZCSDHYD1-p0-shift3` / `-p0-80008000`：A/B 变体
- 产物：
  - `out/n986/cve-2026-43499-app.so`（P0，126,736 B）
  - `out/n986/tracefs.so`（tracefs，121,760 B）
  - `out/n986/p0shift3.so`、`p0-80008000.so`（126,752 B）
- helper：`tools/cve-2026-43499-root`（API 35，SDK33 上可运行；`--run-payload` 不校验签名）

## 4. 真机尝试记录

| # | 配置 | 结果 |
|---|---|---|
| 1 | P0，`P0_KERNEL_PHYS_LOAD=0x80080000`，pselect shift 0 | 到 `slide pi stage=writer-enter`，随后 panic/重启 |
| 2 | `P0_ORACLE_GATE_DIAG=1`，同配置 | 到 `sk_buff reclaim` 后 panic（未打印 gate result） |
| 3 | tracefs（P0 编译，运行时指定） | 报 `slide unknown source=tracefs`，未跑 |
| 4 | tracefs wrapper（parser 修前） | `slide bad leaked pointer=...`，回退 p0_offset=0，到 writer-enter 后 panic |
| 5 | P0，`P0_KERNEL_PHYS_LOAD=0x80008000`，shift 0 | 到 `deadlock-accepted` 后 panic |
| 6 | P0，shift 3 | 到 `deadlock-accepted` 后 panic |

**结论**：

- `0x80080000` 比 `0x80008000` 走得更远（到 writer），先保留 `0x80080000`。
- `shift 0` 比 `shift 3` 走得更远，先保留 `0`。
- `writer-enter` 处 panic 最可能是 **pselect 栈回收没有覆盖到悬垂 waiter**（shift/布局）或 **fake waiter/lock 地址**；不是“完全没打中”。
- tracefs parser 的 ring buffer 步进已修（`type_len` 包含 4 字节 header；`pos += record_len`），但 APP payload 的 tracefs 代码只在 `APP_S928_STABLE_RACE` 下启用；要真正用 tracefs，需要编 `stable` 变体或把 `slide.c` 的 parser 移植进 `slide_app.c`。

## 5. 下一步（按优先级）

1. **pselect shift A/B**：0、1、2（shift 0 已到 writer；1/2 未试）。
2. **tracefs 真正可用**：编 `APP_S928_STABLE_RACE=1` 的 stable 变体（Makefile `stable` 目标），它启用 `slide_app.c` 里的 tracefs 代码；配合 `SLIDE_TRACEFS_EVENT_ID=72` / `CALLER_OFF=0x5F804`。
3. **P0 物理基址最终确认**：`/proc/iomem`、`dmesg` 被 SELinux 拒；只能靠 gate diag A/B 或从 `sboot`/DTB 反推。`0x80080000` 目前优先。
4. **fake waiter/lock 地址**：检查 `SLIDE_BANK_TASK_STRIDE`（4.19 task 字段到 0x8f8，0x1c0 会重叠；当前用 0xa00）、`LOCK_OFF/W0_OFF` 是否与 4.19 页布局冲突。
5. **成功后**：优先用 `modprobe_path` 收尾（已确认 `STATIC_USERMODEHELPER` 未开），不必碰 workqueue UMH。

## 6. 安全/现状

- 已发生多次自动重启（panic_on_oops）；设备能正常回到系统，未观察到数据丢失。
- 每次真实开机只跑一次；不要连续重试。
- 设备当前可能正在重启；继续前先等 `sys.boot_completed=1` 且 uptime > 90s。
- 这是内存态临时 root，不写分区、不解 BL；但仍建议先备份重要数据。

## 7. 相关文件

- [`README.md`](README.md)：总体方案
- [`targets/n9860-N9860ZCSDHYD1/README.md`](targets/n9860-N9860ZCSDHYD1/README.md)：profile/证据
- [`targets/n9860-N9860ZCSDHYD1/target.h`](targets/n9860-N9860ZCSDHYD1/target.h)
- [`scripts/run-temp-root.ps1`](scripts/run-temp-root.ps1)
- `out/n986/`：`Image`、`vmlinux.elf`、`kernel.config`、`p0_fingerprint.h`、各 payload 变体

## MCAST writer (22:05)
- Static: __arm64_sys_setsockopt 0x50 + ipv6_setsockopt 0x30 + do_ipv6_setsockopt 0x210; greq at do_ipv6 sp+0x40; futex waiter top-0x208 => MCAST_WAITER_OFF=0x48.
- Built p0mcast.so; first run panicked at deadlock-accepted (before writer-enter), so offset not validated yet.
- No root; pselect shift fallback remains.

## Final attempts 22:05
- MCAST run2: panicked after kernel page prepare, before slide child (earlier than run1); MCAST unstable.
- pselect shift4: reached writer-enter, then panic (same as 0/1/5).
- All low shifts 0-5 tried; no root. QEMU proof of rb_erase write remains; Samsung writer still fails.
