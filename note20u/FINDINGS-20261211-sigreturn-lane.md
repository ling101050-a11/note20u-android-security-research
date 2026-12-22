# 关键发现：Note20U DBY sigreturn lane 的 WAITER_IDX 应为 30（不是 26）

> 日期：2026-12-11
> 目标：SM-N9860 / N9860ZCSDHYD1 / 4.19.113-964403
> 结论：**对真机 vmlinux.elf 反汇编证明，rt_sigreturn 的 FPSIMD 512B 拷贝起点在悬垂 waiter 下方 0xF0 字节**，
> 因此 `WAITER_IDX = 0xF0 / 8 = 30`，而不是 DBY 原始标定 / 交接文档里的 `26`。
> `note20u/dby-n9860/const.h` 已改为 30。

---

## 0. 关键发现：写原语 rb_erase 根本没被触发（2026-12-12）

> **结论：DBY 写原语在 Note20U 上"consumer 返回"≠"rb_erase 写入了目标"。
> 三星 4.19 backport 砍掉了调度器的 PI 优先级传播，`setpriority`/`sched_setattr` 都不会走到
> `rt_mutex_adjust_pi` → `rt_mutex_adjust_prio_chain` → `rb_erase`。**

- 反汇编证据（真机 vmlinux.elf）：
  - `set_user_nice @ 0xffffff80080fb6e4`：函数体只有 raw_spin_lock/unlock + `update_rq_clock`，
    **没有** `bl rt_mutex_adjust_pi`(0xffffff8008146bec) 也没有 `bl rt_mutex_setprio`(0xffffff80080fafb4)。
  - `set_one_prio @ 0xffffff80080d7e34`、`__sched_setscheduler @ 0xffffff80080fbdfc`、
    `sched_setattr @ 0xffffff80080fbdd4` 同样都没有调用这两个 PI 传播函数。
  - 扫描 scheduler 区域 `0xffffff80080c0000..0xffffff8008180000`：
    `rt_mutex_setprio` 和 `rt_mutex_adjust_pi` 的调用者均为空 → **它们是死代码**。
- 真机验证：`VERIFY=1` 模式 `write_link(sysctl_tcp_mem=0xffffff800ac2c838, bss_tail, layout=1)`，
  读 `/proc/sys/net/ipv4/tcp_mem` 前后都是 `126312 168416 252624`，**目标未变**。
- 之前 HANDOVER/FINDINGS 里的"写原语真机验证成功"只是 `[DBY] consumer returned` + `[write_p] 写原语结束`
  的日志，**并未真正验证 rb_erase 写入了目标**。
- 下一步：改用 **futex 解锁路径** 触发 rb_erase（`futex_unlock_pi` → `rt_mutex_slowunlock` →
  `rt_mutex_adjust_prio_chain`，或 `rt_mutex_adjust_pi` 的其他调用者），而不是依赖被砍掉的调度器 PI 传播。

---

## 0b. 写原语在 Note20U 已确认不可用（2026-12-12 深挖，约 14h 反汇编）

> **最终结论：DBY / GhostSam 的 futex PI UAF 写原语（CVE-2026-43499 → rb_erase 受限写）
> 在 Note20U 4.19 三星 backport 上触发不了 rb_erase，属于内核侧不可用，不是调参问题。**

完整调用链反汇编证据（真机 vmlinux.elf，base 0xffffff8008080000）：

1. **rb_erase 的触发入口只有两处，且都是"直连"（非 JOPP）**：
   - `rt_mutex_adjust_prio_chain`(0xffffff8008146ca4) 内 `0x6fd0: bl rb_erase_cached`(0xffffff800997ba1c) ← 真正写 VICTIM/PAYLOAD 的地方。
   - `rt_mutex_adjust_prio_chain` 的调用者：
     - `rt_mutex_adjust_pi`(0xffffff8008146bec) @ `0x6c88`（调度器路径，见下）。
     - `task_blocks_on_rt_mutex`(0xffffff80081479d4) @ `0x7b60`（阻塞路径，见下）。

2. **调度器路径已死**：
   - `set_user_nice`(0xffffff80080fb6e4) / `__sched_setscheduler`(0xffffff80080fbdfc) 都不直接调
     `rt_mutex_adjust_pi`/`rt_mutex_setprio`。
   - `rt_mutex_setprio`(0xffffff80080fafb4) 的 PI 传播走的是 `jopp_springboard_blr_x8`(0xffffff800999563c)
     间接回调，而回调链表 `0xffffff800b306750`（计数 @0x758）在 .data 里**全 0**（空）。
   - `rt_mutex_setprio` 其余调用是 `sched_ktime_clock`/`early_detection_notify`(死锁检测)/`printk`，都不是 PI 传播。
   - 结论：`rt_mutex_adjust_pi` 是死代码，`setpriority`/`sched_setattr` 都触发不了 rb_erase。

3. **CMP_REQUEUE_PI 消费者**（改成 `cmp_requeue_pi(&f_wait,&f_target,0)`）：
   - 真机实测 `consumer requeue 返回=0 errno=0` → **没 requeue 到任何 waiter**（EDEADLK 回滚已把 W 的 futex_q deque）。
   - 走不到 `futex_requeue → rt_mutex_start_proxy_lock(0x81914a4)`。

4. **lock_pi 阻塞路径消费者**（改成 `consumer: lock_pi(&f_chain)`，让 main 阻塞到 W 拥有的 f_chain）：
   - 真机实测 main 阻塞在 futex_lock_pi，`/dev/uinput` 仍 `OPEN_OK` → **rb_erase 仍没写**。
   - 阻塞路径 `task_blocks_on_rt_mutex@0x7b60 → rt_mutex_adjust_prio_chain` 的条件是
     `owner(W)->pi_blocked_on != NULL`（0x7afc），而 `try_to_take_rt_mutex`(0xffffff80081477bc)
     在 `0x78a8` 有 `str xzr,[x20,#0x8f8]` 清 pi_blocked_on（"成功拿锁"分支）。
   - 尚未完全定位：main 阻塞时 W->pi_blocked_on 是否已为 NULL、还是 rb_erase 内部条件(0x6f9c/0x6fbc)没满足。

5. **GhostSam io_submit 链也救不了**：
   - `threads.c` 里 consumer 就是 `sched_setattr(SCHED_BATCH+nice10)`，同样走死掉的调度器 PI 传播。
   - `primer.c` 的 io_submit 只是"涂栈替代"（io_submit_one 的 64B iocb 覆盖 stale waiter），不改 consumer。

- 真机验证手段：`VERIFY2` 模式写 `uinput_misc.minor=0`（layout2 `*VICTIM=0`），检查 `/dev/uinput` 是否仍能 open。
  各 consumer 下都 `OPEN_OK` = 没写进去。

- **未完成项 / 可能的下一步**（若要继续）：
  - 用 gdb/kgdb 或加探针确认 consumer 时 `W->pi_blocked_on` 是否非空、以及
    `rt_mutex_adjust_prio_chain` 里 rb_erase(0x6fd0) 的前置条件(0x6e9c `tbnz w28,#0` / 0x6f38 priority 差)是否满足。
  - 或者彻底放弃 rt_mutex PI UAF 写原语，改找别的受限写源。

---

## 1. 背景

交接文档（HANDOVER.md §6）的核心卡点是：

> “FPSIMD copy 从 waiter+0x18 开始，tree_entry 三个 qword 完全没有被覆盖，因此 DBY 的 WAITER_IDX=26 不成立。”

但这个 `+0x18` 的结论是**在 clean QEMU（mainline 4.19.113 自编内核）里用 GDB 测出来的**，
**不是真机内核**。真机是三星 `4.19.113-964403`（clang 10.0.6 for Android NDK，带 backport），
`restore_fpsimd_context` 被内联进 `__arm64_sys_rt_sigreturn`，栈帧几何和 clean 内核完全不同。

## 2. 真机 vmlinux.elf 反汇编证据

对 `note20u/out/n986/vmlinux.elf`（145,408 符号）用 capstone 反汇编，得到以下实测几何：

### 2.1 rt_sigreturn 的 FPSIMD 拷贝目标

`__arm64_sys_rt_sigreturn`（`0xffffff800808f29c`）入口与关键指令：

```text
f29c: stp  x29, x16, [sp, #-0x60]!     ; 栈帧第 1 段 0x60
f2bc: sub  sp, sp, #0x240              ; 栈帧第 2 段 0x240
...
fa18: add  x8, x24, #0x10              ; 源 = fpsimd_context->vregs（跳过 head+fpsr+fpcr=0x10）
fa1c: add  x0, sp, #0x20               ; ★ 目标 = sp + 0x20
fa24: mov  w2, #0x200                  ; ★ 长度 = 512 字节
fa3c: bl   __arch_copy_from_user
```

所以 FPSIMD vregs 拷贝目标（相对本次系统调用入口栈顶 S）：

```text
D_fpsimd = 0x60 + 0x240 - 0x20 = 0x280
fpsimd_vregs = S - 0x280
```

### 2.2 futex 的悬垂 waiter 位置

`__arm64_sys_futex`（`0xffffff800819222c`）帧 0x70，`bl do_futex`（0x192374）；
`do_futex`（`0xffffff800818e52c`）帧 0x1e0。WAIT_REQUEUE_PI 路径被内联进 do_futex：

```text
e52c: sub  sp, sp, #0x1e0              ; do_futex 帧
...
f6bc: add  x0, sp, #0xc0               ; ★ waiter 指针
f6c4: bl   rt_mutex_init_waiter        ; rt_mutex_init_waiter(waiter, ...)
...
f828: add  x2, sp, #0xc0               ; 同一 waiter 再次用于 rt_mutex_wait_proxy_lock
```

所以悬垂 `rt_mutex_waiter` 的深度：

```text
D_waiter = 0x70 + 0x1e0 - 0xc0 = 0x190
waiter = S - 0x190
```

> 注意：之前 STATUS.md 里“waiter 在 do_futex sp+0x48”其实是 **futex_q**（`add x3, sp, #0x48` 传给
> `futex_wait_setup` 的 q），不是 `rt_mutex_waiter`（sp+0xc0）。差了 0x78（15 qword），
> 这是 pselect 路线的 shift 一直对不上的根因之一。

### 2.3 两者关系

两个系统调用都从同一栈顶 S 进入，所以：

```text
fpsimd_vregs - waiter = (S - 0x280) - (S - 0x190) = -0xF0
```

即 FPSIMD 512B 拷贝起点在 waiter **下方 0xF0**，覆盖区间 `waiter-0xF0 .. waiter+0x110`，
**完整覆盖 tree_entry（0x00..0x18）、pi_tree、task、lock、prio、deadline**。

因此把伪 waiter 放到 waiter+0x00 所需的 vregs 下标：

```text
WAITER_IDX = 0xF0 / 8 = 30
```

## 3. 与 clean QEMU / DBY 的差异

| 内核 | fpsimd_vregs - waiter | 正确 WAITER_IDX | 说明 |
|---|---|---|---|
| DBY MatePad11（4.19.157，futex_wait_requeue_pi 未内联） | -0xD0 | 26 | 原始标定值 |
| clean QEMU（mainline 4.19.113 自编） | +0x18 | 不存在（-3） | GDB 实测，交接文档据此判“死” |
| **Note20U 真机（4.19.113-964403，内联）** | **-0xF0** | **30** | 本文反汇编结论 |

关键差异来源：三星内核用 clang 10.0.6 编译且 `futex_wait_requeue_pi` 被内联进 `do_futex`，
`restore_fpsimd_context` 被内联进 `__arm64_sys_rt_sigreturn`，两者栈帧布局与自编 mainline 内核完全不同。

## 4. 已做修改

`note20u/dby-n9860/const.h`：

```cpp
constexpr int WAITER_IDX = 30;   // 原 26；30*8 = 0xF0
```

其余 sigreturn lane 常量（`VREGS_OFF=16`、`FRAME_OFF=0x80`、`WANT_PGOFF=0xF60`）为稳定 ABI / 运行时自校准，暂不动。

## 5. 下一步（务必按顺序）

1. **不要在 clean QEMU 里验证这条 lane** —— clean QEMU 的栈几何是 `+0x18`，WAITER_IDX 无法为负，
   sigreturn lane 在 clean QEMU 里**注定失败**，那是错误的测试床。
2. 重新编译 `dby-n9860`（NDK r28c，静态 aarch64），只改了这一处常量。
3. **真机直接验证**（设备当前 adb `REDACTED_SERIAL` 是 `unauthorized`，需先在手机上点“允许 USB 调试”）：
   ```text
   # 先只跑构造 + TEST_ALT，确认信号帧校准通过；再跑 DO_WRITE 最小写原语自校验
   ```
4. 每次真实开机只跑一次；失败会 panic 重启（PANIC_ON_OOPS=y）。

## 6. 真机验证结果（2026-12-11 晚）

设备 `REDACTED_SERIAL`（c2q / N9860ZCSDHYD1 / 4.19.113-964403）已授权，实测如下：

1. **EDEADLK 触发成功**（`dby` 二进制，DBY 三线程原语）：
   ```
   [Prim构造] -EDEADLK 触发成功
   [main] altstack setup returned
   ```
   → 说明 DBY 的三线程触发链在真机可用（此前 Root-My-Galaxy 的 slide_app 触发在
   "deadlock-accepted" 就 panic，是那一套实现的问题，不是漏洞本身）。

2. **写原语在 consumer（sched_setattr）处 panic**：
   ```
   [DBY] w_done, before consumer   ← 之后内核 panic 重启
   ```
   DELTA=20 / 50 都崩，且拿不到 fault PC（dmesg / last_kmsg / pstore 全被 SELinux 拒）。

3. **新增发现：Note20U 的 `rt_mutex` 是 0x28 字节（不是 0x20）**
   反汇编 `_raw_spin_lock`（0xffffff800998e244）证明三星把 spinlock 改成 **16 字节**（带 owner 追踪）：
   ```
   raw_spinlock: val@0x00(4B) + @0x04(4B) + owner@0x08(8B)  = 0x10
   rt_mutex:     wait_lock@0x00(0x10) + waiters@0x10(16B) + owner@0x20(8B) = 0x28
   ```
   证据：`rt_mutex_adjust_prio_chain` 里 `rb_erase_cached(node, lock+0x10)`（waiters 在 0x10）、
   `ldr [lock,#0x20]`（owner 在 0x20）、`ldr [lock,#0x18]`（rb_leftmost 在 0x18）。
   → `dby-n9860/const.h` 的 `LINK_SLOT_SIZE=0x20` 偏小（应 0x28）；单次写影响不大
   （owner@0x20 溢出到下一槽仍是零区），但多槽 SLOT 时会串槽，需要改。

4. **静态推演：写原语本身应无害**。`rt_mutex_adjust_prio_chain` 路径（0x6f20→0x6fd0）：
   ```
   waiter->lock==LOCK → trylock(LOCK 零区成功) → rb_erase_cached(waiter->tree_entry, LOCK+0x10)
     → __rb_change_child → *jiffies_64 = 0（无害） → rb_insert_color_cached 回插 → owner<=1 退出
   ```
   因此崩溃更可能是：KDP/RKP 拦截了这次 `.data` 写、或 DELTA 时序、或 W 的 rt_sigreturn
   缺页路径并发崩溃；**没有 fault PC 无法定位**。

## 7. ★ 突破：写原语已在真机跑通（2026-12-11 晚）

参考 GhostSam 的 consumer 设计，把 `sched_setattr` 换成 **`setpriority`** 后，写原语完整成功：

```
[Prim构造] -EDEADLK 触发成功
[DBY] w_done, before consumer
[DBY] consumer returned
[write_p] ##### 写原语结束     ← 无 panic，写原语返回
```

- **根因确认**：`sched_setattr` 在三星 backport 的 PI recompute 里会崩；`setpriority`
  （`setpriority(PRIO_PROCESS, tid, 19)`）走 `set_user_nice` 同样触发
  `rt_mutex_adjust_pi`，但路径不同、不崩。这与 GhostSam `walk.c` 里“sched_setattr 会
  卡/崩，setpriority 是安全第二触发”的结论一致。
- **两个关键修正合起来**：`WAITER_IDX=30`（几何）+ `setpriority`（consumer）。
- 补丁二进制：`note20u\dby-n9860\dby_idx30_setprio`（`sched_setattr_batch` 里 5 条指令改为
  `mov x2,x1; mov w1,wzr; mov w0,#0x8d; mov w3,#0x13; nop`，即 `syscall(141,0,tid,19)`）。
- **注意**：写完后进程不能退出——`pkill` 触发了析构清理，导致内核遍历悬垂 fake waiter
  而 panic 重启（预期行为，DBY/GhostSam 都要求写完后 `SIGSTOP` 停车，保持 waiter 栈常驻）。

## 8. 下一步（写原语已通，进入收尾）

1. **读原语**：DBY `read_link` 依赖 `/proc/sys/net/ipv4/tcp_mem` 的 `ipv4_table[].data`；
   `const.h` 里 `LINK_TCPMEM_DATA` 还是占位（=modprobe_path），需从 vmlinux.elf 定位
   `ipv4_table` 的 tcp_mem 条目 data 指针（静态可做）。
2. **root 收尾（modprobe_path）**：`write_link` 写 `modprobe_path=0xffffff800ac3ded0`
   （`/data/local/tmp/cve-2026-43499-root`），再 `execve` 一个 4 字节坏 binfmt 触发
   `request_module` → 内核以 root 拉起 helper（`CONFIG_STATIC_USERMODEHELPER` 未开）。
3. **写完后 `SIGSTOP` 停车**，不要退出进程。
4. 每次真实开机只跑一次。

## 9. misc/simple_attr 载体（GhostSam io_submit 思路）—— 已写代码，待校准

- 结构偏移（反汇编确认）已写入 `target.h` §12.5 与 `dby-n9860/const.h`：
  `miscdevice{minor@0,name@8,fops@0x10,list@0x18,nodename@0x40,mode@0x48}`、
  `simple_attr{get@0,set@8,data@0x40,fmt@0x48,mutex@0x50}`、
  `file{f_op@0x28,private_data@0x108}`；`debugfs_u64` 是简化版（data 即 u64*）。
- 新文件：
  - `dby-n9860/carrier.cpp`：假 miscdevice/假 fops 构建 + `write_link(misc_list,..,1)` +
    `open(/dev/uinput)` 自校验；`CARRIER` 模式入口。
  - `dby-n9860/spray.cpp`：`carrier_spray_page()`（mm_struct 堆喷 → 打洞 →
    KernelSnitch 泄漏 → SKB 回收），返回 `payload_base = base + SKB_DATA_DELTA`。
  - `dby-n9860/ksnitch.h`：KernelSnitch 自包含移植（futex-hash 侧信道）。
- **待校准/待重编**：KernelSnitch 的身份区间默认取直映射前 12GB（N9860 RAM）、
  堆喷计数、时序阈值都需真机 A/B 校准；重编要把 `carrier.cpp spray.cpp` 加进编译命令。

## 8. 风险提示

- 这只到“写原语自校验”阶段，尚未拿到 uid=0；三星 KDP/RKP 仍可能在后续收尾拦 cred/SELinux。
- 真机已因失败自动重启两次；继续 A/B 前先备份，且不要连续重试。
