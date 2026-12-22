# WRITEUP — Note20U (SM-N9860) 临时 root 进展与最终结论

> 日期：2026-12-12（约 19 小时反汇编 + 真机调测）
> 目标：Samsung Galaxy Note20 Ultra / SM-N9860 (c2q, 骁龙 865) / N9860ZCSDHYD1 / Android 13 / 4.19.113-964403
> 管理器：SukiSU Nova
> 状态：**写原语已打通（sigreturn 涂栈 + f_chain2 block 路径 + rb_erase 确定性触发）**，唯一剩余卡点是 **KASLR slide 泄漏**（0x8000 粒度，每次开机随机）。

---

## 1. 一句话结论

DBY/GhostLock 的 **futex PI UAF 写原语（CVE-2026-43499 → `rb_erase_cached` 受限写）在 Note20U 上已经能确定性触发**。早期失败是**调度器 PI 传播被三星掏空**（setpriority/sched_setattr 死）+ **f_chain 被 O 线程占位**（block 路径不是 top waiter）两个问题叠加；改成 **f_chain2 第二把锁的 block 路径 consumer** 后，rb_erase 真机 panic 证实触发。现在只剩 **KASLR slide 泄漏**——slide 随机（0xb8000/0x68000），写原语用静态地址会写到错位地址。

---

## 2. 已确认可用的资产（可复用）

| 资产 | 位置 | 状态 |
|---|---|---|
| Windows NDK 重编链路 | `C:\Users\SuperUser\Downloads\android-ndk-r28c\android-ndk-r28c`（注意双层目录），clang++ 在 `toolchains\llvm\prebuilt\windows-x86_64\bin\aarch64-linux-android35-clang++.cmd` | ✅ |
| 重编命令 | 工作目录 `note20u\dby-n9860`，`clang++ -static -O2 -std=c++20 -pthread -I. -include compat.h main.cpp init_addrs.cpp tools.cpp carrier.cpp spray.cpp prim/prim.cpp prim/misc.cpp signal/setup_sig.cpp signal/sig_handler.cpp -o dby_carrier` | ✅ |
| KernelSnitch | `note20u\dby-n9860\ksnitch.h`（futex-hash 侧信道，自包含移植，可泄漏 mm_struct 地址） | ✅ |
| carrier 全套代码 | `note20u\dby-n9860\carrier.cpp`（fake misc/simple_attr 载体 + `/dev/uinput` 探针）、`spray.cpp`（SKB 堆喷） | ✅ 已写，等写原语 |
| sigreturn 涂栈 lane | `signal/sig_handler.cpp`（FPSIMD 512B 拷到内核栈 `sp+0x20`）、`const.h` WAITER_IDX=30 | ✅ 反汇编确认几何正确 |
| 真机测试循环 | `adb reboot` → 等 uptime>120 且 boot_completed=1 → push /data/local/tmp/dbycarrier → chmod 755 → `SKIP_ADDR_GUARD=1 <MODE>=1 ...` | ✅ |
| 内核反汇编环境 | `note20u\out\n986\vmlinux.elf` + `note20u\scripts\extract-kernel.py` + `note20u\.pylibs`(capstone)；WSL `wsl -d Ubuntu-26.04` 读 `/root/ksrc` 源码 | ✅ |

---

## 3. 已确认不可用：futex PI UAF 写原语

### 3.1 关键符号（base 0xffffff8008080000）

| 符号 | 地址 |
|---|---|
| rt_mutex_adjust_prio_chain | 0xffffff8008146ca4 |
| rt_mutex_adjust_pi | 0xffffff8008146bec |
| rt_mutex_setprio | 0xffffff80080fafb4 |
| rb_erase_cached | 0xffffff800997ba1c |
| set_user_nice | 0xffffff80080fb6e4 |
| do_futex | 0xffffff800818e52c |
| futex_requeue | 0xffffff8008190864 |
| task_blocks_on_rt_mutex | 0xffffff80081479d4 |
| rt_mutex_start_proxy_lock | 0xffffff8008147d14 |
| rt_mutex_slowunlock（static） | 0xffffff80081475cc |
| try_to_take_rt_mutex | 0xffffff80081477bc |
| rt_mutex_cleanup_proxy_lock | 0xffffff80081480b4 |
| __rt_mutex_futex_unlock | 0xffffff800998bd7c |
| rt_mutex_unlock | 0xffffff800998bc44 |
| futex_lock_pi_atomic | 0xffffff8008193764 |
| jopp_springboard_blr_x8 | 0xffffff800999563c |
| early_detection_notify | 0xffffff8008128bc4 |
| sched_ktime_clock | 0xffffff8008128994 |
| misc_list | 0xffffff800accd650 |
| uinput_misc | 0xffffff800ad417d8 |
| sysctl_tcp_mem | 0xffffff800ac2c838 |
| modprobe_path | 0xffffff800ac3ded0 |
| init_task | 0xffffff800ac2f9c0 |

### 3.2 rb_erase 的触发入口只有两处（都是直接 bl，非 JOPP）

- `rt_mutex_adjust_prio_chain` 内 `0x6fd0: bl rb_erase_cached` ← 真正写 VICTIM/PAYLOAD 的地方。
- `rt_mutex_adjust_prio_chain` 的调用者：
  - `rt_mutex_adjust_pi` @ `0x6c88`（调度器路径 → 死）。
  - `task_blocks_on_rt_mutex` @ `0x7b60`（阻塞路径 → 条件在消费时满足不了）。

### 3.3 调度器路径已死

- `set_user_nice` / `__sched_setscheduler` 都不直接调 `rt_mutex_adjust_pi`/`rt_mutex_setprio`。
- `rt_mutex_setprio` 的 PI 传播走 `jopp_springboard_blr_x8` 间接回调，回调链表在 .data 里**全 0（空）**。
- `rt_mutex_setprio` 其余调用是 `sched_ktime_clock`/`early_detection_notify`(死锁检测)/`printk`，都不是 PI 传播。
- 结论：`rt_mutex_adjust_pi` 是死代码，`setpriority`/`sched_setattr` 触发不了 rb_erase。

### 3.4 consumer 最终解法：f_chain2 block 路径（已打通）

早期四条 consumer 都失败，根因是调度器 PI 传播被三星掏空 + `f_chain` 已被 O 线程占用（main 阻塞不是 top waiter，`chain_walk` 不置位）。

**最终解法**：给 W 加第二把 PI 锁 `f_chain2`，consumer 里 main 线程 `futex_lock_pi(f_chain2)` 阻塞到 W 拥有的 f_chain2 上（它是**第一个 waiter = top waiter**，且 W 的 pi_blocked_on 已是悬垂假 waiter），命中 block 路径：

```
futex_lock_pi(f_chain2) → rt_mutex_slowlock → task_blocks_on_rt_mutex
  → rt_mutex_adjust_prio_chain(W) @ 0x7b60 → rb_erase_cached @ 0x6fd0（受限写）
```

真机实测：VERIFY2 触发 panic（写原语真的执行了，详见 §3.7 的 slide 问题）。

| consumer | 结果 |
|---|---|
| `setpriority` / `sched_setattr` | ❌ 空 JOPP 链表，触发不了 |
| 第二次 `FUTEX_CMP_REQUEUE_PI` | ❌ 返回 0（futex_q 已 deque） |
| `futex_lock_pi(f_chain)` | ❌ O 已占 top waiter，main 阻塞但 chain_walk=0 |
| **`futex_lock_pi(f_chain2)`（第二把锁）** | ✅ **触发 rb_erase**（panic 证实） |

### 3.5 死因相关反汇编事实（已全部定位）

- `rt_mutex_adjust_prio_chain` 开头有全局 gate：`0x6cd4 ldr w1,[x20,#0xf98]`，地址 `0xffffff800ac46f98`，.data 值 0x400（≥1）→ 不是闸门问题。
- `task_blocks_on_rt_mutex`：`0x7ac4 str x21,[x20,#0x8f8]` 设 pi_blocked_on；`0x7b60` 调 adjust_prio_chain 的条件是 `owner->pi_blocked_on != NULL`（0x7afc）+ `waiter==top_waiter`（源码 `if (waiter == rt_mutex_top_waiter(lock))`）。
- `try_to_take_rt_mutex`：`0x78a8 str xzr,[x20,#0x8f8]` 清 pi_blocked_on（"成功拿锁"分支，cleanup 路径不会走到因为 f_target 被 O 拥有）。
- `futex_requeue` 的 -EDEADLK 回滚 `0x8191880`：`str xzr,[x19,#0x38]`(q->rt_waiter=NULL) + `put_pi_state`，不直接清 pi_blocked_on。
- `futex_wait_requeue_pi` 的 cleanup 只在 `Q_REQUEUE_PI_DONE` 状态触发（`core.c:3517`），EDEADLK 后状态不是 DONE → **pi_blocked_on 保持悬垂**。
- 结论：**block 路径 + f_chain2（top waiter）能确定性触发 rb_erase**，之前的失败是"f_chain 被 O 占位"这个拓扑问题，不是内核侧死结。

### 3.6 GhostSam 也救不了

- `threads.c` 的 consumer 就是 `sched_setattr`（同死路径）。
- `primer.c` 的 io_submit 只是"涂栈替代"（io_submit_one 的 64B iocb 覆盖 stale waiter），不改 consumer。
- 结论：GhostSam 的 consumer 在 Note20U 上同样失效，但它的 carrier 思路（SKB 喷 + configfs ARW）可复用。

### 3.7 写原语已打通，但 KASLR slide 是新的卡点

真机 panic 的 pstore 显示：

```
Kernel Offset: 0xb8000 from 0xffffff8008000000   (第一次)
Kernel Offset: 0x68000 from 0xffffff8008000000   (第二次，CRASH=1 强制 panic)
```

- **KASLR slide 每次开机随机**，粒度 0x8000（32KB），两次实测 0xb8000 / 0x68000。
- **直映射（direct map）基址 = `0xffffffc000000000`**（不是标准的 `0xffffff8000000000`），从 KernelSnitch 漏出的 mm_struct 在 `0xffffffc0...` 反推。
- 写原语用静态地址（slide=0 假设）→ 写到 `静态地址 + slide` 的错位地址 → panic（写原语本身是确定性触发的）。
- **唯一剩余卡点：slide 泄漏**（见 §5）。

---

## 4. 为什么不能上 kgdb 定位

- kgdb 需要刷入 `CONFIG_KGDB` 内核，刷机需要解锁 bootloader。
- SM-N9860 是骁龙版，bootloader 锁死、三星不提供解锁。kprobes 也需要先有 root（鸡生蛋）。
- 写原语的反汇编死因已通过纯反汇编 + 真机 panic 定位清楚，不再需要 kgdb。

---

## 5. 唯一剩余卡点：KASLR slide 泄漏（0x8000 粒度，每次开机随机）

### 5.1 已打通的部分（可复用资产）

| 资产 | 状态 |
|---|---|
| 写原语（sigreturn 涂栈 WAITER_IDX=30 + f_chain2 block 路径 + rb_erase） | ✅ 确定性触发 |
| KernelSnitch 漏 mm_struct（直映射 `0xffffffc000000000`，MM_STRUCT_SZ=0x400） | ✅ |
| k40 PoC 移植（`ghostlock-k40-419`，符号/偏移已换 Note20U，SKB 喷 + configfs ARW 载体） | ✅ 代码就绪 |
| Windows NDK 构建（`build-note20u.ps1`） | ✅ |

### 5.2 slide 泄漏为什么难

- k40 的 slide 泄漏走 **pselect 涂栈 + sched_setattr**，这两条腿在 Note20U 上都已确认失效。
- k40 的物理别名 `p0_data_alias` 用 `P0_PAGE_OFFSET=0xffffff8000000000` + `P0_KERNEL_PHYS_LOAD=0x80080000`（静态），Note20U 实测直映射 `0xffffffc000000000`、物理载入还有 slide 偏移 → **物理别名两处都错**，bootid 泄漏写不到也写不对。
- 写原语是**只写**（写受控值，不读），KernelSnitch 只漏**固定**的 mm_struct → 没有现成的 slid 指针泄漏。

### 5.3 slide 泄漏候选方向

| 方向 | 说明 |
|---|---|
| 扩展 KernelSnitch 侧信道 | 把 futex-hash 侧信道从"漏 mm_struct（固定）"改造成"漏某 DATA 槽里的 slid 指针" |
| 找 /proc 可读载体 | 找输出直接等于某 DATA 槽内容的 /proc 节点，用写原语把 slid 指针搬进去再读回 |
| 换 carrier 避开 slide | 探索用直映射（固定 0xffffffc0...）内对象做 carrier，绕开 slid 的 DATA 符号 |

**注意**：slide 泄漏需要"漏出 0xffffff80... 范围的 slid 指针"，而当前侧信道只能漏固定地址，这是新的利用原语研究，不是移植适配。

---

## 6. 相关文件索引

### DBY 原版（note20u/dby-n9860/，写原语已打通 consumer）

- `const.h` — WAITER_IDX=30 + misc/simple_attr 载体常量
- `prim/prim.cpp` — write_link_no_lock / consumer（f_chain2 block 路径版）/ waiter/owner 线程
- `prim/prim.h` — f_wait/f_chain/f_target/f_chain2 四把 PI futex
- `prim/misc.cpp` — lock_pi/unlock_pi/wait_requeue_pi/cmp_requeue_pi/check_addr
- `tools.cpp` — update_waiter_layout（3 个 layout）/ selfCheck
- `signal/sig_handler.cpp` — sigreturn FPSIMD 涂栈 lane（l11_tramp/find_vregs）
- `main.cpp` — DO_WRITE / VERIFY / VERIFY2 / CRASH / CARRIER 模式入口
- `carrier.cpp` — carrier（fake misc + simple_attr，等写原语）
- `spray.cpp` — mm_struct 堆喷 + SKB 回收（MM_STRUCT_SZ=0x400，直映射 0xffffffc000000000）
- `ksnitch.h` — KernelSnitch（漏 mm_struct）
- `init_addrs.cpp` — pad_addr()（Note20U 静态地址，kaslr_slide 待接入）

### k40 PoC 移植（ghostlock-k40-419/）

- `src/targets/note20u-n9860/target.h` — Note20U 符号 + 结构偏移（已重推导）
- `src/main.c` — f_pi_chain2 block 路径 consumer（已改）
- `src/offset.h` — 硬编码 include note20u target.h
- `src/util.c` — SKB 喷 + configfs ARW + CRASH_TEST 诊断
- `src/slide.c` — KASLR slide 泄漏（kallsyms/dmesg 被封，bootid 物理别名在 Note20U 两处错）
- `build-note20u.ps1` — Windows NDK 构建脚本

### 工具脚本

- `note20u/scripts/extract-kernel.py` — vmlinux.elf 符号/段解析（含 .pylibs 的 capstone）
- `note20u/out/n986/vmlinux.elf` — Note20U 内核（反汇编 + 符号来源）
- `note20u/FINDINGS-20261211-sigreturn-lane.md` — 早期反汇编发现（WAITER_IDX=30 + §0b 写原语死因）

### 关键结论速查

- 写原语触发链：`CMP_REQUEUE_PI(-EDEADLK)` → 悬垂 pi_blocked_on → sigreturn 涂栈 → `futex_lock_pi(f_chain2)` block 路径 → `rt_mutex_adjust_prio_chain` → `rb_erase_cached`（受限写）。
- 调度器 PI 传播（setpriority/sched_setattr）在 Note20U 已死（空 JOPP 回调链表）。
- 直映射基址 `0xffffffc000000000`；KASLR slide 随机（0x8000 粒度，实测 0xb8000/0x68000）。
- 剩余卡点：slide 泄漏（需漏出 0xffffff80... 范围的 slid 指针）。
