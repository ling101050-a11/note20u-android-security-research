# GhostLock 提权 —— Note20 Ultra 进度文档

> CVE-2026-43499（GhostLock）在三星 Galaxy Note20 Ultra（SM-N9860 / c2q / 骁龙865 / Android 13 / 内核 4.19.113-964403）的提权研究进度。
> 合法研究自有硬件。最后更新：2026-12-16。

---

## 一、环境

| 项 | 值 |
|---|---|
| 设备 | SM-N9860（c2q，骁龙865，Android 13，4.19.113-964403）|
| 工作目录 | `C:\Users\SuperUser\Downloads\kernel_test` |
| 主源码 | `note20u\dby-n9860\`（main.cpp, prim/, carrier.cpp, spray.cpp, tools.cpp, const.h, kslide.cpp, signal/）|
| 参考完整源码 | `note20u-minimal-repro-20261031\`（同款 Note20U 的 pipe.c/fops.c/root.c + target.h）|
| 内核镜像 | `note20u\out\kernel_img.bin`（反汇编用）|
| 符号表 | `note20u\out\n986\vmlinux.elf`（llvm-nm）|
| llvm-nm | `...\android-ndk-r28c\toolchains\llvm\prebuilt\windows-x86_64\bin\llvm-nm.exe` |
| clang | `...\android-ndk-r28c\toolchains\llvm\prebuilt\windows-x86_64\bin\aarch64-linux-android35-clang++.cmd` |
| adb | `C:\Users\SuperUser\Downloads\S9180-临时Root-便携包\bundle\adb\adb.exe`，serial `REDACTED_SERIAL` |
| Python | `C:\Users\SuperUser\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe` |

### 构建命令

```
aarch64-linux-android35-clang++.cmd -static -O2 -std=c++20 -pthread -I. -include compat.h \
  main.cpp init_addrs.cpp tools.cpp carrier.cpp spray.cpp prim/prim.cpp prim/misc.cpp \
  signal/setup_sig.cpp signal/sig_handler.cpp kslide.cpp -o dby_dmap
```

### 运行约定
- 设备 panic 后需 reboot + 等 uptime > 150s
- 进程必须 park（`for(;;)pause()`），timeout 杀掉会 teardown panic
- 常用 env：`SKIP_ADDR_GUARD=1`（跳过 check_addr）、`LOCK_TIMEOUT_MS=1000`、`PAD_TEST=1`（直映射别名）
- 运行：`cd /data/local/tmp; SKIP_ADDR_GUARD=1 PAD_TEST=1 <MODE>=1 LOCK_TIMEOUT_MS=1000 timeout 120 ./dby_dmap`

---

## 二、已确认的原语（确定性）

### 写原语（SIGRETURN painter + lock_pi + tree_entry → rb_erase）✅ 稳定
- `WAITER_IDX = 30`（fpsimd 覆盖 waiter tree_entry@0x00）
- **layout0** `{(VICTIM-8)|1, PAYLOAD, 0}` → `*(VICTIM)=PAYLOAD` + 寄生 `*(PAYLOAD)=(VICTIM-8)|1`
- **layout1** `{PAYLOAD, 0, VICTIM}` → `*(VICTIM)=PAYLOAD` + 寄生 `*(PAYLOAD+8)=VICTIM`
- **layout2** `{VICTIM-8, 0, 0}` → `*(VICTIM)=0`（干净，无寄生）

### 读原语（tcp_mem proc_doulongvec）✅ 能读，但有寄生
- `dc[0]` = 完整 8 字节值（proc_doulongvec 8 字节步长）
- **每次读都寄生写 +8**（rb_erase `__rb_change_child` 的 `str x9,[x8,#8]`）
- **这是全局的根本枷锁**：读任何 8 字节都污染下一个 8 字节

---

## 三、关键偏移（反汇编确认，跨 boot 稳定）

### task_struct
| 字段 | 偏移 |
|---|---|
| tasks.next / prev | 0x540 / 0x548 |
| comm | 0x800（"dby_dmap"=0x70616d645f796264 小端）|
| cred / real_cred | 0x7f8 / 0x7f0 |
| tgid | 0x644（读它会寄生写污染 +0x64c → panic，弃用）|
| files | 0x810 |

### 全局符号（静态地址；.text slide=0，.data 用 tracefs slide 或 PAD 直映射）
| 符号 | 地址 |
|---|---|
| init_cred | 0xffffff800a4df0d0 |
| commit_creds | 0xffffff80080e8534（mrs x21,sp_el0 在 +0x18）|
| modprobe_path | 0xffffff800ac3ded0（off 0x2BBDED0）|
| init_task | 0xffffff800ac2f9c0 |
| runqueues | 0xffffff800a713640 |
| __per_cpu_offset | 0xffffff800ac1ee58 |
| __per_cpu_start | 0xffffff800a706000 |
| system_wq / system_unbound_wq | 0xffffff800ac1e6f0 / 0xffffff800ac1e708 |
| call_usermodehelper_exec_work | 0xffffff80080d84f4 |
| call_usermodehelper_setup / exec | 0xffffff80080d8454 / 0xffffff80080d8944 |
| anon_pipe_buf_ops | 0xffffff8009a22900 |
| configfs_read_file | 0xffffff8008396054 |
| configfs_write_bin_file | 0xffffff8008396554 |
| ashmem_misc / .fops(+0x10) | 0xffffff800ad65118 / 0xffffff800ad65128 |
| ashmem_fops | 0xffffff8009b6c300 |
| ashmem_ioctl/open/mmap/release/show_fdinfo | 0x...f566d4/f5713c/f56fbc/f571c4/f572c4 |
| generic_file_splice_read | 0xffffff800831fa64 |
| noop_llseek | 0xffffff80082da43c |

### 关键结构偏移
- **rq->curr = 0x990**、rq->idle = 0x998（idle_task 反汇编）；rq = runqueues + __per_cpu_offset[cpu]；per-cpu 公式 `rq = __per_cpu_offset[cpu] + (runqueues - __per_cpu_start)` = `offset + 0xd640`
- **subprocess_info（0x70，反汇编确认）**：work@0x00(0x20) complete@0x20 path@0x28 argv@0x30 envp@0x38 file@0x40 wait@0x48 retval@0x4c pid@0x50 init@0x58 cleanup@0x60 data@0x68
- **configfs_buffer（三星 4.19 backport）**：count@0x00 pos@0x08 page@0x10 ops@0x18 mutex@0x20 needs_read_fill@0x60 bin_buffer@0x68 bin_buffer_size@0x70 cb_max_size@0x74
- **ASHMEM_NAME_PREFIX_LEN = 11**（三星 ashmem 有 "dev/ashmem/" 前缀）
- task_struct objsize = 0xF40，SLUB 步长 0x1000
- struct page：compound_head@0x08, slab_cache@0x18, private(order)@0x28, type@0x30, size 0x40

---

## 四、KASLR 模型（PAD_OFFSET 直映射别名）

**关键发现（const.h 注释 + Python 验证）**：Note20U 的 KASLR 只随机虚拟地址，物理加载和直映射都固定。

```
DIRECT_MAP_BASE   = 0xffffffc000000000  （三星 39-bit 非标准布局）
P0_KERNEL_PHYS_LOAD = 0xa0260000
P0_PHYS_OFFSET    = 0x80000000
PAD_OFFSET = DIRECT_MAP_BASE + (P0_KERNEL_PHYS_LOAD - P0_PHYS_OFFSET) - LINK_TEXT
          = 0x40181e0000
pad(link) = link + PAD_OFFSET   → 与 slide 无关的固定直映射别名
```

- **PAD_TEST=1** 设 `kaslr_slide = PAD_OFFSET`，所有 `addr + kaslr_slide` 自动变直映射别名
- Python 验证：configfs_read/ashmem_open 等 4 个函数的 slid==direct 全部 match ✅
- **.text slide = 0**（静态 0xffffff8008080000）；**.data slide = tracefs 泄漏**（每 boot 变）

---

## 五、路径 A：configfs ARW（干净读写）—— 未打通

机制：fake_fops（read/write → configfs_read_file/write_bin_file）+ ashmem name 伪造 configfs_buffer。

### 已确认修复
1. ✅ PAD_OFFSET → open ashmem 不再 panic（fops 劫持成功，`open ashmem fd=1091`）
2. ✅ CFG_* 布局从 K40 的（bin_buffer@0x48）改为三星的（bin_buffer@0x68，反汇编 `ldr x23,[x24,#0x68]` 铁证）
3. ✅ ASHMEM_NAME_PREFIX_LEN 从 0/12 改为 11
4. ✅ 读原语删掉 count 行（`0-11` 下溢 bug）

### 卡点（未打通）
1. **configfs read/write 返回 EINVAL（errno=22）** —— agent-1 判定：这是 `vfs_write` 回退（`f_op->write==NULL`），即假 fops 没生效（真实 ashmem_fops 没有 .write）
2. **fake_fops 落点不对** —— `carrier_find_frag` 扫描 base+0x180 读到的 owner=0x1ed68 read=0x1ed68（垃圾），不是 fake_fops（应为 owner=0 + read=configfs_read）
3. 读原语 `n=3` 会 panic，`n=1` 正常（读 3 个值的问题）

### 疑点
- `SKB_DATA_DELTA=-3712` 假设「64KB send 拆成 header(3712)+frag(32K)」可能不准，或 SKB frag 实际没落到 base 页
- 需要：扩大签名扫描范围，找到 fake_fops 真实落点

---

## 六、路径 B：pipe_buffer 物理读写（干净通道）—— 未打通

机制：pipe 回收（pipe buffer 数组落到 base）→ 伪造 pipe_buffer.page → read/write pipe → 任意物理读写。

参考项目（K40/A17/minimal-repro）**全部**用这条通道（干净无寄生），它们用 configfs 的 kernel_read64 做 vmemmap 扫描定位。

### 已完成
1. ✅ pipe 回收代码（`pipe_reclaim_page`，PIPETEST 模式）
2. ✅ mm leak → base 正常
3. ✅ 扫描定位代码（按 anon_pipe_buf_ops 签名）

### 卡点（未打通）
- **扫描 pipe 回收后的 base 页第一次读就确定性 panic**（读 SKB 回收后的 base 是成功的）
- 疑似：pipe buffer（kmalloc-2048，order-1 的 2 页）没精确落到 order-3 的 base 页
- 尝试过 drain/reclaim 64 和 240，都 panic

### 关键约束
- 参考项目的 pipe 回收定位（vmemmap 扫 struct page 的 slab_cache）用 configfs 干净读；我为了绕开 configfs 用 tcp_mem 读，寄生写 +8 污染 struct page → 又回到枷锁

---

## 七、终局路线

| 路线 | 可行性 | 说明 |
|---|---|---|
| **modprobe_path** | ⭐ 首选 | `CONFIG_STATIC_USERMODEHELPER` 未开、`MODULES=y`、modprobe_path 存在 → 写字符串后触发 binfmt → root。偏移少、崩溃面小 |
| **workqueue UMH** | 回退 | 伪造 work_struct → call_usermodehelper_exec_work → kthread(root) exec。绕开 KDP。需 subprocess_info 布局（已确认）+ workqueue 偏移 |
| **cred 补丁** | ❌ 死路 | 三星 KDP 静默丢弃/拦 cred 写 |

### workqueue UMH 补充偏移（agent-2 提供，4.19 需验证）
- work_struct(32B): data@0x00 entry@0x08/0x10 func@0x18
- pool_workqueue: pool@0x00 wq@0x08 work_color@0x10 refcnt@0x18 nr_in_flight[16]@0x1c nr_active@0x5c max_active@0x60
- worker_pool(4.19): worklist@0x20 nr_workers@0x30 nr_idle@0x34（不是 6.12 的 0x28/0x3c）
- workqueue_struct(4.19): dfl_pwq≈0xa0
- 触发：PTY 风暴唤醒 system_unbound_wq 的 idle worker
- 坑：func 用 text VA、数据用 physmap 别名不能混用；completion 自引用空 swait；wait=0；ptmx 前必须修复 struct-page flags（否则 "Bad page state" panic）

---

## 八、参考项目关键结论

| 项目 | 内核 | 写原语 | 读原语/通道 | 终局 | 参考价值 |
|---|---|---|---|---|---|
| K40（ccp-p）| 4.19.157 骁龙870 | pselect | configfs + pipe_buffer | cred 补丁 | 最接近；CFGOPS_4_19_STYLE（read/write 槽位）、prefix=0 |
| A17（MHL）| 6.12 GKI 联发科 | pselect | configfs + pipe_buffer/rwforge | workqueue UMH | 三星 KDP 绕开正路；runqueue.curr 找 task |
| minimal-repro | 4.19.113 同款 Note20U | pselect（失败）| configfs + pipe_buffer | workqueue UMH | 同款设备完整 pipe.c/fops.c/root.c 源码 |

### 核心教训
1. **参考项目全用 pipe_buffer 物理读写（干净），从不用 tcp_mem 读** —— 我的 tcp_mem 寄生写是全局枷锁
2. 参考项目用 configfs 的 kernel_read64（干净）做 pipe 回收的 vmemmap 扫描 —— 我没 configfs，用 tcp_mem 读 struct page 就污染
3. A17 的 workqueue UMH：**完全不碰 cred**（KDP 保护），骗内核用真实 workqueue 回调（call_usermodehelper_exec_work）以 root kthread exec 二进制；CFI 靠用合法 work_func_t 规避
4. modprobe_path 是拿到干净读写后最简单的终局

---

## 九、已确认的当前 task 方法（备用）

**runqueue.curr 找 current task**（单次干净读，避免遍历 900 个 task）：
```
current = *(runqueues + __per_cpu_offset[my_cpu] + 0x990)
```
- 偏移已确认（rq->curr=0x990），但读 __per_cpu_offset[0] 时寄生写污染 [1] → panic
- 一旦有干净读（configfs/pipe），这条就能用

---

## 十、下一步（恢复时从这里继续）

1. **路径 A（configfs）**：扩大 carrier_find_frag 的签名扫描范围，或反汇编确认 SKB frag 的真实落点（SKB_DATA_DELTA 是否准确），找到 fake_fops 落点 → 打通 fops 劫持 → configfs ARW 自校验
2. **路径 B（pipe_buffer）**：定位 pipe 回收后 base 读 panic 的原因（pipe kmalloc-2048 是否落到 base）
3. **打通干净读写后**：写 modprobe_path → 触发 binfmt → root（首选）；或 workqueue UMH（回退）

---

## 十一、已定位但未修复的 bug 清单（供恢复参考）

1. `carrier.cpp` 前缀 bug：`ASHMEM_NAME_PREFIX_LEN` 应为 11（已改）
2. `carrier.cpp` 读原语 count 下溢：`put64(blob, 0-11, len)` 越界（已删该行）
3. `const.h` CFG_* 布局：K40 的 0x48 → 三星的 0x68（已改）
4. `spray.cpp` g_read_u64 读 page order 寄生写污染 struct page（已删，改为签名扫描）
5. root.c（minimal-repro）subprocess_info 布局：complete@0x30 → 应为 0x20（work 占 0x20 不是 0x30）—— 若用 workqueue UMH 必须修
