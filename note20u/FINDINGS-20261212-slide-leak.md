# FINDINGS — Note20U slide 泄露已解决：tracefs caller 只读泄露（2026-12-12）

> 承接 WRITEUP-N9860.md。此前结论「唯一卡点是 KASLR slide 泄露」现已**打通**：
> 用 tracefs `sched_blocked_reason` 的 `caller` 指针做**只读、无 panic 风险**的 slide 泄露，
> 已真机验证得到 slide=`0x128000`，写原语随即以正确滑址地址执行（无 panic）。

---

## 1. 一句话结论

- **slide 泄露通道 = tracefs raw ring buffer**：`sched_blocked_reason`(id=72) 的 `caller` 字段是
  内核文本指针（`worker_thread+0xa0` 或 `wakeup_kswapd+0x18`），从 `/sys/kernel/tracing/per_cpu/cpu*/trace_pipe_raw`
  的**原始二进制**读出来即可反推 slide（格式化输出 `%pS` 被 kptr_restrict 掩掉地址，但 raw 数据不掩）。
- 本机实测：`caller = 0xffffff8008207804 = worker_thread+0xa0`，而 `worker_thread` 在 vmlinux.elf 的
  偏移是 `0x5f764`，故 `slide = caller - _text - 0x5f804 = 0x128000`（=37×0x8000，符合 0x8000 粒度）。
- 代码已集成进 `dby-n9860/kslide.cpp`（`leak_kaslr_slide()`），并在 `main.cpp` 启动时自动泄露。

---

## 2. 为什么不是直映射旁路（上一份文档的修正）

上一轮我把卡点定性为「两个常量写错（P0_PAGE_OFFSET / P0_KERNEL_PHYS_LOAD）」并提出「直映射旁路」。
真机验证后**推翻**：

- 用解锁参考机（Aurora 内核）读到的 `phys(_text)=0xa0260000` 是 **Aurora ROM 特有**的加载地址；
  目标的物理加载地址**不是这个值**。把 `kaslr_slide` 设成直映射 delta 后，写原语写到错位（但已映射）地址，
  不 panic、也无效果。
- 因此目标机的物理加载地址仍是未知量；**正确做法回到「泄露 slide → 走滑址路径」**。

---

## 3. 已验证的证据

### 3.1 tracefs 可用（shell 只读 + 可 enable）

```
uid=2000(shell) groups=...,3011(uhid),...,3012(readtracefs)
/sys/kernel/tracing/events/sched/sched_blocked_reason/enable  → 可写 1（shell 能 enable）
/sys/kernel/tracing/tracing_on                                   → 可写 1
/sys/kernel/tracing/per_cpu/cpu*/trace_pipe_raw                  → 可读原始二进制
```

### 3.2 caller 偏移（来自目标 vmlinux.elf 符号表）

```
worker_thread  = 0xffffff80080df764  off=0x5f764  → caller = worker_thread+0xa0 = off 0x5f804
wakeup_kswapd  = 0xffffff80082577ec  off=0x1d77ec → caller = wakeup_kswapd+0x18 = off 0x1d7804
```

### 3.3 真机运行日志（VERIFY2，自动泄露 slide）

```
[kslide] cpu0 read=4096 ... cpu7 read=4096   total_scanned=28672
[main] slide leaked = 0x128000
[Prim构造] -EDEADLK 触发成功
[write_p] ===== 写原语开始，SLOT=0 VICTIM=ffffff800ae697d8 PAYLOAD=0 LAYOUT=2
[DBY] w_done, before consumer
```

`VICTIM = 0xffffff800ae697d8 = uinput_misc.minor(0xffffff800ad417d8) + 0x128000`，即正确的滑址地址。
写原语执行后**无 panic**（此前 slide=0 假设写错地址必 panic）。

### 3.4 关于 VERIFY2 的观察

`/dev/uinput` 写后仍可 open。原因：三星 4.19 的 `misc_open` 被 KDP/CFI 改写（走 `misc_minors[]` 全局数组，
`0xffffff800b4e4f30`），**不是**标准 `list_for_each_entry + c->minor` 比对；所以「把 `uinput_misc.minor`
清零 → /dev/uinput 失效」这个观察在三星内核上不成立，不能据此判定写原语失败。写原语是否落点的最终验证应
用 `modprobe_path` 收尾（拿到 uid=0 即证明整条链通）。

---

## 4. 当前进度与下一步

### 已完成
1. slide 泄露（tracefs，只读，无 panic 风险），已集成进 exploit 启动流程。
2. 写原语以正确滑址地址确定性触发（无 panic）。

### 下一步（到 uid=0）
1. 用写原语把 `ashmem_misc.fops` 劫持成伪 fops 表（需先 SKB 堆喷伪造 fops/configfs_buffer 载体，
   k40 PoC 的 carrier 代码已就绪，但它的写原语是 pselect 版、在 Note20U 上失效）。
2. 把 DBY 写原语（sigreturn+f_chain2，已验证可用）与 k40 carrier（SKB 喷 + configfs ARW）接起来。
3. configfs ARW 写 `modprobe_path`（滑址 = 0xffffff800ac3ded0 + slide），触发坏 binfmt → UMH root。
4. 每次真实开机只跑一次；`PANIC_ON_OOPS=y`。

### 关键常量（目标 vmlinux.elf，slide 运行时泄露）
```
_text             = 0xffffff8008080000
modprobe_path     = 0xffffff800ac3ded0   (off 0x2bbded0)
ashmem_misc.fops  = 0xffffff800acee328   (off 0x2ce5128 = ashmem_misc+0x10)
uinput_misc.minor = 0xffffff800ad417d8
worker_thread     off 0x5f764 ; wakeup_kswapd off 0x1d77ec
```

---

## 5. 相关文件

- `note20u/dby-n9860/kslide.cpp` / `kslide.h` — tracefs slide 泄露（新增，已并入构建）。
- `note20u/dby-n9860/main.cpp` — 启动时自动泄露 slide，再跑写原语。
- `note20u/out/leak_slide.c` — 独立的 slide 泄露验证工具。
- `note20u/out/find_sym.py` / `dis_misc.py` — 符号/反汇编小工具。
- 上一份（已部分修正）`note20u/FINDINGS-20261212-directmap-bypass.md`。
