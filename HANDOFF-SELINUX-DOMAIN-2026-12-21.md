# Note20U GhostLock：SELinux 域提升交接

更新时间：2026-12-21 19:30（Asia/Shanghai）
完整历史见 [HANDOFF.md](./HANDOFF.md) §31–§34。
- §33（全量反汇编复核）：更正 §32.3"无 dispatcher"结论，找到带 JOPP magic 的
  `rkp_set_data`/`sel_write_enforce` 一跳原语与多个 JOP 调度器；仅离线。
- **§34（源码级证伪，以此为准）**：查内核源码树 + 公开 EL3 逆向资料确认
  KDP 命令是专用 handler 非通用写——**X55=rkp_ns_set_data 只能写 NS vfsmount，
  X60=selinux_initialized 白名单且不允许 value=0 关 enforcing**。因此 §33.3/§33.5
  的"X55/X60 关 enforcing"路线**作废**，不是 gadget 问题而是 EL3 语义不允许。
  结论：stock + RKP 下靠 uh_call 关 enforcing 基本封死；确定性路线是解锁刷机。
- **§35（路线 2 侦察，用户选"换目标"）**：lateload SukiSU Nova 可行性。
  参考 thyme/nabu 项目确认 late-load 不需永久关 enforcing（加载窗口短暂 permissive，
  模块起来后 su 走 KSU 自己的 hook）。设备 `CONFIG_MODULES=y`/`init_module` 存在、
  `may_init_module()` 无 RKP 额外门 → LKM 加载机制开放。但三星 RKP 有三关：
  ①insmod 过 `selinux_kernel_load_data→avc_has_perm(sid,sid,kernel,0x20)`，shell 域无 module_load；
  ②fake cred 的 security 在 PVu 用户页，过不了 KDP_CRED 校验（WQDIRECT 失联根因）；
  ③`CONFIG_KPROBES=n` 需移植 thyme patch0015。EL2 0day 离线不可行（无 EL2 固件）。
  建议：先离线交叉编译 KO，不要拿未验证 SID/hostile cred 直接 insmod；目标是可用 su 则解锁刷机。
- **§37（KDP 认可路径，2026-12-21 19:49，以此为准）**：§35.4 的"fake cred 过不了 KDP"
  只说对一半。KDP 自己有 `RKP_KDP_X46 / prepare_ro_creds` 通道，能把任意 cred+tsec
  复制进受保护页并背书画 `bp_task/bp_pgd/bp_cred`；用户页 fake tsec 才必挂。
  `init_module` 因 `selinux_kernel_load_data` 的 self module_load 检查全灭（策略中无
  `self:system:module_load` allow），但 `finit_module` 只做文件标签检查，可用
  `X46 造 SID=ueventd/vendor_init 的 KDP 合法 cred` + 把 fd 文件标签改成
  vendor_file 来过。仍需另过 `UH_LKM_BLOCK=y`（`lkm_block()` 恒拒）、
  `MODULE_SIG_FORCE=y`、`KPROBES=n` 三关。WSL 已可用（有 make/gcc/python3，
  无 clang/ld.lld），未开始构建。详见 HANDOFF.md §37。
- **§38（绕过 UH_LKM_BLOCK / 签名强制，2026-12-21 20:12，最终结论，以此为准）**：
  上一条 §37.5 说"另过 UH_LKM_BLOCK + SIG_FORCE 两关"是**错的**。查 vmlinux
  `.symtab` + 全量反汇编确认：`load_module`/`elf_header_check`/`module_sig_check`
  及全部重定位/符号解析/注册 helper **在内核二进制里一个都不存在**；两个
  syscall 校验 ELF magic 后直接跳到 `printk("UH: LKM is not allowed...")` →
  `vfree` → `-ENOEXEC`。原因是 `lkm_block()` 恒返回 2 被编译期常量折叠，
  `elf_header_check()` 之后的代码被整段当死代码删除。签名强制的
  `module_sig_check` 同样被删（`mod_verify_sig` 存在但无调用点），
  `sig_enforce` 的 `bool_enable_only` 参数 sysfs 写 0 直接被拒。
  ⇒ stock 内核不是"关卡难绕"，是**根本没有 LKM 加载成功路径可跳**。
  X46 合法 cred 解决不了这一点。唯一确定路线仍是解锁刷自制内核；
  hotpatch 注入整套模块加载器理论可行但工程巨大、不建议。详见 HANDOFF.md §38。
- **§39（提权到 SELinux su，2026-12-21 20:22）**：换 SID 的机制关全开——
  `commit_creds` 无 SELinux commit hook、`selinux_cred_prepare` 只 memcpy、
  KDP `security_integrity_current` 不看 SID 数值，故 X46 可造任意 SID 的
  合法 cred。但**stock 策略里 `u:r:su:s0` 是空壳**（无 allow、非 permissive，
  KSU 的 su 域靠 LKM 注入而 §38 已证 LKM 无路）⇒ 不要换成 su 域。
  正解是换成现成高权限域：`kernel`/`init`/`vold` 等 mlstrustedsubject 成员，
  从现有进程 `cred->security+0x4` 读 SID 即可。另：直接写 enforcing=0
  撞 X60 白名单（§34），不建议。详见 HANDOFF.md §39。
- **§40（离线查 kernel/init 域 SID，2026-12-21 20:29）**：初始 SID 数值已定——
  内核 `initial_sid_to_string[]` 下标即 SID，`sidorder` 吻合 ⇒ **kernel=1、init=7**；
  WQSID=1 实测证明 kernel 域 SID=1 可用。但**陷阱**：初始 SID 7 绑定的
  `sidcontext` 是 `u:object_r:unlabeled`，**不是 `u:r:init:s0` 进程域**；
  进程域是动态 SID（shell 实测 0x802），CIL type 声明顺序不能推算，
  WSL libsepol 全线崩溃无法离线转换，`u:r:init:s0` 的精确 SID 离线未定。
  上机读候选：普通 init 域子进程（vendor_init fork 的）比 pid1 更不易触发 KDP。
  详见 HANDOFF.md §40。
- **§41（上机读到 init 域 SID，2026-12-21 20:39，核心成果，以此为准）**：
  上机、READONLY（只读 SID 不 commit cred）。方法：读 pid1 的 `file->f_security->sid`
  （file sec blob 不受 KDP_CRED 保护，避开 §31 读 cred->security 必崩的坑）。
  **实测 `u:r:init:s0` SID = 78 (0x4e)**（osid 同），两次独立 boot 复现一致，
  跨 boot 稳定；shell 域 SID=0x80c（动态）。payload `dby_wqpid` 已编译保留，
  源码改动已还原。踩坑：write primitive 稳定性随 KASLR slide 变（0x58000 成/0xb0000 崩）；
  READONLY pause 长期持 futex 槽会延迟重启。设备最终干净停在 boot 5bad1711。
  详见 HANDOFF.md §41。

## 1. 任务与当前结论

设备：Samsung SM-N9860 / c2q，Android 13，kernel `4.19.113-964403`，
security patch `2025-03-01`，bootloader locked，SELinux Enforcing。

目标：在 stock 内核、不刷机的条件下，把 GhostLock 得到的
`uid=0 / u:r:shell:s0` 提升到更高 SELinux 域，或者合法关闭 enforcement。

**当前结论：没有成功。**

- 未得到 `u:r:init:s0`、`u:r:su:s0`；
- 未写成功 `/data/adb`；
- 未成功 `setenforce 0`；
- 未实现向其他 App 提供 su；
- 未加载内核模块。

## 2. 现在确定可用的东西

CLI 临时 root 是已多次验证的基线：

```sh
cd /data/local/tmp
WQROOT=1 WQPIPE=1 WQCRED=1 SKIP_ADDR_GUARD=1 DELTA=50000 \
  nohup ./dby_wqroot_ksu >wqcred.log 2>&1 </dev/null &
```

等 20–60 秒后从主机用工作区根目录的 `rootcmd.ps1` 连接
`127.0.0.1:31556`，可得到：

```text
uid=0(root) gid=0(root) groups=0(root) context=u:r:shell:s0
```

- 可用：运行临时 root 命令、读取部分系统信息、调试；
- 不可用：写 `/data/adb`、给其他 App 授权、`setenforce 0`、加载模块。

GhostRoot App 已写出/编译/安装，界面可用，但 App 发起提权不稳定；
不要把它当成已验证完成品。

ADB：

```text
C:\Users\SuperUser\Downloads\S9180-临时Root-便携包\bundle\adb\adb.exe
```

serial：`REDACTED_SERIAL`。

## 3. 关键结论（避免重走）

### SELinux 关闭不是普通全局变量

Samsung 源码实际是：

```c
int selinux_enforcing __kdp_ro;

static inline bool enforcing_enabled(struct selinux_state *state)
{
    return selinux_enforcing;   // 不看 state->enforcing
}

static inline void enforcing_set(struct selinux_state *state, bool value)
{
    uh_call(UH_APP_RKP, RKP_KDP_X60,
            (u64)&selinux_enforcing, (u64)value, 0, 0);
}
```

- 直接零写 `selinux_enforcing` 或 `selinux_enforcing_boot` 会卡死，别再做；
- 写 `selinux_state.enforcing` 没有用，内核实际不读它；
- 合法入口是 RKP 的 `KDP_X60` 调用，必须是内核上下文且带 6 个参数。

### 失败/不可用的捷径

| 尝试 | 结果 |
|---|---|
| `/proc/kcore`、`/dev/mem`、`/dev/kmem` | 设备没有这些节点 |
| uid0 读 `/proc/kallsyms` | Permission denied |
| shell 域 root 写 `/proc/self/attr/current` / `fscreate` 为 init | 返回失败，仍 shell |
| WQSID=1（用固定 `SECINITSID_KERNEL=1`） | UMH 子进程进 kernel 域，但 exec `/system/bin/sh` 返回 -13 |
| WQDIRECT 直接改当前 task 的 cred/real_cred 到共享 fake cred | 第一笔写后系统失联，失败 |
| configfs ARW，包括 `CARRIER_READONLY=1` | fops 劫持阶段就失联，不可用 |
| 连读 pid1 cred->security / 连续 rkD 扫 sidtab | 系统卡死/失联，未成功 |
| 写 `selinux_enforcing(_boot)` | 卡死，失败 |

### 重要更正

曾经把 adb 掉线几十秒后恢复误判成“内核 panic 自动重启”，后来用户指出设备没有
重启，现场 `boot_id`/uptime 证实了用户说法。**不能再用 adb 掉线判断是否重启。**

每次实验后判断是否是新 boot，必须比较：

```sh
adb shell 'cat /proc/uptime; cat /proc/sys/kernel/random/boot_id'
```

因此此前“读取被 KDP 保护地址导致 panic/重启”的归因都不算已证实；只能说读到
那些位置会卡死或失联。结论需重新论证。

## 4. 最后一条路线：多参数内核调用 RKP KDP_X60

> **已证伪（2026-12-21 §34，以此为准）：不要照本节尝试。**
> X60 在 EL3 是 `rkp_selinux_initialized`，`&selinux_enforcing` 虽在白名单，
> 但当前 enforcing=1 时写 0 触发 `rkp_policy_violation`；X55 是 `rkp_ns_set_data`
> 只能写 NS vfsmount。两者都无法关 enforcing。stock+RKP 下此路线封死。
> 保留下文仅作历史记录。

用户选择继续做这条。当前只完成了离线侦察，**没有新 payload、没有新上机**。

`uh_call`：

```c
int uh_call(u64 app_id, u64 cmd, u64 arg0, u64 arg1, u64 arg2, u64 arg3);
```

符号 link：`0xffffff80080a5754`。

目标调用：

```text
x0 = UH_APP_RKP      = 0xc300c002
x1 = RKP_KDP_X60     = 0x60
x2 = &selinux_enforcing = 0xffffff800a4df200 + kaslr_slide
x3 = x4 = x5 = 0
```

现有 workqueue 回调：

```asm
ldr x8, [x20, #0x18]   ; worker->current_func
mov x0, x22            ; x0 = work（可控的共享页 PVu）
blr x8                  ; 经 jopp_springboard_blr_x8
```

`process_one_work` 范围：`0xffffff80080df304`–`0xffffff80080df764`。

所以能控制 callback 地址和 x0（指向共享页），但不能可靠控制 x1–x5。

### 离线工具与结果

- vmlinux：`note20u/out/n986/vmlinux.elf`
- ROPgadget 全量结果：`kernelwork/rop_all.txt`（约 105MB）
- 只筛 `mov|ret`：`kernelwork/rop_mov_ret.txt`
- 暂未找到简单的：
  - `mov sp, x0; ret`
  - `ldr x30, [x0]; ret`
  - `ldp x29, x30, [x0]; ret`
- 也没找到简单的“从 `[x0+off]` 加载 x1–x5 并跳到 `uh_call`”的 dispatcher gadget。
- 内核有 `CONFIG_ARM64_PAN=y`、`STRICT_KERNEL_RWX=y`、
  `STACKPROTECTOR_STRONG=y`；没有 SHADOW_CALL_STACK；返回序列常见
  `ldp x29,x16,[sp],#...; eor x30,x16,x17; ret`（PAC/pointer-auth 风格），
  普通无 PAC ROP 链不可靠。

下一步要做的是找到：

1. 一个结构体指针调度器（x0 指向可控结构，内部加载 x1–x5 和函数指针）；
2. 或能处理 x17/PAC 的 ROP/JOP 链，调用 `uh_call` 后安全返回，不能崩机；
3. 成功后验证 `getenforce` 变成 Permissive，再测 `/data/adb` 和 su。

> **2026-12-21 复核更正（详见 HANDOFF.md §33，仅离线）**：上述"未找到 dispatcher"
> 的结论来自 ROPgadget，它默认漏掉 `blr/br` 间接跳转 gadget。全量 objdump 后确认
> 此类带 JOPP magic 的调度器有 1,374 个（`cpuidle_state_show`、`drm_simple_kms_crtc_enable`、
> `special_mapping_fault` 等），并找到两个带 magic、可直接 `bl uh_call` 的一跳原语：
> `rkp_set_data@0xffffff8008306de4`（cmd 0x55，透传 arg0/arg1）与
> `sel_write_enforce@0xffffff8008514614`（cmd 0x60，但入口有 avc 门）。
> `uh_call` 收尾是裸 `ret`（无 PAC），但自身无 magic，不能直接当 work->func。

## 5. 文件与实验二进制

目录：`note20u/dby-n9860/`。

- 稳定基线：`dby_wqroot_ksu`
- 实验版：
  - `dby_wqroot_init`：含 WQINIT/WQSIDTAB 诊断
  - `dby_wqroot_sid`：含 `WQSID=<n>`，可手工改 fake cred SID
  - `dby_wqdirect`：WQDIRECT，直接改当前 task cred（失败）
  - `dby_carrier_ro`：CARRIER_READONLY（失败）
- 主要源码：`main.cpp`、`carrier.cpp`、`prim/prim.cpp`、`tools.cpp`
- offset probe：`kernelwork/offsets/off.c`
- offset 结果：
  `task_struct.tasks=0x540`（旧代码 0x56c 错）, `pid=0x640`, `tgid=0x644`,
  `cred=0x7f8`, `real_cred=0x7f0`, `cred.security=0x78`,
  `sizeof(task_struct)=0xf40`。
- App 源工程：`rootmanager/`；交付 APK/说明：`deliverables/`。

原生构建（PowerShell，workdir 设为 `note20u\dby-n9860`）：

```powershell
$cc='C:\Users\SuperUser\Downloads\android-ndk-r28c\android-ndk-r28c\toolchains\llvm\prebuilt\windows-x86_64\bin\aarch64-linux-android35-clang++.cmd'
& $cc -static -O2 -std=c++20 -pthread -I. -include compat.h main.cpp init_addrs.cpp tools.cpp carrier.cpp spray.cpp prim/prim.cpp prim/misc.cpp signal/setup_sig.cpp signal/sig_handler.cpp kslide.cpp -o <output>
```

## 5.5 离线 KO 验证（2026-12-21，§36，先读这条再决定上机）

- 已离线验证 `refs/SukiSU-Nova-c05-patched/kernel/kernelsu.ko` 对 note20u **二进制级
  完全兼容**：vermagic=`4.19.113-964403 SMP preempt`；149 个未定义符号在 vmlinux
  零缺失；150 个 `__versions` CRC 全匹配（verify_ko_crc.py，手工解析 ELF64）。
- 本机无 make/WSL（被安全策略拦截），无法从源码完整重编；但用 NDK ld.lld-19
  重放链接链成功，产出 `deliverables/kernelsu-note20u-offline/kernelsu.ko`，
  校验同样全过。注意这是链接级重放（.o 来自原 Linux clang-21 编译），非本机源码重编。
- **关键边界**：KO 可加载 ≠ 能加载成功。**§38 最终结论**：stock 内核的
  `load_module` 成功路径（含 `module_sig_check` 与全部重定位/注册代码）
  被编译期整段删除——不是运行时门，是二进制里无处可跳。X46 合法 cred
  与 SELinux 文件标签路线只解决前段鉴权，改变不了这一点。
  未上机、未跑 insmod。详见 HANDOFF.md §36/§37/§38。

## 6. 设备当前状态

- 最后一次观察到设备是在 WQDIRECT 失败后恢复的 boot：
  `e01db095-7b95-4b03-a3d1-1f9ca5c2d3ac`。
- 之后约 18 小时只做离线分析，没有再操作设备。
- 接手后先用上面的 ADB 查 `boot_id`、`/proc/uptime`、是否有残留
  `dby_wqroot*` 进程；不要假定当前仍是该 boot 或没有残留。

## 7. 建议

- 如果目标是日常使用：保留现有 shell-domain 临时 root；停止在 stock 上盲试。
- 如果要完整的 su/模块管理：解锁 bootloader，刷关闭 UH/KDP/RKP/SIG_FORCE 并内置
  SukiSU Nova 的自制内核，是确定路线。
- 如果继续研究路线 1：先离线找 dispatcher/ROP，不要直接拿未验证地址上机。
- 任何上机实验后都记录 `boot_id`；失联不等于重启，成功/失败也以恢复后的日志和
  boot_id 为准。
