# Note20U GhostLock 漏洞链 — 证据分级梳理（防御侧）

- 生成时间：2026-12-21 18:50（Asia/Shanghai）
- 数据来源：`HANDOFF.md`（§23–§32）、`HANDOFF-SELINUX-DOMAIN-2026-12-21.md`，交接记录截止 2026-12-21 18:34
- 目标设备：Samsung SM-N9860 / c2q，Android 13，kernel `4.19.113-964403`，security patch `2025-03-01`，bootloader locked，SELinux Enforcing
- **边界声明**：本文为防御侧证据梳理，只做结论分级、根因方向、风险定级与处置建议；不产出、不细化任何利用代码、payload 参数或绕过步骤。凡引用证据均为交接文档已有记录，本次未独立上机复核。

---

## 0. 一句话现状

在一台 BL locked、stock 固件的 Note20U 上，已用内核写原语稳定拿到 `uid=0 / u:r:shell:s0` 的临时 root；但 SELinux 域提升到 init/su、关闭 enforcing、写 `/data/adb`、加载内核模块、给其他 App 提供 su **均未成功**。

---

## 1. 技术链条与根因方向（防御视角）

> 术语：KASLR = 内核地址随机化；KDP/RKP/UH = 三星内核的凭据与模块保护；TOCTOU = 检查与使用之间的时间差竞态；commit_creds = 内核里把一套凭据装到当前进程的函数。

交接文档把这条链的路基定位为两处内核写原语（**基于历史记录，本次未做源码级独立复核**）：

1. **futex pointer-write**：对数据对象/伪造对象做单 qword 指针写（`Prim::write_link` layout0/1）与清零写（layout2）。
2. **pipe 页 TOCTOU 伪造 cred**（§23）：把 work1/work2 放进 vmsplice 共享页，借 `process_one_work` 调用 `commit_creds`，poller 线程在 `list_del_init` 后抢先改写伪造 cred 的 uid/能力字段，得到 uid0 凭据。

**根因的不变量表述**（不是"某函数崩了"）：任何允许非特权进程把可由用户态控制的页注入内核工作队列、并在内核消费该工作项期间仍可改写其内容的路径，都能让`commit_creds` 装上用户态伪造的凭据 → 构成内核层本地权限提升（LPE）原语。

**加固面**：设备原生开启 `MODULE_SIG_FORCE=y`、`UH_LKM_BLOCK=y`、`KDP_CRED=y`、`RKP=y`，且 `KPROBES`/`KEXEC`/`BPF_JIT` 未启用（§28、§30）。这套加固把"uid0 原语"限制在"临时、shell 域、无持久化、无 su、无 LKM"——是本次没有升级为完整接管的关键防御层。

---

## 2. 证据分级总表

分级口径：**已证实**＝有直接实测输出或强证据；**推断**＝反汇编/间接证据、高或中等置信但未动态验证；**未验证**＝只有离线侦察或归因被推翻；**更正**＝早期结论已被现场证据推翻。

### 2.1 已证实（Strong）

| # | 结论 | 证据 | 来源 |
|---|---|---|---|
| S1 | CLI 临时 root 稳定可得 `uid=0/gid=0/context=u:r:shell:s0` | `id` 回显 + `wq_root_proof` 文件 + rootcmd.ps1 多次成功 | §24.2, §32.1 |
| S2 | 核心原语为 pipe 页 TOCTOU + `commit_creds` | `WQHOLD=1` 下 D-state kworker 标签 shell；`/proc/<pid>/status` Uid/Gid 全 0、CapEff=3fffffffff | §23.1, §23.3 |
| S3 | SELinux numeric SID 每次启动动态变化，不能硬编码 | 同一数值两次 boot 对应不同 context 导致 exec `-13`；改从 `file->f_security` 现取后成功 | §23.2 |
| S4 | shell 域 uid0 无法做 capable 操作 | socket() EACCES（nc）、chmod EPERM、setenforce 失败，proof 靠 umask 0644 才可读 | §23.4, §24.2 |
| S5 | 0666 普通文件双向通道可拿到交互 shell | `INTERACTIVE_ROOT_OK` 回显 + 断 TCP 后 shell 仍存活 | §24.1, §24.2 |
| S6 | `WQSID=1` 使 UMH 子进程进 `u:r:kernel:s0`，但 exec `/system/bin/sh` 返回 -13 | `WQCHILD=1` 下 D-state kworker(pid11766) 标签 kernel + `retval2=-13` | §31.6 |
| S7 | shell 域写 `/proc/self/attr/current`、`fscreate` 为 init 被拒 | 返回 W=1，current 仍 shell | §31.2, §32.2 |
| S8 | `/proc/kcore`、`/dev/mem`、`/dev/kmem` 不存在；uid0 读 `/proc/kallsyms` 仍 Permission denied | 设备实测 | §32.2 |
| S9 | 普通 App UID 不能读 tracefs/perf_event_open；Shizuku uid2000 可完成 KASLR leak | 实测；曾走到 write primitive 但未稳定出 root | §32.2 |
| S10 | 从 fake-root shell exec 未签名 `/data/local/tmp` ELF 被 SIGKILL(exit137)；签名 `/system/bin/*` 可 exec | 多次观察；经 linker64 同样 | §25 |
| S11 | LD_PRELOAD 在签名 sh 的 constructor 中清 PIE 标志 + dlopen 可 in-process 跑 ksud 3.0.0 | 执行到 `ksud 3.0.0 (uapi: 6)` | §25 |
| S12 | ksud `temporary-root status/watch` 与 `mkdir /data/adb/ksu` 均 Permission denied | 实测返回 `os error 13` | §25 |
| S13 | 两台 S23U 均以 unsigned late-load `kernelsu.ko` 达到 `u:r:ksu:s0` | `/proc/modules` (OE) + tainted=12804 + `/proc/config.gz` 显示 `MODULE_SIG_FORCE=n`、无 UH_LKM_BLOCK | §29, §29.1 |
| S14 | Note20U stock 配置：`MODULE_SIG_FORCE=y`、`UH_LKM_BLOCK=y`、`KPROBES/KEXEC/BPF_JIT` 未设 | config + 反汇编 | §28, §30 |
| S15 | 清零 `sig_enforce` 后 insmod 仍 ENOKEY "Required key not available" | 实测（WQKSU=1） | §27 |
| S16 | adb 掉线 ≠ 设备重启；必须用 `boot_id`+uptime 判定 | 用户指出 + 现场 uptime/boot_id 复核一致 | §31.4 |
| S17 | 参考项目（OnePlus 8T / MT6853）靠热加载自编译 `kernelsu.ko` 完成 handoff，而非仅启动 ksud | repo README / `c05-sukisu-load.sh` / `ksu-setup.sh` | §26 |
| S18 | 关键 offset：`tasks=0x540, pid=0x640, tgid=0x644, cred=0x7f8, real_cred=0x7f0, cred.security=0x78, sizeof(task)=0xf40` | exact headers 编译的 offset probe | §31, §32.4 |

### 2.2 推断（Inferred，未动态验证）

| # | 结论 | 依据 | 置信 | 来源 |
|---|---|---|---|---|
| I1 | `enforcing_set()` 走 `uh_call(UH_APP_RKP, RKP_KDP_X60, &selinux_enforcing, ...)` | Samsung 源码级；未运行时验证调用效果 | 中 | §32.2 |
| I2 | `selinux_enforcing` 为 `__kdp_ro` 写保护，直写会卡死 | 多次观察卡死；但"卡死"归因未证实为 KDP panic | 中 | §32.2 |
| I3 | `UH_LKM_BLOCK` 恒拒绝，标准 `load_module` 成功路径被编译器常量折叠删除 | 反汇编 `__arm64_sys_(f)init_module` 很小 + 常规 loader 字符串计数 0、UH 拒绝串计数 1 | 高 | §28, §30 |
| I4 | 清 `sig_enforce` 无效是因 `is_module_sig_enforced` 无调用者 + `MODULE_SIG_FORCE` 内联折叠 | 反汇编 | 中高 | §27 |
| I5 | WQDIRECT 失败"可能因 KDP 对 task cred 指针写保护" | **明确标注"尚未有日志栈证据"** | 低 | §31.7 |
| I6 | fake cred 的 cap 位图显示 full 但 `capable()` 不全生效 | chmod EPERM 推断；未逐项验证 capable() | 中 | §24.2 |
| I7 | 普通 App 经 Shizuku 能走到 write primitive 但未稳定出 root | 实测到 write primitive，根因未定位 | 中 | §32.2 |

### 2.3 未验证 / 存疑（Unverified）

| # | 事项 | 状态 | 来源 |
|---|---|---|---|
| U1 | 多参数 `uh_call` 调 `KDP_X60` 关 enforcing | 只有离线 gadget 侦察，未找到 dispatcher/ROP，**未上机** | §32.3 |
| U2 | 是否存在能加载 x1–x5 并调 `uh_call` 的 JOP dispatcher | ROPgadget 未找到 | §32.3 |
| U3 | 读 pid1 cred->security / 连续 rkD sidtab 是否触发 KDP panic | 归因已被更正；可能只是 Oops/挂起/寄生写污染 | §31.4, §32.2 |
| U4 | 是否 KDP_CRED 保护 pid1 cred | 未证实 | §31.1, §32.2 |
| U5 | configfs ARW 即使只读化仍失联的确切原因 | 未定位，只判定不可用 | §31.5 |
| U6 | WQDIRECT 卡在第一笔 write consumer 前的确切原因 | 无栈证据 | §31.7 |
| U7 | `sig_enforce` 与 `UH_LKM_BLOCK` 各自对 insmod 失败的贡献 | 未分离验证 | §27, §28 |
| U8 | kernel 域 exec shell 返回 -13 的具体 SELinux 拒绝项（缺哪条 allow） | 未读 AVC | §31.6 |

### 2.4 明确更正（Corrected）

| # | 早期说法 | 更正后 | 来源 |
|---|---|---|---|
| C1 | "adb 掉线 = 内核 panic 自动重启" | **错误**；用 boot_id/uptime 复核未重启 | §31.4 |
| C2 | "读 KDP 保护地址导致 panic/重启" | **未证实**；降级为"读到会卡死/失联" | §32.2 |
| C3 | "Samsung 5/6 都不能加载模块" | 精确为：只有 Note20U 这个固件配置同时开了 `MODULE_SIG_FORCE`+`UH_LKM_BLOCK` | §29 |
| C4 | "libsepol 可取真实内核 SID" | **错误**；libsepol 用自己按调用顺序分配的 sidtab，与内核 SID 无关 | §23.2 |
| C5 | "`head=pool+0x28` 应为 `+0x20`" | **错误**；正确仍是 `+0x28` | §14.1 |

---

## 3. 关键结论证据链（证据 + 依据 + 置信度）

- **S1 临时 root**：证据＝`id` 回显与 proof 文件；依据＝多次独立复现且断 TCP 后仍存活；置信度＝高。
- **S2 伪造 cred**：证据＝D-state kworker 标签 shell + `/proc/status` 全 0；依据＝`commit_creds` 装的是用户态伪造体；置信度＝高。
- **I3 模块加载路径被删除**：证据＝反汇编 + 字符串计数；依据＝编译器折叠不可达分支；置信度＝高（推断）；**缺口**＝无动态验证、无崩溃栈。
- **I5 WQDIRECT KDP 保护**：证据＝卡片在 consumer 前；依据＝仅为推测；置信度＝低；**缺口**＝无栈证据，按未证实处理。
- **U3/U4 KDP 保护 pid1 cred**：证据＝读到该处卡死；依据＝被 C1/C2 推翻；置信度＝不可采信；**缺口**＝需解码的 Oops/panic 栈。

---

## 4. 已排除 / 失败路线清单（避免重走）

| 路线 | 结果 | 来源 |
|---|---|---|
| 直写 `selinux_enforcing` / `_boot` | 卡死 | §27, §32.2 |
| 写 `selinux_state.enforcing` | 无效（内核不读它） | §32.2 |
| `/proc/kcore`、`/dev/mem`、`/dev/kmem` | 设备无这些节点 | §32.2 |
| uid0 读 `/proc/kallsyms` | Permission denied | §32.2 |
| shell 域写 `/proc/self/attr/*` 为 init | 拒绝 | §31.2 |
| `WQSID=1` kernel 域 exec shell | -13 | §31.6 |
| WQDIRECT 直接改当前 task cred | 第一笔写后失联 | §31.7 |
| configfs ARW（含 `CARRIER_READONLY=1`） | fops 劫持阶段失联 | §31.5 |
| 连读 pid1 cred->security / 连续 rkD sidtab | 卡死/失联 | §31.1, §31.3 |
| 清 `sig_enforce` + insmod | ENOKEY，且 UH_LKM_BLOCK 恒拒 | §27, §28 |
| fake-root shell exec unsigned ELF | SIGKILL | §25 |
| ksud temporary-root / `mkdir /data/adb/ksu` | Permission denied | §25 |
| toybox nc socket / `nsenter -t1 -m` / `setenforce 0` | EACCES / 未成功 / 失败 | §23.4 |

---

## 5. 盲区与时效标注

**盲区（无法验证的结论必须显式标注）**
- **栈证据缺失**：所有"卡死/失联"均无可解码的 Oops/panic 栈，归因到 KDP 保护的说法不能成立。
- **权限门未实测**：普通 App 能否端到端独立产出 root（而非仅 KASLR leak + write primitive）未验证；这直接决定缓解优先级。
- **模块加载动态行为未分离**：`sig_enforce` 与 `UH_LKM_BLOCK` 各自贡献未验证。
- **无修复内核验证环境**：无任何"已修复"结论具备四证（缺陷内核崩溃日志 / 修复内核零崩溃 / 构建完整性 / 静态检查）。
- **源码对齐未核**：Samsung 开源树与实际设备 `N9860ZCSDHYD1` build 的逐字节一致性未核。

**时效标注**
- 内核版本 `4.19.113-964403`、patch `2025-03-01`；所有地址/offset 基于合成 vmlinux.elf + 当次 boot slide，**per-boot 变化**。
- 参考 repo 数据截止 2026-12-20；加固配置分布随固件更新变化，需按实际 build 复核。

---

## 6. 初步风险评级（五档 + 挑战记录）

> 评级分两层：**漏洞原语严重性** 与 **当前实际可达影响** 必须分开，不能混为一谈。

- **漏洞原语（内核任意地址写 + LPE 到 uid0）：高风险**。理由：非特权进程可令内核装上伪造凭据，理论上可绕过全部内核加固。
- **当前实际可达影响（临时 shell-domain root，无持久化/无 su/无 LKM）：中风险**。理由：Samsung 加固把完整接管堵死，且触发需本地代码执行 + 偶发失败的 KASLR leak。

| 挑战项 | 成立? | 依据 |
|---|---|---|
| 偏移是否外部可控？ | 不成立（本地攻击） | 触发需本地代码执行，无远程面 |
| 是否需要特权触发？ | 不成立（无需特权） | 普通 App UID 经 Shizuku 可达 KASLR leak（S9），但端到端出 root 未证实（U 区） |
| 不同时序窗口是否更宽？ | 未证实 | TOCTOU 窗口稳定性未量化；KASLR leak 偶发失败 |
| 配置变化是否放大影响？ | 成立（当前是缩小） | `MODULE_SIG_FORCE`+`UH_LKM_BLOCK`+KDP_CRED 有效限制完整接管（S14/S15） |
| 能否与其他缺陷叠加？ | 潜在成立 | 内核写原语理论上可叠加后续利用，但本项目未实现，标注为潜在升级 |

**评级结论**：原语高风险、当前可达影响中风险；完整接管（su/持久化/LKM）**未达成**，不应按"已 get root 接管"定级。

---

## 7. 防御侧处置建议

1. **对厂商/内核维护方**：这是一处内核 LPE，需回到源码级定位 TOCTOU 竞态面（futex pointer-write 与 pipe/vmsplice 工作队列注入）并修复；同时加固 KDP 对 cred 指针写路径的保护。本次仅做证据梳理，**未做根因到具体函数/行的定位**，需源码树配合。
2. **对设备持有方**：当前加固层（`MODULE_SIG_FORCE`+`UH_LKM_BLOCK`+KDP_CRED、BL locked）是有效防御，应保持；及时打安全补丁、不 sideload 未知 APK（该链要求本地代码执行）。
3. **对后续分析方**：要把 U 区结论升级为可采信结论，需补齐（a）可解码的崩溃栈、（b）修复内核上的零崩溃验证环境、（c）权限门的端到端实测。缺任一环，相关结论保持 UNVERIFIED。

---

*本文为防御侧证据梳理，结论以交接文档记录为准；本次未独立上机验证，所有"已证实"均为交接记录中的实测结果，不代表本次复核。*
