# 第一份：nabu（小米平板 5）不刷机实现 root，并把权限交给 SukiSU / KernelSU

> 目标机：Xiaomi Pad 5 (nabu) / MIUI on Android 13 / `4.14.180-perf-g98d7380da210` / arm64 / 未解 bootloader  
> 结果：内存态 root（tethered），SukiSU-Ultra 管理层拿到真正的 uid=0 + `u:r:ksu:s0`  
> 特征：**bootloader 保持上锁、不刷 boot 分区、不碰 AVB**；代价是每次重启都要重跑一遍

---

## 0. 链路总览

```
GHOSTLOCK 类漏洞 (nabu-stage1, --aw-fops)
        │  临时 uid=0 + 任意内核写原语 + selinux_state.enforcing=0
        ▼
/data/local/tmp/su  ── 包装器：nabu-stage1 --su "<cmd>"
        │
        ▼
insmod kernelsu.ko allow_shell=1     ← 本地编译的 4.14 移植 LKM
        │  6 个 sys_call_table 钩子；reboot(142) 是 fd 握手通道
        ▼
SukiSU 管理器 com.sukisu.ultra 拿到 driver fd → KSU 接管 su
        │
        ▼
su -c id  →  uid=0(root) context=u:r:ksu:s0
```

关键认知：**KSU 不是"另一个 root"，它只是把已经存在的 uid=0 变成"可授权、可管理、带 SELinux 域"的 root**。所以顺序必须是「先用漏洞拿到 uid=0 → 再让 KSU 接管」，反过来不成立。

---

## 1. 前置准备

### 1.1 电脑侧

```
platform-tools/adb.exe
keys/gl_build_ed25519          # 编译机 ssh key（可选，只为编 LKM）
```

### 1.2 需要的文件

| 文件                           | 用途                                             | 来源            |
| ---------------------------- | ---------------------------------------------- | ------------- |
| `nabu-stage1`                | 漏洞利用体（104,104 B，build ZT52）                    | GhostLock 移植版 |
| `su.sh`                      | su 客户端包装                                       | 3 行脚本         |
| `SukiSU_v4.2.1-r2_41068.apk` | 管理器                                            | SukiSU 官方     |
| `kernelsu.ko`                | LKM（本仓库 `tmp-build/kernelsu_su6.ko`，371,744 B） | 本地编译，见第 4 节   |

全部 push 到 `/data/local/tmp/`（**不要放在 `/sdcard`：`/sdcard` 是 noexec**）。

```
adb push nabu-stage1 su.sh /data/local/tmp/
adb shell "chmod 755 /data/local/tmp/nabu-stage1 /data/local/tmp/su.sh"
```

`/data/local/tmp/su` 内容：

```sh
#!/system/bin/sh
# nabu GhostLock root 客户端: 以 uid=0 执行命令
exec /data/local/tmp/nabu-stage1 --su "$*"
```

装管理器（普通 app，不需要 root）：

```
adb install -r SukiSU_v4.2.1-r2_41068.apk
```

---

## 2. park（常驻进程）

漏洞利用体需要一个**长期存活的进程**持有内核写原语，所以不是"跑一次提权就退出"，而是 park 住：

```sh
#!/system/bin/sh
# /data/local/tmp/park.sh
cd /data/local/tmp || exit 1
nohup ./nabu-stage1 --aw-fops --permissive --cmd 'id -u' </dev/null >gl.log 2>&1 &
echo parked
sleep 300
```

参数含义：

| 参数              | 含义                                                                               |
| --------------- | -------------------------------------------------------------------------------- |
| `--aw-fops`     | 选择 `aw-fops` 这条利用路径（不同机型/内核版本可用的原语不同，这条是 nabu 上验证可用的）                            |
| `--permissive`  | 顺手把 `selinux_state.enforcing` 写成 0（**注意：这绕过 selinuxfs，导致 status page 不刷新，见第二份**） |
| `--cmd 'id -u'` | park 之后自检用                                                                       |

启动（PowerShell 里必须用 `Start-Process` 脱离，否则 adb 断开就死）：

```powershell
Start-Process -FilePath "$ws\platform-tools\adb.exe" -ArgumentList "shell","sh /data/local/tmp/park.sh" -WindowStyle Hidden
Start-Sleep 10
& $adb shell "pgrep -f nabu-stage1"
```

日志：

```
[*] ZT51 harden_signals: 20 个险恶信号装了驻留处理器, 其余全部屏蔽
[*] stage1 build = ZT52
```

**铁律**：park 住的 `nabu-stage1` 进程绝对不要 kill。它是整个 root 链的唯一持有者，杀了之后当前 boot 就再也拿不到内核写原语，只能重启。

---

## 3. 拿到 uid=0

```
adb shell "/data/local/tmp/su 'id'"
```

期望：

```
uid=0(root) gid=0(root) groups=0(root),1004(input),...
```

此时 SELinux 上下文还是 `u:r:shell:s0`（或者 transition 失败），因为内核策略里**还没有 `ksu` 域**。这是正常的，也是第二份要解决的问题。

> 顺带说明权限链：`id` 的 groups 里带了 `1015(sdcard_rw)`、`3003(inet)` 等，说明 stage1 是从 shell 域往上爬的，不是凭空造的凭证。

---

## 4. 构建 4.14 版 kernelSU LKM

上游 KernelSU-Next 的 sys_call_table 钩子依赖 4.17+ 的 `syscall ABI`（`__arm64_sys_*` 包装器 + `pt_regs`）。4.14 的 `sys_call_table[]` 直接指向 `sys_*()`，每个表项原型都不同，所以必须重写一份。

### 4.1 钩子实现

文件：`ksun-patch-remote/syscall_table_hook_414.c`（310 行）

```c
#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 17, 0)
#ifdef KSU_SYSCALL_TABLE_HOOK
/* 4.14 原型：表项就是 sys_xxx 本体 */
typedef long (*ksu414_reboot_t)(int magic1, int magic2, unsigned int cmd, void __user *arg);

static int ksu414_patch(int nr, void *fn)
{
    ksu414_slot_t slot = (ksu414_slot_t)(unsigned long)fn;
    /* 表项在 rodata，走 fixmap 别名 poke，需要 flush dcache */
    if (ksu_patch_text(&ksu414_table[nr], &slot, sizeof(slot),
                       KSU_PATCH_TEXT_FLUSH_DCACHE)) return -EIO;
    return 0;
}
```

挂的 6 个系统调用：

| nr      | 名字           | 作用                                                        |
| ------- | ------------ | --------------------------------------------------------- |
| 221     | `execve`     | sucompat：把 `su` 改写成 `/system/bin/sh`（或 ksud）              |
| 281     | `execveat`   | 新版 bionic 把 `execve()` 映射到 `execveat(AT_FDCWD,…,0)`，必须一起挂 |
| 48      | `faccessat`  | 对 `su` 路径的可见性伪装                                           |
| 79      | `newfstatat` | 同上                                                        |
| 147     | `setresuid`  | 记录/拦截 setuid 调用（sucompat 辅助）                              |
| **142** | **`reboot`** | **KSU fd 握手的唯一通道，见 4.2**                                  |

### 4.2 为什么必须有 142（本次最关键的坑）

KSU 的所有 ioctl 都走一个 driver fd，userspace 只能这样拿到它：

```c
reboot(KSU_INSTALL_MAGIC1 /*0xDEADBEEF*/, KSU_INSTALL_MAGIC2 /*0xCAFEBABE*/, 0, &fd);
```

钩子里对应：

```c
static long ksu414_do_reboot(int magic1, int magic2, unsigned int cmd, void __user *arg)
{
    void __user *a = arg;
    ksu_handle_sys_reboot(magic1, magic2, cmd, &a);   /* 可能改写回复指针 */
    return orig_reboot(magic1, magic2, cmd, a);
}
```

没有这个钩子的后果：

```
$ ksud feature list
Error: UAPI version mismatch: kernel=0, ksud=6
```

因为 ksud 拿不到 fd → `KSU_IOCTL_GET_INFO` 根本没执行 → 内核侧返回 0。**症状看起来像版本不匹配，实际是 fd 通道断了。**

补齐 142 之后：

```
dmesg: sth414: patch syscall 142: 0xffffff91c10ed110 -> 0xffffffbd8d3d0540
dmesg: sth414: 6 syscalls hooked
ksud feature list → su_compat ENABLED / kernel_umount ENABLED / ...
```

### 4.3 这份内核缺的符号（必须打补丁才能编过）

| 缺的东西                                                                      | 处理                                                                                                                                              |
| ------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------- |
| `fsnotify_add_mark` / `fsnotify_init_mark` / `fsnotify_put_mark` 等 6 个未导出 | 编前把 `manager/pkg_observer.c` 的 `ksu_observer_init()/exit()` 改成空实现（宏 `KSU414_NO_FSNOTIFY`），管理器识别改走 `manager/throne_tracker.c` 的 `/data/app` 开机扫描 |
| `selinux_status_update_policyload`                                        | 通过 `infra/symbol_resolver.c` + `kallsyms_lookup_name` 取地址，`ksu414_stubs.c` 里做 trampoline                                                        |
| `struct` 布局差异                                                             | 全部走运行时解析（`nabu_offsets.json`），不做编译期硬编码                                                                                                          |

### 4.4 编译

编译机：`ssh -i keys/gl_build_ed25519 baimao@192.168.6.198`，内核树 `~/nabu-kernel`，out `~/nabu-kernel/out`，KSU 树 `/tmp/ksun/kernel`。

```sh
sh /home/baimao/stage3.sh
```

`stage3.sh` 做的事：打 `KSU414_NO_FSNOTIFY` 补丁 → `make -C out M=/tmp/ksun/kernel ... CONFIG_KSU=m CONFIG_KSU_SYSCALL_TABLE_HOOK=y KSU_VERSION_OVERRIDE=41068 KSU_VERSION_TAG_OVERRIDE=sukisu modules` → strip 出 `/tmp/kernelsu_su.ko`。

产物记录：

```
kernelsu_su6.ko   371,744 B
sha256 f50d6fdacb8fb766b9c00cce7b576b1c680b3db5a4a2b99b2cbda5173421fe6d
```

`KSU_VERSION_OVERRIDE=41068` 是为了满足 ZygiskNext / LSPosed 的版本门槛（`MIN_KSU_VERSION=10940`、`MIN_KSUD_VERSION=11575`），让它们认这份非官方版本号。

---

## 5. 装载 LKM

```
adb push kernelsu_su6.ko /data/local/tmp/kernelsu.ko
adb shell "/data/local/tmp/su 'insmod /data/local/tmp/kernelsu.ko allow_shell=1'"
```

`allow_shell=1` 让 shell 也能走 sucompat（方便调试；正式使用可以去掉）。

验证：

```
adb shell "su -c 'lsmod | grep kernelsu'"          # kernelsu 454656 0
adb shell "su -c 'dmesg | grep sth414'"            # 6 syscalls hooked
adb shell "su -c 'dmesg | grep Crowning'"          # Crowning manager: com.sukisu.ultra(uid=10244)
```

---

## 6. 把权限交给 KSU

KSU 接管 `su` 的前提是 `u:r:ksu:s0` 这个域在内核策略里**存在**，否则每次都死在这里：

```
dmesg: security_secctx_to_secid u:r:ksu:s0 -> sid: 0, error: -22
dmesg: transive domain failed.
```

`-22` = `EINVAL`，意思是策略里没有这个 type。修复在第二份文档（`magiskpolicy --live --apply`）。

修完之后才算真正交付：

```
adb shell "su -c id"
uid=0(root) gid=0(root) groups=0(root) context=u:r:ksu:s0
```

管理器里此时可以看到 root 已授权、模块页可加载、`ksud` 命令全功能可用（`ksud module install` 是刷模块的唯一可靠入口）。

---

## 7. 每次开机要做的事（重要）

因为 root 在内存里，重启后全部消失。开机顺序不可乱：

```
1) park stage1            → 拿 uid=0
2) insmod kernelsu.ko     → KSU 接管
3) 重放 SELinux 策略      → ksu 域存在（见第二份）
4) setenforce 1;setenforce 0  → 修 status page（见第二份）
```

第 3、4 步的完整脚本见 `scripts/boot-root.sh`。

---

## 8. 故障表

| 现象                                                                   | 根因                                       | 处理                                                   |
| -------------------------------------------------------------------- | ---------------------------------------- | ---------------------------------------------------- |
| `UAPI version mismatch: kernel=0, ksud=6`                            | 没钩 `__NR_reboot`(142)，ksud 拿不到 driver fd | 补 142 钩子重编 LKM                                       |
| `security_secctx_to_secid ... error: -22` + `transive domain failed` | 内核策略无 `ksu` 域                            | `magiskpolicy --live --apply`（第二份）                   |
| `ksud feature list` 全 NOT_SUPPORTED                                  | 同上，fd 不通                                 | 同上                                                   |
| `rmmod kernelsu` 报 `Try again`                                       | 模块被引用中                                   | 只能重启换 LKM，别硬删                                        |
| `setenforce 1` 之后 shell 全死（`insmod`/`dmesg` 拒绝，`setenforce 0` 也拒绝）   | 当时 shell 在 `shell` 域、无 allow 规则          | **重启**。教训：策略打好、su 进 `ksu` 域之后才能碰 enforce             |
| 旧管理器 `me.weishu.kernelsu` 反复崩                                        | seccomp 拦 `reboot(142)` → SIGSYS         | 卸掉旧官方管理器，只用 `com.sukisu.ultra`                       |
| `insmod` 报 `Operation not permitted`                                 | SELinux 仍是 Enforcing 且没有加载权限             | 确认 `getenforce`=Permissive；确认 park 用了 `--permissive` |
| `/sdcard` 里的二进制执行报 `Permission denied`                               | `/sdcard` 是 noexec                       | 全部放 `/data/local/tmp`                                |

---

## 9. 铁律

1. **不要 kill park 住的 `nabu-stage1`** —— 当前 boot 的唯一内核写原语。
2. **不要 `rmmod kernelsu`** —— 卸不掉还污染状态，要换 ko 就重启。
3. **不要删 `/data/local/tmp`** —— 里面文件的 SELinux 标签删了之后恢复不了。
4. **不要随便 `setenforce 1`** —— 除非确认 su 已经在 `u:r:ksu:s0`。
5. **不要关闭 bootloader 之外的任何分区写入** —— 本方案全程不写分区，保持可回滚。

---

## 附录：配套脚本与软件

**一键脚本**：`deliver/01-root-to-ksu/OneKey-KSURoot.ps1`（双击同目录的 `run.cmd` 即可）。  
一条命令完成 预检 → push → 装管理器 → park（等 socket 就绪）→ 取 uid=0 → insmod → 校验 ksud 通道，最后打印 PASS/FAIL 并写日志。  
下文的手工步骤是它的等价展开，排障时对照使用。

本文所有可执行物都在 [`deliver/01-root-to-ksu/`](../deliver/01-root-to-ksu/)，校验清单 `manifest.txt`。  
部署与执行步骤见该目录的 [`README.md`](../deliver/01-root-to-ksu/README.md)。

| 文件                               | 字节         | 目标位置                          | 作用                                             |
| -------------------------------- | ---------- | ----------------------------- | ---------------------------------------------- |
| `bin/nabu-stage1`                | 104,104    | `/data/local/tmp/nabu-stage1` | GhostLock 利用体（ZT52），**必须 park**                |
| `bin/su.sh`                      | 147        | `/data/local/tmp/su`          | su 客户端包装 `nabu-stage1 --su`                    |
| `bin/park.sh`                    | 151        | `/data/local/tmp/park.sh`     | park：`--aw-fops --permissive` + 保活             |
| `bin/kernelsu.ko`                | 371,744    | `/data/local/tmp/kernelsu.ko` | 4.14 移植 LKM，6 syscall 钩子（含 142）                |
| `apk/SukiSU_v4.2.1-r2_41068.apk` | 18,489,765 | 设备普通安装                        | 管理器 `com.sukisu.ultra`                         |
| `src/syscall_table_hook_414.c`   | 8,572      | 编译机 `hook/`                   | sys_call_table 钩子实现（310 行）                     |
| `src/stage3.sh`                  | 2,104      | 编译机                           | 构建驱动（打 `KSU414_NO_FSNOTIFY` 补丁 → make → strip） |
| `src/nabu_offsets.json`          | 1,454      | 参考                            | 符号偏移 / `kimage_text_base`                      |

一条命令看清单：

```powershell
Get-Content .\deliver\01-root-to-ksu\manifest.txt
```
