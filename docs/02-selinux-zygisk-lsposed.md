# 第二份：刷入 SELinux 策略、装 Zygisk、实现 LSPosed（含可执行脚本）

> 承接第一份：此时已有内存态 root（`/data/local/tmp/su` 可用），但 `u:r:ksu:s0` 域还不存在。
> 本文 = 三件事的正确顺序 + 现成脚本：**① 重放 SELinux 策略 → ② 修 status page → ③ 起 ZygiskNext / LSPosed 并重启 zygote**

---

## 1. 为什么必须重放 SELinux 策略

KSU 每次执行 su 都要做域切换：

```
dmesg: security_secctx_to_secid u:r:ksu:s0 -> sid: 0, error: -22
dmesg: transive domain failed.
```

`-22`(EINVAL) = 内核策略里查不到 `ksu` 这个 type，于是 su 拿不到域，管理器整个"没有权限"。

**为什么不能用 `ksud sepolicy apply/patch`**：那条路走内核内的 `apply_kernelsu_rules()`，在我们的 4.14 移植上 `policy_rwlock` 之类的偏移不对，直接卡死或静默失败。`ksud sepolicy check` 只做语法检查，没有实际作用。

**正确做法：用户态改策略再灌回去**。用 `magiskpolicy`（libsepol），它把活策略 dump 出来、在用户态改写、再 `--live --apply` 写回内核。**全程不读内核结构体**，所以内核版本差异、KASLR、结构体偏移错位都不影响。

```
magiskpolicy --save /data/local/tmp/p.bin          # 活策略 1,120,529 B 往返验证
magiskpolicy --live --apply /data/local/tmp/gl-rules.txt
```

规则集由两部分组装：

```
rules-builtin.txt                     ghоstlock-selinux/bin/ 自带（ksu 域、su 相关 allow）
/data/adb/modules/*/sepolicy.rule     每个模块自己的规则，自动收集
```

本机实测（91 行，含 ZygiskNext 631 B + LSPosed 49 B 两个模块文件）：

```
pfd: rules assembled: builtin + 2 module file(s) = 91 lines, marker=gl_rule_5370db30…
pfd: magiskpolicy rc=0
Type ksu already exists                     ← 幂等，重复打无害
target type nsfs does not exist             ← 本内核策略没有 nsfs 类型，2 条 allow 被跳过（无害）
```

> `nsfs` 那两条是 `allow zygote nsfs file { open read }`，NeoZygisk 这种方案需要它；ZygiskNext 不需要，可以忽略。

## 2. 为什么还要修 status page（本次新发现，GhostLock 用 glproc 修的那个坑）

`stage1 --permissive` 是**直接写 `selinux_state.enforcing = 0`**，绕过了 selinuxfs。而内核刷 status page 的地方只有一处 —— `security/selinux/selinuxfs.c` 的 `sel_write_enforce()`：

```c
old_value = enforcing_enabled(state);
if (new_value != old_value) {                 /* ← 只有"变值"才进来 */
    enforcing_set(state, new_value);
    ...
    selinux_status_update_setenforce(state, new_value);   /* 唯一刷新 status page 的地方 */
}
```

所以内核已经宽容了，**`/sys/fs/selinux/status` 里那个 shared page 还停在启动时的 1**。libselinux 在每个进程里读的就是这个 page：

- 内核层：宽容（denial 只审计不拦）
- 用户态层：仍按 enforcing 拒绝，而且**不产生 AVC 日志**（因为内核没拦）

典型症状：servicemanager 的 `addService` 抛空 `SecurityException`、某些系统服务静默启动失败。

实测数据（修复前）：

```
enforce 文件   = 0
status page 字 = 00000001 00000002 [00000001] 00000002 00000001
                                  ↑ enforcing 字节 = 1，且 setenforce 0 改不动（值没变，直接 return）
```

修复方法 —— 制造一次"真变值"：

```sh
setenforce 1
setenforce 0
```

修复后：

```
status page 字 = 00000001 00000006 [00000000] 00000002 00000001
                                  ↑ 0，且 sequence 2→6 证明 page 被真写了
enforce 文件   = 0
ctx            = u:r:ksu:s0
```

**安全性**：这次 `setenforce 1` 不会再锁死，因为策略已重放，`rules-builtin.txt` 给了 `allow ksu * * *`，su 在 `ksu` 域里能自己写回 0。（第一份里那次锁死是因为当时还在 `shell` 域。）

---

## 3. Zygisk / LSPosed 为什么需要"重启 zygote"

KSU 的 boot 阶段（`post-fs-data` / `services`）依赖 LKM 在开机早期就位。我们是**开机后才 insmod** 的，所以：

- 所有模块的 `post-fs-data.sh` / `service.sh` **永远不会自动执行** → 必须手动跑
- Zygisk 是往 zygote 进程里注入的，而 zygote 早在开机时就起来了 → **必须重启 zygote** 让它重新 fork 并接受注入

顺序不能错：

```
1) zygiskd 先就绪（在 zygote 重启之前）
2) lspd 就绪（LSPosed 的用户态守护）
3) setprop ctl.restart zygote + ctl.restart zygote_secondary
```

踩过的坑：

| 坑 | 现象 | 解法 |
|---|---|---|
| `zygiskd` 用相对符号链接 `bin/zygiskd -> ./zygiskd64` | `setsid: exec ./bin/zygiskd: No such file or directory`、`znctl` 连不上 | **cwd 必须是模块目录**，且用带斜杠的脚本路径调用（`sh $M/post-fs-data.sh`），否则 `MODDIR=${0%/*}` 解析错 |
| `ksud post-fs-data` 直接跑 | 卡死 | ZygiskNext 的 `post-fs-data.sh` 末尾是阻塞的 `./bin/zygiskd daemon`，必须 `setsid … &` 后台 |
| `stop; start` 想重启框架 | `stop` 阻塞不返回，`system_server` 再也不起来，桌面黑屏 | **只用** `setprop ctl.restart zygote`，不要碰 `stop/start` |
| zygote 重启后 `system_server` 不在 | 因为当时 `zygiskd` 没起，注入链断裂 | 先起 `zygiskd` 再重启 zygote（本脚本顺序） |
| LSPosed 不自动装管理器 | `LSPosedService: manager is not installed` + classloader warning | 手动 `pm install -r /data/adb/modules/zygisk_lsposed/manager.apk` |

---

## 4. 脚本

两个脚本都放 `/data/local/tmp/`，用 `su -c 'sh /data/local/tmp/xxx.sh'` 调。它们就是本机验证通过的那两条命令序列，只是补齐了自检和回退。

### 4.1 `scripts/boot-root.sh` —— 开机后第 1 步：恢复 root + 策略 + status page

```sh
#!/system/bin/sh
# boot-root.sh
# 开机后恢复内存态 root，并把 SELinux 两层都变成宽容。
# 幂等：重复执行安全（stage1 已在 park 就不重复启）。
L=/data/local/tmp
cd "$L" || exit 1

echo "== 1) park stage1 =="
if pgrep -f nabu-stage1 >/dev/null 2>&1; then
    echo "  already parked"
else
    nohup ./nabu-stage1 --aw-fops --permissive --cmd 'id -u' </dev/null >gl.log 2>&1 &
    sleep 10
fi

echo "== 2) su 自检 =="
./su 'id' 2>&1 | tail -1

echo "== 3) insmod kernelsu.ko =="
./su 'insmod /data/local/tmp/kernelsu.ko allow_shell=1 2>&1; echo insmod_rc=$?; lsmod | grep kernelsu'
sleep 3

echo "== 4) 重放 SELinux 策略 =="
# 用 root 身份判断文件是否存在（shell 身份读不到 /data/adb）
if ./su '[ -f /data/adb/modules/ghostlock-selinux/post-fs-data.sh ] && echo yes'; then
    ./su 'sh /data/adb/modules/ghostlock-selinux/post-fs-data.sh' 2>&1 | tail -8
else
    echo "  ghostlock 模块不在，走手动规则"
    ./su 'sh /data/local/tmp/apply_gl_rules.sh' 2>&1 | tail -4
fi

echo "== 5) 修 status page（关键：制造一次真变值）=="
./su 'setenforce 1; setenforce 0; echo page_fix_rc=$?'

echo "== 6) 验证 =="
./su 'id'
./su 'getenforce'
echo -n "  status page: "; ./su 'cat /sys/fs/selinux/status' | od -An -tx4 | tr -s ' '
./su 'dmesg | grep -E "sth414: [0-9]+ syscalls|Crowning" | tail -3'
```

期望输出（本机实测）：

```
== 2) su 自检 ==           uid=0(root) ... context=u:r:ksu:s0
== 3) insmod ==            insmod_rc=0 / kernelsu 454656 0
== 4) ==                   magiskpolicy rc=0 … 91 lines … discarded nsfs
== 5) ==                   page_fix_rc=0
== 6) ==                   uid=0 … context=u:r:ksu:s0
                           Permissive
  status page:  00000001 0000000X 00000000 ...
                           sth414: 6 syscalls hooked
                           Crowning manager: com.sukisu.ultra(uid=10244)
```

判定标准：**`getenforce`=Permissive 且 status page 第 3 个字 = `00000000`**。两个都满足才算宽容。

### 4.2 `scripts/boot-lsp.sh` —— 开机后第 2 步：起 ZygiskNext + LSPosed

```sh
#!/system/bin/sh
# boot-lsp.sh
# 1) 起 zygiskd（cwd 必须是模块目录）
# 2) 起 lspd
# 3) 重启 zygote 让 Zygisk 注入
# 只在 boot-root.sh 成功之后跑。
Z=/data/adb/modules/zygisksu
X=/data/adb/modules/zygisk_lsposed
LOG=/data/local/tmp/boot_lsp.log
: > "$LOG"
log() { echo "[$(date '+%H:%M:%S')] $*" >> "$LOG"; }

[ -d "$Z" ] || { echo "zygisksu 模块缺失"; exit 1; }

log "1) zygiskd"
cd "$Z" || exit 1
setsid sh "$Z/post-fs-data.sh" </dev/null >>"$LOG" 2>&1 &
sleep 5
log "   procs: $(ps -A -o PID,NAME 2>/dev/null | grep -c zygiskd)"

log "2) lspd"
if [ -d "$X" ]; then
    cd "$X" || exit 1
    setsid sh "$X/post-fs-data.sh" </dev/null >>"$LOG" 2>&1 &
    sleep 5
fi
log "   procs: $(ps -A -o PID,NAME 2>/dev/null | grep -E 'zygiskd|lspd' | tr '\n' ' ')"

# zygiskd 没起来就不要重启 zygote，否则 system_server 起不来、桌面黑屏
if ! "$Z/bin/zygiskd64" status 2>&1 | grep -q 'root_status'; then
    log "ABORT: zygiskd 未就绪，跳过 zygote 重启（避免框架挂掉）"
    echo "ABORT: zygiskd 未就绪"
    exit 2
fi

log "3) restart zygote"
setprop ctl.restart zygote
setprop ctl.restart zygote_secondary
log "   issued"

echo "启动完成，45 秒后自检："
cat "$LOG" | tail -6
```

自检（等 45 秒后）：

```sh
#!/system/bin/sh
# /data/local/tmp/check-lsp.sh
Z=/data/adb/modules/zygisksu/bin/zygiskd64
echo "== system_server =="; pidof system_server
echo "== zygiskd status =="; timeout 10 "$Z" status 2>&1 | head -12
echo "== 管理器 =="; timeout 20 pm list packages 2>/dev/null | grep -i lsposed
echo "== logcat =="; logcat -d -s LSPosed:* LSPosedService:* 2>/dev/null | tail -8
```

---

## 5. 成功判据（本机实测值）

```text
# 1) 注入状态
zygote_states:2
zygote_state_0:1,0,8969,zygote,3,0            ← state=1 已注入
zygote_state_1:1,1,9092,zygote_secondary,3,0
inject_state:1
root_status:✅KernelSU (41068)
modules64:1,zygisk_lsposed
modules_with_issue:0

# 2) 进程
zygote64 8969 / zygote 9092 / zn-nsdaemon-zygote ×2 / system_server 9041 / lspd 8821

# 3) logcat
I LSPosed : ZygiskCompanion: welcome to LSPosed!
I LSPosed : ZygiskCompanion: version v1.9.2 (7024)
I LSPosed Bridge : binder received
I LSPosedService : sent service to bridge
I LSPosed : skipped system server        ← Android 12+ 默认行为，正常

# 4) 管理器
package:org.lsposed.manager
```

管理器界面应显示：**已激活 1.9.2 (7024) - Zygisk**，且 `Dex 优化器包装: 不支持（SELinux 处于宽容模式）`（宽容模式下的正常表现）。

---

## 6. 版本与模块清单

| 组件 | 版本 | 说明 |
|---|---|---|
| SukiSU-Ultra | 4.2.1-r2 (41068) | 管理器 `com.sukisu.ultra` |
| kernelsu.ko | 371,744 B / sha256 `f50d6fd…` | 本地 4.14 移植，6 syscall 钩子 |
| ZygiskNext | 1.5.2-864-a4a72ce | `zygisksu`，`MIN_KSU_VERSION=10940`、`MIN_KSUD_VERSION=11575` |
| LSPosed | v1.9.2 (7024) zygisk 版 | `zygisk_lsposed`，API 100 |
| ghostlock-selinux | v2.0 (versionCode 20) | 策略重放 + android-env 注入 |

备选方案（未采用，留档）：NeoZygisk v2.4 (`MIN_KSUD_VERSION=11425`, `MAX_KSU_VERSION=30000`，对 41068 只告警) + Vector v2.2。NeoZygisk 会自己接管 unmount，和 KSU 的 `kernel_umount` 有重叠，所以本机选了 ZygiskNext。

---

## 7. 失败回退

如果 zygote 重启后发现 `pidof system_server` 为空（框架挂了）：

```sh
su -c '/data/adb/modules/zygisksu/bin/zygiskd64 disable-zygisk true'
su -c 'setprop ctl.restart zygote'
```

关掉注入再重启 zygote，框架一定能起来。起来之后再排查是哪个模块导致的（通常是注入库和系统镜像不匹配）。

**绝对不要**用 `stop; start` 来"软重启框架"——本机实测 `stop` 会阻塞，`start` 也不一定把 `system_server` 拉起来，最后只能整机重启。

---

## 附录：配套脚本、模块与软件

**一键脚本**：`deliver/02-selinux-zygisk-lsposed/OneKey-LSP.ps1`（双击同目录的 `run.cmd`）。
一条命令完成 重放策略 → 校验 `u:r:ksu:s0` → 修 status page（带安全闸：未进 ksu 域绝不翻转）→ 起 zygiskd/lspd → 重启 zygote → 等 `system_server` → 验收注入 → 装管理器。
`-SkipZygoteRestart` 可只做策略部分。下文的手工步骤是它的等价展开。

全部在 [`deliver/02-selinux-zygisk-lsposed/`](../deliver/02-selinux-zygisk-lsposed/)，校验清单 `manifest.txt`，部署命令见该目录 [`README.md`](../deliver/02-selinux-zygisk-lsposed/README.md)。

| 文件 | 字节 | 目标位置 | 作用 |
|---|---|---|---|
| `scripts/boot-root.sh` | 1,480 | `/data/local/tmp/` | park→insmod→策略重放→修 status page→验证 |
| `scripts/boot-lsp.sh` | 1,393 | `/data/local/tmp/` | 起 zygiskd/lspd，**就绪检查通过才**重启 zygote |
| `scripts/check-lsp.sh` | 915 | `/data/local/tmp/` | 45 秒后自检 |
| `scripts/apply_gl_rules.sh` | 748 | `/data/local/tmp/` | 策略重放兜底 |
| `rules/gl-rules.txt` | 3,313 | `/data/local/tmp/` | 规则集（= `rules-builtin.txt`） |
| `tools/magiskpolicy` | 328,240 | `/data/local/tmp/` | aarch64 libsepol 用户态改策略 |
| `module/ghostlock-selinux/` | — | `/data/adb/modules/` | 模块源码全集（含 `bin/magiskpolicy`、`glproc`、`android-env.sh`） |
| `zips/Zygisk-Next-1.5.2-864-a4a72ce-release.zip` | 6,714,344 | `ksud module install` | ZygiskNext |
| `zips/LSPosed-v1.9.2-7024-zygisk-release.zip` | 2,462,055 | `ksud module install` | LSPosed 1.9.2 (7024) |
| `zips/NeoZygisk-v2.4-289-release.zip` | 2,401,208 | 备选 | 未采用 |
| `zips/Vector-v2.2-3080-Release.zip` | 9,316,843 | 备选 | 需 Zygisk 环境 |
| `apps/BiliRoaming_1.7.0.apk` | 687,282 | 设备普通安装 | 用于验证 Hook 进目标进程 |
