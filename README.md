# Note20U (SM-N9860) Android 内核安全研究档案

本仓库是 Samsung Galaxy Note20 Ultra（SM-N9860 / kona / Android 13 / kernel `4.19.113-964403`）的本地提权与 SELinux / RKP / KDP 研究记录整理。

> **用途声明**：仅用于自有设备的安全研究与漏洞验证。所有设备序列号等标识已脱敏；不含厂商固件镜像与原厂内核源码树。仓库内的实验性 PoC/源码与编译产物仅作研究记录与复现参考，请勿用于未授权设备。

## 核心结论

| 路线 | 结论 | 依据 |
|---|---|---|
| 临时 root → SELinux 域提升 | ✅ 拿到 `uid=0(root) context=u:r:sec_system_init_shell:s0` 交互 shell | `HANDOFF.md` §44 |
| 从该域继续提权（insmod / setenforce / setcon） | ❌ KDP 不认 fake cred，capability 纸面全开但实际不可用 | `HANDOFF.md` §45 |
| EL2 / RKP 命令面（X46 / X60 / X52–X54 / WRITE_PGT） | ❌ 校验与白名单封死 | `HANDOFF.md` §47、§48 |
| TEE（实为高通 QTEE，非 TEEGRIS） | ⏸ 跨世界壁垒 + 黑盒成本，不作提权路线 | `HANDOFF.md` §49 |
| 降级系统 / 解锁 BL 后降级 | ❌ bootloader bit 13（U13）+ RPMB 反回滚锁死 | `HANDOFF.md` §50、§51 |
| DirtyWrap-Android（CVE-2026-145930） | ❌ `# CONFIG_TLS is not set` + `UH_LKM_BLOCK=y` / `MODULE_SIG_FORCE=y` 双重封死 | `HANDOFF.md` §52 |
| 确定性路线 | 解锁 BL + 自编译关闭 UH/KDP/SIG_FORCE（代价 Knox 熔断） | `HANDOFF.md` §46 |

## 目录结构

- `HANDOFF.md` — 全量研究日志（§1–§52），按时间顺序记录每次假设、验证与否证
- `HANDOFF-SELINUX-DOMAIN-2026-12-21.md`、`EVIDENCE-AUDIT-2026-12-21.md` — SELinux 域专题与证据审计
- `Note20U提权技术报告.md`、`note20u/*.md` — 阶段性技术报告与发现记录
- `docs/` — 早期 root / Zygisk / PoC 设计文档
- `firmware/rkp_cmd_table.txt` — 从明文 `hyp.mbn` 还原的 RKP app 2 的 138 项命令表
- `kernelwork/` — KO CRC 校验、编译重放、内核检查脚本
- `deliverables/` — 离线编译产物与说明
- `note20u/dby-n9860/`、`dby-src/`、`ghostlock-a17/`、`ghostlock-k40-419/` — 实验性用户态源码与目标地址定义

## 关键实测数据

- 内核：`4.19.113-964403`，AArch64，`CONFIG_UH_LKM_BLOCK=y`，`CONFIG_MODULE_SIG_FORCE=y`，`# CONFIG_TLS is not set`
- RKP/EL2：`hyp.mbn` 为明文 ELF64；SMC 分发 `0x8000ce68` → `0x80007320`，命令表 `0x80020188`
- SELinux：init SID = `78 (0x4e)`，shell SID = `0x80c`；`u:r:su:s0` 为空壳
- 反回滚：bootloader bit 13（U13），`ro.boot.rp=13`

## 许可与免责

研究记录按原样提供，不保证完整可复现。请仅在自有或已获授权的设备上进行相关验证。
