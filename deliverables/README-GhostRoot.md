# GhostRoot 临时 Root 管理器 v1.0

APK: `GhostRoot-TempRootManager-v1.0.apk`  
SHA-256: `50b5b82720c72b3da6c7f17aa034be3d8610dbb404bc1dbf52662d148788a1fd`

## 目标

为 SM-N9860 / c2q / kernel 4.19.113-964403 做的**纯内存、每 boot 临时 root** 管理器。
不含模块功能、不写 boot/分区、不加载 `kernelsu.ko`。重启后失效。

## 功能

- 中文界面：状态条、日志、命令输入框、快捷命令按钮（id / SELinux / 内核 / 模块列表）。
- 内置 8.48MB aarch64 GhostLock 可执行文件 `libghostroot.so`，随 APK `jniLibs` 分发和提取。
- native 已改为支持 `WQDIR`，将 root relay 文件放到 `/data/local/tmp` 或 app 路径。
- 通过 Shizuku 以 uid2000 shell 启动内置 exploit（因为 app 自己的 uid 被 SELinux
  拒绝访问 tracefs/perf_event_open，无法完成 KASLR leak）。
- 启动后轮询 `127.0.0.1:31556`，连接 root shell；UI 可发命令、显示输出。

## 使用

1. 安装 APK：
   ```powershell
   adb -s REDACTED_SERIAL install -r GhostRoot-TempRootManager-v1.0.apk
   ```
2. 设备上已有 `moe.shizuku.privileged.api`。每次重启后先启动 Shizuku server
   （测试时通过 adb；用户也可按 Shizuku 正常流程启动）：
   ```powershell
   adb -s REDACTED_SERIAL shell sh /storage/emulated/0/Android/data/moe.shizuku.privileged.api/start.sh
   ```
3. 打开 GhostRoot → 点击“一键临时 Root” → 首次会弹 Shizuku 授权，选择“始终允许”。
4. 等 20–60 秒，连接成功后输入 `id` / `getenforce` / 其它命令。

## 当前测试状态（必须看）

- APK 编译、签名、安装、中文界面启动：通过。
- app 自己的 uid 直接运行 native：**失败**，tracefs/perf_event_open 被 SELinux 拒，
  KASLR leak=0；所以已改为 Shizuku shell 启动。
- 通过 Shizuku 启动 native：**成功进入 exploit、tracefs KASLR leak 成功（实测 0x70000）**，
  但第一次 futex pointer-write 前等待 `g_want_punch` 时停滞（线程/调度状态与 adb shell
  启动不同），未能在该次测试中建立 root 连接。APK 的 `alive()` 检查 bug 已修复并重新编译。
- 因此这是**可安装、可运行、第一版尚未完全跑通**的交付；核心 exploit 仍以 CLI
  (`note20u/dby-n9860/dby_wqroot_ksu`) 在 adb shell 下已稳定验证 uid0。

## 为什么依赖 Shizuku

该 app 的 native exploit 需要读取 tracefs 或 perf_event_open 泄露 KASLR。
`untrusted_app` SELinux 不允许这两条，只有 uid2000 shell 可以。Shizuku 是用户设备上已有
的合法 shell bridge；没有它则此第一版不能独立一键提权。未来若要完全独立，需为 app
另找 app 可访问的 KASLR leak 或把首段也做成内核内注入。

## 源码/构建

- project: `rootmanager/`
- native source: `note20u/dby-n9860/main.cpp`（新增 `WQDIR`，`libghostroot.so` 为静态
  `aarch64-linux-android35-clang++` 编译产物）
- APK debug 签名，minSdk31 target33 compileSdk36，AGP8.5.2/Gradle8.7/JDK21。
- 构建：`rootmanager>` 设置 JAVA_HOME 到 toolchain JDK21 后执行
  `gradle --offline --no-daemon assembleDebug`。
- Shizuku API 13.1.5 的 api/provider/shared/aidl/annotation JAR 已放 `rootmanager/app/libs`。

## 后续待做

- 稳定 Shizuku-spawn 下的 exploit 写原语（可能需让 Shizuku newProcess 以普通
  `/system/bin/sh -c exec ...` 方式 spawn，而非直接 lib，或给进程合适的 nice/调度）。
- 加前台 Service 保持 root 会话；加“运行证书/临时 su socket 给其它 app”的授权层
  （当前明确不向其它 app 提供 su，仅本 app 控制台）。
