#!/system/bin/sh
# boot-lsp.sh   —— 开机后第 2 步（必须在 boot-root.sh 成功之后）
# 1) 起 zygiskd（cwd 必须是模块目录，否则内部相对符号链接 ./bin/zygiskd 找不到）
# 2) 起 lspd
# 3) zygiskd 就绪后才重启 zygote（否则 system_server 起不来、桌面黑屏）
#   su -c 'sh /data/local/tmp/boot-lsp.sh'
Z=/data/adb/modules/zygisksu
X=/data/adb/modules/zygisk_lsposed
LOG=/data/local/tmp/boot_lsp.log
: > "$LOG"
log() { echo "[$(date '+%H:%M:%S')] $*" >> "$LOG"; }

[ -d "$Z" ] || { echo "zygisksu module missing"; exit 1; }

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

# zygiskd 没就绪就绝不重启 zygote
if ! "$Z/bin/zygiskd64" status 2>&1 | grep -q 'root_status'; then
    log "ABORT: zygiskd not ready, skip zygote restart"
    echo "ABORT: zygiskd 未就绪，已跳过 zygote 重启"
    exit 2
fi

log "3) restart zygote"
setprop ctl.restart zygote
setprop ctl.restart zygote_secondary
log "   issued"

echo "已下发 zygote 重启，45 秒后用 check-lsp.sh 自检"
tail -6 "$LOG"
