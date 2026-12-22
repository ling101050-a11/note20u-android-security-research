#!/system/bin/sh
# check-lsp.sh   —— boot-lsp.sh 之后 45 秒自检
#   su -c 'sh /data/local/tmp/check-lsp.sh'
Z=/data/adb/modules/zygisksu/bin/zygiskd64

echo "== framework =="
echo "system_server: $(pidof system_server)"
echo "zygote_svc   : $(getprop init.svc.zygote)"
echo "boot_done    : $(getprop sys.boot_completed)"

echo "== zygiskd status =="
timeout 10 "$Z" status 2>&1 | head -12

echo "== procs =="
ps -A -o PID,NAME 2>/dev/null | grep -iE 'zygiskd|lspd|zygote|system_server' | head -8

echo "== lsposed manager =="
timeout 20 pm list packages 2>/dev/null | grep -i lsposed || echo "  (not installed -- run: pm install -r /data/adb/modules/zygisk_lsposed/manager.apk)"

echo "== logcat =="
logcat -d -s LSPosed:* LSPosedService:* LSPosed\ Bridge:* 2>/dev/null | tail -8

echo "== selinux =="
echo "enforce: $(getenforce)"
echo -n "page   : "; cat /sys/fs/selinux/status | od -An -tx4 | tr -s ' '
