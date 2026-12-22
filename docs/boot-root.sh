#!/system/bin/sh
# boot-root.sh   —— 开机后第 1 步
# 恢复内存态 root，并把 SELinux 两层都变成宽容（内核层 + status page 层）。
# 幂等：stage1 已 park 就不重复启动。必须以 root 调用：
#   su -c 'sh /data/local/tmp/boot-root.sh'
L=/data/local/tmp
cd "$L" || exit 1

echo "== 1) park stage1 =="
if pgrep -f nabu-stage1 >/dev/null 2>&1; then
    echo "  already parked"
else
    nohup ./nabu-stage1 --aw-fops --permissive --cmd 'id -u' </dev/null >gl.log 2>&1 &
    sleep 10
fi

echo "== 2) su self-test =="
./su 'id' 2>&1 | tail -1

echo "== 3) insmod kernelsu.ko =="
./su 'insmod /data/local/tmp/kernelsu.ko allow_shell=1 2>&1; echo insmod_rc=$?; lsmod | grep kernelsu'
sleep 3

echo "== 4) replay SELinux policy =="
# NOTE: must test the file through root -- the shell uid cannot read /data/adb
if ./su '[ -f /data/adb/modules/ghostlock-selinux/post-fs-data.sh ] && echo yes' | grep -q yes; then
    ./su 'sh /data/adb/modules/ghostlock-selinux/post-fs-data.sh' 2>&1 | tail -8
else
    echo "  ghostlock module missing -> manual rules"
    ./su 'sh /data/local/tmp/apply_gl_rules.sh' 2>&1 | tail -4
fi

echo "== 5) fix selinux status page (needs a real value change) =="
./su 'setenforce 1; setenforce 0; echo page_fix_rc=$?'

echo "== 6) verify =="
./su 'id'
./su 'getenforce'
echo -n "  status page: "; ./su 'cat /sys/fs/selinux/status' | od -An -tx4 | tr -s ' '
./su 'dmesg | grep -E "sth414: [0-9]+ syscalls|Crowning" | tail -3'
