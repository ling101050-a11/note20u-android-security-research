import subprocess
import sys
import os

ADB = r"C:\Users\SuperUser\Downloads\S9180-临时Root-便携包\bundle\adb\adb.exe"
SERIAL = os.environ.get("S23_SERIAL", "192.168.5.8:38745")

def sh(cmd, limit=4000, timeout=15):
    try:
        r = subprocess.run([ADB, "-s", SERIAL, "shell", cmd], capture_output=True, timeout=timeout)
        o = r.stdout.decode("utf-8", "replace")
        e = r.stderr.decode("utf-8", "replace")
        print("$", cmd)
        print((o + e)[:limit])
    except Exception as ex:
        print("ERR", cmd, ex)

if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "basic"
    if mode == "basic":
        sh("su -c 'id; getenforce; cat /proc/uptime'")
        sh("su -c 'ls -l /sys/module/kernelsu; cat /sys/module/kernelsu/version 2>/dev/null; cat /sys/module/kernelsu/sections/.text 2>/dev/null; cat /sys/module/kernelsu/taint 2>/dev/null'")
        sh("su -c 'zcat /proc/config.gz 2>/dev/null | grep -E \"UH_LKM|MODULE_SIG|KDP_CRED|UH_RKP|^CONFIG_KSU|MODVERSIONS|KPROBES\"'")
        for pkg in ["com.sukisu.ultra", "com.resukisu.resukisu", "com.rifsxd.ksunext", "me.weishu.kernelsu", "io.github.rootmygalaxy.s23ultra"]:
            sh("dumpsys package " + pkg + " | grep -E 'versionName=|versionCode='", 1000)
    elif mode == "files":
        sh("su -c 'ls -la /data/adb; ls -la /data/adb/ksu; ls -l /data/adb/ksud /data/adb/ksu/bin/ksud 2>&1'")
        sh("su -c 'find /data/adb /data/local/tmp -maxdepth 3 \\( -name \"*.ko\" -o -name \"*ksu*\" -o -name \"*suki*\" \\) -printf \"%TY-%Tm-%Td %TH:%TM %10s %p\\n\" 2>/dev/null | sort | tail -80'", 9000)
    elif mode == "proc":
        sh("ps -AZ | grep -E 'ksu|kernelsu|sukisu|rootmygalaxy' | head -30")
        sh("su -c 'ls -l /proc/$(pidof ksud)/exe 2>&1; cat /data/adb/ksu/version 2>&1; /data/adb/ksud -V 2>&1 | head -3'")
    elif mode == "more":
        sh("su -c 'ls -lt /data/local/tmp | head -90'", 10000)
        sh("su -c 'ls -la /data/adb/ksu/log /data/adb/ksu/lib /data/adb/ksu/bin; ls -l /data/adb/modules'", 5000)
        sh("su -c 'zcat /proc/config.gz | grep -Ei \"UH_|RKP|KDP|DEFEX|MODULE_SIG_FORCE|MODULE_SIG_PROTECT|^CONFIG_KSU|^# CONFIG_KSU|SECURITY_SELINUX_DEVELOP|KALLSYMS_ALL|STRICT_KERNEL_RWX|STRICT_MODULE_RWX\"'", 7000)
    elif mode == "logs":
        sh("su -c 'ls -lt /data/adb/ksu/log | head -10'", 3000)
        sh("su -c 'tail -100 /data/adb/ksu/log/daemon.log 2>/dev/null; tail -80 /data/adb/ksu/log/install.log 2>/dev/null'", 7000)
    elif mode == "dmesg":
        sh("su -c 'dmesg | grep -iE \"kernelsu|sukisu|module.*verif|taint\" | tail -45'", 7000)
        sh("su -c 'cat /proc/sys/kernel/tainted; cat /proc/sys/kernel/modules_disabled; cat /proc/sys/kernel/kptr_restrict'", 1000)
