#!/system/bin/sh
id > /data/local/tmp/wq_root_proof
echo GhostLock-UMH > /dev/kmsg
while true; do sleep 3600; done
