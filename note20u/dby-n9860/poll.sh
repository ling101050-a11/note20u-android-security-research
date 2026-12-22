#!/system/bin/sh
cd /data/local/tmp
CREDPATCH=1 PAD_TEST=1 SKIP_ADDR_GUARD=1 DELTA=50000 timeout 180 ./dby_carrier > out.txt 2>&1 &
for i in $(seq 1 60); do
  P=$(pidof dby_carrier)
  if [ -z "$P" ]; then echo "t=$i exited"; break; fi
  echo "t=$i $(cat /proc/$P/stat)"
  sleep 0.2
done
