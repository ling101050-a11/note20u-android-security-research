#!/bin/bash
set -o pipefail
SRC=/root/n9860-kernel
OUT=/root/n9860-out
LOG=/root/n9860-modules-prepare.log
export ARCH=arm64 SUBARCH=arm64
make -C "$SRC" O="$OUT" ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- CC=clang-21 LD=ld.lld-21 AR=llvm-ar-21 NM=llvm-nm-21 \
  OBJCOPY=llvm-objcopy-21 OBJDUMP=llvm-objdump-21 READELF=llvm-readelf-21 STRIP=llvm-strip-21 \
  HOSTCC=gcc HOSTCXX=g++ HOSTCFLAGS=-fcommon CLANG_TRIPLE=aarch64-linux-gnu- \
  modules_prepare > "$LOG" 2>&1
rc=$?
tail -60 "$LOG"
echo "MODULES_PREPARE_RC=$rc"
exit $rc
