#!/bin/bash
set -o pipefail
SRC=/root/n9860-kernel
OUT=/root/n9860-out
SUKI=${SUKI_DIR:-/root/sukisu-src/kernel}
LOG=${SUKI_LOG:-/root/sukisu-build.log}
export ARCH=arm64 SUBARCH=arm64
make -C "$SRC" O="$OUT" M="$SUKI" ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- \
  CC=clang-21 LD=ld.lld-21 AR=llvm-ar-21 NM=llvm-nm-21 OBJCOPY=llvm-objcopy-21 \
  OBJDUMP=llvm-objdump-21 READELF=llvm-readelf-21 STRIP=llvm-strip-21 \
  HOSTCC=gcc HOSTCXX=g++ HOSTCFLAGS=-fcommon CLANG_TRIPLE=aarch64-linux-gnu- \
  CONFIG_KSU=m CONFIG_KSU_TABLE_HOOK=1 CONFIG_KSU_DISABLE_MANAGER=n CONFIG_KSU_DISABLE_POLICY=n \
  CONFIG_KSU_DEBUG=n CONFIG_KPM=n CONFIG_KSU_MANUAL_SU=y \
  LOCAL_COUNT=9001 \
  KCFLAGS='-Wno-error -Wno-strict-prototypes -Wno-int-conversion -Wno-incompatible-pointer-types -Wno-implicit-function-declaration' \
  KBUILD_MODPOST_WARN=1 \
  M="$SUKI" modules -j"$(nproc)" > "$LOG" 2>&1
rc=$?
echo "SUKISU_BUILD_RC=$rc"
tail -35 "$LOG"
exit $rc
