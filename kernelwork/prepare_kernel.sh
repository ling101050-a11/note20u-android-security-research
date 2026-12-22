#!/bin/bash
set -e
SRC=/root/n9860-kernel
OUT=/root/n9860-out
mkdir -p "$OUT"
cp /mnt/c/Users/SuperUser/Downloads/kernel_test/note20u/out/n986/kernel.config "$OUT/.config"
sed -i 's/^CONFIG_LOCALVERSION=.*/CONFIG_LOCALVERSION="-964403"/' "$OUT/.config"
sed -i 's/^CONFIG_LOCALVERSION_AUTO=.*/# CONFIG_LOCALVERSION_AUTO is not set/' "$OUT/.config"
cd "$SRC"
export ARCH=arm64
export SUBARCH=arm64
export MAKEFLAGS=
make O="$OUT" ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- CC=clang-21 LD=ld.lld-21 AR=llvm-ar-21 NM=llvm-nm-21 \
  OBJCOPY=llvm-objcopy-21 OBJDUMP=llvm-objdump-21 READELF=llvm-readelf-21 STRIP=llvm-strip-21 \
  HOSTCC=gcc HOSTCXX=g++ CLANG_TRIPLE=aarch64-linux-gnu- \
  olddefconfig
echo OLD DEFCONFIG_OK
grep -E '^CONFIG_LOCALVERSION|^CONFIG_MODULE_SIG_FORCE|^CONFIG_MODVERSIONS|^# CONFIG_KPROBES' "$OUT/.config" | head
