#!/bin/bash
set -e
cd /root/n9860-kernel
echo '--- version files ---'
ls -la | grep -Ei 'version|scm|git' || true
find . -maxdepth 2 \( -name '*version*' -o -name '.scmversion' \) | head -20 || true
echo '--- 964403 refs ---'
grep -R '964403' -n Makefile localversion* .scmversion 2>/dev/null | head || true
echo '--- head Makefile ---'
head -8 Makefile
echo '--- tool versions ---'
clang-21 --version | head -1
ld.lld-21 --version | head -1
which llvm-nm-21 llvm-ar-21 llvm-objcopy-21 llvm-strip-21 llvm-objdump-21 llvm-readelf-21
echo '--- source status ---'
test -f include/generated/autoconf.h && echo autoconf_exists || echo no_autoconf
test -f Makefile && echo makefile_exists
df -h /root | tail -1
