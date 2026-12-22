#!/bin/bash
set -e
python3 - <<'PY'
p='/root/n9860-kernel/arch/arm64/include/asm/kgdb.h'
s=open(p).read()
s=s.replace('"I" (KGDB_COMPILED_DBG_BRK_IMM)', '"i" (KGDB_COMPILED_DBG_BRK_IMM)')
open(p,'w').write(s)
p='/root/n9860-kernel/Makefile'
s=open(p).read()
s=s.replace('CLANG_FLAGS\t+= -no-integrated-as', 'CLANG_FLAGS\t+= -fintegrated-as')
open(p,'w').write(s)
p='/root/n9860-kernel/arch/arm64/Makefile'
s=open(p).read()
s=s.replace('\nprepare: vdso_prepare\n', '\n# skipped for external module headers: prepare: vdso_prepare\n')
open(p,'w').write(s)
PY
echo patched
