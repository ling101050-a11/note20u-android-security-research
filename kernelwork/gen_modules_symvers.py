"""Recover Module.symvers for the extracted Note20U vmlinux image.

The Samsung Image was reconstructed as vmlinux.elf with synthesized symbol
names but no original section headers.  CONFIG_MODVERSIONS=y and
CONFIG_HAVE_ARCH_PREL32_RELOCATIONS=y: every __ksymtab_<name> entry is 8 bytes
(s32 value offset, s32 name offset), and ___kcrctab/___kcrctab_gpl store a
4-byte CRC in the same link order.  The extents are present in kallsyms.
"""
import struct
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NM = r"C:\Users\SuperUser\Downloads\android-ndk-r28c\android-ndk-r28c\toolchains\llvm\prebuilt\windows-x86_64\bin\llvm-nm.exe"
VMLINUX = ROOT / "note20u/out/n986/vmlinux.elf"
ELF_BASE = 0xFFFFFF8008080000
ELF_OFF = 0x240

out = subprocess.check_output([NM, str(VMLINUX)], text=True, errors="replace")
syms = {}
for line in out.splitlines():
    p = line.split()
    if len(p) >= 3:
        try:
            syms[p[2]] = (int(p[0], 16), p[1])
        except ValueError:
            pass

b = VMLINUX.read_bytes()

def read32(addr):
    off = ELF_OFF + (addr - ELF_BASE)
    return struct.unpack_from("<I", b, off)[0]

exports = {}
for sec, suffix in [("", ""), ("_gpl", "_gpl")]:
    ks_lo, _ = syms[f"__start___ksymtab{suffix}"]
    ks_hi, _ = syms[f"__stop___ksymtab{suffix}"]
    crc_lo, _ = syms[f"__start___kcrctab{suffix}"]
    crc_hi, _ = syms[f"__stop___kcrctab{suffix}"]
    entries = []
    for name, (addr, typ) in syms.items():
        if ks_lo <= addr < ks_hi and name.startswith("__ksymtab"):
            entries.append((addr, name))
    entries.sort()
    n_ks = (ks_hi - ks_lo) // 8
    n_crc = (crc_hi - crc_lo) // 4
    print(f"section{suffix!r}: ksymtab {len(entries)}/{n_ks}, CRCs {n_crc}")
    assert len(entries) == n_ks == n_crc
    for i, (addr, name) in enumerate(entries):
        sym = name[len("__ksymtab_"):]
        crc = read32(crc_lo + i * 4)
        if sym in exports:
            print("DUP", repr(suffix), name, sym, hex(addr), hex(exports[sym][0]))
            raise SystemExit(1)
        exports[sym] = (crc, "EXPORT_SYMBOL_GPL" if suffix else "EXPORT_SYMBOL")

lines = [f"0x{crc:08x}\t{sym}\tvmlinux\t{kind}\t" for sym, (crc, kind) in sorted(exports.items())]
outp = ROOT / "kernelwork/Module.symvers.generated"
outp.write_text("\n".join(lines) + "\n", encoding="ascii")
print("wrote", len(lines), "entries to", outp)

# Cross-check every module import that is expected to be exported by vmlinux.
ko = ROOT / "kernelwork/kernelsu-unsym.ko"
nm_u = subprocess.check_output([NM, "-u", str(ko)], text=True, errors="replace")
missing = []
for line in nm_u.splitlines():
    p = line.split()
    if p and p[-1] not in exports:
        missing.append(p[-1])
print("module undefined:", len(nm_u.splitlines()), "not in export map:", len(missing))
print("\n".join(missing[:60]))
for name in ["module_layout", "commit_creds", "kallsyms_lookup_name", "__tracepoint_sys_enter", "printk"]:
    print(name, hex(exports[name][0]) if name in exports else "MISSING")
