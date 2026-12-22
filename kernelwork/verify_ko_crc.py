#!/usr/bin/env python3
"""离线校验 kernelsu.ko 对 note20u vmlinux 的 CRC 兼容性。
不依赖 pyelftools / make / WSL，纯 ELF64 手工解析。
  - KO __versions: 每项 struct { u32 crc; char name[56+pad]; } 每项 8+56=64 字节
  - vmlinux __kcrctab: u32 数组，与 __ksymtab 一一对应；
    符号名从 __kstrtab + __ksymtab.st.name_off 得到。
"""
import struct, sys

def parse_elf(path):
    data = open(path, 'rb').read()
    assert data[:4] == b'\x7fELF' and data[4] == 2, 'not ELF64'
    e_shoff = struct.unpack_from('<Q', data, 0x28)[0]
    e_shentsize = struct.unpack_from('<H', data, 0x3a)[0]
    e_shnum = struct.unpack_from('<H', data, 0x3c)[0]
    e_shstrndx = struct.unpack_from('<H', data, 0x3e)[0]
    secs = []
    for i in range(e_shnum):
        o = e_shoff + i * e_shentsize
        name, typ, flags, addr, off, size, link, info, align, entsize = struct.unpack_from('<IIQQQQIIQQ', data, o)
        secs.append(dict(name=name, type=typ, addr=addr, off=off, size=size, link=link, entsize=entsize))
    shstr = secs[e_shstrndx]
    strtab = data[shstr['off']:shstr['off']+shstr['size']]
    for s in secs:
        s['sname'] = strtab[s['name']:strtab.find(b'\0', s['name'])].decode('utf8', 'replace')
    return data, secs

def get_sec(data, secs, name):
    for s in secs:
        if s['sname'] == name:
            return data[s['off']:s['off']+s['size']], s
    return None, None

def cstr(buf, off):
    if off >= len(buf): return ''
    end = buf.find(b'\0', off)
    return buf[off:end if end >= 0 else len(buf)].decode('utf8', 'replace')

def ko_versions(ko, secs):
    buf, s = get_sec(ko, secs, '__versions')
    if not buf: return {}
    out = {}
    ent = 64  # 4 crc + 60 name (kernel struct modversion_info: u32 crc; char name[MODULE_NAME_LEN=56])
    for i in range(0, len(buf), ent):
        chunk = buf[i:i+ent]
        if len(chunk) < 8: break
        crc = struct.unpack_from('<I', chunk, 0)[0]
        # struct modversion_info { unsigned long crc; char name[MODULE_NAME_LEN]; }
        # on 64-bit: 8-byte crc (low 4 little-endian) then name at offset 8
        name = cstr(chunk, 8)
        if name: out[name] = crc
    return out

def vaddr_to_off(secs, addr):
    """把虚拟地址映射为文件偏移（遍历有内容的 PT_LOAD 对应节区）。"""
    for s in secs:
        if s['type'] == 8:  # SHT_NOBITS
            continue
        if s['addr'] and s['addr'] <= addr < s['addr'] + s['size']:
            return s['off'] + (addr - s['addr'])
    return None

def sym_addr(vml, secs, name):
    """从 .symtab 读符号虚拟地址。"""
    symtab, st = get_sec(vml, secs, '.symtab')
    if not symtab: return None
    strtab = vml[secs[st['link']]['off']:secs[st['link']]['off']+secs[st['link']]['size']]
    ent = 24  # Elf64_Sym
    for i in range(0, len(symtab), ent):
        nm = struct.unpack_from('<I', symtab, i)[0]
        if cstr(strtab, nm) == name:
            return struct.unpack_from('<Q', symtab, i+8)[0]
    return None

def vmlinux_crcs(vml, secs):
    """用符号地址定位 __ksymtab/__kcrctab/__kstrtab，返回 {symbol: crc}。"""
    # Samsung 4.19: CONFIG_HAVE_ARCH_PREL32_RELOCATIONS
    # struct kernel_symbol { int value; int name; } = 8 bytes,
    # 每个字段是相对表项自身虚拟地址的 32 位有符号偏移。
    # 四组表 __ksymtab / _gpl / _gpl_future / _unused 需全部合并。
    sym_ent = 8
    groups = [
        ('__ksymtab', '__kcrctab'),
        ('__ksymtab_gpl', '__kcrctab_gpl'),
        ('__ksymtab_gpl_future', '__kcrctab_gpl_future'),
        ('__ksymtab_unused', '__kcrctab_unused'),
    ]
    out = {}
    for sym_tag, crc_tag in groups:
        a_ksym = sym_addr(vml, secs, '__start_' + sym_tag)
        z_ksym = sym_addr(vml, secs, '__stop_' + sym_tag)
        a_kcrc = sym_addr(vml, secs, '__start_' + crc_tag)
        if not (a_ksym and z_ksym and a_kcrc):
            continue
        if z_ksym <= a_ksym: continue
        n = (z_ksym - a_ksym) // sym_ent
        for i in range(n):
            sa = a_ksym + i * sym_ent
            o = vaddr_to_off(secs, sa)
            if o is None: continue
            name_delta = struct.unpack_from('<i', vml, o + 4)[0]
            # PREL32 delta 基准是该字段自身的地址 (sa+4)，而非表项起点 sa
            name_ptr = (sa + 4 + name_delta) & 0xffffffffffffffff
            no = vaddr_to_off(secs, name_ptr)
            if no is None: continue
            name = cstr(vml, no)
            co = vaddr_to_off(secs, a_kcrc + i * 4)
            if co is None: continue
            crc = struct.unpack_from('<I', vml, co)[0]
            if name: out[name] = crc
    return out

def main():
    ko_path = sys.argv[1]
    vml_path = sys.argv[2]
    ko, ksecs = parse_elf(ko_path)
    vml, vsecs = parse_elf(vml_path)
    kv = ko_versions(ko, ksecs)
    vc = vmlinux_crcs(vml, vsecs)
    print(f'KO __versions entries: {len(kv)}')
    print(f'vmlinux __kcrctab entries: {len(vc)}')
    if not vc:
        print('WARN: cannot parse vmlinux __kcrctab; CRC check unavailable')
        return
    ok = mismatch = missing = 0
    for name, crc in sorted(kv.items()):
        if name not in vc:
            print(f'  NOCRC  {name} (crc=0x{crc:08x})')
            missing += 1
        elif vc[name] != crc:
            print(f'  BAD    {name}: ko=0x{crc:08x} kernel=0x{vc[name]:08x}')
            mismatch += 1
        else:
            ok += 1
    print(f'RESULT: ok={ok} mismatch={mismatch} nocrc={missing}')

if __name__ == '__main__':
    main()
