#!/usr/bin/env python3
"""离线重放 SukiSU kernelsu.ko 的编译命令（不修改原始源码树）。
从 c05-patched/kernel 的 .cmd 文件提取 clang-21/ld.lld-21 命令，
把 Linux 路径映射到本地 Windows 路径、clang-21 -> NDK clang-19，
输出 .o/.ko 到 build-replay/ 独立目录。
用法: replay_build.py [--dry-run]
"""
import os, re, sys, subprocess, shlex

K = "C:/Users/SuperUser/Downloads/kernel_test/refs/SukiSU-Nova-c05-patched/kernel".replace('\\','/')
KS = "C:/Users/SuperUser/Downloads/kernel_test/kernelwork/n9860-ksrc".replace('\\','/')
NDK = "C:/Users/SuperUser/Downloads/android-ndk-r28c/android-ndk-r28c/toolchains/llvm/prebuilt/windows-x86_64".replace('\\','/')
CLANG = NDK + "/bin/clang.exe"
LD = NDK + "/bin/ld.lld.exe"
OUT = "C:/Users/SuperUser/Downloads/kernel_test/kernelwork/build-replay".replace('\\','/')
DRY = '--dry-run' in sys.argv

def remap(tok):
    t = tok
    t = t.replace('/root/n9860-kernel', KS)
    t = t.replace('/root/suki-c05/kernel', K)
    t = t.replace('/usr/lib/llvm-21/lib/clang/21/include', NDK + '/lib/clang/19/include')
    t = t.replace('clang-21', CLANG)
    t = t.replace('ld.lld-21', LD)
    # 相对 cwd(内核根) 的 -I./xxx 改为绝对本地路径
    t = re.sub(r'-I\./(arch|include|security|scripts|lib|mm|fs|kernel|net|drivers)',
               lambda m: '-I' + KS + '/' + m.group(1), t)
    # 依赖文件输出改到 replay 目录，避免污染源码树
    t = re.sub(r'-Wp,-MD,\S+?\.o\.d', '', t)
    return t

def collect_cmds():
    cmds = []
    for root, dirs, files in os.walk(K):
        for f in files:
            if f.startswith('.') and f.endswith('.cmd'):
                p = os.path.join(root, f).replace('\\','/')
                for line in open(p, errors='ignore'):
                    if line.startswith('cmd_') and ':=' in line:
                        body = line.split(':=', 1)[1].strip()
                        cmds.append((p, body))
    return cmds

def main():
    cmds = collect_cmds()
    print(f"总命令: {len(cmds)}")
    # 分离编译(clang)与链接(ld.lld)，按依赖顺序: 先 clang 再 ld
    compiles = [(p,b) for p,b in cmds if 'clang-21' in b]
    links = [(p,b) for p,b in cmds if 'ld.lld-21' in b]
    print(f"编译: {len(compiles)}, 链接: {len(links)}")
    os.makedirs(OUT, exist_ok=True)
    ok = fail = 0
    for p, body in compiles:
        cmd = remap(body)
        # -o 输出到 OUT，保持相对子目录结构
        m = re.search(r'-o\s+(\S+)', cmd)
        if not m:
            print("NO -o:", p); fail += 1; continue
        opath = m.group(1)
        # 用源文件名做输出名，避免同名冲突
        srcs = [t for t in shlex.split(cmd, posix=True) if t.endswith('.c')]
        base = os.path.basename(srcs[0]).replace('.c','.o') if srcs else 'unknown.o'
        rel = os.path.relpath(os.path.dirname(opath), K).replace('\\','/')
        if rel == '.': rel = ''
        newout = OUT + '/' + (rel + '/' if rel else '') + base
        os.makedirs(os.path.dirname(newout), exist_ok=True)
        cmd = cmd[:m.start(1)] + newout + cmd[m.end(1):]
        try:
            toks = shlex.split(cmd, posix=True)
        except Exception as e:
            print("SPLIT ERR:", p, e); fail += 1; continue
        if DRY:
            print("[DRY]", base, "->", newout, "src_ok=", all(os.path.isfile(s) for s in srcs))
            ok += 1; continue
        r = subprocess.run(toks, capture_output=True, text=True)
        if r.returncode == 0:
            ok += 1
            print(f"  OK  {base}")
        else:
            fail += 1
            print(f"  FAIL {base}: {r.stderr.strip()[:300]}")
    print(f"\n编译结果: ok={ok} fail={fail}")
    if not DRY:
        print("输出目录:", OUT)

if __name__ == '__main__':
    main()
