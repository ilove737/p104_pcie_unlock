#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""locate-gate.py —— 在 nvidia.ko 里定位「驱动把链路降回 Gen1」的那道门

配合 kernel/<内核版本>/p104_pcie_unlock.c 使用。p104_pcie_unlock.c 是在【运行中的内核里】按同一段
指令签名扫描的；这个脚本是在【磁盘上的 .ko 文件里】扫同一签名，用来：

  1) 确认这个驱动版本里签名存在、而且【只命中一处】（多处就不能自动决定）
  2) 打印 cmp / ja / return 点的 .text 偏移，核对 p104_pcie_unlock.c 的推导
  3) 万一自动扫描失败，给出 gate_addr 该怎么算（脚本末尾直接打印命令）

签名（32 字节，含 ja 的 opcode，不含 disp32）：
  8d 42 ff            lea  eax,[rdx-0x1]      eax = mode - 1        ← 签名起点
  41 56 / 41 55       push r14 / push r13
  49 89 fd            mov  r13,rdi
  41 54               push r12
  45 31 e4            xor  r12d,r12d          返回值先清 0
  53                  push rbx
  48 83 ed 40         sub  rbp,0x40
  48 89 75 10         mov  [rbp+0x10],rsi
  89 55 0c            mov  [rbp+0xc],edx      mode 存到栈上
  83 f8 02            cmp  eax,0x2            (mode-1) > 2 ?        ← +27
  0f 87               ja   <disp32>           bail                  ← +30，disp 在 +32

打过的形态（上游仓库 bin/patch_no_gen1.py 的 2 字节补丁）：0xff→0xfe、0x02→0x01，
即 eax = mode - 2 / cmp 1。脚本两种都认，并明确告诉你是哪一种。

用法：
  python3 locate-gate.py                      # 自动找本机 nvidia.ko（含 .ko.zst）
  python3 locate-gate.py /path/to/nvidia.ko     # .ko / .ko.zst / 纯 .text 转储都行
  python3 locate-gate.py --full                # 顺带打印命中点周围的字节
"""

import argparse
import os
import struct
import subprocess
import sys
import tempfile

SIG_ORIG = bytes.fromhex("8d42ff415641554989fd41544531e4"
                         "534883ed404889751089550c83f802"
                         "0f87")
SIG_PATCHED = bytes.fromhex("8d42fe415641554989fd41544531e4"
                            "534883ed404889751089550c83f801"
                            "0f87")
SIG_LEN = len(SIG_ORIG)          # 32
OFF_CMP = 27                     # cmp eax,0x2 相对签名起点
OFF_JA = 30                      # ja 的 opcode 0f 87
OFF_DISP = 32                    # ja 的 disp32
TOTAL_TO_RET = 36                # 签名起点 + 36 = ja 之后一条 = return 点候选

# 已验证过的一组数字（580.119.02 / 2024 版 .ko），用来对照，不做判据
KNOWN = {
    "580.119.02": {"func": "_nv017089rm", "func_off": 0x12A680,
                   "gate_off": 0x12A686, "ret_off": 0x12A9E8,
                   "nv_pci_probe_off": 0x8340},
    "580.178.04": {"func": "_nv017105rm", "func_off": 0x127D60,
                   "gate_off": 0x127D66, "ret_off": 0x1280C8},
}


TMP_FILES = []


def decompress_if_needed(path):
    """.ko.zst / .ko.gz → 解到系统临时目录（/usr、/lib/modules 往往是只读的）。"""
    if path.endswith(".zst"):
        cmd = ["zstd", "-d", "-q", "-c", path]
    elif path.endswith(".gz"):
        cmd = ["gzip", "-d", "-c", path]
    else:
        return path
    fd, out = tempfile.mkstemp(prefix="locate-gate-", suffix=".ko")
    os.close(fd)
    TMP_FILES.append(out)
    with open(out, "wb") as fh:
        subprocess.run(cmd, stdout=fh, check=True)
    print(f"  解到临时文件 {out}（读完就删）")
    return out


def cleanup_tmp():
    for f in TMP_FILES:
        try:
            os.unlink(f)
        except OSError:
            pass
    TMP_FILES.clear()


def parse_elf(data):
    """最小 ELF64 解析：只要 .text、.symtab、.strtab。返回 dict 或 None。"""
    if data[:4] != b"\x7fELF":
        return None
    # e_ident[4]=EI_CLASS（2=ELF64），e_ident[5]=EI_DATA（1=小端）
    if data[4] != 2 or data[5] != 1:
        print("  只支持 64 位小端 ELF", file=sys.stderr)
        return None
    (_, _, _, _, _, shoff, _, _, _, _, shentsize, shnum, shstrndx) = \
        struct.unpack_from("<HHIQQQIHHHHHH", data, 16)
    secs = []
    for i in range(shnum):
        name, typ, flags, addr, off, size, link, info, align, entsz = \
            struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shentsize)
        secs.append(dict(i=i, name=name, addr=addr, off=off, size=size,
                         link=link))
    if shstrndx >= len(secs):
        return None
    shstr = secs[shstrndx]

    def secname(o):
        s = data[shstr["off"] + o:]
        z = s.find(b"\0")
        return s[:z].decode("utf-8", "replace")

    for s in secs:
        s["n"] = secname(s["name"])
    text = next((s for s in secs if s["n"] == ".text"), None)
    sym = next((s for s in secs if s["n"] == ".symtab"), None)
    strtab = next((s for s in secs if s["n"] == ".strtab"), None)
    if not text:
        return None
    out = dict(text=text, sections=secs)

    # 符号表 + 名字 → (名字, .text 内偏移, 大小)
    syms = []
    if sym and strtab and sym["link"] == strtab["i"]:
        blob = data[strtab["off"]:strtab["off"] + strtab["size"]]
        names = {}
        for i in range(sym["size"] // 24):
            st_name, st_info, st_other, st_shndx, st_value, st_size = \
                struct.unpack_from("<IBBHQQ", data, sym["off"] + i * 24)
            z = blob.find(b"\0", st_name)
            nm = blob[st_name:z].decode("utf-8", "replace")
            if st_shndx == text["i"] and not nm.startswith("__pfx_"):
                syms.append((nm, st_value, st_size))
        names["syms"] = syms
        out["syms"] = sorted(names["syms"], key=lambda x: x[1])
    else:
        out["syms"] = []
    return out


def find_hits(text_bytes):
    """返回 [(偏移, 是否已打补丁)]，重叠也算（重叠几乎不可能，但别漏）。"""
    hits = []
    for sig, patched in ((SIG_ORIG, False), (SIG_PATCHED, True)):
        i = 0
        while True:
            j = text_bytes.find(sig, i)
            if j < 0:
                break
            hits.append((j, patched))
            i = j + 1
    hits.sort()
    return hits


def verify(text_bytes, off, patched):
    """核对 ja 的 disp32 是否落在一个合理的 return 点（24 字节内有 ret）。"""
    if off + OFF_DISP + 4 > len(text_bytes):
        return None
    disp = int.from_bytes(text_bytes[off + OFF_DISP:off + OFF_DISP + 4],
                          "little", signed=True)
    if abs(disp) >= 0x20000:
        return ("disp 太大", disp, None)
    ret = off + TOTAL_TO_RET + disp
    tail = text_bytes[ret:ret + 24]
    pos = tail.find(b"\xc3")
    if pos < 0:
        return ("return 点 24 字节内没有 ret", disp, ret)
    return (None, disp, ret)


def enclosing_func(syms, off):
    """给定 .text 偏移，返回它落在哪个符号里（符号表里有本地符号时可用）。"""
    best = None
    for nm, val, size in syms:
        if val <= off < val + max(size, 1):
            best = (nm, val, size)
    return best


def main():
    ap = argparse.ArgumentParser(description="定位驱动里那个降 Gen1 的门")
    ap.add_argument("path", nargs="?",
                    help="nvidia.ko / nvidia.ko.zst，或者纯 .text 转储（默认自动找本机的）")
    ap.add_argument("--full", action="store_true", help="打印命中点周围的字节")
    args = ap.parse_args()

    path = args.path
    if not path:
        kver = os.uname().release
        cands = [f"/lib/modules/{kver}/updates/dkms/nvidia.ko.zst",
                 f"/lib/modules/{kver}/updates/dkms/nvidia.ko",
                 f"/lib/modules/{kver}/updates/dkms/nvidia-current.ko.zst",
                 f"/lib/modules/{kver}/updates/dkms/nvidia-current.ko",
                 f"/usr/src/nvidia-current-{kver}/nvidia.ko"]
        path = next((c for c in cands if os.path.exists(c)), None)
        if not path:
            print("找不到本机 nvidia.ko，请把路径作为参数传进来", file=sys.stderr)
            print("  试过的路径：\n    " + "\n    ".join(cands), file=sys.stderr)
            return 2
        print(f"本机 .ko：{path}")

    if not os.path.exists(path):
        print(f"不存在：{path}", file=sys.stderr)
        return 2

    if path.endswith(".zst") or path.endswith(".gz"):
        try:
            path = decompress_if_needed(path)
        except (subprocess.CalledProcessError, FileNotFoundError) as e:
            print(f"解压缩失败（需要 zstd / gzip）：{e}", file=sys.stderr)
            return 2

    data = open(path, "rb").read()
    cleanup_tmp()
    elf = parse_elf(data)
    if elf:
        t = elf["text"]
        text_bytes = data[t["off"]:t["off"] + t["size"]]
        syms = elf["syms"]
        print(f".text：文件偏移 {hex(t['off'])}，大小 {hex(t['size'])}"
              f"（{t['size'] // 1024 // 1024} MB）")
        print(f"符号表里的 .text 符号：{len(syms)} 个")
    else:
        text_bytes = data
        syms = []
        print(f"不是 ELF，当成纯 .text 处理：{hex(len(text_bytes))} 字节")

    hits = find_hits(text_bytes)
    if not hits:
        print("\n★ 没找到签名。这个版本不能直接套 p104_pcie_unlock.c。")
        print("  下一步：反汇编找 set_link_speed 的调用点，把入口那段抄下来对比：")
        print("    objdump -d --start-address=0x0 --stop-address=0x40 nvidia.ko | head")
        return 1

    good = []
    for off, patched in hits:
        bad, disp, ret = verify(text_bytes, off, patched)
        f = enclosing_func(syms, off)
        print(f"\n命中 .text+{hex(off)}  {'【已打 2 字节补丁的形态】' if patched else '原始形态'}")
        if f:
            print(f"  所在函数：{f[0]}  (.text+{hex(f[1])}，大小 {hex(f[2])})，"
                  f"门在函数内 +{hex(off - f[1])}")
        print(f"  cmp  eax,{'0x2' if not patched else '0x1'}  .text+{hex(off + OFF_CMP)}")
        print(f"  ja   .text+{hex(off + OFF_JA)}  disp32={disp} "
              f"（无符号 {hex(disp & 0xffffffff)}）")
        if ret is not None:
            print(f"  跳到 return 候选    .text+{hex(ret)}")
        if bad:
            print(f"  ✗ 校验失败：{bad} —— 判为假命中")
            continue
        if b"\xf3\x0f\x1e\xfa" in text_bytes[max(0, off - 12):off]:
            print("  ✓ 前方有 endbr64（CET/IBT 入口指令）")
        else:
            print("  ! 前方 12 字节内没看到 endbr64 —— 不一定是错，但要人工确认")
        if args.full:
            lo = max(0, off - 16)
            for a in range(lo, off + 40, 16):
                chunk = text_bytes[a:a + 16]
                print(f"    {hex(a)}: " + " ".join(f"{b:02x}" for b in chunk))
        good.append((off, patched, ret, f))

    if not good:
        print("\n★ 有命中但全部校验失败。")
        return 1
    if len(good) > 1:
        print(f"\n★ 命中 {len(good)} 处 —— p104_pcie_unlock 会拒绝自动选，必须人工确认哪一处是对的，")
        print("  然后 gate_addr 人工指定（见下面最后一行的算法）。")
    else:
        print("\n✓ 唯一命中，p104_pcie_unlock.c 的自动扫描会直接用这一处。")

    # 与已知版本对照
    off = good[0][0]
    for ver, k in KNOWN.items():
        if off == k["gate_off"]:
            print(f"✓ 与 {ver} 已验证的门偏移一致（门 {hex(off)}，"
                  f"函数 {k['func']}，return 点 {hex(k['ret_off'])}）")
            break
    else:
        print("! 这个版本的门偏移不在已验证清单里 —— 记下上面的数字，"
              "验证过之后在 README 的表里补一行")

    # 锚点：nv_pci_probe（p104_pcie_unlock 用它做锚点，也用它算 gate_addr）
    probe = next((s for s in syms if s[0] == "nv_pci_probe"), None)
    if probe:
        delta = off - probe[1]
        print(f"\n锚点 nv_pci_probe 在 .text+{hex(probe[1])}"
              f"（{hex(probe[2])} 字节），门在它之后 {hex(delta)}")
        print(f"  p104_pcie_unlock 扫描窗口只需要覆盖到 +{hex(delta)} 前后，"
              "默认用 coresize 前后各一份，必然覆盖")
        print(f"  门 = nv_pci_probe 的运行时地址 + {hex(delta)}")

    gate_sym = good[0][3]
    print("\n真机上拿 gate_addr（需要 root，kallsyms 地址被 kptr_restrict 挡住）：")
    if gate_sym:
        print(f"  sudo grep -w {gate_sym[0]} /proc/kallsyms   "
              f"→ 地址 + {hex(off - gate_sym[1])} = gate_addr")
    if probe:
        print("  或者：sudo awk '$3==\"nv_pci_probe\"{print $1}' /proc/kallsyms")
        print(f"        拿到的地址 + {hex(off - probe[1])} = gate_addr")
    print("  sudo insmod p104_pcie_unlock.ko gate_addr=0x<那个地址>")
    return 0


if __name__ == "__main__":
    sys.exit(main())
