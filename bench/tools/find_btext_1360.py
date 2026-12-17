#!/usr/bin/env python3
"""Find the 13.60 kernel entry (btext) by content-matching against the 14.22 ELF.

14.22 ELF: entry = btext = 0xffffffff8045a6c0 (46 bytes per the symbol map).
The 13.60 live dump has no symbols, so match the btext code pattern fuzzily:
score every offset by matching bytes of the 14.22 btext, tolerate a few
differences (version drift), and report the best hits.
"""
import struct
import sys

ELF = r"C:\ps5-derive\kernel-14.22\kernel.elf"
DUMP = r"C:\ps5-derive\kernel-13.60\kernel-13.60-live.bin"
BTEXT_VA = 0xffffffff8045a6c0
BTEXT_LEN = 46


def elf_vaddr_to_off(data, va):
    e_phoff = struct.unpack_from("<Q", data, 0x20)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 0x36)
    for i in range(e_phnum):
        ph = data[e_phoff + i * e_phentsize: e_phoff + (i + 1) * e_phentsize]
        p_type = struct.unpack_from("<I", ph, 0)[0]
        if p_type != 1:
            continue
        p_offset = struct.unpack_from("<Q", ph, 8)[0]
        p_vaddr = struct.unpack_from("<Q", ph, 0x10)[0]
        p_filesz = struct.unpack_from("<Q", ph, 0x20)[0]
        if p_vaddr <= va < p_vaddr + p_filesz:
            return p_offset + (va - p_vaddr)
    return None


def main():
    elf = open(ELF, "rb").read()
    off = elf_vaddr_to_off(elf, BTEXT_VA)
    pat = elf[off: off + BTEXT_LEN]
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    print("14.22 btext bytes:", pat.hex())
    for ins in md.disasm(pat, BTEXT_VA):
        print(f"  {ins.address:#x}: {ins.mnemonic} {ins.op_str}")

    dump = open(DUMP, "rb").read()
    # fuzzy search: exact first 12 bytes, then score the full pattern
    anchors = set()
    a = pat[:12]
    start = 0
    while True:
        i = dump.find(a, start)
        if i < 0:
            break
        anchors.add(i)
        start = i + 1
    # plus a looser anchor: search for the 8-byte window with fewest diffs
    best = []
    for i in anchors:
        seg = dump[i: i + BTEXT_LEN]
        score = sum(1 for x, y in zip(seg, pat) if x == y)
        best.append((score, i))
    best.sort(reverse=True)
    for score, i in best[:8]:
        print(f"hit at dump offset {i:#x}: {score}/{BTEXT_LEN} bytes match")
    return 0


if __name__ == "__main__":
    sys.exit(main())
