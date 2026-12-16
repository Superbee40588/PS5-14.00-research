#!/usr/bin/env python3
"""Locate sysctl OIDs in the 14.22 ELF by string xref instead of trusting RVAs.

For each target name: find the string in the image, compute its VA, scan the
data segment for a pointer to it (oid_name at +0x28), then read the oid_kind
(+0x14), oid_arg1 (+0x18) and oid_handler (+0x30) of the containing struct.
"""
import struct

ELF = r"C:\ps5-derive\kernel-14.22\kernel.elf"
NAMES = ["maxcpus", "kern.smp.maxcpus", "smp"]

d = open(ELF, "rb").read()
e_phoff = struct.unpack_from("<Q", d, 0x20)[0]
e_phentsize, e_phnum = struct.unpack_from("<HH", d, 0x36)
segs = []
for i in range(e_phnum):
    ph = d[e_phoff + i * e_phentsize: e_phoff + (i + 1) * e_phentsize]
    if struct.unpack_from("<I", ph, 0)[0] == 1:
        segs.append((struct.unpack_from("<Q", ph, 8)[0],
                     struct.unpack_from("<Q", ph, 0x10)[0],
                     struct.unpack_from("<Q", ph, 0x20)[0]))


def va_to_off(va):
    for off, segva, sz in segs:
        if segva <= va < segva + sz:
            return off + (va - segva)
    return None


def off_to_va(off):
    for so, segva, sz in segs:
        if so <= off < so + sz:
            return segva + (off - so)
    return None


def cstr_at_off(off, maxlen=64):
    out = b""
    while len(out) < maxlen:
        ch = d[off + len(out): off + len(out) + 1]
        if not ch or ch == b"\x00":
            break
        out += ch
    return out.decode("latin1")


for name in NAMES:
    needle = name.encode() + b"\x00"
    i = d.find(needle)
    if i < 0:
        print(name, ": string not found")
        continue
    sva = off_to_va(i)
    print(f"=== {name}: string at file off {i:#x} VA {sva:#x} ===")
    ptr = struct.pack("<Q", sva)
    j = d.find(ptr)
    hits = []
    while j >= 0:
        hits.append(j)
        j = d.find(ptr, j + 1)
    for h in hits:
        va = off_to_va(h)
        kind_off = h - 0x28 + 0x14
        arg1_off = h - 0x28 + 0x18
        handler_off = h - 0x28 + 0x30
        kind = struct.unpack_from("<I", d, kind_off)[0]
        arg1 = struct.unpack_from("<Q", d, arg1_off)[0]
        handler = struct.unpack_from("<Q", d, handler_off)[0]
        print(f"  oid_name slot @ file {h:#x} (VA {va:#x}):")
        print(f"    oid base   = {va - 0x28:#x}")
        print(f"    oid_kind   = {kind:#x}")
        print(f"    oid_arg1   = {arg1:#x}")
        print(f"    oid_handler= {handler:#x}")
