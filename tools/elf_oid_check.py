#!/usr/bin/env python3
"""Dump the 14.22 kernel ELF segment layout and inspect the sysctl OID target."""
import struct

ELF = r"C:\ps5-derive\kernel-14.22\kernel.elf"

d = open(ELF, "rb").read()
e_phoff = struct.unpack_from("<Q", d, 0x20)[0]
e_phentsize, e_phnum = struct.unpack_from("<HH", d, 0x36)
print("entry", hex(struct.unpack_from("<Q", d, 0x18)[0]))
segs = []
for i in range(e_phnum):
    ph = d[e_phoff + i * e_phentsize: e_phoff + (i + 1) * e_phentsize]
    t, fl = struct.unpack_from("<II", ph, 0)
    off, va, fsz = struct.unpack_from("<Q", ph, 8)[0], struct.unpack_from("<Q", ph, 0x10)[0], struct.unpack_from("<Q", ph, 0x20)[0]
    print(f"phdr {i}: type {t} flags {fl} off {off:#x} vaddr {va:#x} filesz {fsz:#x}")
    if t == 1:
        segs.append((off, va, fsz))


def rd(va, n):
    for off, segva, sz in segs:
        if segva <= va < segva + sz:
            fo = off + (va - segva)
            return d[fo:fo + n]
    return None


def cstr(va, maxlen=64):
    out = b""
    while len(out) < maxlen:
        ch = rd(va + len(out), 1)
        if not ch or ch == b"\x00":
            break
        out += ch
    return out.decode("latin1")


# RVAs from the 14.10 drop; try both base conventions.
for base_label, base in (("kernel.elf min vaddr", segs[0][1]), ("0xffffffff80210000", 0xffffffff80210000)):
    for label, rva in (("oid.b maxcpus", 0x290f8c0), ("oid.a cpus", 0x290f9e8)):
        va = base + rva
        raw = rd(va, 0x48)
        print(f"--- {label} @ {va:#x} (base {base_label}) ---")
        if not raw:
            print("  NOT MAPPED")
            continue
        kind = struct.unpack_from("<I", raw, 0x14)[0]
        arg1 = struct.unpack_from("<Q", raw, 0x18)[0]
        namep = struct.unpack_from("<Q", raw, 0x28)[0]
        handler = struct.unpack_from("<Q", raw, 0x30)[0]
        print(f"  oid_kind={kind:#x} oid_arg1={arg1:#x}")
        print(f"  oid_name={namep:#x} -> {cstr(namep)!r}")
        print(f"  oid_handler={handler:#x}")
