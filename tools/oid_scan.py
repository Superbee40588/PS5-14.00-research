#!/usr/bin/env python3
"""Enumerate static sysctl_oid structs in the 14.22 kernel ELF.

Validates candidates by structure instead of trusting RVAs:
  +0x28 oid_name  -> NUL-terminated printable string in a mapped segment
  +0x14 oid_kind  -> plausible (type nibble <= 0xe)
  +0x30 oid_handler -> 0 or a text pointer
  +0x00 oid_parent -> 0 or a mapped pointer

usage: oid_scan.py [--elf PATH] [--match HEXFLAGS] [--anybody] [--all]
                   [--name SUBSTR]

  --match HEXFLAGS  only kinds where (kind & flags) == flags (e.g. 0x10000000)
  --anybody         shorthand for --match 0x10000000
  --all             print every OID (huge)
  --name SUBSTR     only OIDs whose name contains SUBSTR
"""
import sys
import struct

ELF = r"C:\ps5-derive\kernel-14.22\kernel.elf"
TEXT = (0xffffffff80210000, 0xffffffff80ef0000)


def load(path):
    d = open(path, "rb").read()
    e_phoff = struct.unpack_from("<Q", d, 0x20)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", d, 0x36)
    segs = []
    for i in range(e_phnum):
        ph = d[e_phoff + i * e_phentsize: e_phoff + (i + 1) * e_phentsize]
        if struct.unpack_from("<I", ph, 0)[0] == 1:
            # ELF64 Phdr: p_offset +8, p_vaddr +0x10, p_filesz +0x20,
            # p_memsz +0x28
            segs.append((struct.unpack_from("<Q", ph, 0x10)[0],
                         struct.unpack_from("<Q", ph, 0x28)[0],
                         struct.unpack_from("<Q", ph, 8)[0],
                         struct.unpack_from("<Q", ph, 0x20)[0]))
    return d, segs


D, SEGS = load(ELF)


def va_to_off(va):
    for segva, sz, off, fsz in SEGS:
        if segva <= va < segva + fsz:
            return off + (va - segva)
    return None


def off_to_va(off):
    for segva, sz, so, fsz in SEGS:
        if so <= off < so + fsz:
            return segva + (off - so)
    return None


def cstr(va, maxlen=80):
    off = va_to_off(va)
    if off is None:
        return None
    out = b""
    while len(out) < maxlen:
        ch = D[off + len(out): off + len(out) + 1]
        if not ch or ch == b"\x00":
            break
        if not (0x20 <= ch[0] < 0x7f):
            return None
        out += ch
    if not out:
        return None
    return out.decode("latin1")


def mapped(va):
    return va_to_off(va) is not None


def in_text(va):
    return TEXT[0] <= va < TEXT[1]


def main():
    args = sys.argv[1:]
    match = None
    name_sub = None
    show_all = False
    if "--match" in args:
        match = int(args[args.index("--match") + 1], 0)
    if "--anybody" in args:
        match = 0x10000000
    if "--all" in args:
        show_all = True
    if "--name" in args:
        name_sub = args[args.index("--name") + 1]

    found = {}
    for segva, sz, off, fsz in SEGS:
        if segva < 0xffffffff81c00000:  # data-ish segments only
            continue
        end = off + fsz
        for o in range(off, end - 0x50, 8):
            base = off_to_va(o)
            if base is None:
                continue
            namep = struct.unpack_from("<Q", D, o + 0x28)[0]
            if not mapped(namep):
                continue
            nm = cstr(namep)
            if nm is None:
                continue
            kind = struct.unpack_from("<I", D, o + 0x14)[0]
            if (kind & 0xf) > 0xe:
                continue
            handler = struct.unpack_from("<Q", D, o + 0x30)[0]
            if handler and not in_text(handler):
                continue
            parent = struct.unpack_from("<Q", D, o)[0]
            if parent and not mapped(parent) and not in_text(parent):
                continue
            arg1 = struct.unpack_from("<Q", D, o + 0x18)[0]
            arg2 = struct.unpack_from("<I", D, o + 0x20)[0]
            seen = found.get(base)
            # prefer the entry with a text handler / known kind flags
            score = (1 if handler else 0) + (1 if kind & 0xc0000000 else 0)
            if seen is None or score > seen[0]:
                found[base] = (score, nm, kind, arg1, arg2, handler)

    rows = []
    for base, (score, nm, kind, arg1, arg2, handler) in found.items():
        if match is not None and (kind & match) != match:
            continue
        if name_sub and name_sub not in nm:
            continue
        rows.append((base, nm, kind, arg1, arg2, handler))
    rows.sort()
    for base, nm, kind, arg1, arg2, handler in rows:
        print(f"{base:016x}  kind={kind:08x}  arg1={arg1:016x} arg2={arg2:#x} "
              f"handler={handler:016x}  {nm}")
    print(f"# {len(rows)} OID(s) of {len(found)} static OIDs"
          + (f" matching kind & {match:#x}" if match is not None else ""))


if __name__ == "__main__":
    main()
