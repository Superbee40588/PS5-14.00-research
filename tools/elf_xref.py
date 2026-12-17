#!/usr/bin/env python3
"""Direct call/jmp xref scanner for the PS5 14.22 kernel ELF.

Scans executable PT_LOAD segments for rel32 call (E8) / jmp (E9) instructions
whose target is the requested address, and names the containing function from
the function map.

usage: elf_xref.py <target-vaddr> [--elf PATH] [--map PATH]
                   [--kind call|jmp|any|ref] [--raw]

  --kind ref scans for any 4-byte rip-relative displacement that resolves to
  the target (covers lea/mov of the address, e.g. callout function pointers).
"""
import sys
import struct

from elftools.elf.elffile import ELFFile

ELF = r"C:\ps5-derive\kernel-14.22\kernel.elf"
MAP = (r"C:\Users\benso\OneDrive\Documents\Default Project\ps5-1400-bench"
       r"\kernel-recon\kernel-14.22-function-names.tsv")


def load_exec_segments(path):
    segs = []
    with open(path, "rb") as f:
        elf = ELFFile(f)
        for seg in elf.iter_segments():
            if seg["p_type"] == "PT_LOAD" and seg["p_flags"] & 1:  # PF_X
                segs.append((seg["p_vaddr"], seg["p_memsz"],
                             seg["p_offset"], seg["p_filesz"]))
    return segs


def load_map(path):
    syms = []
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                parts = line.rstrip("\n").split("\t")
                if len(parts) < 2:
                    continue
                try:
                    addr = int(parts[0], 16)
                except ValueError:
                    continue
                name = parts[1]
                if name.startswith("j_"):
                    continue
                syms.append((addr, name))
    except FileNotFoundError:
        pass
    syms.sort()
    return syms


def containing(syms, addr):
    lo, hi = 0, len(syms) - 1
    best = None
    while lo <= hi:
        mid = (lo + hi) // 2
        if syms[mid][0] <= addr:
            best = syms[mid]
            lo = mid + 1
        else:
            hi = mid - 1
    if best is None:
        return "?"
    return f"{best[1]}+{addr - best[0]:#x}"


def main():
    args = sys.argv[1:]
    flags = {a for a in args if a.startswith("--")}
    vals = [a for a in args if not a.startswith("--")]
    elf = ELF
    mp = MAP
    if "--elf" in flags:
        i = args.index("--elf")
        elf = args[i + 1]
        vals = [v for v in vals if v != elf]
    if "--map" in flags:
        i = args.index("--map")
        mp = args[i + 1]
        vals = [v for v in vals if v != mp]
    kind = "any"
    if "--kind" in flags:
        i = args.index("--kind")
        kind = args[i + 1]
        vals = [v for v in vals if v != kind]
    if len(vals) != 1:
        raise SystemExit(__doc__)
    target = int(vals[0], 0)
    syms = load_map(mp)
    hits = 0
    for va, memsz, off, fsz in load_exec_segments(elf):
        with open(elf, "rb") as f:
            f.seek(off)
            data = f.read(fsz)
        n = min(len(data), memsz)
        if kind == "ref":
            for i in range(n - 4):
                rel = struct.unpack_from("<i", data, i)[0]
                # a rip-relative operand ends at i+4; the instruction end is
                # >= i+4, so only report exact matches for 7-byte forms and
                # let the caller confirm with a disassembler
                if va + i + 4 + rel == target:
                    addr = va + i - 3
                    hits += 1
                    print(f"{addr:016x}  ref?  in {containing(syms, addr)}")
            continue
        for i in range(n - 5):
            op = data[i]
            if op == 0xE8 and kind in ("call", "any"):
                pass
            elif op == 0xE9 and kind in ("jmp", "any"):
                pass
            else:
                continue
            rel = struct.unpack_from("<i", data, i + 1)[0]
            dst = va + i + 5 + rel
            if dst == target:
                addr = va + i
                hits += 1
                print(f"{addr:016x}  {'call' if op == 0xE8 else 'jmp '}  "
                      f"in {containing(syms, addr)}")
    print(f"# {hits} direct xref(s) to {target:#x}")


if __name__ == "__main__":
    main()
