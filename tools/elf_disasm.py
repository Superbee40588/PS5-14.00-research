#!/usr/bin/env python3
"""Anchored disassembler for the PS5 14.22 kernel ELF.

Disassembles an exact virtual-address range (anchored at a known symbol, never
linear-swept), annotating call/jump targets with names from the function map.

usage: elf_disasm.py <start-vaddr> <length-or-stop-vaddr> [--elf PATH]
                     [--map PATH] [--att] [--raw]
  start/stop accept 0x... hex or decimal.
  --raw  also show instruction bytes.
"""
import sys
import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OP_IMM, CS_OP_MEM
from elftools.elf.elffile import ELFFile

ELF = r"C:\ps5-derive\kernel-14.22\kernel.elf"
MAP = (r"C:\Users\benso\OneDrive\Documents\Default Project\ps5-1400-bench"
       r"\kernel-recon\kernel-14.22-function-names.tsv")


def parse_int(s):
    return int(s, 0)


def load_segments(path):
    segs = []
    with open(path, "rb") as f:
        elf = ELFFile(f)
        for seg in elf.iter_segments():
            if seg["p_type"] == "PT_LOAD":
                segs.append((seg["p_vaddr"], seg["p_vaddr"] + seg["p_memsz"],
                             seg["p_offset"], seg["p_filesz"]))
    return segs


def read_vaddr(segs, path, vaddr, size):
    for va, vend, off, fsz in segs:
        if va <= vaddr and vaddr + size <= va + fsz:
            with open(path, "rb") as f:
                f.seek(off + (vaddr - va))
                return f.read(size)
    raise SystemExit(f"vaddr {vaddr:#x} not in a file-backed segment")


def load_map(path):
    syms = {}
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
                syms.setdefault(addr, name)
    except FileNotFoundError:
        pass
    return syms


def main():
    args = [a for a in sys.argv[1:]]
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
    if len(vals) < 2:
        raise SystemExit(__doc__)
    start = parse_int(vals[0])
    b = parse_int(vals[1])
    stop = start + b if b < start else b
    segs = load_segments(elf)
    code = read_vaddr(segs, elf, start, stop - start)
    syms = load_map(mp)
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.syntax = 0 if "--att" in flags else 2  # 0=ATT, 2=Intel
    md.detail = True
    for ins in md.disasm(code, start):
        ann = ""
        for op in ins.operands:
            if op.type in (CS_OP_IMM,) and op.imm in syms:
                ann = f"  ; -> {syms[op.imm]}"
            elif op.type == CS_OP_MEM and op.mem.disp in syms:
                ann = f"  ; -> {syms[op.mem.disp]}"
        raw = (ins.bytes.hex() + " ").ljust(18) if "--raw" in flags else ""
        line = f"{ins.address:016x}: {raw}{ins.mnemonic:<8}{ins.op_str}{ann}"
        print(line.rstrip())


if __name__ == "__main__":
    main()
