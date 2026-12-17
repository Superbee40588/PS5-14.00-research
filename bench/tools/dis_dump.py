#!/usr/bin/env python3
"""Annotated disassembly of the 13.60 live dump.

usage: dis_dump.py <VA> [count] [--bytes]

Resolves RIP-relative memory operands and direct call/jmp targets to absolute
addresses, and marks whether each target lies inside the dump image.
"""
import argparse
import re

import capstone

DUMP = r"C:\ps5-derive\kernel-13.60\kernel-13.60-live.bin"
BASE = 0xffffffff9e3f0000


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("va", type=lambda s: int(s, 0))
    ap.add_argument("count", type=int, nargs="?", default=40)
    args = ap.parse_args()

    dump = open(DUMP, "rb").read()
    if args.va < BASE:
        va = BASE + args.va  # allow image-relative offsets too
    else:
        va = args.va
    off = va - BASE
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    n = 0
    for ins in md.disasm(dump[off: off + args.count * 15 + 64], va):
        anno = ""
        for op in ins.operands:
            if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                tgt = ins.address + ins.size + op.mem.disp
                anno += f"  ; -> {tgt:#x}"
                if BASE <= tgt < BASE + len(dump):
                    anno += f" (dump+{tgt - BASE:#x})"
                else:
                    anno += " (outside image)"
            if op.type == capstone.x86.X86_OP_IMM and ins.group(capstone.x86.X86_GRP_JUMP | capstone.x86.X86_GRP_CALL):
                tgt = op.imm
                anno += f"  ; -> {tgt:#x}"
                if BASE <= tgt < BASE + len(dump):
                    anno += f" (dump+{tgt - BASE:#x})"
                else:
                    anno += " (outside image)"
        print(f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}{anno}")
        n += 1
        if n >= args.count:
            break


if __name__ == "__main__":
    main()
