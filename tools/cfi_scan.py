#!/usr/bin/env python3
"""Enumerate the 14.22 kernel's general CFI call table and classify what each
valid target does with rdi.

Background: an indirect call target is validated by
    idx = (0xffffffff8046d260 - target) ror 3;  idx <= 0x8ca
i.e. target must be an 8-aligned address of an 8-byte trampoline in
[0xffffffff80468c10, 0xffffffff8046d260).  Each trampoline is
`jmp rel32; int3...` to the real function.

The scanner resolves every trampoline to its function and runs a short
intra-block dataflow over the first N instructions tracking
  addr[reg] = offset from rdi           (mov reg,rdi / lea reg,[rdi+d])
  ptr[reg]  = offset from rdi of a qword loaded through rdi
                                       (mov reg,[rdi+d])
and reports memory writes whose base is in either set.  That separates
first-order stores (write into the object rdi points at) from second-order
stores (write through a pointer taken from the object) - the latter is what
turns a controlled fake object into an arbitrary write.

usage: cfi_scan.py [--elf PATH] [--insns N]
                   [--filter all|store|second|rw|byte40]
                   [--func ADDR]

  --filter store   first- and second-order stores through rdi
  --filter second  only stores through a pointer loaded from [rdi+d]
  --filter rw      only bit-set/clear ops (or/and/xor/bts/...) on a byte
  --filter byte40  only stores whose immediate top byte is 0x40..0x7f
  --func ADDR      dump one function's first N instructions
"""
import sys
import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OP_IMM, CS_OP_MEM, CS_OP_REG
from elftools.elf.elffile import ELFFile

ELF = r"C:\ps5-derive\kernel-14.22\kernel.elf"
CFI_BASE = 0xffffffff8046d260
CFI_COUNT = 0x8ca
CFI_LO = CFI_BASE - CFI_COUNT * 8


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
    return None


def cfi_targets(segs, elf):
    blob = read_vaddr(segs, elf, CFI_LO, CFI_COUNT * 8 + 8)
    if blob is None:
        raise SystemExit("CFI table not file-backed")
    out = []
    for k in range(CFI_COUNT + 1):
        va = CFI_LO + 8 * k
        entry = blob[8 * k:8 * k + 8]
        if entry[0] != 0xE9:
            out.append((va, None))
            continue
        rel = struct.unpack_from("<i", entry, 1)[0]
        out.append((va, va + 5 + rel))
    return out


SUB = {
    "e": ["ax", "bx", "cx", "dx", "si", "di", "bp", "sp"],
}
R32 = {"eax": "rax", "ebx": "rbx", "ecx": "rcx", "edx": "rdx",
       "esi": "rsi", "edi": "rdi", "ebp": "rbp", "esp": "rsp"}
for n in range(8, 16):
    R32[f"r{n}d"] = f"r{n}"
    R32[f"r{n}w"] = f"r{n}"
    R32[f"r{n}b"] = f"r{n}"
R16 = {"ax": "rax", "bx": "rbx", "cx": "rcx", "dx": "rdx", "si": "rsi",
       "di": "rdi", "bp": "rbp", "sp": "rsp"}
R8 = {"al": "rax", "bl": "rbx", "cl": "rcx", "dl": "rdx", "sil": "rsi",
      "dil": "rdi", "bpl": "rbp", "spl": "rsp"}


def root(name):
    if name in R32:
        return R32[name]
    if name in R16:
        return R16[name]
    if name in R8:
        return R8[name]
    return name


def width_of(ins, ops):
    m = ins.mnemonic
    if m.endswith("b") and m not in ("movsb", "stosb", "lodsb", "scasb"):
        return 1
    if m.endswith("w") and m not in ("movsw", "stosw", "lodsw", "scasw"):
        return 2
    if m.endswith("l") and m not in ("movsl", "stosl", "lodsl", "scasl"):
        return 4
    if m.endswith("q") and m not in ("movsq", "stosq", "lodsq", "scasq"):
        return 8
    if len(ops) >= 2 and ops[1].type == CS_OP_REG:
        rn = ins.reg_name(ops[1].reg)
        if rn in R8:
            return 1
        if rn in R16:
            return 2
        if rn in R32:
            return 4
        return 8
    if len(ops) >= 2 and ops[1].type == CS_OP_IMM:
        v = ops[1].imm
        if 0 <= v <= 0xff:
            return 1
        if 0 <= v <= 0xffff:
            return 2
        if 0 <= v <= 0xffffffff:
            return 4
        return 8
    return 8


def scan_function(md, code, addr, nins):
    adds = {"rdi": 0}   # reg -> offset from rdi (reg holds rdi+off)
    ptrs = {}           # reg -> offset from rdi (reg holds [rdi+off])
    regconst = {}
    hits = []
    lines = []
    count = 0
    for ins in md.disasm(code, addr):
        count += 1
        if count > nins:
            break
        ops = ins.operands
        mn = ins.mnemonic
        lines.append((ins.address, f"{mn} {ins.op_str}"))

        # ---- memory write? ----
        if ops and ops[0].type == CS_OP_MEM:
            base = root(md.reg_name(ops[0].mem.base)) if ops[0].mem.base else ""
            disp = ops[0].mem.disp
            order = None
            off = None
            if base in adds:
                order, off = 1, adds[base] + disp
            elif base in ptrs:
                order, off = 2, ptrs[base] + disp
            if order is not None:
                kind, val, kval = "reg", None, None
                if len(ops) >= 2 and ops[1].type == CS_OP_IMM:
                    kind, val = "imm", ops[1].imm
                elif len(ops) >= 2 and ops[1].type == CS_OP_REG:
                    val = md.reg_name(ops[1].reg)
                    r = root(val)
                    if r in regconst:
                        kval = regconst[r]
                hits.append({"addr": ins.address, "text": f"{mn} {ins.op_str}",
                             "order": order, "off": off,
                             "width": width_of(ins, ops),
                             "kind": kind, "val": val, "kval": kval,
                             "op": mn.split(".")[0]})

        # ---- update dataflow for register destination ----
        if not ops or ops[0].type != CS_OP_REG:
            continue
        dst = root(md.reg_name(ops[0].reg))
        new_add = None
        new_ptr = None
        if mn in ("mov", "movl", "movq", "lea", "leaq") and len(ops) >= 2:
            if ops[1].type == CS_OP_REG:
                src = root(md.reg_name(ops[1].reg))
                if src in adds:
                    new_add = adds[src]
                elif src in ptrs:
                    new_ptr = ptrs[src]
            elif ops[1].type == CS_OP_MEM and ops[1].mem.base:
                sbase = root(md.reg_name(ops[1].mem.base))
                if sbase in adds:
                    if mn.startswith("lea"):
                        new_add = adds[sbase] + ops[1].mem.disp
                    else:
                        new_ptr = adds[sbase] + ops[1].mem.disp
        # xor reg,reg -> constant zero
        regconst.pop(dst, None)
        adds.pop(dst, None)
        ptrs.pop(dst, None)
        if new_add is not None:
            adds[dst] = new_add
        if new_ptr is not None:
            ptrs[dst] = new_ptr
        if len(ops) >= 2 and ops[1].type == CS_OP_IMM and mn in ("mov", "movl", "movq"):
            regconst[dst] = ops[1].imm
        elif mn in ("xor", "xorl", "xorq") and len(ops) >= 2 \
                and ops[1].type == CS_OP_REG and ops[0].reg == ops[1].reg:
            regconst[dst] = 0
        if mn == "ret":
            break
    return hits, lines


def main():
    args = sys.argv[1:]
    flags = {a for a in args if a.startswith("--")}
    vals = [a for a in args if not a.startswith("--")]
    elf = ELF
    if "--elf" in flags:
        i = args.index("--elf")
        elf = args[i + 1]
        vals = [v for v in vals if v != elf]
    nins = 120
    if "--insns" in flags:
        i = args.index("--insns")
        nins = int(args[i + 1], 0)
        vals = [v for v in vals if v != args[i + 1]]
    filt = "all"
    if "--filter" in flags:
        i = args.index("--filter")
        filt = args[i + 1]
        vals = [v for v in vals if v != filt]
    only = None
    if "--func" in flags:
        i = args.index("--func")
        only = int(args[i + 1], 0)
        vals = [v for v in vals if v != args[i + 1]]

    segs = load_segments(elf)
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True

    if only is not None:
        code = read_vaddr(segs, elf, only, 0x400)
        if code is None:
            raise SystemExit("func not file-backed")
        hits, lines = scan_function(md, code, only, nins)
        for a, t in lines:
            print(f"{a:016x}: {t}")
        print("# stores:", len(hits))
        for h in hits:
            print(f"  {h['addr']:016x} order={h['order']} off={h['off']:#x} "
                  f"w={h['width']} {h['kind']}={h['val']}")
        return

    funcs = []
    seen = set()
    for tramp, func in cfi_targets(segs, elf):
        if func is not None and func not in seen:
            seen.add(func)
            funcs.append(func)

    nstore = nsecond = 0
    for func in funcs:
        code = read_vaddr(segs, elf, func, 0x600)
        if code is None:
            continue
        hits, _ = scan_function(md, code, func, nins)
        if not hits:
            continue
        nstore += 1
        keep = []
        for h in hits:
            if h["order"] == 2:
                nsecond += 1
                if filt in ("all", "store", "second"):
                    keep.append(h)
            elif filt in ("all", "store"):
                keep.append(h)
            elif filt == "rw" and h["op"] in ("or", "and", "xor", "bts",
                                              "btr", "btc", "add", "sub"):
                keep.append(h)
            elif filt == "byte40" and h["kind"] == "imm":
                w = h["width"] or 4
                v = h["val"]
                b = (v & 0xff) if w == 1 else ((v >> (8 * (w - 1))) & 0xff)
                if 0x40 <= b <= 0x7f:
                    keep.append(h)
        if keep:
            print(f"{func:016x}  stores={len(hits)}")
            for h in keep:
                val = h["val"]
                if isinstance(val, int):
                    val = hex(val)
                k = f" (const {hex(h['kval'])})" if h.get("kval") is not None else ""
                print(f"    {h['addr']:016x} order={h['order']} off={h['off']:#x} "
                      f"w={h['width']} {h['kind']}={val}{k}   {h['text']}")
    print(f"# cfi targets with stores through rdi: {nstore}; "
          f"second-order store hits: {nsecond}")


if __name__ == "__main__":
    main()
