#!/usr/bin/env python3
"""Unicorn harness: run one PS5 kernel function outside the console.

Loads the 14.22 kernel ELF into Unicorn, maps a scratch heap and a stack, then
calls a single function with a synthetic context. The point is the readout the
console cannot give us: every unmapped access is logged with PC, address and
registers - a readable "panic" instead of a triple fault.

Selected call targets can be stubbed; a stub emulates the callee's return
(pops the return address, sets rax, resumes).

usage:
  emu_harness.py --func 0xffffffff80711270 --regs "rdi=0x10000000,esi=4"
  emu_harness.py --func 0x... --regs ... --stub 0xffffffff806cf8d0=0
  --mem dump: --dump 0x10000000:0x80
"""
import argparse
import bisect
import struct
import sys

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE, UcError
from unicorn import UC_HOOK_MEM_READ_UNMAPPED, UC_HOOK_MEM_WRITE_UNMAPPED
from unicorn import UC_HOOK_MEM_FETCH_UNMAPPED
from unicorn.x86_const import (
    UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX,
    UC_X86_REG_RSI, UC_X86_REG_RDI, UC_X86_REG_RBP, UC_X86_REG_RSP,
    UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R10, UC_X86_REG_R11,
    UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15,
    UC_X86_REG_RIP, UC_X86_REG_EFLAGS,
)
from unicorn.x86_const import UC_X86_REG_GS_BASE

ELF = r"C:\ps5-derive\kernel-14.22\kernel.elf"
# Unicorn's x86_64 TCG cannot fetch instructions in the high canonical half
# (0xffff...), so the image is uniformly rebased to a low address. RIP-relative
# references stay valid; absolute pointers stored in data do not, and surface
# as logged faults instead of silent misses.
KERNEL_BASE = 0xffffffff80000000
REBASE = 0x4000000000
DELTA = REBASE - KERNEL_BASE
STACK = 0x00007f0000000000
STACK_SIZE = 0x100000
SCRATCH = 0x0000000010000000
SCRATCH_SIZE = 0x100000
SENTINEL = 0x00000000deadbeef
MAP = (r"C:\Users\benso\OneDrive\Documents\Default Project\ps5-1400-bench"
       r"\kernel-recon\kernel-14.22-function-names.tsv")

REGS = {
    "rax": UC_X86_REG_RAX, "rbx": UC_X86_REG_RBX, "rcx": UC_X86_REG_RCX,
    "rdx": UC_X86_REG_RDX, "rsi": UC_X86_REG_RSI, "rdi": UC_X86_REG_RDI,
    "rbp": UC_X86_REG_RBP, "rsp": UC_X86_REG_RSP, "r8": UC_X86_REG_R8,
    "r9": UC_X86_REG_R9, "r10": UC_X86_REG_R10, "r11": UC_X86_REG_R11,
    "r12": UC_X86_REG_R12, "r13": UC_X86_REG_R13, "r14": UC_X86_REG_R14,
    "r15": UC_X86_REG_R15,
}
NAMES = {v: k for k, v in REGS.items()}


def align_down(v, a=0x1000):
    return v & ~(a - 1)


def page_up(v, a=0x1000):
    return (v + a - 1) & ~(a - 1)


class Harness:
    def __init__(self, elf=ELF):
        self.uc = Uc(UC_ARCH_X86, UC_MODE_64)
        self.segments = []
        with open(elf, "rb") as f:
            e = ELFFile(f)
            for seg in e.iter_segments():
                if seg["p_type"] != "PT_LOAD":
                    continue
                va = seg["p_vaddr"] + DELTA
                data = seg.data()
                memsz = seg["p_memsz"]
                base = align_down(va)
                size = page_up(va + memsz - base)
                try:
                    self.uc.mem_map(base, size)
                except Exception:
                    pass
                if data:
                    self.uc.mem_write(va, data)
                self.segments.append((va, va + memsz))
        self.uc.mem_map(STACK, STACK_SIZE)
        self.uc.mem_map(SCRATCH, SCRATCH_SIZE)
        self.uc.mem_map(align_down(SENTINEL), 0x1000)
        # per-CPU area + a fake curthread, for %gs-relative accesses
        self.pcpu = SCRATCH + 0x80000
        self.curthread = SCRATCH + 0x90000
        self.uc.mem_write(self.pcpu, struct.pack("<Q", self.curthread))
        self.uc.reg_write(UC_X86_REG_GS_BASE, self.pcpu)
        self.stubs = {}
        self.fault = None
        self.stop_after = None
        self.sym_addrs = []
        self.sym_names = []
        try:
            rows = []
            with open(MAP, encoding="utf-8", errors="replace") as f:
                for line in f:
                    p = line.split("\t")
                    if len(p) > 1 and p[0].startswith("0x"):
                        rows.append((int(p[0], 16), p[1]))
            rows.sort()
            self.sym_addrs = [r[0] for r in rows]
            self.sym_names = [r[1] for r in rows]
        except FileNotFoundError:
            pass
        uc = self.uc
        uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED |
                    UC_HOOK_MEM_FETCH_UNMAPPED, self._on_bad_mem)
        uc.hook_add(UC_HOOK_CODE, self._on_code)

    def trace(self, start, end, keep=6000):
        """Record executed PCs in [start, end) (kernel vaddrs) for later reading."""
        self._trace = []

        def cb(uc, address, size, user):
            self._trace.append(address - DELTA)
            if len(self._trace) > keep:
                del self._trace[:keep // 2]
        self.uc.hook_add(UC_HOOK_CODE, cb, begin=kaddr(start), end=kaddr(end))

    def trace_tail(self, n=40):
        tr = getattr(self, "_trace", [])
        return [self.resolve(a) for a in tr[-n:]]

    def rebase_data_pointers(self):
        """Add DELTA to kernel pointers stored in data segments.

        Boot-assigned tables (per-CPU stat pointers, lock classes, ...) hold
        absolute kernel addresses that a uniform rebase does not fix. Only
        non-text segments are scanned; text immediate values stay untouched.
        """
        n = 0
        for idx, (va, vend) in enumerate(self.segments):
            if idx == 0:  # executable segment: never rewrite
                continue
            a = va
            while a + 8 <= vend:
                chunk = min(0x10000, (vend - a) & ~7)
                data = bytearray(self.uc.mem_read(a, chunk))
                for off in range(0, chunk, 8):
                    v = int.from_bytes(data[off:off + 8], "little")
                    if KERNEL_BASE <= v < KERNEL_BASE + 0x4100000:
                        data[off:off + 8] = (v + DELTA).to_bytes(8, "little")
                        n += 1
                self.uc.mem_write(a, bytes(data))
                a += chunk
        return n

    def resolve(self, addr):
        if not self.sym_addrs:
            return hex(addr)
        i = bisect.bisect_right(self.sym_addrs, addr) - 1
        if i < 0:
            return hex(addr)
        return f"{self.sym_names[i]}+{addr - self.sym_addrs[i]:#x}"

    def _chain(self, uc):
        sp = uc.reg_read(UC_X86_REG_RSP)
        out = []
        for i in range(0, 0x100, 8):
            try:
                v = int.from_bytes(uc.mem_read(sp + i, 8), "little")
            except Exception:
                break
            if REBASE <= v < REBASE + 0x40000000:
                out.append(self.resolve(v - DELTA))
        return out

    def stub(self, addr, retval):
        """Emulate a callee as returning retval (kernel vaddr)."""
        self.stubs[kaddr(addr)] = retval

    def _on_bad_mem(self, uc, access, address, size, value, user):
        rip = uc.reg_read(UC_X86_REG_RIP)
        kind = {1: "read", 17: "write", 19: "fetch"}.get(access, str(access))
        kaddr = address - DELTA if REBASE <= address < REBASE + 0x40000000 else address
        krip = rip - DELTA if REBASE <= rip < REBASE + 0x40000000 else rip
        regs = " ".join(f"{NAMES[r]}={uc.reg_read(r):#x}" for r in
                        (UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX,
                         UC_X86_REG_RDX, UC_X86_REG_RSI, UC_X86_REG_RDI,
                         UC_X86_REG_RBP, UC_X86_REG_RSP, UC_X86_REG_R14,
                         UC_X86_REG_R15))
        self.fault = (f"FAULT {kind} at pc={krip:#x} addr={kaddr:#x} size={size}\n  {regs}"
                      f"\n  chain: {' <- '.join(self._chain(uc)) or '(none)'}")
        uc.emu_stop()
        return False

    def _on_code(self, uc, address, size, user):
        if address == SENTINEL:
            self.fault = None
            uc.emu_stop()
            return
        if address in self.stubs:
            ret = struct.unpack("<Q", uc.mem_read(uc.reg_read(UC_X86_REG_RSP), 8))[0]
            uc.reg_write(UC_X86_REG_RSP, uc.reg_read(UC_X86_REG_RSP) + 8)
            value = self.stubs[address]
            uc.reg_write(UC_X86_REG_RAX, value(uc) if callable(value) else value)
            uc.reg_write(UC_X86_REG_RIP, ret)

    def call(self, func, regs, stack=None):
        uc = self.uc
        alias = {"eax": "rax", "ebx": "rbx", "ecx": "rcx", "edx": "rdx",
                 "esi": "rsi", "edi": "rdi", "ebp": "rbp", "esp": "rsp"}
        sp = stack if stack is not None else STACK + STACK_SIZE - 0x1000
        uc.reg_write(UC_X86_REG_RSP, sp)
        # sentinel return address
        uc.mem_write(sp, struct.pack("<Q", SENTINEL))
        for name, val in regs.items():
            uc.reg_write(REGS[alias.get(name, name)], val)
        try:
            uc.emu_start(kaddr(func), SENTINEL, count=2000000)
        except UcError:
            if not self.fault:
                raise
        rax = uc.reg_read(UC_X86_REG_RAX)
        return rax

    def read(self, addr, size):
        return self.uc.mem_read(addr, size)

    def write(self, addr, data):
        self.uc.mem_write(addr, data)


def parse_regs(s):
    out = {}
    alias = {"eax": "rax", "ebx": "rbx", "ecx": "rcx", "edx": "rdx",
             "esi": "rsi", "edi": "rdi", "ebp": "rbp", "esp": "rsp",
             "r8d": "r8", "r9d": "r9", "r10d": "r10", "r11d": "r11",
             "r12d": "r12", "r13d": "r13", "r14d": "r14", "r15d": "r15"}
    if not s:
        return out
    for part in s.split(","):
        k, v = part.split("=")
        k = k.strip()
        out[alias.get(k, k)] = int(v, 0)
    return out


def kaddr(a):
    """Translate a kernel virtual address into the rebased image range."""
    return a + DELTA if a >= KERNEL_BASE else a


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--func", required=True)
    ap.add_argument("--regs", default="")
    ap.add_argument("--stub", action="append", default=[],
                    help="addr=retval (callee emulated as returning retval)")
    ap.add_argument("--dump", default="", help="addr:size hex dump after the call")
    args = ap.parse_args()
    h = Harness()
    for s in args.stub:
        a, v = s.split("=")
        h.stubs[kaddr(int(a, 0))] = int(v, 0)
    rax = h.call(int(args.func, 0), parse_regs(args.regs))
    if h.fault:
        print(h.fault)
        return 1
    print(f"returned rax={rax:#x}")
    if args.dump:
        a, sz = args.dump.split(":")
        data = bytes(h.read(kaddr(int(a, 0)), int(sz, 0)))
        for i in range(0, len(data), 16):
            chunk = data[i:i + 16]
            print(f"{int(a,0)+i:#010x}  {chunk.hex(' ')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
