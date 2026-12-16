#!/usr/bin/env python3
"""Boot the 13.60 live kernel dump under QEMU as far as it will go.

There is no assembler on this machine, so the 32-bit multiboot stub is emitted
as raw machine code by this script, wrapped in a multiboot ELF together with
the kernel image.

Layout (physical):
  0x00100000  stub (multiboot header + 32-bit entry + 64-bit entry)
  0x00020000  page tables (PML4/PDPT/PD, 2 MiB pages)
  0x00030000  stack
  0x10000000  kernel image (the 103 MB live dump)

  The kernel's real virtual base (recovered from the sysent pointers) is
  mapped 1:1 onto the physical image, so absolute pointers inside the kernel
  are correct. The stub identity-maps low memory, enters long mode and jumps
  to the kernel base.

usage: qemu_march.py [--base 0xffffffff9e3f0000] [--entry-off 0]
                     [--dump PATH] [--out DIR] [--run]
"""
import argparse
import struct

DUMP = r"C:\ps5-derive\kernel-13.60\kernel-13.60-live.bin"
QEMU = r"C:\Users\benso\qemu\qemu-system-x86_64.exe"
KERNEL_PHYS = 0x10000000
KERNEL_LIMIT = 0  # 0 = whole dump
STUB_PHYS = 0x100000
PML4, PDPT, PD0, PDK = 0x20000, 0x21000, 0x22000, 0x23000
STACK32 = 0x30000
STACK64 = 0x31000
CODE64 = STUB_PHYS + 0x800


def align_down(v, a):
    return v & ~(a - 1)


def page_up(v, a):
    return (v + a - 1) & ~(a - 1)


class Asm:
    def __init__(self):
        self.b = bytearray()

    def raw(self, *bs):
        for x in bs:
            self.b.append(x)
        return self

    def emit(self, data):
        self.b += data
        return self

    def u32(self, v):
        self.b += struct.pack("<I", v & 0xffffffff)
        return self

    def u64(self, v):
        self.b += struct.pack("<Q", v & 0xffffffffffffffff)
        return self

    def u16(self, v):
        self.b += struct.pack("<H", v & 0xffff)
        return self

    def mov_esp_imm(self, v):
        return self.raw(0xBC).u32(v)

    def mov_eax_imm(self, v):
        return self.raw(0xB8).u32(v)

    def mov_ecx_imm(self, v):
        return self.raw(0xB9).u32(v)

    def mov_edi_imm(self, v):
        return self.raw(0xBF).u32(v)

    def xor_eax_eax(self):
        return self.raw(0x31, 0xC0)

    def rep_stosd(self):
        return self.raw(0xF3, 0xAB)

    def store_mem_imm32(self, addr, val):
        # mov dword ptr [addr], imm32
        return self.raw(0xC7, 0x05).u32(addr).u32(val)

    def mov_eax_cr0(self):
        return self.raw(0x0F, 0x20, 0xC0)

    def mov_cr0_eax(self):
        return self.raw(0x0F, 0x22, 0xC0)

    def mov_eax_cr3(self):
        return self.raw(0x0F, 0x20, 0xD8)

    def mov_cr3_eax(self):
        return self.raw(0x0F, 0x22, 0xD8)

    def mov_eax_cr4(self):
        return self.raw(0x0F, 0x20, 0xE0)

    def mov_cr4_eax(self):
        return self.raw(0x0F, 0x22, 0xE0)

    def or_eax_imm(self, v):
        return self.raw(0x0D).u32(v)

    def rdmsr(self):
        return self.raw(0x0F, 0x32)

    def wrmsr(self):
        return self.raw(0x0F, 0x30)

    def lgdt_mem(self, addr):
        return self.raw(0x0F, 0x01, 0x15).u32(addr)

    def jmp_far32(self, off, sel):
        return self.raw(0xEA).u32(off).u16(sel)

    def mov_ax_imm(self, v):
        return self.raw(0x66, 0xB8).u16(v)

    def mov_seg(self, which, from_ax=True):
        # mov ds/es/ss, ax family
        op = {"ds": 0xD8, "es": 0xC0, "ss": 0xD0, "fs": 0xE0, "gs": 0xE8}[which]
        return self.raw(0x8E, op)

    def mov_rax_imm64(self, v):
        return self.raw(0x48, 0xB8).u64(v)

    def mov_rsp_imm64(self, v):
        return self.raw(0x48, 0xBC).u64(v)

    def jmp_rax(self):
        return self.raw(0xFF, 0xE0)

    def cli(self):
        return self.raw(0xFA)

    def marker(self, ch):
        # mov dx, 0xe9; mov al, ch; out dx, al  (QEMU debug console)
        return self.raw(0xBA, 0xE9, 0x00, 0xB0, ord(ch), 0xEE)

    def hlt(self):
        return self.raw(0xF4)


def build_stub(kernel_base, span=256 << 20):
    a = Asm()
    # ---- multiboot header (magic, flags=0, checksum) ----
    a.u32(0x1BADB002).u32(0).u32(-(0x1BADB002) & 0xffffffff)
    entry32 = STUB_PHYS + len(a.b)
    # ---- 32-bit entry (entered by the bios stub, flat protected mode) ----
    a.cli()
    a.marker("1")  # entered the 32-bit stub
    a.mov_ax_imm(0x10)
    a.mov_seg("ds")
    a.mov_seg("es")
    a.mov_seg("ss")
    a.mov_esp_imm(STACK32)
    # zero page tables: 4 x 4 KiB from PML4
    a.xor_eax_eax()
    a.mov_edi_imm(PML4)
    a.mov_ecx_imm(4 * 1024 // 4)
    a.rep_stosd()
    # identity map 0..1 GiB with 2 MiB pages
    a.store_mem_imm32(PML4 + 0, PDPT | 0x3)
    a.store_mem_imm32(PDPT + 0, PD0 | 0x3)
    for i in range(512):
        a.store_mem_imm32(PD0 + i * 8, (i << 21) | 0x83)
    # map kernel VA window onto the physical image
    pml4_i = (kernel_base >> 39) & 0x1FF
    pdpt_i = (kernel_base >> 30) & 0x1FF
    pd_i = (kernel_base >> 21) & 0x1FF
    a.store_mem_imm32(PML4 + pml4_i * 8, PDPT | 0x3)
    a.store_mem_imm32(PDPT + pdpt_i * 8, PDK | 0x3)
    # map the loaded span from the kernel base on
    for i in range(span >> 21):
        idx = pd_i + i
        if idx < 512:
            a.store_mem_imm32(PDK + idx * 8, (KERNEL_PHYS + (i << 21)) | 0x83)
    # enable PAE, load PML4, enable long mode, enable paging
    a.mov_eax_cr4()
    a.or_eax_imm(0x20)
    a.mov_cr4_eax()
    a.mov_eax_imm(PML4)
    a.mov_cr3_eax()
    a.mov_ecx_imm(0xC0000080)
    a.rdmsr()
    a.or_eax_imm(0x100)
    a.wrmsr()
    a.mov_eax_cr0()
    a.or_eax_imm(0x80000000)
    a.mov_cr0_eax()
    a.marker("2")  # paging enabled
    # GDT load (address patched below) and far jump into 64-bit code
    lgdt_pos = len(a.b) + 3
    a.lgdt_mem(0)
    jmp_pos = len(a.b) + 1
    a.jmp_far32(0, 0x8)
    # ---- 64-bit entry ----
    while len(a.b) % 16:
        a.raw(0x90)
    code64 = STUB_PHYS + len(a.b)
    a.mov_ax_imm(0x10)
    a.mov_seg("ds")
    a.mov_seg("es")
    a.mov_seg("ss")
    a.marker("3")  # in long mode
    a.mov_rsp_imm64(STACK64)
    a.mov_rax_imm64(kernel_base)
    a.marker("4")  # about to jump into the kernel
    a.jmp_rax()
    # ---- GDT + descriptor ----
    while len(a.b) % 16:
        a.raw(0x90)
    gdt = STUB_PHYS + len(a.b)
    a.u64(0)
    a.u64(0x00AF9A000000FFFF)   # 64-bit code
    a.u64(0x00CF92000000FFFF)   # data
    desc = STUB_PHYS + len(a.b)
    a.u16(0x17)                # limit
    a.u32(gdt)                 # base (32-bit form, fine before long mode)
    # patch the placeholders
    a.b[lgdt_pos:lgdt_pos + 4] = struct.pack("<I", desc)
    a.b[jmp_pos:jmp_pos + 4] = struct.pack("<I", code64)
    return bytes(a.b), entry32


def build_gdt_bin():
    """GDT at 0x1000 plus a 16-bit-mode descriptor at 0x1040 (limit + base24)."""
    b = bytearray(0x100)
    struct.pack_into("<Q", b, 0x00, 0)
    struct.pack_into("<Q", b, 0x08, 0x00CF9A000000FFFF)  # 32-bit code
    struct.pack_into("<Q", b, 0x10, 0x00CF92000000FFFF)  # data
    struct.pack_into("<H", b, 0x40, 0x17)                # limit
    b[0x42:0x45] = struct.pack("<I", 0x1000)[:3]         # base24
    return bytes(b)


def build_bios_rom(entry=STUB_PHYS):
    """16-bit entry ROM loaded at 0xffff0000: reset vector -> protected mode
    -> far jump to the 32-bit stub at 1 MiB. Padded to 64 KiB so the reset
    vector (f000:fff0) lands at file offset 0xfff0."""
    rom = bytearray(0x10000)
    code = bytearray()
    # lgdt [0x1040]  (GDT in low memory; 16-bit addressing)
    code += bytes([0x0F, 0x01, 0x16, 0x40, 0x10])
    code += bytes([0x66, 0x0F, 0x20, 0xC0])              # mov eax, cr0
    code += bytes([0x66, 0x0D, 0x01, 0x00, 0x00, 0x00])  # or eax, 1
    code += bytes([0x66, 0x0F, 0x22, 0xC0])              # mov cr0, eax
    # jmp far 0x08:<entry>
    code += bytes([0x66, 0xEA]) + struct.pack("<I", entry) + struct.pack("<H", 0x08)
    rom[0:len(code)] = code
    # reset vector: jmp near to offset 0
    rom[0xfff0:0xfff3] = bytes([0xE9, 0x0D, 0x00])
    return bytes(rom)


def build_elf(stub, entry, kernel_path, out_path):
    kernel = open(kernel_path, "rb").read()
    if KERNEL_LIMIT:
        kernel = kernel[:KERNEL_LIMIT]
    # ELF32 container (multiboot only loads 32-bit ELF); the stub itself
    # switches to long mode. p_vaddr == p_paddr so either loader path works.
    ehsize, phentsize = 52, 32
    phoff = ehsize
    stub_off = 0x1000
    kernel_off = page_up(stub_off + len(stub), 0x1000)
    entry_v = STUB_PHYS + entry  # entry inside the stub segment
    hdr = bytearray()
    hdr += b"\x7fELF" + bytes([1, 1, 1, 0]) + bytes(8)
    hdr += struct.pack("<HHIIIIIHHHHHH", 2, 3, 1, entry_v, phoff, 0, 0,
                       ehsize, phentsize, 2, 0, 0, 0)
    ph = struct.pack("<IIIIIIII", 1, stub_off, STUB_PHYS, STUB_PHYS,
                     len(stub), len(stub), 7, 0x1000)
    ph += struct.pack("<IIIIIIII", 1, kernel_off, KERNEL_PHYS, KERNEL_PHYS,
                      len(kernel), len(kernel), 7, 0x200000)
    with open(out_path, "wb") as f:
        f.write(hdr)
        f.write(ph)
        f.seek(stub_off)
        f.write(stub)
        f.seek(kernel_off)
        f.write(kernel)
    return out_path


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", type=lambda s: int(s, 0), default=0xffffffff9e3f0000)
    ap.add_argument("--entry-off", type=lambda s: int(s, 0), default=0)
    ap.add_argument("--dump", default=DUMP)
    ap.add_argument("--out", default=r"C:\Users\benso\AppData\Local\Temp\opencode\qemu-march")
    ap.add_argument("--mem", type=int, default=384)
    ap.add_argument("--limit", type=lambda x: int(x, 0), default=0)
    ap.add_argument("--run", action="store_true")
    args = ap.parse_args()
    import os
    os.makedirs(args.out, exist_ok=True)
    global KERNEL_LIMIT
    KERNEL_LIMIT = args.limit
    kernel_entry = args.base + args.entry_off
    span = args.limit if args.limit else (256 << 20)
    stub, entry32 = build_stub(kernel_entry, span)
    bios = os.path.join(args.out, "bios.bin")
    stubf = os.path.join(args.out, "stub.bin")
    kernf = os.path.join(args.out, "kernel.bin")
    open(bios, "wb").write(build_bios_rom(entry32))
    gdtf = os.path.join(args.out, "gdt.bin")
    open(gdtf, "wb").write(build_gdt_bin())
    open(stubf, "wb").write(stub)
    kernel = open(args.dump, "rb").read()
    if args.limit:
        kernel = kernel[:args.limit]
    open(kernf, "wb").write(kernel)
    print(f"stub {len(stub)} bytes, entry {entry32:#x}, kernel entry {kernel_entry:#x}")
    if args.run:
        import subprocess
        log = os.path.join(args.out, "qemu.log")
        cmd = [QEMU, "-machine", "pc", "-m", str(args.mem), "-cpu", "qemu64",
               "-bios", bios,
               "-device", f"loader,file={gdtf},addr=0x1000",
               "-device", f"loader,file={stubf},addr={STUB_PHYS:#x}",
               "-device", f"loader,file={kernf},addr={KERNEL_PHYS:#x}",
               "-display", "none", "-serial", "file:" + os.path.join(args.out, "serial.log"),
               "-debugcon", "file:" + os.path.join(args.out, "debug.log"),
               "-global", "isa-debugcon.iobase=0xe9",
               "-d", "int,cpu_reset,guest_errors", "-D", log, "-no-reboot"]
        print("running:", " ".join(cmd))
        try:
            r = subprocess.run(cmd, timeout=30, capture_output=True, text=True)
            rc, err = r.returncode, (r.stderr or "")
        except subprocess.TimeoutExpired as exc:
            rc = "timeout"
            err = (exc.stderr or b"").decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        print("qemu exit:", rc)
        print("debugcon:", err.strip()[-400:])
        for name in ("debug.log", "serial.log", "qemu.log"):
            p = os.path.join(args.out, name)
            try:
                data = open(p, "rb").read()
            except OSError:
                continue
            print(f"--- {name} ({len(data)} bytes) ---")
            print(data[-3000:].decode("utf-8", "replace"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
