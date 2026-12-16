#!/usr/bin/env python3
"""Boot the 13.60 live kernel dump under QEMU as far as it will go.

There is no assembler on this machine, so the 32-bit multiboot stub is emitted
as raw machine code by this script, wrapped in a multiboot ELF together with
the kernel image.

Layout (physical):
  0x00100000  stub (multiboot header + 32-bit entry + 64-bit entry)
  0x00020000  page tables (PML4/PDPT/PD, 2 MiB pages)
  0x00030000  stack
  0x04000000  kernel image (the 103 MB live dump; must fit in guest RAM)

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
KERNEL_PHYS = 0x04000000  # must fit inside guest RAM (-m); 64 MiB is safe
KERNEL_LIMIT = 0  # 0 = whole dump
STUB_PHYS = 0x100000
PML4, PDPT, PD0, PDK = 0x20000, 0x21000, 0x22000, 0x23000
PD2 = 0x24000  # DMAP page directories (4 x 4 KiB: PD2..PD5)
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


def build_stub(kernel_base, kernel_entry, span=256 << 20):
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
    # zero page tables: 9 x 4 KiB from PML4 (PML4, PDPT, PD0, PDK, PD2..PD6)
    a.xor_eax_eax()
    a.mov_edi_imm(PML4)
    a.mov_ecx_imm(9 * 1024 * 4 // 4)
    a.rep_stosd()
    # identity map 0..1 GiB with 2 MiB pages
    a.store_mem_imm32(PML4 + 0, PDPT | 0x3)
    a.store_mem_imm32(PDPT + 0, PD0 | 0x3)
    for i in range(512):
        a.store_mem_imm32(PD0 + i * 8, (i << 21) | 0x83)
    # map kernel VA window onto the physical image. A 2 MiB page at PD index
    # pd_i covers VA from pd_i<<21, so shift the physical base down by the
    # kernel base's offset inside its page: VA=kernel_base -> phys=KERNEL_PHYS.
    pml4_i = (kernel_base >> 39) & 0x1FF
    pdpt_i = (kernel_base >> 30) & 0x1FF
    pd_i = (kernel_base >> 21) & 0x1FF
    off_in_page = kernel_base & 0x1FFFFF
    a.store_mem_imm32(PML4 + pml4_i * 8, PDPT | 0x3)
    a.store_mem_imm32(PDPT + pdpt_i * 8, PDK | 0x3)
    # map the loaded span from the kernel base on
    for i in range(span >> 21):
        idx = pd_i + i
        if idx < 512:
            phys = KERNEL_PHYS - off_in_page + (i << 21)
            a.store_mem_imm32(PDK + idx * 8, phys | 0x83)
    # map the KERNBASE window (0xffffffff80000000) 1:1 onto low physical
    # memory: the kernel expects the loader's preload metadata at
    # KERNBASE + modulep. With modulep=0 this reads physical 0, which is
    # zero-filled -> an empty metadata chain.
    kbase_va = 0xffffffff80000000
    k_pml4_i = (kbase_va >> 39) & 0x1FF
    k_pdpt_i = (kbase_va >> 30) & 0x1FF
    k_pd_i = (kbase_va >> 21) & 0x1FF
    a.store_mem_imm32(PML4 + k_pml4_i * 8, PDPT | 0x3)
    a.store_mem_imm32(PDPT + k_pdpt_i * 8, PDK | 0x3)
    for i in range(8):  # 16 MiB of low memory
        a.store_mem_imm32(PDK + (k_pd_i + i) * 8, (i << 21) | 0x83)
    # map the DMAP window identity for 0..4 GiB: the kernel reaches RAM and
    # device registers (local APIC at 0xfee00000, IOAPIC, HPET) through it
    dmap_va = 0xffff8e7700000000
    d_pml4_i = (dmap_va >> 39) & 0x1FF
    d_pdpt_i = (dmap_va >> 30) & 0x1FF
    a.store_mem_imm32(PML4 + d_pml4_i * 8, PDPT | 0x3)
    for j in range(4):
        pd_base = PD2 + j * 0x1000
        a.store_mem_imm32(PDPT + (d_pdpt_i + j) * 8, pd_base | 0x3)
        for i in range(512):
            a.store_mem_imm32(pd_base + i * 8, ((j << 30) + (i << 21)) | 0x83)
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
    a.mov_rax_imm64(kernel_entry)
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
    global KERNEL_LIMIT, KERNEL_PHYS
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", type=lambda s: int(s, 0), default=0xffffffff9e3f0000)
    ap.add_argument("--entry-off", type=lambda s: int(s, 0), default=0)
    ap.add_argument("--dump", default=DUMP)
    ap.add_argument("--out", default=r"C:\Users\benso\AppData\Local\Temp\opencode\qemu-march")
    ap.add_argument("--mem", type=int, default=384)
    ap.add_argument("--limit", type=lambda x: int(x, 0), default=0)
    ap.add_argument("--kernel-phys", type=lambda x: int(x, 0), default=KERNEL_PHYS)
    ap.add_argument("--patch", action="append", default=[], metavar="VA=VALUE",
                    help="patch an 8-byte kernel value in the loaded image, e.g. 0x9f99b098=0 "
                         "(repeatable; VA must be inside the loaded span)")
    ap.add_argument("--patch-bytes", action="append", default=[], metavar="VA=HEX",
                    help="patch arbitrary bytes at a VA (hex string), e.g. 0x9e511eb0=31c0c3 "
                         "(repeatable)")
    ap.add_argument("--stub-vmmcall", action="store_true",
                    help="replace every vmmcall (0f 01 d9) with xor eax,eax; nop - "
                         "the PS5 hypervisor does not exist under QEMU")
    ap.add_argument("--trace", action="store_true",
                    help="include in_asm in the QEMU log")
    ap.add_argument("--cpu", default="EPYC-Rome",
                    help="QEMU CPU model (the PS5 is Zen 2; qemu64 lacks BMI2)")
    ap.add_argument("--monitor-port", type=int, default=4444,
                    help="TCP HMP monitor port; used to quit QEMU cleanly so logs flush (0 = off)")
    ap.add_argument("--run", action="store_true")
    args = ap.parse_args()
    import os
    os.makedirs(args.out, exist_ok=True)
    KERNEL_LIMIT = args.limit
    kernel_entry = args.base + args.entry_off
    # 2 MiB pages force the physical base to share the image base's offset
    # within its page, so VA=kernel_base lands exactly on file byte 0.
    off_in_page = args.base & 0x1FFFFF
    KERNEL_PHYS = (args.kernel_phys & ~0x1FFFFF) | off_in_page
    span = (args.limit if args.limit else (256 << 20)) + off_in_page
    stub, entry32 = build_stub(args.base, kernel_entry, span)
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
    kernel = bytearray(kernel)
    for spec in args.patch:
        va_s, val_s = spec.split("=", 1)
        va, val = int(va_s, 0), int(val_s, 0)
        off = va - args.base
        if not 0 <= off <= len(kernel) - 8:
            raise SystemExit(f"patch {spec}: VA outside the loaded image (offset {off:#x})")
        kernel[off:off + 8] = val.to_bytes(8, "little")
        print(f"patched {va:#x} (file off {off:#x}) = {val:#x}")
    for spec in args.patch_bytes:
        va_s, hex_s = spec.split("=", 1)
        va = int(va_s, 0)
        data = bytes.fromhex(hex_s)
        off = va - args.base
        if not 0 <= off <= len(kernel) - len(data):
            raise SystemExit(f"patch-bytes {spec}: VA outside the loaded image (offset {off:#x})")
        kernel[off:off + len(data)] = data
        print(f"patched {len(data)} bytes at {va:#x} (file off {off:#x})")
    if args.stub_vmmcall:
        n = 0
        i = kernel.find(b"\x0f\x01\xd9")
        while i >= 0:
            kernel[i:i + 3] = b"\x31\xc0\x90"
            n += 1
            i = kernel.find(b"\x0f\x01\xd9", i + 3)
        print(f"stubbed {n} vmmcall sites")
    open(kernf, "wb").write(bytes(kernel))
    print(f"stub {len(stub)} bytes, entry {entry32:#x}, kernel entry {kernel_entry:#x}")
    if args.run:
        import socket
        import subprocess
        import time
        log = os.path.join(args.out, "qemu.log")
        cmd = [QEMU, "-machine", "pc", "-m", str(args.mem), "-cpu", args.cpu,
               "-bios", bios,
               "-device", f"loader,file={gdtf},addr=0x1000",
               "-device", f"loader,file={stubf},addr={STUB_PHYS:#x}",
               "-device", f"loader,file={kernf},addr={KERNEL_PHYS:#x}",
               "-display", "none", "-serial", "file:" + os.path.join(args.out, "serial.log"),
               "-debugcon", "file:" + os.path.join(args.out, "debug.log"),
               "-global", "isa-debugcon.iobase=0xe9",
               "-d", "in_asm,int,cpu_reset,guest_errors" if args.trace else "int,cpu_reset,guest_errors",
               "-D", log, "-no-reboot"]
        if args.monitor_port:
            cmd += ["-monitor", f"tcp:127.0.0.1:{args.monitor_port},server,nowait"]
        print("running:", " ".join(cmd))
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            proc.wait(timeout=30)
            rc = proc.returncode
        except subprocess.TimeoutExpired:
            rc = "timeout"
            if args.monitor_port:
                # Send HMP 'quit' so QEMU exits normally and flushes its log.
                try:
                    s = socket.create_connection(("127.0.0.1", args.monitor_port), timeout=5)
                    time.sleep(1.0)
                    s.recv(65536)
                    s.sendall(b"quit\n")
                    s.close()
                except OSError as exc:
                    print("monitor quit failed:", exc)
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        print("qemu exit:", rc)
        for name in ("debug.log", "serial.log", "qemu.log"):
            p = os.path.join(args.out, name)
            try:
                data = open(p, "rb").read()
            except OSError:
                continue
            print(f"--- {name} ({len(data)} bytes) ---")
            text = data[-3000:].decode("utf-8", "replace")
            print(text.encode("ascii", "backslashreplace").decode("ascii"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
