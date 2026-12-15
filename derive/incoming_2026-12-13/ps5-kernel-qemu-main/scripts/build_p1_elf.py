#!/usr/bin/env python3
"""Build a minimal static FreeBSD/Orbis x86-64 ELF (OSABI=9) for PID 1 test.

The program prints an ASCII PlayStation logo followed by
"ORBIS PID 1 ALIVE!" to debugcon (I/O port 0x402), then paints the same
logo into the VGA text buffer at 0xB8000 (white on blue) and spins.
I/O uses `out` because the test enters ring 3 with IOPL=3
(RFLAGS 0x3002); no syscall/MSR setup is required.
"""
import os, struct
from keystone import Ks, KS_ARCH_X86, KS_MODE_64

BASE = 0x70000000
ENTRY = 0x70001000

LOGO_LINES = [
    "@@@@                  ",
    "             @@@@@@@@@@            ",
    "             @@@@@@ @@@@@@         ",
    "             @@@@@@  @@@@@@        ",
    "             @@@@@@  @@@@@@        ",
    "             @@@@@@  @@@@@@        ",
    "             @@@@@@  @@@@@@        ",
    "             @@@@@@  @@@@@         ",
    "        @@@@ @@@@@@                ",
    "   @@@@@@@@@ @@@@@@ @@@@@@@@@@@@@@ ",
    "@@@@@@@      @@@@@@ @@      @@@@@@@",
    " @@@@@@@@@@@ @@@@@@   @@@@@@@@@@   ",
    "             @@@@@@ @@@@@@@     @  ",
    "                @@@ @          @@@ ",
]
MSG = ("\n".join(LOGO_LINES) + "\n\nORBIS PID 1 ALIVE!\n").encode('ascii')

# VGA stream: 0x01 means "next text row"; other bytes are drawn as chars.
VGA_LINES = LOGO_LINES + ["", "ORBIS PID 1 ALIVE!"]
VGA = b'\x01'.join(line.encode('ascii') for line in VGA_LINES) + b'\x01'

ASM = f"""
    mov dx, 0x402
    lea rsi, [rip + msg]
    mov ecx, {len(MSG)}
    cld
print_loop:
    lodsb
    out dx, al
    loop print_loop
    mov rdi, 0xb8000
    mov ecx, 2000
    mov ax, 0x1f20
    rep stosw
    lea rsi, [rip + vga]
    mov r8, 0xb8140
    mov rdi, r8
    mov ecx, {len(VGA)}
vga_loop:
    lodsb
    cmp al, 1
    je vga_nl
    stosb
    mov al, 0x1f
    stosb
    jmp vga_next
vga_nl:
    add r8, 160
    mov rdi, r8
vga_next:
    loop vga_loop
hang:
    jmp hang
msg:
    .byte {','.join(str(b) for b in MSG)}, 0
vga:
    .byte {','.join(str(b) for b in VGA)}, 0
"""

ks = Ks(KS_ARCH_X86, KS_MODE_64)
enc, _ = ks.asm(ASM, ENTRY)
code = bytes(enc)

# ELF64 header + one RWX PT_LOAD; code at file offset 0x1000 => VA 0x70001000
code_off = 0x1000
ident = b'\x7fELF' + bytes([2, 1, 1, 9, 0]) + b'\x00' * 7
ehdr = struct.pack('<16sHHIQQQIHHHHHH', ident, 2, 62, 1, ENTRY, 0x40, 0, 0,
                   0x40, 0x38, 1, 0, 0, 0)
phdr = struct.pack('<IIQQQQQQ', 1, 7, 0, BASE, BASE, code_off + len(code),
                   code_off + len(code), 0x1000)
out = bytearray(ehdr + phdr)
out += b'\x00' * (code_off - len(out))
out += code
os.makedirs('userland', exist_ok=True)
path = 'userland/pid1.elf'
open(path, 'wb').write(out)
print(f'built {path}: {len(out)} bytes, entry=0x{ENTRY:x}, osabi=9, '
      f'code={len(code)}B (serial {len(MSG)}B + vga {len(VGA)}B)')
