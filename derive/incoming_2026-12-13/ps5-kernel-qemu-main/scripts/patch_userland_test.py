#!/usr/bin/env python3
"""EXPERIMENTAL / NON-DESTRUCTIVE test patch: break the post-SYSINIT barrier.

Does NOT touch build_kernel.py or the shipped image. Reads
wp3_boot/kernel_raw.bin and writes wp3_boot/kernel_raw.userland.bin.

What it does:
  * replaces the barrier function entry 0x9E92AA50 with a jump to a cave;
  * the cave marks proc0 as PID 1, sets U/S on the identity-map pages for
    virtual 0x400000, builds an IRETQ frame (user CS/SS, RFLAGS IOPL=3)
    and jumps to the ELF entry at 0x401000 in ring 3.
  * the ELF is loaded by QEMU with `-device loader,file=userland/pid1.elf,addr=0x400000`.
"""
import hashlib, sys
from keystone import Ks, KS_ARCH_X86, KS_MODE_64

KTEXT = 0x9E3F0000
BASE = 'wp3_boot/kernel_raw.bin'
OUT = 'wp3_boot/kernel_raw.userland.bin'
BASE_MD5 = '520808c90b58241f454baeae0db0c8cc'
BARRIER = 0x9E92AA50
CAVE = 0x9E40013F          # verify pristine CC
EMBED = 0x9E415183         # 0x1100 pristine CC: embedded userland ELF image
PROC0 = 0xFFFFFFFFA1978EF8
P_PID_OFF = 0xBC           # struct proc: p_state @0xb8, p_pid @0xbc
USER_CS, USER_SS = 0x43, 0x3B
USER_RFLAGS = 0x3002       # IOPL=3, IF=1 -> ring3 may `out 0x402`
USER_RIP = 0x70001000
USER_RSP = 0x500000

img = bytearray(open(BASE, 'rb').read())
assert len(img) == 65224704, len(img)
assert hashlib.md5(img).hexdigest() == BASE_MD5, 'unexpected base image'

# caves must be pristine
cave_off = CAVE - KTEXT
assert all(b == 0xCC for b in img[cave_off:cave_off + 0x180]), 'cave not pristine'
embed_off = EMBED - KTEXT
assert all(b == 0xCC for b in img[embed_off:embed_off + 0x2000]), 'embed area not pristine'
elf = open('userland/pid1.elf', 'rb').read()
assert len(elf) <= 0x2000, len(elf)
img[embed_off:embed_off + len(elf)] = elf

QF = (len(elf) + 7) // 8

ks = Ks(KS_ARCH_X86, KS_MODE_64)
ASM = f"""
    movabs rdi, 0xffff8e7700500000
    mov esi, 0x1000
    movabs rax, 0xffffffff9e648ff0
    call rax
    movabs rdi, 0xffff8e7700510000
    mov esi, 0x1000
    movabs rax, 0xffffffff9e648ff0
    call rax
    movabs rdi, 0xffff8e7700520000
    mov esi, 0x1000
    movabs rax, 0xffffffff9e648ff0
    call rax
    mov rax, cr3
    movabs rdx, 0xfffffffffffff000
    and rax, rdx
    movabs rdx, 0xffff8e7700000000
    add rax, rdx
    mov qword ptr [rax], 0x500007
    movabs rax, 0xffff8e7700500000
    mov qword ptr [rax], 0x510007
    movabs rax, 0xffff8e7700500008
    mov qword ptr [rax], 0x510007
    movabs rax, 0xffff8e7700510000
    mov qword ptr [rax], 0x520007
    movabs rax, 0xffff8e77005205c0
    mov qword ptr [rax], 0xb8017
    movabs rax, 0xffff8e7700510010
    mov qword ptr [rax], 0x400087
    movabs rax, 0xffff8e7700510c00
    mov qword ptr [rax], 0x70000087
    mov rax, cr3
    mov cr3, rax
    movabs rax, {PROC0:#x}
    mov dword ptr [rax + {P_PID_OFF:#x}], 1
    cld
    movabs rsi, 0x{EMBED | 0xffffffff00000000:x}
    movabs rdi, 0xffff8e7770000000
    mov ecx, {QF}
    rep movsq
    push {USER_SS:#x}
    push {USER_RSP:#x}
    push {USER_RFLAGS:#x}
    push {USER_CS:#x}
    push {USER_RIP:#x}
    iretq
"""
enc, _ = ks.asm(ASM, CAVE)
code = bytes(enc)
assert len(code) <= 0x180, len(code)
img[cave_off:cave_off + len(code)] = code

# hook barrier entry: 5-byte E9 + 3 NOPs over the original prologue
rel = CAVE - (BARRIER + 5)
site = bytes(img[BARRIER - KTEXT:BARRIER - KTEXT + 8])
assert site == bytes.fromhex('554889e541574156'), site.hex()
img[BARRIER - KTEXT:BARRIER - KTEXT + 8] = b'\xe9' + rel.to_bytes(4, 'little', signed=True) + b'\x90' * 3

open(OUT, 'wb').write(img)
print(f'wrote {OUT}: {len(img)} bytes, md5 {hashlib.md5(img).hexdigest()}')
print(f'cave {CAVE:#x} {len(code)}B, hook {BARRIER:#x}->0x{CAVE:x}, user entry 0x{USER_RIP:x}')
