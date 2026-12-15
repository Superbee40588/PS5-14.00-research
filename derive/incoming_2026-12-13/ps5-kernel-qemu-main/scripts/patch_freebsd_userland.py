#!/usr/bin/env python3
"""Test patch: enter ring 3 with a REAL FreeBSD /rescue ELF injected by GDB.

Reads the shipped kernel image, writes wp3_boot/kernel_raw.freebsd.bin.
The kernel side only:
  * builds a user page-table tree covering 0x70000000..0x71800000,
  * maps a user stack page at 0x500000,
  * seeds argc/argv/envp/auxv,
  * sets proc0 p_pid = 1,
  * IRETQ to 0x70724540 (FreeBSD /rescue entry relocated by +0x70000000
    against its base vaddr 0x200000).
The ELF bytes themselves are written by GDB (see gdb/inject_freebsd.py).
"""
import hashlib
from keystone import Ks, KS_ARCH_X86, KS_MODE_64

KTEXT = 0x9E3F0000
BASE = 'wp3_boot/kernel_raw.bin'
OUT = 'wp3_boot/kernel_raw.freebsd.bin'
BASE_MD5 = '520808c90b58241f454baeae0db0c8cc'
BARRIER = 0x9E92AA50
CAVE = 0x9E40361B
USER_CS, USER_SS = 0x43, 0x3B
USER_RFLAGS = 0x3002
USER_RIP = 0x70524540
USER_RSP = 0x500000

img = bytearray(open(BASE, 'rb').read())
assert len(img) == 65224704, len(img)
assert hashlib.md5(img).hexdigest() == BASE_MD5, 'unexpected base image'
cave_off = CAVE - KTEXT
assert all(b == 0xCC for b in img[cave_off:cave_off + 0x400]), 'cave not pristine'

def qwords(s, n=3):
    b = s.encode() + b'\x00'
    b += b'\x00' * ((len(b) + 7) // 8 * 8 - len(b))
    return [int.from_bytes(b[i:i+8], 'little') for i in range(0, min(len(b), 8*n), 8)]

Q0 = qwords('/rescue/echo', 2)
Q1 = qwords('HELLO_FROM_FREEBSD', 3)
Q0_0, Q0_1 = Q0
Q1_0, Q1_1, Q1_2 = Q1

ASM = f"""
    movabs rdi, 0xffff8e7700520000
    mov esi, 0x1000
    movabs rax, 0xffffffff9e648ff0
    call rax
    movabs rdi, 0xffff8e7700510000
    mov esi, 0x1000
    movabs rax, 0xffffffff9e648ff0
    call rax
    mov rax, cr3
    movabs rdx, 0xfffffffffffff000
    and rax, rdx
    movabs rdx, 0xffff8e7700000000
    add rax, rdx
    mov qword ptr [rax], 0x520007
    movabs rax, 0xffff8e7700520000
    mov qword ptr [rax], 0x510007
    movabs rax, 0xffff8e7700520008
    mov qword ptr [rax], 0x510007
    movabs rdi, 0xffff8e7700510c00
    movabs rax, 0x70000087
    mov ecx, 12
map_loop:
    mov qword ptr [rdi], rax
    add rdi, 8
    add rax, 0x200000
    loop map_loop
    movabs rax, 0xffff8e7700510008
    mov qword ptr [rax], 0x70000087
    movabs rdi, 0xffff8e7700510018
    movabs rax, 0x70400087
    mov ecx, 10
alias_loop:
    mov qword ptr [rdi], rax
    add rdi, 8
    add rax, 0x200000
    loop alias_loop
    movabs rax, 0xffff8e7700510010
    mov qword ptr [rax], 0x400087
    mov rax, cr3
    mov cr3, rax
    movabs rax, 0xffffffffa1978ef8
    mov dword ptr [rax + 0xbc], 1
    movabs rax, 0xffff8e7700500000
    mov qword ptr [rax], 2
    movabs rax, 0xffff8e7700500008
    mov qword ptr [rax], 0
    movabs rax, 0xffff8e7700500010
    mov qword ptr [rax], 0x501000
    movabs rax, 0xffff8e7700500018
    mov qword ptr [rax], 0x501020
    movabs rax, 0xffff8e7700500020
    mov qword ptr [rax], 0
    movabs rax, 0xffff8e7700500028
    mov qword ptr [rax], 0
    movabs rdi, 0x500000
    movabs rax, 0xffff8e7700501000
    movabs rdx, {Q0_0}
    mov qword ptr [rax], rdx
    movabs rax, 0xffff8e7700501008
    movabs rdx, {Q0_1}
    mov qword ptr [rax], rdx
    movabs rax, 0xffff8e7700501020
    movabs rdx, {Q1_0}
    mov qword ptr [rax], rdx
    movabs rax, 0xffff8e7700501028
    movabs rdx, {Q1_1}
    mov qword ptr [rax], rdx
    movabs rax, 0xffff8e7700501030
    movabs rdx, {Q1_2}
    mov qword ptr [rax], rdx
    push {USER_SS:#x}
    push {USER_RSP:#x}
    push {USER_RFLAGS:#x}
    push {USER_CS:#x}
    push {USER_RIP:#x}
    iretq
"""

ks = Ks(KS_ARCH_X86, KS_MODE_64)
enc, _ = ks.asm(ASM, CAVE)
code = bytes(enc)
assert len(code) <= 0x400, len(code)
img[cave_off:cave_off + len(code)] = code

rel = CAVE - (BARRIER + 5)
site = bytes(img[BARRIER - KTEXT:BARRIER - KTEXT + 8])
assert site == bytes.fromhex('554889e541574156'), site.hex()
img[BARRIER - KTEXT:BARRIER - KTEXT + 8] = b'\xe9' + rel.to_bytes(4, 'little', signed=True) + b'\x90' * 3

open(OUT, 'wb').write(img)
print(f'wrote {OUT}: cave={CAVE:#x} {len(code)}B, user entry={USER_RIP:#x}')
for i in __import__('capstone').Cs(__import__('capstone').CS_ARCH_X86, __import__('capstone').CS_MODE_64).disasm(code, CAVE):
    if i.mnemonic == 'iretq':
        print(f'IRETQ at 0x{i.address:x}')
