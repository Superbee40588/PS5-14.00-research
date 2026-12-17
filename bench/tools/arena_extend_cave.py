#!/usr/bin/env python3
"""Build a bump-allocator cave for the kernel arena's extend callback.

The arena extend callback (thunk 0x9e65bf80 -> 0x9ebd7be0) asks the seeded
region manager for address space and returns 0xc (ENOMEM) forever, so the
arena sleeps on "kernel arena". This cave replaces it: hand out 16 KiB
aligned slices of unused DMAP RAM by pure pointer arithmetic - no allocator,
no recursion into malloc.

Placement: cave in the 0xCC padding at 0xffffffff9e511eb0 (1 MB run), bump
cursor in the padding at 0xffffffff9e511f00.

Emits the patch arguments for tools/qemu_march.py:
  --patch-bytes 0x9e511eb0=<cave>
  --patch       0x9e511f00=<bump start>
  --patch       0xffffffffa1ab6828=0x9e511eb0   (arena[+0x428] extend ptr)
"""
import struct

CAVE = 0xffffffff9e511eb0
BUMP = 0xffffffff9e511f00
BUMP0 = 0xffff8e7725000000   # DMAP(0x25000000) - above image+pmap, below seeds
CEIL = 0xffff8e773F000000    # DMAP(0x3F000000) - before the seed window
ARENA_EXTEND = 0xffffffffa1ab6828  # [0xffffffffa1ab6800] kernel arena + 0x428


def build():
    b = bytearray()
    fixups = []  # (pos, kind, target)

    def emit(data):
        b.extend(data)

    def rip_disp(target):
        fixups.append((len(b), "rip32", target))
        b.extend(b"\x00\x00\x00\x00")

    def rel8(target_label):
        fixups.append((len(b), "rel8", target_label))
        b.append(0)

    # align the bump cursor up to the 16 KiB page size
    emit(b"\x48\x8b\x15")            # mov rdx, [rip+bump]
    rip_disp(BUMP)
    emit(b"\x49\xb9" + struct.pack("<Q", 0x3FFF))  # mov r9, 0x3fff
    emit(b"\x4c\x01\xca")            # add rdx, r9
    emit(b"\x49\xf7\xd1")            # not r9
    emit(b"\x4c\x21\xca")            # and rdx, r9
    # end = start + size
    emit(b"\x4c\x8d\x04\x32")        # lea r8, [rdx+rsi]
    emit(b"\x49\xb9" + struct.pack("<Q", CEIL))   # mov r9, CEIL
    emit(b"\x4d\x39\xc8")            # cmp r8, r9
    emit(b"\x77")                   # ja fail
    rel8("fail")
    emit(b"\x4c\x89\x05")            # mov [rip+bump], r8
    rip_disp(BUMP)
    emit(b"\x48\x89\x11")            # mov [rcx], rdx
    emit(b"\x31\xc0")               # xor eax, eax
    emit(b"\xc3")                   # ret
    fail_pos = len(b)
    emit(b"\xb8\x0c\x00\x00\x00")    # mov eax, 0xc
    emit(b"\xc3")                   # ret

    for pos, kind, target in fixups:
        if kind == "rip32":
            disp = target - (CAVE + pos + 4)
            b[pos:pos + 4] = struct.pack("<i", disp)
        elif kind == "rel8":
            rel = fail_pos - (pos + 1)
            assert -128 <= rel < 128, rel
            b[pos] = rel & 0xFF
    return bytes(b)


def main():
    cave = build()
    print(f"cave: {len(cave)} bytes")
    print(f"--patch-bytes {CAVE:#x}={cave.hex()}")
    print(f"--patch {BUMP:#x}={BUMP0:#x}")
    print(f"--patch {ARENA_EXTEND:#x}={CAVE:#x}")


if __name__ == "__main__":
    main()
