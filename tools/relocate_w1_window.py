#!/usr/bin/env python3
"""Relocate the arena-extend (W1) bump window and extend the free-noop range.

Measured at the SYSINIT park: the arena-extend cursor [DMAP(0x3F004008)] had
reached its ceiling 0x40000000 exactly - the arena's extend source (the cave
at 0x9e400000, window [DMAP(0x3F200000), DMAP(0x40000000)) = 14 MB) is
exhausted, which is why every kthread/zone allocation fails with ENOMEM.
Meanwhile [DMAP(0x3F1A0830)] (the shared malloc bump) had ~6.9 MB left.

This script moves the W1 window to [DMAP(0x25000000), DMAP(0x3F000000))
(~416 MB of unused guest RAM above the kernel image and pmap region) and
lowers the free-noop range check to match, so bump-owned frees keep being
skipped instead of reaching the real free path.

Every rewrite asserts its movabs opcode context first. Idempotent: already
relocated values are accepted and skipped.
"""
import struct

IMG = r"wp3_boot\kernel_raw.bin"

# (image offset of the imm64, expected movabs opcode bytes, old value, new value)
REWRITES = [
    (0x100CB, b"\x48\xb8", 0xFFFF8E773F200000, 0xFFFF8E7725000000, "arena cave: W1 bump init"),
    (0x100EA, b"\x49\xba", 0xFFFF8E7740000000, 0xFFFF8E773F000000, "arena cave: W1 ceiling"),
    (0x10124, b"\x48\xb8", 0xFFFF8E7740000000, 0xFFFF8E773F000000, "arena cave: W1 clamp ceiling"),
    (0x13D85, b"\x49\xba", 0xFFFF8E773F000000, 0xFFFF8E7725000000, "free-noop: range low bound"),
]


def main():
    img = bytearray(open(IMG, "rb").read())
    for off, op, old, new, label in REWRITES:
        assert img[off - 2:off] == op, f"{label}: opcode context mismatch {img[off-2:off].hex()}"
        cur = struct.unpack_from("<Q", img, off)[0]
        if cur == new:
            print(f"SKIP  {label}: already {new:#x}")
            continue
        assert cur == old, f"{label}: unexpected value {cur:#x} (want {old:#x})"
        img[off:off + 8] = struct.pack("<Q", new)
        print(f"PATCH {label} @ img {off:#x}: {old:#x} -> {new:#x}")
    open(IMG, "wb").write(bytes(img))
    print("done:", IMG)


if __name__ == "__main__":
    main()
