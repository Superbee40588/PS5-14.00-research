#!/usr/bin/env python3
"""Classify a returned GPU stale-PTE dump log.

Reads `PROBE_BUF name=dstXX|...|hex=<hex>` beacon lines from a probe log,
reassembles the 16 KiB DST dump and looks for:
  - pipe marker 0x4d4d... (positive control: reclaim by marker pipes)
  - kqueue self-pointers: q[d+0x88] == q[d+0xe8] == B, B canonical kernel
    heap pointer with (B & 0xfff) == (d & 0xfff)  (kq_sel.kl_lockarg = kq and
    kq_task.ta_context = kq)
  - any other repeated canonical kernel pointer pairs 0x60 apart
  - a per-page summary of canonical kernel pointers

usage: kq_scan.py <returned-log> [--min-ptr 0xffff800000000000]
"""
import re
import sys
import struct

LINE = re.compile(r"PROBE_BUF name=dst([0-9a-f]{2})\|.*?hex=([0-9a-f]+)")


def main():
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    path = sys.argv[1]
    chunks = {}
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            m = LINE.search(line)
            if not m:
                continue
            chunks[int(m.group(1), 16)] = bytes.fromhex(m.group(2))
    if not chunks:
        raise SystemExit("no dstXX PROBE_BUF lines found")
    n = max(chunks) + 1
    size = n * 0x40
    buf = bytearray(b"\x00" * size)
    present = 0
    for i, b in chunks.items():
        buf[i * 0x40:(i + 1) * 0x40] = b[:0x40]
        present += 1
    print(f"# {present}/{n} dst chunks present ({size:#x} bytes)")

    def q(off):
        if off + 8 > size:
            return None
        return struct.unpack_from("<Q", buf, off)[0]

    # positive control
    markers = sum(1 for off in range(0, size, 8)
                  if q(off) == 0x4d4d4d4d4d4d4d4d)
    print(f"# pipe marker qwords: {markers}")

    # canonical kernel pointer test (heap/DMAP/text all start ffff...)
    def kptr(v):
        return v is not None and v >= 0xffff800000000000

    # kqueue self-pointer pattern
    hits = []
    for d in range(0, size - 0x100, 8):
        b1 = q(d + 0x88)
        b2 = q(d + 0xe8)
        if b1 is None or b2 is None or b1 != b2 or not kptr(b1):
            continue
        if (b1 & 7) or (b1 & 0xfff) != (d & 0xfff):
            continue
        hits.append((d, b1))
    if hits:
        for d, b in hits:
            print(f"KQUEUE? dump+{d:#06x} self={b:#018x} "
                  f"(kq base, page offset matches)")
    else:
        print("# no kqueue self-pointer pattern")

    # repeated kernel pointers 0x60 apart (self-referential objects)
    rep = {}
    for d in range(0, size - 8, 8):
        v = q(d)
        if kptr(v):
            rep.setdefault(v, []).append(d)
    shown = 0
    for v, offs in sorted(rep.items()):
        if len(offs) >= 2:
            delta = offs[1] - offs[0]
            if delta == 0x60 and shown < 8:
                print(f"PAIR  {v:#018x} at dump+{offs[0]:#06x}/+{offs[1]:#06x}")
                shown += 1

    # per-page summary
    for page in range(0, size, 0x1000):
        ptrs = []
        for off in range(page, min(page + 0x1000, size), 8):
            v = q(off)
            if kptr(v):
                ptrs.append((off - page, v))
        if not ptrs:
            print(f"page {page:#06x}: no kernel pointers")
            continue
        preview = ", ".join(f"{o:#05x}={v:#x}" for o, v in ptrs[:6])
        more = "" if len(ptrs) <= 6 else f" ... +{len(ptrs) - 6}"
        print(f"page {page:#06x}: {len(ptrs)} kernel ptrs: {preview}{more}")


if __name__ == "__main__":
    main()
