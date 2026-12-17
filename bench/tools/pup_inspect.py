#!/usr/bin/env python3
"""Inspect a PS5 SLB2 update container and its inner PUP.

This is NOT a decrypter. The inner PUP segment table and payloads are AES
ciphertext; the L1 container key is held by the console's security processor
(Titania) and is not public. Decrypting requires a jailbroken console driving
/dev/pup_update0 (see the project's pup14 tooling). What this tool does map
offline:

  * SLB2 header (version, flags, entry count, block count) and entry table;
  * each entry's target offset/size and name;
  * the 16-byte plaintext inner PUP header (magic 0xEEF51454, header size,
    hash-table offset);
  * a quick entropy reading of the payload, to show it is encrypted.

usage:
  python pup_inspect.py <file.pup>
  python pup_inspect.py <file.pup> --extract-inner out.bin
"""
import argparse
import hashlib
import math
import struct
from pathlib import Path

SLB2_HDR = struct.Struct('<4sIIII')      # magic, version, flags, entries, blocks
SLB2_HDR_SIZE = 32                      # the on-disk header is padded to 32 bytes
SLB2_ENTRY = struct.Struct('<II8s32s')   # block_offset, size, reserved, name
INNER_MAGIC = 0xEEF51454


def entropy(data):
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('pup', type=Path)
    ap.add_argument('--extract-inner', type=Path, default=None,
                    help='write the (still encrypted) inner PUP blob here')
    args = ap.parse_args()

    path = args.pup
    size = path.stat().st_size
    print('file      : %s' % path)
    print('size      : %d (0x%x)' % (size, size))

    with path.open('rb') as f:
        head = f.read(SLB2_HDR_SIZE)
        magic, version, flags, entries, blocks = SLB2_HDR.unpack_from(head, 0)
        if magic != b'SLB2':
            raise SystemExit('not an SLB2 container: magic %r' % magic)
        print('SLB2      : version=%d flags=0x%x entries=%d blocks=0x%x (%d bytes)'
              % (version, flags, entries, blocks, blocks * 512))
        if blocks * 512 != size:
            print('WARNING   : block_count*512 != file size')

        for i in range(entries):
            raw = f.read(SLB2_ENTRY.size)
            boff, esize, reserved, name = SLB2_ENTRY.unpack(raw)
            name = name.split(b'\0')[0].decode('ascii', 'replace')
            off = boff * 512
            print('entry %-2d  : off=0x%-8x size=0x%-8x (%d) reserved=%s name=%r'
                  % (i, off, esize, esize, reserved.hex(), name))
            if off + esize > size:
                print('WARNING   : entry exceeds file size')
                continue

            f.seek(off)
            ih = f.read(16)
            imagic, v1, v2, hsize, htoff = struct.unpack('<IIIHH', ih)
            print('  inner   : magic=0x%08x %s' % (imagic,
                  '(PUP)' if imagic == INNER_MAGIC else '(UNKNOWN)'))
            print('  fields  : +0x04=0x%08x +0x08=0x%08x header_size=0x%x hash_table=0x%x'
                  % (v1, v2, hsize, htoff))

            f.seek(off + 0x1000)
            sample = f.read(65536)
            print('  entropy : %.3f bits/byte over 64 KiB at +0x1000 (8.0 = encrypted)'
                  % entropy(sample))

            if args.extract_inner is not None and i == 0:
                args.extract_inner.parent.mkdir(parents=True, exist_ok=True)
                f.seek(off)
                remaining = esize
                h = hashlib.sha256()
                with args.extract_inner.open('wb') as out:
                    while remaining:
                        chunk = f.read(min(1 << 20, remaining))
                        if not chunk:
                            break
                        out.write(chunk)
                        h.update(chunk)
                        remaining -= len(chunk)
                print('  extracted inner PUP -> %s' % args.extract_inner)
                print('  sha256  : %s' % h.hexdigest())


if __name__ == '__main__':
    main()
