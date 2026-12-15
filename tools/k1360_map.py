#!/usr/bin/env python3
"""Align the public 13.60 live kernel dump with the corpus 13.60 text dump.

The corpus text slice maps to VA base 0xffffffff8a9c0000 (its boot). The live
dump is a different boot of the same firmware, so the same code bytes appear at
a different offset. Find the shift with a signature search, then allow
VA -> live-dump file offset lookups and capstone disassembly.

usage:
  python k1360_map.py --check
  python k1360_map.py --va 0xffffffff8046e890 --len 0x80
"""
import argparse
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

TEXT = r"C:\ps5-derive\corpus\V14.00-v14.23-Research-master\findings\dumps_13.60\kernel_text.bin"
DUMP = r"C:\ps5-derive\kernel-13.60\kernel-13.60-live.bin"
CORPUS_BASE = 0xffffffff8a9c0000


def load(path):
    with open(path, 'rb') as f:
        return f.read()


def find_shift(text, dump):
    """Return dump_off - text_off for a unique 64-byte signature, or None."""
    for probe_off in (0x100000, 0x200000, 0x300000, 0x80000, 0x180000):
        sig = text[probe_off:probe_off + 64]
        if sig.count(0) > 8:
            continue
        hits = []
        start = 0
        while True:
            i = dump.find(sig, start)
            if i < 0:
                break
            hits.append(i)
            start = i + 1
            if len(hits) > 4:
                break
        if len(hits) == 1:
            return hits[0] - probe_off, probe_off
    return None, None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--text', default=TEXT)
    ap.add_argument('--dump', default=DUMP)
    ap.add_argument('--va', type=lambda s: int(s, 0))
    ap.add_argument('--len', type=lambda s: int(s, 0), default=0x60)
    ap.add_argument('--check', action='store_true')
    args = ap.parse_args()

    text = load(args.text)
    dump = load(args.dump)
    shift, probe_off = find_shift(text, dump)
    if shift is None:
        sys.exit('no unique alignment signature found')
    if args.check:
        print('text size 0x%x, dump size 0x%x' % (len(text), len(dump)))
        print('signature at text+0x%x -> dump+0x%x (shift %+d / 0x%x)'
              % (probe_off, probe_off + shift, shift, shift & 0xffffffff))
        # cross-check another offset
        sig2 = text[0x400000:0x400040]
        j = dump.find(sig2)
        print('cross-check text+0x400000 -> dump+0x%x (expect 0x%x)'
              % (j, 0x400000 + shift))
    if args.va is not None:
        toff = args.va - CORPUS_BASE
        if toff < 0 or toff >= len(text):
            sys.exit('VA outside the corpus text slice')
        doff = toff + shift
        code = dump[doff:doff + args.len]
        md = Cs(CS_ARCH_X86, CS_MODE_64)
        print('VA 0x%x -> text+0x%x -> dump+0x%x' % (args.va, toff, doff))
        for ins in md.disasm(code, args.va):
            print('  %016x  %-8s %s' % (ins.address, ins.mnemonic, ins.op_str))


if __name__ == '__main__':
    main()
