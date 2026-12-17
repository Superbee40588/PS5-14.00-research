#!/usr/bin/env python3
"""Resolve a 13.60 kernel VA to its containing function from the Ghidra inventory.

usage: sym1360.py <va> [va ...]

Data: reports/kernel-13.60-text_symbols.tsv of ps5-firmware-research
(entry, name, size, body) - only function boundaries, no semantic names.
"""
import bisect
import sys

TSV = (r"C:\Users\benso\OneDrive\Documents\Default Project\ps5-fw-research"
       r"\ps5-firmware-research-main\reports\kernel-13.60-text_symbols.tsv")


def load():
    entries = []
    with open(TSV, encoding="utf-8") as f:
        next(f)
        for line in f:
            parts = line.rstrip("\n").split("\t")
            if not parts or not parts[0]:
                continue
            va = int(parts[0], 16)
            size = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else 1
            entries.append((va, size, parts[1]))
    entries.sort()
    return entries


def main():
    entries = load()
    starts = [e[0] for e in entries]
    for arg in sys.argv[1:]:
        va = int(arg, 0)
        i = bisect.bisect_right(starts, va) - 1
        if i < 0:
            print(f"{va:#x}: before first function")
            continue
        sva, size, name = entries[i]
        span = entries[i + 1][0] - sva if i + 1 < len(entries) else size
        print(f"{va:#x}: {name} (start {sva:#x}, span {span:#x}, offset +{va - sva:#x})")


if __name__ == "__main__":
    main()
