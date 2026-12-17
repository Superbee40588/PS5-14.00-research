#!/usr/bin/env python3
"""Audit coverage freeze/check for the PS5 14.00 bench.

The baseline is a manifest of every decompiled .c file in the research corpus
(path, bytes, sha256). This tool never edits the baseline:

  python audit_coverage_check.py --freeze   # write the manifest once
  python audit_coverage_check.py            # verify against it, flag drift

New inspections go to inspections.jsonl (append-only), each with its own
scope, date and evidence grade. The original 14-file baseline stays intact.
"""
import argparse
import csv
import glob
import hashlib
import json
import os
import sys

CORPUS = r"C:\ps5-derive\corpus\V14.00-v14.23-Research-master"
AUDIT_DIR = r"C:\Users\benso\OneDrive\Documents\Default Project\ps5-1400-bench\findings\audit"
MANIFEST = os.path.join(AUDIT_DIR, "AUDIT_COVERAGE_2026-12-13.manifest.csv")
LEDGER = os.path.join(AUDIT_DIR, "inspections.jsonl")

GROUPS = [
    ("kernel-decomp", os.path.join(CORPUS, "details", "kernel-decomp")),
    ("kernel_handlers", os.path.join(CORPUS, "details", "kernel_handlers", "decompiled")),
]


def inventory():
    rows = []
    for group, root in GROUPS:
        for path in sorted(glob.glob(os.path.join(root, "**", "*.c"), recursive=True)):
            data = open(path, "rb").read()
            rows.append({
                "group": group,
                "path": os.path.relpath(path, CORPUS).replace("\\", "/"),
                "bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            })
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--freeze", action="store_true", help="write the manifest (baseline only)")
    args = ap.parse_args()

    os.makedirs(AUDIT_DIR, exist_ok=True)
    rows = inventory()

    if args.freeze:
        if os.path.exists(MANIFEST):
            print("REFUSING: baseline already frozen at", MANIFEST)
            print("The baseline is immutable. Record new inspections in", LEDGER)
            return 2
        with open(MANIFEST, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=["group", "path", "bytes", "sha256"])
            w.writeheader()
            w.writerows(rows)
        print("frozen %d entries -> %s" % (len(rows), MANIFEST))
        return 0

    if not os.path.exists(MANIFEST):
        print("no baseline; run --freeze first")
        return 2
    base = {}
    with open(MANIFEST, newline="", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            base[r["path"]] = r
    cur = {r["path"]: r for r in rows}
    missing = sorted(set(base) - set(cur))
    added = sorted(set(cur) - set(base))
    changed = sorted(p for p in set(base) & set(cur)
                     if int(base[p]["bytes"]) != cur[p]["bytes"] or base[p]["sha256"] != cur[p]["sha256"])
    print("baseline entries:", len(base), " current entries:", len(cur))
    print("missing:", len(missing), " added:", len(added), " changed:", len(changed))
    for p in missing[:10]:
        print("  MISSING", p)
    for p in added[:10]:
        print("  ADDED  ", p)
    for p in changed[:10]:
        print("  CHANGED", p)
    if missing or added or changed:
        print("DRIFT: the corpus no longer matches the frozen baseline")
        return 1
    print("OK: corpus matches the frozen baseline exactly")
    if os.path.exists(LEDGER):
        n = sum(1 for _ in open(LEDGER, encoding="utf-8"))
        print("inspection ledger entries:", n)
    return 0


if __name__ == "__main__":
    sys.exit(main())
