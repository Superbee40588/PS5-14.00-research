#!/usr/bin/env python3
"""Scrub LAN IPs and MAC addresses from a staging tree before a public upload.

Replaces private/link-local IPv4 addresses and MAC-48 strings in every text
file under the given root, in place. Binary files are skipped.

usage: sanitize_stage.py <root> [--dry-run]
"""
import os
import re
import sys

IPV4 = re.compile(
    r"\b(?:"
    r"192\.168\.\d{1,3}\.\d{1,3}"
    r"|10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
    r"|127\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|169\.254\.\d{1,3}\.\d{1,3}"
    r")\b"
)
MAC = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b")

TEXT_EXT = {
    ".md", ".txt", ".py", ".js", ".json", ".jsonl", ".log", ".out", ".csv",
    ".tsv", ".ps1", ".cmd", ".conf", ".ini", ".c", ".h", ".xml", ".html",
    ".yml", ".yaml", ".sh", ".bat",
}


def main():
    root = sys.argv[1]
    dry = "--dry-run" in sys.argv
    changed = 0
    for dirpath, _, files in os.walk(root):
        for name in files:
            path = os.path.join(dirpath, name)
            ext = os.path.splitext(name)[1].lower()
            if ext not in TEXT_EXT:
                continue
            try:
                with open(path, encoding="utf-8", errors="surrogateescape") as f:
                    src = f.read()
            except OSError:
                continue
            out = IPV4.sub("<redacted-ip>", src)
            out = MAC.sub("<redacted-mac>", out)
            n = sum(1 for _ in IPV4.finditer(src)) + sum(1 for _ in MAC.finditer(src))
            if n:
                changed += 1
                print(f"{path}: {n} replacement(s)")
                if not dry:
                    with open(path, "w", encoding="utf-8", errors="surrogateescape",
                              newline="") as f:
                        f.write(out)
    print(f"{changed} file(s) {'would be ' if dry else ''}sanitized under {root}")


if __name__ == "__main__":
    main()
