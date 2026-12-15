#!/usr/bin/env python3
"""Offline validator for the issue #371 / 14.23 CAL_ADD triage note.

Pins the arw.js offsets and disarm writes that the triage compares against the
14.23 report, so a later edit to the live chain cannot silently invalidate the
document. Static-only: no console, no network.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ARW_PATH = ROOT / "exploit" / "webkit" / "arw.js"
DOC_PATH = ROOT / "findings" / "ISSUE_371_1423_CAL_ADD_TRIAGE_2026-12-12.md"

CONSTANTS = {
    "PROPERTY_POINTER_OFFSET": 8,
    "PROPERTY_TAG_OFFSET": 16,
    "FAMILY_OFFSET": 24,
    "RANGE_POINTER_OFFSET": 32,
    "RANGE_CAPACITY_OFFSET": 40,
    "RANGE_SIZE_OFFSET": 44,
    "LOAD_BEHAVIOR_OFFSET": 64,
    "SOURCE_POINTER_OFFSET": 72,
    "SOURCE_CAPACITY_OFFSET": 80,
    "SOURCE_SIZE_OFFSET": 84,
    "TABLE_OFFSET": 88,
    "OP_COUNT_OFFSET": 96,
    "MAX_OP_OFFSET": 100,
    "WRAPPER_OFFSET": 104,
    "STATUS_OFFSET": 130,
    "OVERRIDE_OFFSET": 135,
}

# (constant name, value) pairs written by disarm_face().
DISARM_WRITES = (
    ("SOURCE_POINTER_OFFSET", "0"),
    ("SOURCE_CAPACITY_OFFSET", "0"),
    ("SOURCE_SIZE_OFFSET", "0"),
    ("TABLE_OFFSET", "0"),
    ("OP_COUNT_OFFSET", "0"),
    ("MAX_OP_OFFSET", "512"),
    ("LOAD_BEHAVIOR_OFFSET", "0"),
    ("STATUS_OFFSET", "4"),
    ("OVERRIDE_OFFSET", "0"),
)

DOC_TOKENS = (
    "issues/371",
    "InvalidModificationError",
    "cssConnection()",
    "MutableStyleProperties",
    "0x08",
    "0x10",
    "0x58",
    "0x64",
    "0x65",
    "0x68",
    "0x82",
    "0x85",
    "0x87",
    "512",
    "F24",
)


def check_arw(path: Path = ARW_PATH) -> list[str]:
    if not path.is_file():
        return [f"missing arw.js: {path}"]
    text = path.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
    errors: list[str] = []
    for name, expected in CONSTANTS.items():
        match = re.search(rf"^const {name} = (\d+);", text, re.MULTILINE)
        if not match:
            errors.append(f"arw.js missing constant {name}")
        elif int(match.group(1)) != expected:
            errors.append(f"arw.js constant drift {name}={match.group(1)} != {expected}")
    for name, value in DISARM_WRITES:
        pattern = rf"put(?:32|64)\(winner_view, {name}, {value}(?:n)?\)"
        if name == "LOAD_BEHAVIOR_OFFSET" or name == "STATUS_OFFSET" or name == "OVERRIDE_OFFSET":
            pattern = rf"winner_view\[{name}\] = {value};"
        if not re.search(pattern, text):
            errors.append(f"arw.js disarm write missing: {name}={value}")
    return errors


def check_doc(path: Path = DOC_PATH) -> list[str]:
    if not path.is_file():
        return [f"missing triage doc: {path}"]
    text = path.read_text(encoding="utf-8").lower()
    return [f"triage doc missing {token}" for token in DOC_TOKENS if token.lower() not in text]


def validate(root: Path = ROOT) -> list[str]:
    errors = check_arw(root / ARW_PATH.relative_to(ROOT))
    errors.extend(check_doc(root / DOC_PATH.relative_to(ROOT)))
    return errors


def main(argv: list[str] | None = None) -> int:
    root = Path(argv[0]).resolve() if argv else ROOT
    errors = validate(root)
    if errors:
        for error in errors:
            print(f"FAIL: {error}", file=sys.stderr)
        return 1
    print(f"issue #371 triage pins OK ({len(CONSTANTS)} constants, {len(DISARM_WRITES)} disarm writes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
