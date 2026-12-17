# Phase completion report - cross-firmware static audit

Date: 2026-12-14T02:13:07Z. Static only; no console run, no kernel-address targeting, no exploit development.

## A. What was actually inspected

- 1025 files inventoried and SHA-256 hashed: 162 attributed to 13.60, 863 to 14.22, **0 to 14.00**.
- Directly inspected: 3 entries (see `inspections.jsonl`) - `sysent_index.json` in full,
  five regions of the 13.60 `kernel_text.bin` (thr_new, thr_create, _umtx_op, sys646, caps
  predicate), and the 14.22 `sys_646.md` analysis.
- 145 14.22 handler files were cross-referenced by address but not read.

## B. What changed across firmware

Nothing behavioral was established as changed. One contract was compared directly and found
consistent (XFW-001: sys 646 and its caps-bit-62 predicate). A stack-cookie global differs
(0x394c310 vs 0x391c310), which is structural and may be a documentation difference.

## C. What stayed consistent

- sys 646: one caller-supplied output pointer, 0x3f8-byte zeroed record, copyout, predicate on
  `ucred+0x60` bit 62. 13.60 disassembly matches the 14.22 analysis.

## D. New findings

Ranked: XFW-001 [S] consistent contract; XFW-004 [S] coverage; XFW-002 [U] and XFW-003 [U]
missing material. Details in `CROSS_FIRMWARE_DISCREPANCIES.md` and `CROSS_FIRMWARE_FINDINGS.csv`.

## E. Unresolved questions

- No 14.00 kernel material exists; every 14.00 kernel claim remains inherited.
- The 14.22 side of the thread/TID contracts (430/454/455) is absent from the decomp set.
- The 13.60 dump is partial (failed-read pages, e.g. trace_ctrl at 0xfc890).

## F. Security conclusions

- Measured/source-supported: the 646 contract and predicate are consistent between 13.60 and 14.22.
- Inferred: none promoted.
- No vulnerability was found or claimed. No absence of vulnerability is claimed either:
  coverage is 3 directly inspected entries of 1025.

## G. Next best research target

A firmware-matched **14.00** kernel image (legally obtained, with provenance, build identification
and independently checked hashes) would let the 14.00 handlers be compared at address level
instead of inherited. Second best: extend the 14.22 material beyond 532-676 so the thread/TID
contracts in section 6 can be compared on both sides.

## H. Integrity result

- Baseline checker: `baseline entries: 562  current entries: 562 / missing: 0  added: 0  changed: 0 /
  OK: corpus matches the frozen baseline exactly`, exit code **0**, 14 ledger entries.
- Git: no repository and no git binary in this workspace; branch/commit unavailable.
- Baseline artifacts (unchanged, hashed):
  - AUDIT_COVERAGE_2026-12-13.md `8af5e81cb1c758369f50e0d84b43667be3e13d4f888e4d4830eec046f25fc0be`
  - AUDIT_COVERAGE_2026-12-13.manifest.csv `6e0bdb06b3330461e4728c138cc0b2edabdc5489de7b210219da009574c05aee`
  - inspections.jsonl `12f5541b2618669a30919cff6d95f89a0f24b248577ee65fce4be04967eee96f`
  - audit_coverage_check.py `16d4c548cf158f3ba3ce897caa9ea687948c22d2115a7dfa6f7d06bdb9d85dfd`
- The frozen baseline was not modified; this phase wrote only into
  `findings/cross_firmware_audit_2026-12-13/`.
