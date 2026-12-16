# Firmware source provenance

Generated 2026-12-14T02:13:07Z. This document records what each material set is attributed to and on what
basis. Nothing here is a security conclusion.

## Available material (from FIRMWARE_SOURCE_INVENTORY.csv)

| Firmware | Files | Basis of attribution | Independent support | Completeness |
|---|---:|---|---|---|
| 13.60 | 162 | `findings/dumps_13.60` directory; corpus README and `kernel_base.txt` | **Partial, yes**: the 13.60 sysent thunks were independently disassembled in this phase and resolve to the stated handler RVAs (e.g. sys 646 thunk 0x265f40 -> 0xabe1c0; the same target the 14.22 analysis cites) | Partial: `*.failmap` files record failed reads (e.g. the trace_ctrl page at 0xfc890 is absent) |
| 14.00 | **0** | - | - | None in the corpus |
| 14.22 | 863 | Directory placement plus per-file headers ("PS5 kernel 14.22") for the 417 kernel-decomp files; for `kernel_handlers` the attribution comes from the corpus notes and the recorded VA convention `0xffffffff8a9c0000 + RVA` | Partial: self-declared in file headers for kernel-decomp; for kernel_handlers it is inherited from corpus notes | Subset: 417 functions decompiled of a whole kernel; 145 syscall handlers are 532-676 only |

## What is NOT supported

- No material was found that is independently attributed to **14.00**. Every 14.00 kernel claim in
  this project remains inherited from the research corpus notes, not measured here.
- A 14.22 decompilation is **not** 14.00 evidence, and was not used as such in this phase.
- Directory names were not accepted as firmware proof: each attribution above has a stated basis,
  and the 13.60 attribution was spot-verified by address continuity in this phase.

## Integrity

Every inventoried file is hashed with SHA-256 in `FIRMWARE_SOURCE_INVENTORY.csv`.
The 13.60 and 14.22 sets live in the restored public corpus; the baseline audit artifacts were
re-verified unchanged before this phase began (see PHASE_COMPLETION_REPORT.md, section H).
