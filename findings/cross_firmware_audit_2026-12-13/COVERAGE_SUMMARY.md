# Coverage summary

Phase date 2026-12-14T02:13:07Z. This counts only what was directly inspected in this phase. Automated
inventory and scanning are NOT counted as manual inspection.

| Firmware | Files directly inspected | Full | Partial | Notes |
|---|---:|---:|---:|---|
| 13.60 | 2 | 1 | 1 | sysent_index.json parsed in full; kernel_text.bin inspected only at five regions |
| 14.22 | 1 | 0 | 1 | sys_646.md analysis read; no .c handler file re-derived |
| 14.00 | 0 | 0 | 0 | no material exists |

Material-wide context: 1025 files inventoried and hashed (162 at 13.60, 863 at 14.22, 0 at
14.00). The 145 14.22 handler files were cross-referenced by header address but not read.

## What this coverage supports

- One completed cross-firmware contract comparison (XFW-001).
- Coverage and material-absence statements (XFW-002/003/004).
- Nothing about 14.00 kernel behavior.
