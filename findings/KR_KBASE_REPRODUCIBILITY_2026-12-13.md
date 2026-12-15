# KR_KBASE - Cross-Boot Reproducibility Evidence

Date: 2026-12-13. Retail PS5 14.00 bench, WebContent renderer.

Classification: **reproducible candidate kernel-base disclosure**, not yet a fully
verified absolute kernel-base recovery. The per-boot variation and alignment are
measured; the absolute value rests on the 14.22 guard RVA carried to 14.00.

## Summary fields

| Field | Evidence |
|---|---|
| Distinct derived values | 6 |
| Alignment | all 64 KiB aligned (`kbase & 0xffff == 0`) |
| Guard low16 | `0xc310` in every observation |
| Boot cycles | at least 6 distinct slides (a slide is fixed per boot) |
| RVA source | 14.22 `__stack_chk_guard` |
| 14.00 RVA verification | not independently established |
| Independent oracle | pending (fault-code oracle cross-check not yet run) |

## Derivation

```
kbase = 0xffffffff80210000 + (guard - 0xffffffff83b5c310)
```

The guard is the qword read at reply offset 0x170 of the AF_ROUTE RTM_GET
over-read (`native/boot.js`). The 14.22 guard address used is
`0xffffffff83b5c310` and the text base `0xffffffff80210000`.

## Raw observations (first occurrence of each distinct value)

| # | Source log | Line | Raw guard | Derived base | Aligned | Runner timestamps |
|---|---|---:|---|---|---|---|
| 1 | `host-20261211-164239.out.log` | 827 | `0xffffffff85e0c310` | `0xffffffff824c0000` | true | - |
| 2 | `host-20261211-164239.out.log` | 5451 | `0xffffffff908dc310` | `0xffffffff8cf90000` | true | 2026-12-12 19:45:09 |
| 3 | `host-20261211-164239.out.log` | 24909 | `0xffffffffda20c310` | `0xffffffffd68c0000` | true | 2026-12-12 23:02:43, 2026-12-12 23:07:33, 2026-12-12 23:29:11, 2026-12-12 23:30:40 |
| 4 | `host-20261211-164239.out.log` | 35080 | `0xffffffff9b34c310` | `0xffffffff97a00000` | true | 2026-12-13 00:34:00, 2026-12-13 00:38:57, 2026-12-13 01:10:12, 2026-12-13 01:13:20 |
| 5 | `host-20261211-164239.out.log` | 48541 | `0xffffffffe35ec310` | `0xffffffffdfca0000` | true | 2026-12-13 02:48:29 |
| 6 | `host-20261213-031500.out.log` | 1809 | `0xffffffffcadac310` | `0xffffffffc7460000` | true | 2026-12-13 03:40:23 |

## Source log hashes (SHA-256)

| Log | SHA-256 |
|---|---|
| `host-20261211-164239.out.log` | `eff63b439faa8b0a6aaca5ab09078d574b3101cc35318c65aef15155c7f0bfa7` |
| `host-20261213-031500.out.log` | `b220873e60c5f915abfc0e1bd893a2c22804fa01ac4fd81a61a196c767dd9429` |

## Boot-identity argument

Six different values are consistent with six independent KASLR slides, and the
boot identifiers must establish that they came from six distinct boots. Two
independent pieces support that:

1. The KASLR slide is fixed for the lifetime of a boot, so two different slides
   cannot occur within one boot (given a fixed guard RVA).
2. The runner status log shows the SAME base repeated across many runs inside
   one boot (e.g. `0xffffffffd68c0000` from 2026-12-12 23:02 to 00:13) and a
   different base after the next reboot (`0xffffffff97a00000` from 00:34).

## What this does not establish

- That the absolute base equals the true kernel image base (the RVA is a 14.22
  carryover; the 64 KiB alignment is a self-check, not proof).
- That the leak survives a firmware update.
- Any kernel read or write primitive; this is an address disclosure only.
