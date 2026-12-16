# Cross-firmware discrepancies

Phase date: 2026-12-13. Grades: [M] measured, [S] source/disassembly-supported, [I] inference, [U] insufficient evidence.

## XFW-001 - sys 646 handler + predicate 0x608f90

- **Compared:** 13.60 vs 14.22
- **Sources:** 13.60: kernel_text.bin @0xabe1c0, @0x608f90; 14.22: details/kernel_handlers/analysis/sys_646.md
- **Difference:** None behavioral: both take one caller pointer, zero a 0x3f8 record and copyout; predicate is bit 62 of [ucred+0x60]. Stack-cookie global differs: 0x394c310 (13.60) vs 0x391c310 (14.22 note).
- **Kind:** structural (cookie address); contract consistent
- **Evidence:** 13.60 disassembly shows mov rdi,[rdi+0x140]; call 0x608f90; bzero 0x3f8; copyout(0x2591d0). 0x608f90 = shr [rdi+0x60],0x3e; and 1.
- **Alternative explanation:** Cookie difference could be a documentation typo rather than a build difference.
- **Grade:** [S]
- **Still missing:** 14.22 predicate disassembly to confirm the bit-62 code itself (the note states it).

## XFW-002 - thr_new(455) / thr_create(430) / _umtx_op(454) TID and context contracts

- **Compared:** 13.60 only
- **Sources:** 13.60: sysent_index.json entries 455 (narg=2, thunk 0x265c50 -> 0x437de0), 430 (narg=3, 0x265c10 -> 0x437cf0), 454 (narg=6, 0x265600 -> 0x37ec40)
- **Difference:** No cross-firmware comparison possible: the 14.22 decompilation set covers 532-676 only, so none of these three has a 14.22 counterpart in the material.
- **Kind:** missing material
- **Evidence:** 13.60 thr_new: param_size <= 0x68, thr_param copied to a 0x68 stack buffer, field at struct+0x48 read with copyin(4). thr_create: 0x500 context copied in, id passed to helper 0x437f30. _umtx_op: op table dispatch, op <= 0x1b.
- **Alternative explanation:** A 14.22 image without the Sony-only decomp filter would contain these stock handlers.
- **Grade:** [U] for cross-firmware; the 13.60 entry facts are [S]
- **Still missing:** 14.22 disassembly or decompilation of 430/454/455.

## XFW-003 - firmware 14.00 kernel material

- **Compared:** 14.00 vs anything
- **Sources:** FIRMWARE_SOURCE_INVENTORY.csv (0 files at 14.00)
- **Difference:** No independently sourced 14.00 kernel text, decompilation or symbols exist in the material. All 14.00 kernel statements are inherited from corpus notes.
- **Kind:** missing material
- **Evidence:** Inventory counts: 13.60=162, 14.22=863, 14.00=0.
- **Alternative explanation:** None found locally.
- **Grade:** [U]
- **Still missing:** A legally obtained, firmware-matched 14.00 kernel image with provenance and hash verification.

## XFW-004 - syscall table coverage

- **Compared:** 13.60 vs 14.22
- **Sources:** findings/dumps_13.60/sysent_index.json; details/kernel_handlers/decompiled/*.c
- **Difference:** 13.60 sysent has 735 entries, 679 with a usable handler offset; the 14.22 decompiled handler set is 145 entries, exactly 532-676; the overlap is 145.
- **Kind:** structural (coverage)
- **Evidence:** Parsed counts from the index and the decompiled filenames.
- **Alternative explanation:** None.
- **Grade:** [S]
- **Still missing:** Handler offsets for the 56 entries without one; 14.22 material outside 532-676.

## XFW-005 - syscall argument-count contract, 145 handlers

- **Compared:** 13.60 vs 14.22
- **Sources:** `sysent_index.json` narg; `details/kernel_handlers/analysis/sys_*.md`
- **Difference:** none: 77 of 145 handlers have an explicit 14.22 argument count and all 77 equal the 13.60 `narg`. 0 mismatches; 68 docs do not state a count.
- **Kind:** consistent contract
- **Evidence:** automated extraction and comparison (script behaviour reproducible from the two sources).
- **Alternative explanation:** a change could hide in the 68 undocumented handlers.
- **Grade:** [S]
- **Still missing:** explicit 14.22 counts for the remaining 68.

## Summary

One behavioral contract was compared directly and found consistent (XFW-001, [S]). Three
findings are absences of material rather than implementation differences (XFW-002/003), and
one is a coverage measurement (XFW-004). No discrepancy between 13.60 and 14.22 implementations
was established in the material examined. No 14.00 kernel claim is supported by this phase.
