# SA-26:102 evidence package

**Status: documentarily complete - firmware attribution pending (2026-12-15).**

Four **separate** records. Each carries its own grade; evidence from one firmware
never upgrades another firmware's status.

**Protections for this package:**
- The original disassembly is never replaced with reconstructed or annotated output.
  Annotations go in separate files.
- The original binaries and their SHA-256 manifest ([`HASHES.txt`](HASHES.txt)) are immutable.
- The 13.60 static finding and the 14.00 runtime crash stay distinct records.

The next milestone is **independent review** of this package, not more speculative
explanations.

Grades: **[M]** measured, **[M-static]** measured from a committed binary,
**[R]** reported, **[I]** inferred.

---

## SA26102-UPSTREAM - the upstream vulnerability and correction

- Advisory: FreeBSD-SA-26:102.socket, CVE-2026-127762, announced 2026-12-02.
- Patch: stable/14 commit `dbd0f4a71210`, `sys/kern/uipc_socket.c`.
- Change: `solisten_proto_check()` and the `solisten_proto()` KASSERT also
  reject `SS_ISDISCONNECTED`.
- Rationale: a disconnected TCP socket may still have TCP operations using its
  data buffers; `listen(2)` must not repurpose it meanwhile.
- Affected branches in the advisory: FreeBSD 14.4, 14.5, 15.1 (supported
  branches). This does **not** by itself establish applicability to the older
  lineage under the PS5 kernel.
- Grade: **[M] upstream** (advisory + patch are public and authoritative).

## SA26102-1360-STATIC - the pre-fix check in the 13.60 binary

- Binary: `kernel-13.60-live.bin`, SHA-256 `c3f745e25dc25ee7afef89eb418b295b6334bbefe8aa17e6886483c35d78cddd`.
- Function `solisten_proto_check`: VA `0xffffffff8aec81d0`, body ends at the
  `ret` at `0xffffffff8aec81e3` (followed by nops):
  ```
  push rbp; mov rbp, rsp; xor ecx, ecx
  test byte ptr [rdi + 0x10], 0xe      ; SS_ISCONNECTED|CONNECTING|DISCONNECTING
  mov eax, 0x16                        ; EINVAL
  cmove eax, ecx
  pop rbp; ret
  ```
- `SS_ISDISCONNECTED` (0x2000 in `so_state`) is **not** tested - the exact
  pre-fix shape the patch describes.
- Neighbouring boundaries: `solisten_proto` at `0xffffffff8aec81f0`;
  `accept1` at `0xffffffff8aef08a0`.
- Raw disassembly: [`disasm/solisten_proto_check_1360.txt`](disasm/solisten_proto_check_1360.txt),
  [`disasm/solisten_proto_1360.txt`](disasm/solisten_proto_1360.txt).
- Grade: **[M-static]** for 13.60.

## SA26102-1400-RUNTIME - observations on 14.00

- `listen(2)` returns 0 after FIN_WAIT_2 + `shutdown(SHUT_RDWR)` (UDP telemetry,
  child thread). **[M]**
- A SYN from the same 4-tuple completes on the converted listener and the
  console triple-faults - reproduced 5/5 at default buffers. **[M]**
- `SO_RCVBUF=4096` with 8 KB queued survives (the new connection is aborted)
  while other shapes crash. **[M]**
- These are crash observations. They do not identify the bug that caused them.

## SA26102-1400-ATTRIBUTION - the relationship

- Relationship between the 14.00 crashes and SA-26:102: **plausible, unproven**.
- Supporting: the advisory mechanism matches the observed sequence; the
  pre-fix check exists in the 13.60 lineage; the fix post-dates 14.00's ship
  date (2026-09-16 vs 2026-12-02).
- Missing: an independent 14.00 confirmation - panic text, a fault address, or
  a 14.00 measurement of the check. TCP-core prologue similarity between 13.60
  and 14.22 does **not** settle the socket-layer logic the patch changes.
- Grade: **[I]**.

---

## What would upgrade each record

| Record | Upgrade needs |
|---|---|
| SA26102-1360-STATIC | nothing - it is a committed binary observation |
| SA26102-1400-RUNTIME | more shapes, but only with a surviving readout channel |
| SA26102-1400-ATTRIBUTION | panic text/fault address from a 14.00 crash, or a 14.00 measurement of `solisten_proto_check` |

## Binary hashes

See [`HASHES.txt`](HASHES.txt) - 13.60 live dump, its gzip, the 13.60 text slice,
the 14.22 ELF, and both 14.22 symbol maps.
