# Kernel R/W strategy - 2026-12-15

The objective is a kernel read/write primitive on the 14.00 bench. This is a
strategy built from everything the past sessions proved, closed, or left
hanging - not a claim that R/W exists. Grades: [M] measured on the console,
[R] reported, [I] inferred from static analysis.

## Where we stand

**Banked and proven [M] on 14.00:**
- WebKit FontFace UAF -> userland arbitrary R/W, RIP control, CFI-valid ROP,
  native syscalls (galberik chain).
- `thr_new` child threads executing our chain and syscalls; `thr_create`
  fixed with the verified ucontext; cross-thread futex block/wake.
- A per-boot kernel-base candidate from an AF_ROUTE over-read (64 KiB
  aligned, stable within a boot, 6 distinct slides measured). The absolute
  RVA is a 14.22 carryover - **not yet independently verified on 14.00**.
- A reproducible kernel panic in Sony 733/734 (`trace_ctrl`) - but not
  aimable: it panics even with valid buffers in every argument slot [M].
- The SA-26:102 `listen()`-after-disconnect gate [M], the union aliasing
  [M]/[I], and a same-port-reconnect **kernel triple fault** [M] (5/5 at
  default buffers).

**Missing:** any controlled kernel memory corruption, any kernel read of
content, any kernel write. The corpus's own audit agrees: every on-device
kernel R/W check is 0.

## The one real primitive we have touched

SA-26:102 completes a TCP connection on a socket converted to a listener.
`sonewconn()` then runs:

```c
TAILQ_INSERT_TAIL(&so->so_comp, so2, so_list);
/* =  *head->tqh_last = so2
      head->tqh_last = &so2->so_list.tqe_next  */
```

`sol_comp.tqh_first` is at `so+0x58` and `tqh_last` at `so+0x60` - inside
the region where the accept queue and `so_rcv` share storage. So the insert is
an **8-byte kernel write through a pointer taken from corrupted socket
state**, and it is deterministic (5/5). Today it crashes because the pointer
is garbage.

### Why this can become R/W [I]

1. **Value written:** `so2`, a freshly allocated `struct socket` - a kernel
   heap pointer, so its high 32 bits are `0xffffffff`.
2. **Where it writes:** `*tqh_last`. If `tqh_last`'s high half comes from
   another kernel pointer field and its low half is settable (a 32-bit
   sockbuf accounting field - `SO_RCVBUF` demonstrably changes the outcome
   [M]), then we can aim the write anywhere in the kernel's low 4 GiB - which
   covers the whole image given a base like `0xffffffff97a00000`.
3. **What a heap-pointer write buys:** the written value has bits 32-63 set,
   so a write over a capability or bitmask field sets the high bits,
   including **caps bit 62**. The corpus records that bit 62 gates the
   DMAP-building routines, the `mdbg` readers and syscall 646, and that
   `dbggc_wfdebug`'s copy helpers are a *literal kernel R/W primitive*
   gated on a credential field. One aimed 8-byte write that sets bit 62 is
   therefore plausibly the unlock, not the endgame itself.
4. **Verification:** the KASLR base candidate + the 14.00 Tier-1 constants
   (allproc D+0x28D9EA0, security_flags D+0x0DA4064, rootvnode D+0x315B510)
   are enough to name target addresses; a kernel *read* channel is still
   needed to confirm a hit, and the caps unlock itself is the readout.

## Route ranking

### Route A - steer the SA-26:102 insert (primary)
Blocker: exact union-field mapping. Open questions:
- Which sockbuf fields sit at `so+0x58`/`+0x60`/`+0x68`/`+0x6c`/`+0x70`?
- What sets `so_state & 0x20000` (accept1's early rejection)? `SQ_INCOMP` is a
  separate field (`so_qstate = 0x0800`) in this source, so 0x20000 is still
  unidentified.
- Which knob changes each aliased field? (`SO_RCVBUF` is known to change the
  insert/abort branch [M]; `SO_RCVTIMEO` did nothing; `SO_RCVLOWAT` was
  rejected by the kernel.)
Next actions (static first, then console):
1. Map the union from the 13.60 dump and the 14.22 image: disassemble
   `sonewconn`, `accept1`, `solisten_proto`, and the sockbuf append/reserve
   routines; read the offsets each one writes.
2. Confirm which field pair forms `tqh_last` and which sockbuf knob sets the
   low half. Target: a written-down table "knob -> aliased field -> insert
   effect".
3. Console: one arm per table row, using the same-port reconnect as the
   oracle, reading whether the crash address moves (printable ud2 vs triple
   fault) or the console survives.
4. Aim test: point the low half at a harmless kernel address first (e.g. a
   scratch field in a socket we own), verify with a side effect we can see,
   then move to `ucred` caps.

### Route B - AIO delete reclaim (secondary, blocked)
The second delete of the same id wedges the group (serialized too). Turning
it into a UAF needs same-cache reclaim, i.e. per-CPU pinning (`cpuset`) which
is unproven, and reclaim strategy is missing even in the public Relapse port.
Parked until Route A yields a write or a new kernel image.

### Route C - new bug-source sweep (parallel, cheap)
Every surviving lead came from outside material: the corpus, FreeBSD
advisories, the 14.22 image. The SA-26:102 sweep (advisories after
2026-09-16 affecting 11.0-era code reachable from WebContent) is the process
that found the current lead. Keep it running in the background of any
session: enumerate post-ship advisories, filter by `sys/kern`, `sys/net*`,
`sys/vm`, `sys/dev` handlers reachable from our syscall set, and check each
against the 13.60 dump before touching the console.

### Route D - credential-gated primitives (target, not an entry)
`dbggc_wfdebug` copy helpers (real kernel R/W behind `ucred+0x58 ==
0x4800000000010003`), `mdbg` commands (gated), syscall 646 (caps bit 62).
These are not entries; they are what a write from Route A could unlock.

## Parked / closed (with reasons)

| Lead | State | Reason |
|---|---|---|
| `trace_ctrl(734)` | parked | panics with valid buffers in every arg slot -> NULL per-thread/global trace context, not aimable [M] |
| `mdbg_service(601)` | parked | commands gated behind caps/console mode; 0x11/0x1e self-stop the caller |
| `thr_new` `child_tid` store | closed | access-checked copyout, P68 returned -1 [M] |
| SCM_RIGHTS ref leak | closed | corrected P85 negative; cleanup present |
| IPMI H5 | closed | `conn_wait` needs an IPMI server the sandbox cannot create |
| UMTX SHM | closed | stubbed in WebContent |
| kqueueex | parked | no 14.00/14.22 handler decompilation |
| sendfile + MSG_OOB | blocked | no local TCP pair; connect denied |
| fs/sandbox wideners | parked | no writable scratch path; errno blindness |

## Next session plan

1. **Static (no console):** union-field mapping from the 14.22 disassembly +
   13.60 dump; write the knob/field/effect table into this file.
2. **Console (needs the user):** read the panic screen if one ever prints;
   run the aim test from the table; keep RCVBUF as the known lever.
3. **Parallel:** advisory sweep for the next SA-26:102-style lead.
4. **Only after a write lands:** verify with a read channel (caps bit 62 ->
   gated copyout), then go for `ucred`/filedesc.

## Static session results (2026-12-15, PC only)Work done against the 13.60 live dump (`kernel-13.60-live.bin`, aligned with
`tools/k1360_map.py`) and the 14.22 disassembly package
(`C:\ps5-derive\archive\disasm-main (1).zip`):

1. **`accept1` is grounded in real asm (13.60, 0xffffffff8aef08a0).** It reads
   the completed accept queue at `so+0x58` (`tqh_first`) / `so+0x60`
   (`tqh_last`), and its `TAILQ_REMOVE` integrity check compares
   `elm->tqe_prev [elm+0x60]` against `&so->sol_comp [so+0x58]`. It also tests
   `[so+0x10] & 0x20000` before anything else, then `& 0x100` (NBIO), then
   reads a 16-bit value at `[so+0x76]`, and takes a lock at `[so+0x74]`.
2. **The 14.22 disassembly package cannot be targeted by name.** Its symbol
   attribution is unreliable - the address verified as `solisten_proto_check`
   by the earlier SA-26 finding is filed under `kern_sig.c`. Content-based
   matching is the only option there.
3. **The union premise is NOT yet established for this kernel.** FreeBSD
   11.0's `sys/sys/socketvar.h` (fetched from `releng/11.0`) has *separate*
   fields: `so_comp` at 0x40/0x48, `so_list` 0x50/0x58, `so_qlen` 0x60,
   `so_rcv` at 0x80 - there is no accept-queue/`so_rcv` union in 11.0. The
   union claim in earlier findings came from *modern* `freebsd-src-main`.
   PS5's kernel is 11.0-based with heavy backports, so the union may still be
   present, but it must be proven from the binary, not assumed. The measured
   `SOCK` lock at `+0xf0` is consistent with stock layout
   (`so_rcv=0x80` + `sizeof(selinfo)≈0x70`), which is the *anti*-union
   hypothesis.
4. **Byte-level TAILQ-insert scans are inconclusive.** A REX-aware matcher
   over the full dump found only 2 generic `TAILQ_INSERT_TAIL` sites for the
   0x50/0x48 shape and none for 0x60/0x58; neither is socket code. Either the
   socket insert uses a shape the matcher misses, or the queue insert is not
   where the simple template predicts. Linear text disassembly across data
   regions desyncs, so this approach needs anchoring at known functions.

**Implication for Route A:** before any more console arms, the union
question must be settled in the binary. If the accept queue does not overlap
`so_rcv`, the "aimed write via sockbuf knob" story collapses and the
same-port-reconnect crash needs a different explanation (the advisory's
"socket union" could be another union entirely, e.g. protocol data). The
`SO_RCVBUF`-dependent crash/survive flip is real evidence the regions
interact somehow - but that is all it is so far.

### Decisive follow-up: NO accept-queue/so_rcv union in this kernel (2026-12-15)

Done after the upstream symbol maps became available locally
(`kernel-recon/symbols_named_14.22.csv`, which names `sonewconn` at
`0xffffffff80710770`). Disassembling the real `sonewconn` from the 14.22
ELF gives:

- two `knlist_init_mtx()` calls on the new socket at `+0x98` and `+0x1e0`,
  exactly `0x148` apart - the sockbuf stride. A knlist sits `0x10` bytes
  into its sockbuf's selinfo, so **`so_rcv = 0x88`** and `so_snd = 0x1d0`,
  consistent with the measured `sb_mtx` anchors (`0xf0` / `0x238`) and one
  selinfo size;
- every stock 11.0 `struct socket` field is exactly +8 here (`so_head`
  0x28->0x30, `so_proto` 0x20->0x28, `so_qlen` 0x60->0x68, `so_qlimit`
  0x68->0x70), with `so_state` widened to a 4-byte field at 0x10. The
  `0x20000` test in accept1 is `SS_ASYNC` (bit 17), not an unknown bit.

So the accept queue (0x38-0x78) and `so_rcv` (0x88) are **separate memory**,
as in stock 11.0. The union model - which came from modern FreeBSD source -
is **disproven for this kernel**. Consequences:

- The "aimed write through `tqh_last`" plan is dead; `tqh_last` is a normal,
  valid queue field.
- The same-port-reconnect crash is TCP-side state corruption (a live tcpcb
  behind a socket converted to LISTEN), not accept-queue/sockbuf aliasing.
- `SO_RCVBUF`'s effect on crash/survive is a TCP-window/timing effect, not a
  direct field alias.
- The next static step is to explain the crash from the TCP side
  (`tcp_input`/syncache on a converted listener), not from the socket union.

### TCP-side trace (14.22 ELF, 2026-12-15)

Using the symbol map (`syncache_expand 0xffffffff80549540`,
`sonewconn 0xffffffff80710770`), the completion path was read around the
`sonewconn` call at `0xffffffff80549cce`:

- `sonewconn(listener, 0)` returns a fresh socket; the code takes
  `newso->so_pcb` (`+0x18`) as the new `tcpcb` and initializes it from the
  syncache entry.
- Later the new tp inherits fields from the **listener's old tp**
  (`listener->so_pcb`): `t_flags` merged at `+0x6c`, and a pointer at
  `tp+0x120` is passed through `0xffffffff808415f0` and stored in the new
  tp's `+0x120`.
- That inheritance is the most interesting spot: a resource pointer moves
  from the old connection's tp (still attached to the converted listener) to
  the new connection's tp. If the reference handling is wrong there, the
  new connection can use memory freed when the old tp later closes or its
  timer fires - a UAF rather than a queue alias.
- Next: identify `tp+0x120` and `0xffffffff808415f0` in the 14.22 symbol map
  and read whether it takes a reference; then check the reverse on teardown.


## Honest odds

The SA-26:102 shape has demonstrated kernel memory corruption - the rarest
ingredient - but the step from "deterministic crash" to "aimed write" depends
on field aliasing we have not yet mapped, and the step from "aimed write" to
"caps unlocked" depends on the target semantics. Each is days of work with a
real chance of another wall. The alternative routes are individually
lower-odds. Nothing here is a promise of R/W; the plan is the shortest path
we can actually walk.
