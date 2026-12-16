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


### TCP-side trace, part 2 (14.22 ELF, 2026-12-15)

`tcp_usr_listen` located by content at `0xffffffff80ae8c50` (it calls
`solisten_proto_check` `0xffffffff80711250` and `solisten_proto`
`0xffffffff80711270`). What it does:

1. `inp = [so+0x18]` (so_pcb); `tp = [inp+0x30]` (inp_ppcb) is saved.
2. `test byte [inp+0x6f], 5` -> EINVAL (INP_TIMEWAIT|INP_DROPPED).
3. `solisten_proto_check(so)` -> EINVAL.
4. If `inp_lport [inp+0xc6] == 0`, the bind path runs.
5. `tcp_state_change(tp, TCPS_LISTEN)` - `0xffffffff80cece80` reads
   `t_state` at `[tp+0x38]` and updates per-state stats. The *existing* tp
   is converted to LISTEN **in place**.
6. `solisten_proto(so, backlog)`, then `[inp+0x298] = 0x4a0e`,
   `[inp+0x21c] |= 0x1000`, and `|= 0x3000` more when `so_options & 0x20000`
   (SS_ASYNC).

There is **no `tcp_detach`/`tcp_close` call anywhere in the function.** So
after FIN_WAIT_2 -> `shutdown(SHUT_RDWR)` -> `listen()`, the socket is a
listener whose tp is the old connection's tcpcb flipped to TCPS_LISTEN -
while `tcp_usrclosed`'s `t_state == FIN_WAIT_2` branch has already armed
TT_2MSL. Both the 2MSL timer (`tcp_timer_2msl` -> `tcp_close` on a tp that
is now "listening") and a completing SYN (`syncache_expand` inheriting from
this tp, `sonewconn` queueing) then operate on that franken-state. This is
the TCP-side mechanism the same-port-reconnect crash needs; it also
explains why `listen` inside the shutdown window is the destructive shape.

### `inpcb+0x120` inheritance is a deep copy, not a reference (closed)

Single caller of `0xffffffff808415f0`: `0xffffffff80549eb7` in
`syncache_expand`. The callee allocates a fresh 0xd0-byte object and fills
it from the source via `0xffffffff80841680`, which re-allocates and copies
every non-null sub-field (the mbuf data at +0x10/+0x18, arrays at
+0x60/+0x68/+0x70/+0xb8, ...). No source pointer is ever stored into the
destination. At the call site, `[listener so+0x18]` = inp and
`[inp+0x120]` = `in6p_options` (IPv6 pktopts): the listener keeps
ownership, the new connection gets an independent copy (NULL on allocation
failure). The earlier "resource pointer moves from old tp to new tp -> UAF"
hypothesis is **disproven**; this path is not the crash.

The same inheritance block also merges `inp_flags`:
`newinp->inp_flags |= listener_inp->inp_flags & 0xc0ff4487`. Decoded
against 11.0-era flag values, the mask is the receive-option set
(INP_RECVOPTS|INP_RECVRETOPTS|INP_RECVDSTADDR|INP_RECVIF|INP_RECVTTL|
INP_RECVTOS plus Sony bits) - the standard control-options inheritance for
an accepted socket. It does **not** include INP_TIMEWAIT (0x01000000) or
INP_DROPPED (0x04000000), so it cannot propagate the converted listener's
disconnect state into the new connection. Also benign.

### The 2MSL timer on the converted tp (14.22 ELF, 2026-12-15)

`tcp_timer_activate` (`0xffffffff8052a180`) dispatches timer bits through a
jump table (`0xffffffff815faffc`): TT_2MSL (bit 0x10) -> thunk
`0xffffffff804693a0` -> **`tcp_timer_2msl` = `0xffffffff80529730`**.

Its entry path:
- locks `inp+0x180`, reads `[inp+0xf8]` (timer state word): if bit 1 is not
  set, it unlocks and returns - no work;
- clears bit 1, then `test byte [inp+0x6f], 5` (INP_TIMEWAIT|INP_DROPPED) and
  bails on either;
- otherwise it computes the remaining 2MSL idle time from `tp+0x208`,
  `tp+0x20c`, `tp+0xac` and the global defaults: if time remains it re-arms
  the same callout (`callout_reset` with `rcx = 0xffffffff804693a0`);
- on timeout it calls `0xffffffff80cecf10` - **`tcp_close`** - which takes
  `inp = [tp+0x30]`, calls `0xffffffff80585440` on it (in_pcbdrop: set
  INP_DROPPED, unhash), zeroes `t_state` at `[tp+0x38]`, calls
  `soisdisconnected(so)` (`0xffffffff80716690`, via `[inp+0x58]` =
  inp_socket), and if `INP_SOCKREF` (0x08000000) is set, clears it and
  releases the socket reference.

**Correction after anchoring the function boundary:** `tcp_close` is
`0xffffffff80cecf10`..`0xffffffff80ced02c` (0x120 bytes, ends in `ret` +
nops). It does **not** clear `inp->inp_ppcb` and does **not** free the
tcpcb - it returns the tp to the caller. So the 2MSL timer path leaves
the inp DROPPED/unhashed and the socket DISCONNECTED, but does not free
the tcpcb while the listener still points at it. The earlier
"delayed UAF" wording was too strong; this is consistent with P118's
observed survival, and the timer path is now a weak lead, not a UAF
candidate. The same-port reconnect triple fault still has no explained
mechanism.

### syncache_expand's use of the stale listener tp (14.22 ELF, 2026-12-15)

Anchored reading of the post-`sonewconn` block (`0xffffffff8054a2ac` onward):
the new tp is set to `TCPS_SYN_RECEIVED` and initialized from the syncache
entry, then fields are inherited from the listener's tp
(`[[lso+0x18]+0x30]`):

- the congestion-control object at `+0x240` is compared and swapped with
  proper refcounting - `lock xadd [cc+0x70], -1` releases the old one and
  the method callbacks at `+0x38`/`+0x40` are validated before being called;
- flag words `[tp+0x3c] & 0x1004`, `[tp+0x21c]`, `[tp+0x298]` are copied;
- timing integers `[tp+0x200]`, `[+0x204]`, `[+0x208]`, `[+0x20c]` are copied.

Nothing here installs an unrefcounted pointer into the new connection, so
the stale tp is consumed as integers/flags plus a properly refcounted cc
switch. This does not explain the triple fault either; the crash mechanism
remains open.

## Console results (2026-12-15, evening)

**Backlog discriminator (19:18 run, measured):** with `listen(8, 1)` the
same-tuple reconnect completed (`CONNECT2 ok`) on the converted listener
and the console stayed UP (ping verified minutes later), while the same
shape with backlog 4096 (and the default) triple-faulted. The crash
therefore requires the completed connection to be successfully inserted
into the accept queue; the over-qlimit abort path is survivable. Next
arms: sweep the backlog upward to find the smallest qlimit that crashes,
and arm `accept` immediately after `CONNECT2`.

**Timing correction (18:44 run, timestamped ping watcher):** `SHUT_WR2` and
`listen` returned at 18:44:35.4, the same-tuple reconnect completed
(`CONNECT2 ok`) at 18:44:41.8, and the console stopped answering ping at
18:44:42.5 - **0.6 s after the reconnect, 7 s after the conversion**, with
no data sent by the peer. So the crash is synchronous with the completed
connection on the converted listener, NOT the 2MSL timer. The fault is in
the SYN-completion path (syncache_expand -> sonewconn -> queue insert).

**Harness bug fixed: child ROP chain overflow.** `mkChild` in
`tools/probes.js` reserved only 0x600 bytes of chain headroom on a 0x1000
stack. The longer arms (P134/P135/P138 - rcvbuf set+get with UDP reports
plus the park loop) need ~200 qwords = 0x640+, so child A silently wrote
past its stack into the next allocation and died before its first
datagram. Fixed: STACK 0x2000, chain base at stack+0x1000 (0x1000 bytes of
headroom). After the fix the long arms deliver full UDP telemetry.

**P134 with `rcvbuf_pre=4096` (measured):** `SHUT_WR=0`, `SHUT_WR2=-1`,
`listen=-1`, `accept=-1`, process alive. Readback confirmed the kernel
stored 0x1000. So planting SO_RCVBUF=4096 *before* the conversion makes
the second shutdown and the listen fail. This re-reads the earlier
"RCVBUF=4096 survives the reconnect" result: it survived because the
conversion never happened, not because of a queue-limit abort.

**P139 (no rcvbuf lever, settle 2 s, backlog 4096) - console crash:**
telemetry `SHUT_WR=0`, `SHUT_WR2=0`, `listen=0` (gate passed), `fcntl=2`,
`accept=-1` (queue empty at +2 s). Connector: `CONNECT2 ok` at +8 s
(same-tuple SYN answered by the converted listener), pokes ok for ~20 s,
then peer RST and the console stopped answering ping (~25 s after the
second shutdown). So the 4096 backlog did not prevent the triple fault.
The crash timing is again in the 2MSL window, but the anchored static read
of `tcp_close` showed no tcpcb free there, so the mechanism is still
unattributed. Console left down; needs a power cycle.

## Session 2026-12-15 late (bench tooling + abort-branch attempt)

**Crash without accept [M].** P142 run: gate passed (pid 86: SHUT_WR=0,
SHUT_RDWR=0, listen=0), connector CONNECTED, `CONNECT2 ok` at 19:45:14.8,
ping DOWN at 19:45:15.7 (~0.9 s later) - with `accept_at=300`, so child C's
accept is excluded. The crash is the SYN-completion path, not accept.

**`sonewconn`'s real queue check [M].** At `0xffffffff807107b6`:
`cmpl %r13d, %r12d; jbe insert` with `r13 = (so_qlimit*3)/2`, `r12 = so_qlen`
- the abort needs `qlen > 1.5*qlimit`, not `qlen+1 > qlimit`. So P141's
backlog=1 with an empty queue still took the insert path; its stated
discriminator was invalid.

**`solisten_proto` (`0xffffffff80711270`) [M].** `so_qlimit [so+0x70] =
min(backlog, somaxconn)` (negative -> somaxconn), then `so_options |= 2`
(SO_ACCEPTCONN) at `so+8`. So `listen(fd,0)` really sets qlimit=0.

**Abort branch not reachable via a second connector [M].** P143
(backlog=0) with a queue filler (`tools/tcp_fill.py`): the filler never
completed a connection while the converted listener was up (~6 s window) -
only the same 4-tuple gets SYN-ACKs. The converted inp is still effectively
bound to the old tuple; a fresh-tuple SYN is not answered. So `qlen` cannot
be raised externally; CONNECT2 again ran the insert path and crashed (gate
passed, CONNECT2 ok at 20:07:47.9, DOWN at 20:07:49.1, ~1.2 s later).

**`syncache_expand` read completed [I].** `0xffffffff80549cce`..`a2ac`:
standard connection setup from the syncache entry (ports, flags, timestamps,
options, error/drop paths) plus exactly two listener inheritances - the
`inp_flags` mask 0xc0ff4487 and the `in6p_options` deep copy. No
unrefcounted pointer, no alias. The fault mechanism is still unattributed.

**`accept1` (`kern_accept4` = `0xffffffff80739890`) early rejection [M/I].**
1. fget on the fd;
2. `if (!(so->so_options & SO_ACCEPTCONN))` -> EINVAL (`testb $2, 8(so)`);
3. file type check `[fp+0x20] == 0xf`;
4. `so_state [so+0x10] & 0x20000` -> takes SOCK lock `[so+0xf0]`, clears the
   bit, returns 0xa7 (167 - nonstandard errno, not EWOULDBLOCK);
5. `& 0x100` (NBIO) with empty queue -> EWOULDBLOCK (0x23);
6. `so_error [so+0x76]` -> returned and cleared;
7. `[so+0x118] & 0x20` -> ECONNABORTED (0x35);
8. SO_RCVTIMEO path via `[so+0x178]&0x4000`, `[so+0x188]`, `[so+0x4a8]`.

**New bench tools:** `tools/elf_disasm.py` (anchored 14.22 ELF disassembly
with symbol map), `tools/tcp_fill.py` (queue filler that reconnects on RST).

## Emulation track (Unicorn, 14.22 ELF) - 2026-12-15 late

`tools/emu_harness.py` loads the 14.22 kernel ELF into Unicorn and runs single
functions with synthetic state; it rebases the image to a low address (Unicorn
cannot execute in the high canonical half), provides a per-CPU area and
curthread via GS base, stubs callees by address, and reports the first fault
with pc, address, registers and a stack-derived call chain - the readable
"panic" the console cannot print.

Validated end to end:
- `solisten_proto`: runs, sets SO_ACCEPTCONN.
- `sonewconn`: runs to completion and returns a new socket (stubs: mtx, uma
  alloc/free, crhold, mtx_init, sx_init, osd_method_invoke_all, soreserve).
- `tcp_usr_listen` on a synthetic FIN_WAIT_2 connection: returns 0, sets
  SO_ACCEPTCONN, so_qlimit = backlog, converts t_state to LISTEN.
- `syncache_expand` completion block (from 0xffffffff8054a2ac) with the
  converted listener values: runs to the epilogue and returns 1, publishing
  the new socket.

Field sweep (tools/emu_chain_test.py), one inherited field at a time with
garbage/stale values: `t_state`, `tp+0x200/0x204/0x208/0x20c`, `tp+0x21c`,
`tp+0x298`, `tp+0x3c` all run without faulting. The only pointer-sensitive
part is the congestion-control swap at `[tp+0x240]` vs `[newtp+0x240]`: it
faults whenever the two differ, but that is an artifact of synthetic cc
objects (the path calls real cc methods that need boot-time module state),
so it is not evidence of the crash. With real cc objects on both sides the
swap is the same code every normal accept runs.

Remaining limit: real cc objects and real concurrency cannot be synthesized;
the mechanism of the same-port-reconnect triple fault is still unattributed.

Entry-level `syncache_expand` (tools/emu_test_syncache_entry.py): runs from
entry with a synthetic syncache entry planted in the hash table - lookup and
unlink, the keyed-hash ACK validation (a passing ACK is derived by running
the kernel's own hash helper), and the sonewconn call with a pru_attach stub
that installs a tcpcb. It stops at inpcb_bind_ports / inpcb_resolve_bind_port,
which dereference boot-initialized network-stack globals - the natural
boundary of single-function emulation, and the point where a full boot
(QEMU) is the right tool.

cc-lifetime read (14.22 ELF): the retain called during the swap
(0xffffffff80ceb590) walks a global registered-cc list, bumps the refcount at
cc+0x70 if found, and returns NULL otherwise. The caller stores the result
into newtp+0x240 and then reads [rax+0x38] unconditionally - so an
unregistered listener cc would be a NULL deref at 0x38. But tcp_close
(0xffffffff80cecf10, the 2MSL path) never touches t_cc, and no path was found
that unregisters or frees the converted listener's cc before the reconnect.
The NULL-deref path stays latent, not demonstrated.

### Drain bisect: queued receive data is NOT the factor (2026-12-15 night)

[M] P145 (wr + recv() drain before the conversion): valid run, pid 82 -
drain returned 1 (the 1-byte payload, so `so_rcv` was empty at conversion),
gate passed (SHUT_WR=0, SHUT_WR2=0, listen=0), the same-tuple reconnect
completed, and the console still crashed (ping down and stayed down).
So the queued mbufs are not what kills the kernel, and the earlier `rdwr`
non-crashes are explained instead by the console RSTing the final ACK in
those runs (the completion never actually happened there). The crash needs
a *completed* reconnect on the converted listener.

### wr vs rdwr split: so_rcv must be non-empty for the crash (2026-12-15 night)

[M] `wr` runs (PC data left in `so_rcv` at conversion; second shutdown is
SHUT_WR) crash the console ~1 s after a completed CONNECT2 in every valid run.
`rdwr` runs (sorflush empties `so_rcv` before listen; second shutdown is
SHUT_RDWR) have not crashed the console once (multiple cycles, connector
CONNECTED, CONNECT2 ok, console up afterwards). In the rdwr runs the console
RSTs the final ACK right after CONNECT2, so the "survive" is not yet cleanly
attributed - the completion may have been rejected rather than survived.
[M] `wr` with a 1-byte payload still crashes (pid 108: gate passed,
SHUT_WR2=0, listen=0, CONNECT2 ok, ping down and stayed down): the crash
needs `so_rcv` non-empty, not a large queued volume.
Next bisect: drain `so_rcv` with recv() before the conversion (no sorflush)
to separate the queued mbufs from sorflush's side effects on the socket.

## QEMU rehost attempt (2026-12-16)

State: QEMU 11.1.0 installed at `C:\Users\benso\qemu` (user-scope; the
Program Files leftover is a broken partial install that needs an elevated
delete). Host is memory-tight (1.1 GB free of 8 GB), so the guest is capped
at 256 MB and only the first 16 MB of the image is loaded; disk is also near
full, which broke earlier installs.

The 13.60 live dump (`C:\ps5-derive\kernel-13.60\kernel-13.60-live.bin`,
103 MB) is a raw memory image: offset 0 is the kernel text start (it aligns
1:1 with the corpus 13.60 text slice, shift 0), text ends at 0xcc0000, and
there is no ELF header or entry metadata inside. This boot's KASLR base was
recovered from the sysent handler pointers as **0xffffffff9e3f0000** (the
corpus boot was 0xffffffff8a9c0000).

`tools/qemu_march.py` builds and runs the loader: a 64 KiB BIOS-entry ROM
(16-bit reset stub -> protected mode -> far jump), a 32-bit stub that builds
page tables (identity 0..1 GiB + the kernel VA window mapped onto the image
at 0x10000000), enters long mode and jumps to the recovered kernel base.
`-kernel` multiboot handoff does not start in this QEMU build, so the stub is
loaded through `-bios` plus `-device loader` flat binaries. Debug markers go
to port 0xe9. The stub reaches its long-mode jump; the next step is verifying
the first instructions at the kernel base (in_asm logging around
0xffffffff9e3f0000) and deciding whether entering at offset 0 is even the
right entry.

Repeatable commands: `python tools/qemu_march.py --limit 0x1000000 --mem 256 --run`.

## Honest odds

The SA-26:102 shape has demonstrated kernel memory corruption - the rarest
ingredient - but the step from "deterministic crash" to "aimed write" depends
on field aliasing we have not yet mapped, and the step from "aimed write" to
"caps unlocked" depends on the target semantics. Each is days of work with a
real chance of another wall. The alternative routes are individually
lower-odds. Nothing here is a promise of R/W; the plan is the shortest path
we can actually walk.
