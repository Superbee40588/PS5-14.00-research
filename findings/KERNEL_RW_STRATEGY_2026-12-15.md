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
- **Kernel memory read on 14.00 [PROVEN on console]**: a stale GPU PTE
  (mprotect COW upgrade on a USER_WIRED GPU-mapped page) lets us reclaim
  freed pages with kernel thread stacks and read 16 KiB of live kernel
  stack via a PM4 DMA packet through /dev/gc. 143 confirmed reclaims.
- **Deterministic KASLR bypass [PROVEN]**: PF_ROUTE RTM_GET over-read leaks
  &__stack_chk_guard + slide on every load (65/65 after the anchor fix).
  See the full write-up: ps5-14.00-kernel-read.md in this directory.
- A reproducible kernel panic in Sony 733/734 (`trace_ctrl`) - but not
  aimable: it panics even with valid buffers in every argument slot [M].
- The SA-26:102 `listen()`-after-disconnect gate [M] and a
  same-port-reconnect **kernel triple fault** [M] (5/5 at default buffers;
  the earlier accept-queue/so_rcv union model was later disproven).

**Missing:** a controlled/aimable kernel memory corruption and any kernel
write. Kernel *read* now exists (above), but it is a reclaimed-physical-page
read, not a VA-selective arbitrary read. The corpus's own audit agrees on
the write: every on-device kernel R/W check is 0.

## The one real primitive we have touched

SA-26:102 completes a TCP connection on a socket converted to a listener.
`sonewconn()` then runs:

```c
TAILQ_INSERT_TAIL(&so->so_comp, so2, so_list);
/* =  *head->tqh_last = so2
      head->tqh_last = &so2->so_list.tqe_next  */
```

`so_comp.tqh_first` is at `so+0x48` and `tqh_last` at `so+0x50` (corrected
2026-12-16 from accept1/sonewconn; the earlier 0x58/0x60 were the list
entry). So the insert is an **8-byte kernel write through a queue pointer
derived from socket state**, and it is deterministic (5/5). Today it crashes
because the pointer is garbage.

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
   the completed accept queue head at `so+0x48` (`tqh_first`) / `so+0x50`
   (`tqh_last`), and its `TAILQ_REMOVE` integrity check compares
   `elm->tqe_prev [elm+0x60]` against `&so->so_comp [so+0x48]` (corrected
   2026-12-16 from the 14.22 ELF; the earlier 0x58/0x60 were the list entry).
   It also tests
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

## Session 2026-12-16 (QEMU rehost: external kit found, corroborated, adopted)

An external project (`ps5-13.60-qemu-boot`, README handed over by the user,
attached as ps5-kernel-qemu-main.zip) already boots the same public 13.60
dump in plain QEMU: `-M pc -cpu EPYC -m 2G -smp 8`, a multiboot trampoline,
676 in-memory patches, and a SYSINIT march to `Device configuration
finished.` / TSC-low / ipfw2. Its image is built from the same dump we have
(our first 65,224,704 bytes are md5 ca43f306... exactly their base; our
dump SHA-256 c3f745e2...cddd matches theirs).

Independent corroboration with our own march this session (all found
separately before reading their source):
- real `btext` = 0xffffffff9e642a90 - we located it by content match
  against the 14.22 ELF entry (`tools/find_btext_1360.py`, 38/46 bytes,
  dump offset 0x252a90); the kit states the same address.
- DMAP base = 0xffff8e7700000000 (we hit the APIC page fault at
  `[0xffff8e77fee00300]` and mapped it; kit: PML4 0x11C, PDPT 0x1DC).
- `vmmcall` policy: `xor eax,eax; nop` (we added `--stub-vmmcall`;
  kit rewrites 33 sites).
- `metadata VA = KERNBASE + modulep` (we diagnosed the exact arithmetic
  in `hammer_time` at 0xa06a50; kit passes modulep>>12 / physfree>>12
  on the entry stack).

`tools/qemu_march.py` this session gained: `--entry-off`, base-anchored
2 MiB mapping (kernel VA window maps image base, not entry), KERNBASE
window, DMAP identity map (4 GiB), `--patch VA=VALUE`, `--stub-vmmcall`,
`--cpu` (EPYC-Rome), and monitor-driven graceful quit so `-d in_asm`
logs always flush. It reached deep into `hammer_time` (VM init), each
fault now attributable to live-boot residue (stale mutex pointer,
preload metadata chain, BMI2 usage, hypervisor calls).

Host limits for the kit: a 2 GiB guest cannot be committed on this PC
(~1.4 GiB free commit of 8 GiB RAM). The hidden consumer was QEMU's TCG
translation cache, which scales with guest RAM; `-accel tcg,tb-size=32`
fixes that, and the boot is being tried with `-m 1G` (the kit's layout
expects 2 GiB - a 1 GiB guest may or may not march; result goes here).

Kit frontier to push past (their README/worklog): after mi_startup drains
all 1,236 SYSINIT slots the kernel parks at
`sx_slock(allproc): SceSwapper has nonsleeping lock`; create_init's
fork1() returns ENOMEM, the success body is guarded off, start_init never
runs, cpu_switch is stubbed, and only proc0 exists. Their roadmap: fix
fork1 ENOMEM -> restore the success body -> un-stub cpu_switch -> real
scheduler hand-off -> syscall round-trips -> device models.

Also adopted: the `ps5-firmware-research` repo's Ghidra inventory of this
dump (25,611 functions) - `reports/kernel-13.60-text_symbols.tsv`, with
`tools/sym1360.py` added here to resolve a VA to its containing function.

## Session 2026-12-16 part 2 (kit booted on this PC; the park inspected)

**Reproduced the kit's full march at 1 GiB guest RAM.** `run.ps1` (in
ps5-qemu-kit/ps5-kernel-qemu-main) is a PowerShell mirror of run.sh with the
early-stop logic. Our serial.log is 1,436 lines - the same count as their
shipped reference; the only diffs are 1G-vs-2G numbers (e820 size, SeaBIOS
relocation, LAPIC calibration). Final line identical:
`sx_slock(allproc): SceSwapper has nonsleeping lock`.

Key host fact: the 2 GiB guest failed with `cannot set up guest memory
'pc.ram'` because QEMU's TCG translation cache scales with guest RAM and
exhausted commit charge. `-accel tcg,tb-size=32` fixes it; the kit marches
fully with `-m 1G` on this 8 GB host.

**The park, inspected live via the QEMU HMP monitor** (no gdb needed):
- RIP is inside the sched-lock code (0x9e8b7c2e, the unlock helper), RSP on
  the boot stack; GS base = real pcpu 0xffffffffa1fb8f00.
- The lock object at 0xffffffffa21dd578 has thread0 (0xffffffffa1978860)
  in its owner/waiter word - the scheduler can never hand off because
  cpu_switch is a no-op (cave43), so thread0 spins on its own lock.
- The swapper loop (0x9e92ac37..0x9e92acd8) locks a mutex at
  0xffffffffa1978ef8 and msleeps on chan 0xffffffffa1979dc0 with wmesg
  "swprsus" while flag 0xffffffffa1979de0 == 0. Nothing else exists that
  could set it: every kthread_add/kproc_create failed with ENOMEM, and
  create_init's fork1 failed, so there is no init and no daemons.

**Allocator architecture (from the kit's patch headers) - why the park is
structural:** the malloc small path is backed by a bump window
[DMAP(0x3F1A1000), DMAP(0x3F740000)) ~5.9 MB, ceiling 0x3F740000 near the
top of a 2G map; the kernel arena's extend callback is faked and the region
manager seeded with one page at DMAP(0x3F00D000). The ENOMEM era is the
bump running dry. A real advance needs the arena extend to allocate real
pages, or the seed/bump window relocated into the hundreds of MB of free
DMAP RAM below the seed window (with a 1G guest, RAM 0x22225000..0x40000000
is unused). Both are multi-patch-chain projects: the WP chain hard-codes
0x3F... addresses and the [1G,2G) app-memory carve.

**Next-session options, in order of leverage:**
1. Rehost the arena extend for real (vm_page-backed kmem_malloc) - biggest
   unlock: ends the ENOMEM era, lets init/daemons exist, then cpu_switch.
2. Or relocate/extend the seed window and bump ceiling into free DMAP RAM
   before the SYSINIT march - cheaper, hackier, same direction.
3. Only after (1) or (2): un-stub cpu_switch (cave43) for a real scheduler
   hand-off.

## Session 2026-12-16 part 3 (new research drops integrated)

Sources: ps5-14.00-kernel-read.md (a 14.00 kernel-read finding),
PS5-14.10-Research-master.zip (our project's larger 14.10 lineage; the
valuable subsets were extracted to C:\ps5-derive\repos\PS5-14.10-Research-master
- exploit/, findings/kernel/, findings/state/, details/kernel-decomp/ (431
decompiled kernel functions), tools/, tests/, evidence/ - 708 files, ~6 MB;
screenshots and multi-MB logs were deliberately skipped).

**Kernel READ exists on 14.00 [PROVEN on console]** (ps5-14.00-kernel-read.md):
- Stale GPU PTE: mprotect COW upgrade on a USER_WIRED GPU-mapped MAP_PRIVATE
  shm page unwires+copies pages without refreshing GPU PTEs (the
  `(old ^ new) & 0x30` check at 14.22 0xffffffff804d5036); ftruncate/close
  frees the old pages; a later attribute-only mprotect rewrites the stale
  PTEs in place.
- Reclaim with thr_new threads parked in blocking select(); read the 16 KiB
  via a PM4 DMA packet through /dev/gc. 143 KSTACK_RECLAIM_OK beacons.
- Independent KASLR bypass: PF_ROUTE RTM_GET over-read leaks
  `r15 = &__stack_chk_guard + slide` at author+0xa8; 14.00 anchor
  0xffffffff83b5fa20 (14.22: 0xffffffff83b5c310, +0x3710 drift); gate
  `slide & 0xffff == 0xc8f0`. 65 OK beacons after the anchor fix.
- Limits: not VA-selective, .text is XOM (data reads panic), reclaim is
  probabilistic (~1/3-1/2, fresh WebProcess needed), upper frame unreliable.
- Relevance: this is a live kernel pointer + KASLR oracle for our console
  work, and the same stale-PTE mechanism (made GPU-writable) is a potential
  aimed-write vehicle.

**Sysctl OID kind-flip R/W delivery** (findings/kernel/sysctl_oid_krw_technique.md):
oid_kind at oid+0x14 (0x80048002 read-only -> 0x70048002 writable, one byte
at +0x17), then oid_arg1 (+0x18) -> target => sysctl read/write = 4-byte
kernel R/W. Needs any primitive that can flip that byte / write oid_kind.
14.22 RVAs: oid.a 0x290f9e8, oid.b 0x290f8c0; allprocLock 0x35c9e80;
walkCounter 0x3dc4438; oid_handler sysctl_handle_int 0x478758.
This is a concrete, cheap TARGET for our SA-26:102 corruption if we can aim
it - the kind byte flip is a 1-byte decrement at a static address.

**Kernel arsenal state (14.10 lineage)**: IPMI H5 double-free is the lead
target (findings/kernel/ipmi_h5_exploitation_plan.md); AIO P9-2 race is a
tight race (662 EBUSYs non-completed entries; completion worker lacks the
aio-info mutex - documented in STATE.md); Relapse waiter path is
lock-closed on 14.00.

**QEMU rehost** remains parked at the same frontier (SceSwapper/ENOMEM);
full detail in the two sections above.

## Session 2026-12-16 addendum (march: arena extend cave, built and verified)

Concrete next-step artifact for the allocator frontier, in the bench tools:
`tools/arena_extend_cave.py` emits a 64-byte cave that replaces the kernel
arena's extend callback (arena 0xffffffffa1ab6800, extend ptr at +0x428,
currently thunk 0x9e65bf80 -> 0x9ebd7be0) with a pure bump allocator:
16 KiB-aligned slices of DMAP RAM from DMAP(0x25000000) to DMAP(0x3F000000)
(~416 MB), bump cursor kept in the image's 0xCC padding at
0xffffffff9e511f00, no allocator recursion, no region-manager dependency.
The original callback asks the seeded region manager (empty vm_map) for
space via 0x9e6bb1b0 and returns 0xc forever, which is what parks the arena
in msleep("kernel arena").

March tool additions this session: `--patch-bytes VA=HEX` and a working
`--stub-vmmcall` (39 vmmcall -> xor eax,eax; nop in the loaded image; the
kit uses 33, our count includes duplicates/false positives). The march now
survives the hypervisor wrappers and the per-CPU ack spin (patched down its
100M-iteration count at 0x9eef36d7), and next faults in the lock slow path
on a stale lock pointer (0x9e8b71bc, CR2 0xffff8e7b7f2ffff8) - one more
live-residue chase. The cave is most valuable applied to the KIT image:
its malloc bump window is only ~5.9 MB with ceiling 0x3F740000, so
relocating the bump state/window to the DMAP region above would end its
ENOMEM era. Constants to rewrite in the kit image: 0x3F1A0830 (bump slot),
0x3F1A1000 (window low), 0x3F740000 (ceiling).

## Session 2026-12-16 part 4 (the ENOMEM source measured, not assumed)

Live monitor reads at the park (kit boot, 1G guest):
- [DMAP(0x3F1A0830)] shared malloc/zone bump cursor = 0xffff8e773f7419d0
  -> ceiling 0x3FE00000: ~6.9 MB still free. NOT the exhausted window.
- [DMAP(0x3F004008)] arena-extend (W1) bump cursor = 0xffff8e7740000000
  -> exactly its ceiling 0x40000000: EXHAUSTED. The arena extend cave at
  0x9e400000 (window [DMAP(0x3F200000), DMAP(0x40000000)) = 14 MB) has
  nothing left to give, which is the actual source of the ENOMEM era.

Fix in progress (scripts/relocate_w1_window.py, applied to
wp3_boot/kernel_raw.bin): move that window to [DMAP(0x25000000),
DMAP(0x3F000000)) = ~416 MB of unused RAM above the image/pmap region, and
lower the free-noop range check [0x9e403d80] from [0x3F000000,0x40000000)
to [0x25000000,0x40000000) so bump-owned frees stay skipped. Four
context-verified imm64 rewrites; idempotent.

## Session 2026-12-16 part 5 (W1 relocation tested: not the constraint)

The W1 window relocation was applied and the kernel re-booted (1G guest).
Result: the kit still parks at the same SceSwapper line and every ENOMEM
line is unchanged (15x error 12, 7x kthread_add, 6x kproc_create). Live
monitor read at the new park: [DMAP(0x3F004008)] = 0xffff8e773f000000 =
exactly the NEW ceiling - the 416 MB window was consumed too. So the extend
demand is runaway (nothing returns memory to the bump), and window size
was never the real constraint for those failures.

**The actual thread-creation failure (static read):** fork1's first
ENOMEM exit at 0x9f0a17b2 follows `call 0x9ef80a40`, which locks a global
at [0xa2171de8] - in the live dump that global holds 0xffff8e775ffb1780,
a live-boot heap pointer, i.e. more stale-state residue - then calls
0x9e92a540 (thread-create-ish: reads a limit at 0x9fec3918, locks
0xa1979da0). In our boot the stale mutex lands in DMAP space the kernel
pmap maps but QEMU has no RAM behind, so the lock operates on open-bus
memory. This matches the known frontier: ENOMEM-era failures are residue
+ no scheduler, not a single window.

**GDB-stub debugging parked:** QEMU's gdbstub on this Windows build is
unreliable for our use - after the HMP 'stop', register reads return all
zeros, memory reads fail (E14), Z1 hardware breakpoints never fire, and
the 0x03 interrupt is ignored. Tools written and kept for later:
tools/qemu_gdb.py (minimal RSP client), qemu_bp_watch.py,
qemu_stop_inspect.py, rsp_bp_test.py. The march methodology (patch image
-> boot -> monitor reads) remains the reliable loop.

**Host pressure:** disk hit 0 MB during the session (opencode session DB
182 MB, kernel_raw.bin 62 MB, pagefile growth); QEMU work stopped, 75 MB
freed by deleting the rebuildable kernel_raw.bin and temp staging copies.
kernel_raw.bin is rebuilt with: python build_kernel.py <dump> && python
scripts/relocate_w1_window.py (the relocation script is idempotent).

## Session 2026-12-16 part 6 (the write pipeline in the shipped payload)

The 14.10-lineage drop's `exploit/native/kernel.js` (142 KB, extracted to
C:\ps5-derive\repos\PS5-14.10-Research-master) encodes the intended kernel
R/W pipeline end to end:

AIO/IPMI race -> double-free (256-byte class) -> pktopts overlap ->
IPv6 kread/kwrite -> pipe upgrade -> jailbreak.

**The R/W core (ipv6 pktopts overlap):**
- Spray IPv6 sockets with IPV6_2292PKTOPTIONS and a unique tclass marker;
  after the double-free, two sockets share one pktopts (detected by
  tclass collision).
- kread64: master socket's IPV6_PKTINFO setsockopt writes 20 bytes into
  the shared pktopts; the high 8 bytes of ipi6_addr become `ip6po_nhinfo`
  at pktopts+0x08; victim's IPV6_NEXTHOP getsockopt then dereferences
  nhinfo and copies a sockaddr back - the first 8 bytes are the target
  data. kread32 = low half.
- kwrite64: master's IPV6_RTHDR setsockopt (RTHDR allocation aliases the
  same pktopts) rewrites pktopts+0x10 (ip6po_pktinfo) to the target;
  victim's IPV6_PKTINFO setsockopt then writes 20 bytes at the target
  (8 controlled + 12 clobber); restore self-ref afterwards.
- Then pipe-based upgrade (kernel_pipe_upgrade) and the jailbreak payload
  (kernel_jailbreak) use the same kread/kwrite.

**Gap to us:** the payload needs the double-free primitive first. Our
current corruption primitive (SA-26:102) is deterministic but unaimed;
the AIO entry-UAF race and IPMI H5 are the two candidate double-free
sources (both open). If SA-26:102 can be made to corrupt a pktopts or
socket field instead, this whole delivery stage is already written.

## Session 2026-12-16 part 7 (AIO race on console + OID target verified)

**AIO entry-UAF console results (no race win yet):**
- P50d measured: socketpair fds are 5 (feed) / 8 (read); 662-delete on a
  pending (blocked-read) entry returns EBUSY (0x80020010).
- P50e same-thread timing sweep (feed -> N getpid delays -> delete):
  every round EBUSY - one thread can never land in the completion window.
- P50f two-thread race (barrier-synced children delete while the parent
  feeds): after a JS bug fix, every executed run HANGS the page with no
  dump - including with a single child. A getpid control arm was queued
  but the bench then spent the evening in WebKit calibration drift
  (INCONCLUSIVE_CAL_INDEX_DRIFT), so most loads never reached the pivot.
  Route stays open but unproven; needs a clean bench and the control arm.

**Sysctl OID aim target verified byte-level in the 14.22 ELF**
(tools/elf_oid_find.py): the `maxcpus` OID struct is at
0xffffffff82b0f8c0 (RVA 0x28ff8c0 - the drop's 0x290f8c0 is 0x10000 too
high). Verified: oid_kind 0x80048002, oid_arg1 0xffffffff82b0f7f0,
oid_handler 0xffffffff80478758 (sysctl_handle_int). Flip byte at
+0x17 (0xffffffff82b0f8d7), arg1 field at +0x18.

Aim arithmetic caveat: an 8-byte write of a kernel heap pointer at
oid_kind-4 would set kind=0xffffffff (writable) but leave arg1 pointing at
maxcpus storage - NOT arbitrary R/W. Redirecting arg1 needs a second
write. So the OID target pays off only with a repeatable write primitive,
not a one-shot corruption.

### AIO entry-UAF: parked (2026-12-16 evening)

Volume runs of P50f (race2: barrier-synced child 662-delete vs parent
socketpair feed) produced no usable dump: with 8 children and with 1
child, every executed run hung the page (console up) or stage-stopped
with an errno; most loads never reached the pivot (calibration drift).
The nodelete control arm never got a clean run. Same-thread deletes are
always EBUSY (P50e). To resume: run the control arm on a stable bench
first; if the race itself wedges, add an independent dumper thread that
records markers even when the racer thread is stuck.

### Accept-queue offsets corrected from accept1/sonewconn asm (2026-12-16)

Re-read of `kern_accept4` (`0xffffffff80739890`) and `sonewconn`
(`0xffffffff80710770`) in the 14.22 ELF corrects the queue-field mapping
used earlier:

- `so_comp` is the TAILQ head at `so+0x48`: `tqh_first` +0x48,
  `tqh_last` +0x50. accept1 tests `[so+0x48]`, then `TAILQ_REMOVE`s the
  entry through `so_list` at +0x58 (`tqe_next`) / +0x60 (`tqe_prev`).
- sonewconn's completed-connection insert (`connstatus != 0`) reads
  `[head+0x50]` as `tqh_last`, stores `so2` at `[tqh_last]`, sets
  `[so2+0x58]=0`, `[so2+0x60]=old_last`, and increments `so_qlen` at
  `[head+0x68]`.
- `so_q0len` is +0x6c and `so_qlimit` +0x70; the incomplete queue is
  +0x38/+0x40 and shares the same `so_list` entry at +0x58/+0x60.

So the earlier "accept queue at so+0x58/0x60" wording conflated the list
entry with the head. The no-union conclusion is unchanged (`so_rcv=0x88`),
but any future aim arithmetic must target the `tqh_last` at `so+0x50`.

Also re-verified: the sonewconn qlimit gate at `0xffffffff807107b6`
compares `so_qlen` (+0x68) against `1.5*so_qlimit` (+0x70). With an empty
completed queue, backlog=1 still takes the TAILQ_INSERT path, so the
earlier backlog=1 survival cannot be attributed to the abort path - it is
confounded and needs the backlog sweep before it is used as a
discriminator.

### Backlog sweep: backlog=2 crashes (2026-12-16)

P146 = the P142 shape with `backlog=2` and `accept_at=+9 s`, no-poke
connector (same-tuple reconnect at +8 s), one runner only. Measured:

- child A UDP telemetry reached the oracle: SHUT_WR=0, marker write=16,
  getpid=87, SHUT_RDWR=0, **listen=0** (the gate passed);
- connector: CONNECTED, 8192 bytes queued, **CONNECT2 ok** at
  12:17:29.6;
- console stopped answering ping ~1.4 s later (first miss 12:17:31,
  three misses by 12:17:37) and stayed down;
- no accept telemetry (slot tag 0x108) arrived, so the crash beat child
  C's accept at +9 s.

So `backlog=2` crashes.

P147 = the same shape with `backlog=8`: child A telemetry was
SHUT_WR=0, marker write=16, getpid=83, SHUT_RDWR=0, **listen=0**; the
connector CONNECTED at 12:23:38.5, queued 8192 bytes, **CONNECT2 ok** at
12:23:46.9; the console stopped answering ping at 12:23:49 (~2 s later)
and stayed down. No accept telemetry for pid 83. So `backlog=8` crashes
too. An earlier backlog=8 attempt (pid 80) had SHUT_RDWR=-1 and listen=-1
because the connector was not live at conversion; it is discarded, not a
result.

Pattern so far: backlog=0, 2 and 8 crash; **backlog=1 is the lone
survivor** and remains unexplained by the qlimit gate. Next: either
backlog=64 to finish the sweep, or a clean backlog=1 re-run to see
whether the outlier reproduces.

A clean backlog=1 re-run (P141, same connector shape) crashed too:
pid 80, SHUT_WR=0, marker write=16, SHUT_RDWR=0, **listen=0**,
CONNECT2 ok at 12:26:54.9, console down by 12:26:56. The earlier
backlog=1 survival did **not** reproduce, so the backlog discriminator is
dead: with a completed same-tuple reconnect, backlog=0, 1, 2 and 8 all
crash. `backlog=64` was not run and is no longer informative for the
abort/insert question.

### accept+RST teardown arm (2026-12-16)

P140 with the connector on its real port (33913), no poke, same-tuple
reconnect at +8 s and an abortive RST at +1 s after CONNECT2: gate passed
(SHUT_WR=0, SHUT_RDWR=0, **listen=0**), CONNECTED at 12:45:18.5,
**CONNECT2 ok** at 12:45:26.8, RST2 at 12:45:27.8, and the console stopped
answering ping at 12:45:28-34. No accept telemetry (slot tag 0x108)
arrived. Tearing the queued connection down from the peer side 1 s after
completion does **not** avoid the triple fault, so the fatal step is at or
before the completed queue state, not the queued connection's later
lifetime.

### accept timing: accept is not required for the crash (2026-12-16)

P150 (`accept_at=7`, no RST, connector on the correct port): gate passed,
accept telemetry (tag 0x108) returned **-1 at 12:48:53.2**, i.e. ~1.4 s
*before* CONNECT2 at 12:48:54.6, and the console still crashed right after
CONNECT2. So accept is not required for the crash, and `accept_at=7` is
still too early: child C starts ~2 s before child A's `listen`. An accept
that actually runs after CONNECT2 needs `accept_at` ~8.5.

P151 (`accept_at=8.5`): pid 87, gate passed, CONNECTED at 12:53:07.2,
CONNECT2 ok at 12:53:15.5, and the console went down at 12:53:16 with no
accept telemetry (no tag 0x108 after the gate). An earlier pid 80 run in
the same boot had SHUT_RDWR=-1/listen=-1 (connector not live at
conversion) and is discarded. The accept never reports before the crash
at any tested timing, so SA-26:102 is a reliable DoS but has not yielded a
primitive; further backlog/accept/RST shaping is not paying off.

### AIO entry-UAF harness fixed (2026-12-16)

The `thr_new_aio_entry_uaf` race2 child chain had three bugs: it parked in
a `pop_rsp` spin (starving the process and preventing the dump), its stack
had only 0x90 bytes of chain headroom, and the barrier WAKE was issued
before the children could block in WAIT. Fixed in tools/probes.js: 0x2000
child stack with 0x200 headroom, a blocking `nanosleep` park, 0.5 s before
WAKE and 0.5 s after the feed. `RESC` is now poisoned with `0xdeadbeef` and
the child markers are included in `probe_bufs` (the old
`probe_bufs_extra` was consumed by nothing).

With `kids=1`, the child now runs: the concurrent `aio_multi_delete`
returned **EBUSY (0x80020010)** at the immediate-after-WAKE timing, so the
double-free window was not hit.

Staggered follow-up (`kids=4`, deletes at 0-3 ms after the wake): all four
`RESC` slots returned **EBUSY (0x80020010)**, and all four markers dumped.
So the pending guard covers at least the first 3 ms after the feed. A
later delete would run after completion (a normal free), not during the
worker's release, so this shape does not reach the entry-UAF window. The
AIO entry-UAF race needs a different synchronization point - or a
different bug - before it can produce a double-free.

Two further probes closed the remaining timing ideas:

- `aio_error` sampled 24 times immediately after the feed: every sample
  returned 0. The completion is already retired before userland can
  observe it, so there is no post-feed window to aim a delete at.
- Two children deleting the same pending entry concurrently (no feed):
  both `RESC` slots returned **EBUSY (0x80020010)**. The pending guard
  holds even for simultaneous deletes, so this is not the double-free
  shape either.

### Sandbox-widener survey: fdescfs is mounted, no writable target (2026-12-16)

- The FreeBSD advisory index is current through SA-26:104 (2026-12-02);
  no batch has appeared since the 2026-12-06 post-14.00 sweep.
- `P88_fs_survey` [M]: `/dev/fd/0` opens (fd 11), so fdescfs is mounted
  and CVE-2026-127745 is reachable in principle. `open(O_CREAT|O_DIRECTORY)`
  on `/` and `/dev` succeeds, but `/system` and `/app0` still return -1,
  so no permission bypass was demonstrated on an inaccessible path.
- `P89`/`P90_fdesc_trunc_paths` [M]: no writable scratch file exists at
  `/tmp`, `/var/tmp`, `/dev/shm`, `/data`, `/user`, `/home`, `/app0`, the
  app-data root, or cwd - every create/open returned -1. Without a file we
  can read but not write, the fdescfs truncate bypass cannot be exercised.
  Parked; it needs a writable-but-unwritable-to-us target to be useful.

### rtsock_msg_buffer (CVE-2026-3038) (2026-12-16)

Located in the 14.22 ELF at `0xffffffff80d09dd0` (612 bytes) through the
function map. The address loop computes `dlen = SA_SIZE(sa)` from
`sa->sa_len` and compares it against the remaining reply length before the
`memcpy` (`sub r12d, r15d; jl skip` at `0xffffffff80d09f10`). No unchecked
stack copy was found. A `sa_len=0xff` request therefore over-reads the
source sockaddr into the reply - the AF_ROUTE KASLR leak already in use -
rather than producing the advisory's 127-byte stack overflow. Treat the
overflow as patched/not present on 14.22 and keep the leak as the working
primitive.

### IPV6_MSFILTER handler static read (2026-12-16)

Located `in6_mcast_group_join_source` at `0xffffffff80b0e9a0` (613 bytes)
in the 14.22 ELF. The handler takes the multicast lock, walks the group
list, saves an object pointer, then **unlocks around the user copy**
(`0xffffffff80b0ea7d` unlock, `0xffffffff80b0ea8c` call, `0xffffffff80b0ea9f`
relock). After relocking it reads the saved result pointer at
`[rbp-0x70]`, dereferences `[rax+0x30]`, and increments the refcount at
`+0x30` (`0xffffffff80b0eaa4-0xeab5`). That is the SA-26:29 lock-drop/UAF
shape, and IPV6_MSFILTER reachability from WebContent was already confirmed
by the V14 corpus.

Follow-up on the lifetime question: the callee at `0xffffffff806c7440`
increments the object's refcount at `+0x28` and only then stores it to the
caller's out pointer (`0xffffffff806c75f5`/`0xffffffff806c75fd`, and
`0xffffffff806c7729`/`0xffffffff806c7807`). So the post-relock dereference
is on an already-referenced mcast entry, and `[obj+0x30]` is a sub-object
whose refcount is bumped at `+0x30`. This particular lock-drop is not a
UAF. MSFILTER still needs a different mechanism or concrete evidence
before it is worth a console probe.

### kqueueex (141) first refcount pass (2026-12-16)

`sys_kqueueex` is at `0xffffffff8051b8a0`. It allocates a kqueue object,
`crhold`s the caller's cred at `0xffffffff8051ba0c`, and stores it at
`obj+0xf0`. The `copyinstr` error path then calls `crfree` on `obj+0xf0`
at `0xffffffff8051ba8c` (`crfree` is `0xffffffff804b15c0`, confirmed by
its `lock xadd [rdi], -1` + free-subobjects body) before freeing the
object and dropping the file reference. The P2JB missing-`crfree` bug is
therefore fixed in this build. No new refcount imbalance was found in the
first pass; a deeper audit of the post-install error paths is still
needed before calling the surface clean.

### blockpool_* (653-657, 671) (2026-12-16)

Already read end to end in the V14 corpus (`BLOCKPOOL_ROUTE_14_10.md`).
`653 blockpool_open` returns a control-only cdev descriptor;
`654/655/657/673` all require an existing vm_map entry whose object class
is `0xb`, and no userland path creates such a mapping. The route is
closed at the entry, not at the exploit step. No new work.

### dynlib_* first pass (2026-12-16)

`sys_dynlib_unload_prx` at `0xffffffff80553930`: takes the sx lock at
`dynlib_state+0x70`, looks up the handle, saves `obj+0x20`, rejects
`obj+0x11d & 0x20`, calls the unload helper at `0xffffffff80d51700`, and
only removes the table entry when the saved `obj+0x20` value is 1.
Every path reaches `sx_xunlock`; no missing unlock or free was seen in
the handler. A deeper audit needs the ref semantics of the helpers
`0xffffffff805a2ad0`, `0xffffffff805a2aa0`, `0xffffffff805a2e90`,
`0xffffffff805a2a20` and `0xffffffff80d51700`.

Helper follow-up: `0xffffffff805a2a20` is an IDT entry release - it clears
`entry+0x10`, bumps the entry generation at `+0x28`, and decrements the
table count at `table+0x22c`; `0xffffffff805a2ad0` looks the entry up and
returns it with `entry+0x10` copied out. The release is table removal, not
a lookup refcount drop, and it runs only when `obj+0x20 == 1`. The
`obj+0x11d & 0x20` early-error path therefore does not leak: the entry is
meant to stay in the table. First pass is clean; no refcount bug found.

### jitshm_alias (534) first pass (2026-12-16)

`sys_jitshm_alias` at `0xffffffff80912100`: allocates, validates the
arguments, copies in, and drops file references with
`lock xadd [file+0x28], -1` + `fdesc_release_last_ref` on both the success
and error paths seen in the call scan.

Full path walk: the file reference at `[rbp-0x38]` is dropped exactly
once on every path after allocation. The two object references stored in
the 0x18-byte r14 wrapper (`[r13]` via `0xffffffff8066a910`, and `[r13+8]`
with `lock add [rax+0x20], 1`) are released in the cleanup at
`0xffffffff80912185` if the later fd-install step fails, or transferred to
the fd through `finit` on success. No refcount imbalance found.

### soisconnected located (2026-12-16)

A byte scan for `inc dword [reg+0x68]` / `dec dword [reg+0x6c]` pairs
(so_qlen / so_q0len) leaves exactly one socket function:
`0xffffffff80716110`, 0x4b0 bytes, named heuristically
`socket_listen_remove_from_list` in the function map. It removes the
socket from the incomplete queue at `head+0x38` (`tqh_last` +0x40),
inserts it into `so_comp` at +0x48, and has the qlen/q0len pair at
`0xffffffff80716391`/`0xffffffff80716370`. That is `soisconnected`. It is
the right target for a Unicorn harness, but the harness needs a valid
synthetic head/child (qstate, list linkage, sockbuf selinfo) and stubs
for the mutex and wakeup helpers before it will run.

Harness result (`tools/emu_test_soisconnected.py`): with a synthetic
head/child, `soisconnected` moves the child from `so_incomp` (+0x38) to
`so_comp` (+0x48), qlen 0->1, q0len 1->0, and returns with no fault even
when the sockbuf wakeup flags are set and the real `sorwakeup` runs. The
accept-queue move itself is structurally sound in emulation; the triple
fault is therefore in something Unicorn does not model here (TCP timer,
stale tp consumer, or concurrency), not in the queue linkage.

`soisdisconnected` (`0xffffffff80716690`, the call `tcp_close` makes) was
read next: it locks `so+0xf0`, sets `SS_ISDISCONNECTED`, clears state bits,
calls `0xffffffff80b2ee90(so)`, flushes `so_snd` under `so+0x238` via
`0xffffffff80b30090`, then wakes `so+0x74`. It never touches `so_comp`.
The tcp_close disconnect path is not the accept-queue corruptor either.

### Kernel-read -> kernel-write path (plan, 2026-12-16)

The stale GPU PTE that gives the proven kernel read can be made
GPU-writable after the reclaim by an attribute-only `mprotect`
(`gbase_vm_set_attr_range`, `0xffffffff80bf8810`), which rewrites the
existing PTEs in place. A PM4 DMA packet can then write through them into
the reclaimed kernel page. This is the shortest route from the proven
read to a kernel write.

The original probe source is not in the workspace, git history or
Downloads - only the write-up. Reconstructing it from
`ps5-14.00-kernel-read.md` has started. Syscall numbers from the 13.60
sysent names: ioctl 54, munmap 73, mprotect 74, select 93, mlock 203,
nanosleep 240, thr_new 455, mmap 477, ftruncate 480, shm_open 482.

Caveats from the write-up: the upper part of the frame is unreliable for
GPU writes (only `S..S+0x80` is trusted), and write experiments on this
primitive have hard-locked the console before. The read path is safe;
the write path is not.

Draft completed (2026-12-16): `ps5-1400-bench/tools/gpu_probe_draft.js`
(`gpu_stale_read`) + `gpu_probe_notes.md`. It implements the documented
sequence (shm fill -> FILL/P maps -> mlock -> COW mprotect -> truncate ->
thr_new/select spray -> PM4 DMA_DATA submit -> pipe copy of DST into the
stage for the dump). Key reconstructed choices: CMD is a second shm
object filled through its fd; PM4 packet is 7 dwords
(`0xC0065000, 0x8C00C000, P, DST, 0x4000`); IB dw3 = `0x80000000|7`;
fd map 5/6/5/7-8; DST prot `0x33`. Not run on console. First test should
be `mode=map` (safe), then the read path, only then the write path.

Evening results (2026-12-16, after the first full-arm return): every later
run of the full/dma arms and the NOP-only IB arm hung at the pivot or at
PROBE_ENTER, with heavy WebKit calibration drift in between. A NOP-only IB
(the driver's own 0x80000000 filler, no DMA address that could fault) also
hung, so the blocker is the IB submission/execution path itself, not the
DMA packet fields. The one submit that returned 0 never wrote DST, which
fits a wedged GPU channel whose ring stops advancing. CPU-side plumbing
(fd map, fixed VAs, mlock, COW mprotect) is measured-good. Next: check the
GPU ring/channel state before another submit (fresh boot only, and read
the ring pointer via the kernel-read primitive if it can be re-established),
or treat this primitive as needing the original probe's exact GPU
initialization, which the write-up does not document.

Staleness confirmed in-harness (2026-12-17): with a warm-up DMA before the
free and the COW copies overwritten with 0xbb afterwards, the second DMA
still returns the PAT sentinel - the GPU PTE keeps pointing at the freed
object pages. The DMA executes; only the reclaim is missing.

KERNEL READ CONFIRMED in-harness (2026-12-17): reclaiming the freed pages
with marker-filled pipe buffers and DMA-ing again returns the marker in
the readback - stale PTE + executing DMA + reclaim + content readback,
end to end. Next: spray kernel objects for real kernel data, and test the
write path (LATEGPUW mprotect + WRITE_DATA aimed at a reclaimed pipe
buffer, read back from the pipe).

### dev_pager unlink primitive - static shape (2026-12-17)

CVE-2026-49418: `msync(MS_INVALIDATE)` on an unmanaged device-object
mapping marks pages invalid without removing them from the pager page
list; a refault re-inserts them; object destruction then frees the same
page twice. The exploitable part is the list unlink of the stale/freed
linkage, which is a safe-unlink:

`plinks_remove_link` (0xffffffff8094e650) shows the idiom:
- `[next+8] == link` and `[prev] == link` must hold (else kernel printf +
  `ud2` panic),
- then `next->prev = prev` and `prev->next = next`,
- then the link is freed.

So the primitive is two coupled 8-byte writes where both the target
addresses and the written values derive from the stale link, gated by
two checks. To steer it: the link address must be known (we have a
deterministic KASLR slide), the freed link must be reclaimed with
controlled contents, and the two check sites must read values we can
satisfy. The analogous page-list unlink (the actual 49418 site) still
needs to be located in the 14.22 ELF; plinks is the pager-link list,
not the page list, but the compiler emits the same checked-unlink
sequence.

### kqueue UAF: CFI-gated call primitive (2026-12-17)

Follow-up on the poll/close UAF after the unlink turned out bounded:
`knote()` (0xffffffff8051c460) contains indirect calls (`call rbx`,
`call r15`) that are CFI-gated - the target is range-checked against the
CFI jump table (`cmp rax, 0x8ca` / `0x53`) before the call. The call
target comes from the knote's function-pointer field ([kn+8]) and the
first argument is `rdi = [kn+0x28]`. If a freed kqueue is reclaimed with
controlled data and the wakeup path walks our fake knote, we get a
CFI-valid call of a kernel function with a controlled rdi - the same
class as the corpus' CFI-valid write thunk (0x80472868: mov [rdi], esi).
That is a plausible kernel-write route: pick a CFI-valid function that
stores through rdi. Layout facts from the disassembly: `[kn+8]` is the
call target, `[kn+0x28]` becomes rdi, and the knote list head is at the
start of the kqueue.

CORRECTION (2026-12-17): the CFI check is against the kernel's general
CFI call table at 0xffffffff8046d260 with 0x8ca entries (2251 unique
trampoline targets; 1284 of them touch rdi in their first 48
instructions). The call primitive can therefore invoke a large set of
kernel functions with a controlled rdi - not just filter handlers. A
capstone scan of the targets found 280 that store through rdi (or a
register aliased from it) within their first 40 instructions, e.g.
0xffffffff80ec4a40 `mov [rdi], 1`, 0xffffffff80ed4820
`mov byte [rdi+0x122], 0`, 0xffffffff80e23a90 `mov [rdi+0x18], 0`.
That is a constant-write-to-controlled-address primitive.
Remaining requirements: (a) a heap address leak to know where the fake
knote lives - the now-working GPU stale-PTE read can provide kernel heap
pointers; (b) steering the knlist walk from the reclaimed kqueue;
(c) picking a store whose constant is useful (e.g. flipping the sysctl
oid_kind at oid+0x17).

### kqueue poll/close UAF -> write chain (plan, 2026-12-17)

CVE-2026-45251: poll(2) holds no reference to the fd's object. Close the fd
from another thread while poll blocks, and on poll timeout `selfdfree`
does `TAILQ_REMOVE(&si_tdlist)` on the freed selinfo - no consistency
checks, so with reclaimed contents it performs `[next+8] = prev` and
`[prev] = next`: a fully steerable 8-byte write pair.

Layout (corpus): `struct kqueue` 0x128 bytes (general malloc, M_KQUEUE),
`kq_sel` at +0x48, `si_tdlist` = first 16 bytes of the selinfo.
The earlier "zone isolation" verdict was based on a dedicated-UMA model;
malloc types share size-class arenas, so same-size general-zone sprays
(kevent changelist 32*n, recvmsg iov 16*n) can reclaim the freed kqueue -
the 14.10 handoff listed this spray as never tried.

Chain: WebContent creates a kqueue -> child thread blocks in poll ->
parent closes the fd -> spray the freed 0x128 slot with {next=target-8,
prev=value} at kq_sel -> poll timeout triggers the unlink write. With the
deterministic KASLR slide (have) aim at the verified sysctl OID
(`oid_kind` at +0x17) to obtain arbitrary kernel R/W.
Needed: exact malloc bucket of 0x128 on 14.00, reclaim timing, and a
spray that reliably lands in it. Next: derive the bucket from the 14.22
ELF (kqueue allocation call site).

Bucket derivation (2026-12-17): the kernel uses jemalloc-style size
classes (8,16,...,256,320,384,448,512). 0x128 = 296 rounds up to the
**320-byte bin**. `kevent(kq, changelist, 10, ...)` allocates
10*32 = 320 bytes in M_TEMP - the same bin. Each `struct kevent` is
32 bytes {ident, filter, flags, fflags, data, udata}, so the 320-byte
spray is fully data-controlled. With kq_sel at +0x48: offset 0x48
(= entry 2 + 8) is prev = filter|flags<<16|fflags<<32, and offset 0x50
(= entry 2 + 0x10) is next = data. Both are arbitrary 64-bit values:
next = target-8 (data field), prev = value (filter/flags/fflags).
So the write [next+8] = prev becomes [target] = value with no address
constraints beyond the two fields. Remaining work: the poll/close race
timing and making the 320 spray land in the freed slot.

CORRECTION (2026-12-17, from selrecord disassembly at 0xffffffff806f8120):
the selfd element is taken from a per-thread pool (td+0x68), and sf_link
lives in that thread-owned selfd - not in the selinfo. For a single
waiter the TAILQ_REMOVE in selfdfree therefore writes fixed values into
the freed selinfo: [kq_sel] = 0 and [kq_sel+8] = kq_sel. Reclaiming the
freed kqueue does NOT steer those writes; the earlier "fully steerable"
claim is retracted. The kqueue UAF may still be exploitable through the
freed kqueue's other fields (e.g. a fake knote list walked by the poll
wakeup path), but that is a different, unproven design.

### kqueue wakeup path mapped (2026-12-17, 14.22 ELF static) [I]

The wakeup path was traced end to end in the 14.22 ELF. Offsets are 14.22
and must be re-verified on 14.00 before console use; the 14.00 corpus guess
(kq_sel +0x48, kq_lock +0) disagrees with the 14.22 binary and is not
trusted.

`struct kqueue` (malloc 0x128, M_KQUEUE, from `sys_kqueue` 0x8051b610):
- +0x18 kq_lock (mtx; `mtx_init(kq+0x18)` and every lock site)
- +0x20 kq_refcnt (int; `incl` in poll acquire, `lock xadd -1` release)
- +0x38/+0x40 kq_head TAILQ (tqh_first / tqh_last)
- +0x48 kq_count (int; `kqueue_knote_acquire_ref` skips selrecord if != 0)
- +0x50 kq_sel.si_tdlist (selinfo starts here; `selrecord(td, kq+0x50)`)
- +0x60 kq_sel.si_note knlist: head +0x60, kl_lock +0x68, kl_unlock +0x70,
  assert_locked +0x78, assert_unlocked +0x80, kl_lockarg +0x88 (= kq),
  autodestroy +0x90
- +0x98 kq_sel.si_mtx (pointer; selwakeup locks [si_mtx+0x18])
- +0xa8 kq_fdp, +0xb0 kq_state (int), +0xb4/+0xb8 and +0xc0/+0xc8 two
  count/array pairs cleared on close
- +0xd0 kq_task (struct task): ta_func +0xe0, ta_context +0xe8 (= kq)
- +0xf0 kq_cred, +0x120 released on close, total 0x128

selinfo layout from `selrecord`/`selwakeup`/`sys_kqueue`: si_tdlist at +0,
si_note knlist at +0x10, si_mtx at +0x48. The selfd elements live in the
per-thread pool at td+0x68 (0x58 bytes; mtx +0x38, cv +0x40), confirming the
2026-12-17 correction.

**The knlist walk is a taskqueue task.** `knote_enqueue` (0x8051abc0),
after queueing the knote on kq_head and incrementing kq_count:
- if kq_sel.si_note head [kq+0x60] != 0 and !(kq_state & 0x20):
  `taskqueue_enqueue(kqueue_taskq, kq+0xd0)`; set kq_state |= 0x20.
The task function is the thunk at 0x80473fa8 -> 0x8051d7b0:
`mtx_lock(global); mtx_lock(kq+0x18); knlist_walk(kq+0x60, hint=0,
islocked=1); kq_state &= ~0x20; if (kq_state & 0x40) wakeup(&kq_state);
mtx_unlock(kq+0x18); mtx_unlock(global)`.

The taskqueue worker is itself CFI-checked: it loads ta_func from
[task+0x10], validates it against the general table (same 0x8ca range
check), loads ta_context from [task+0x18] and calls `ta_func(ta_context)`.
**After a kqueue reclaim, both the CFI-valid target and the rdi argument
come from attacker-controlled memory** - stronger than the knlist-walk
variant, where the lock call is skipped (islocked=1) and the per-knote
f_event call always passes rdi = kn.

**Close drains the task, so this needs a race.** `kqueue_close`
(0x8051d9a0) checks kq_state & 0x20 under kq_lock; if set it sets 0x40 and
msleeps on &kq_state with wmesg "kqtqdr" (string at 0xffffffff81590f31),
which is an unbounded sleep (sbt=0), until the task clears 0x20 and wakes
it. The exploitable window is therefore between close's unlock (after the
drain check, ~0x8051dcce) and the free (~0x8051de38): a concurrent
`knote_enqueue` on this kq can enqueue the task after the check and before
the free. Saturating the kqueue taskqueue with many prior tasks widens the
time between enqueue and the worker running our task, which is the reclaim
window. Triggering knote_enqueue concurrently is easy: a knote owned by
the kq on a pipe/socket fires when the peer writes.

### General CFI table structure (2026-12-17) [I]

The check is `idx = (0xffffffff8046d260 - target) ror 3; idx <= 0x8ca`:
because targets are 8-aligned, `ror 3` is a division by 8, so this is a
plain range check over 8-byte trampolines in
[0xffffffff80468c10, 0xffffffff8046d260). Each trampoline is
`jmp rel32; int3*3` to the real function - 2251 valid entries. Any
8-aligned address in the range passes, which is why the check is cheap.
The scanner `tools/cfi_scan.py` enumerates all trampolines, resolves the
functions and classifies stores through rdi (first- and second-order,
with a short intra-block dataflow).

Results from the 0x600-byte scan window: 2251 entries -> ~2100 unique
functions; ~332 have at least one store through rdi/alias in their first
120 instructions, with ~700 first-order and hundreds of second-order store
sites. Notable exact gadgets (function address = real entry):
- 0xffffffff806b1ea0: `or dword [ [rdi]+0x78 ], 0x40` - a full dword
  read-modify-write of the target. With rdi = fake object and [rdi] =
  oid_kind-0x78 it sets CTLFLAG_WR (0x40000000) on the sysctl OID. All
  other accesses are to the fake object or to OID-struct fields; the tail
  calls two helpers on the fake object whose state machine reads
  [rbx+0x12c+idx*4], so the fake object must be built carefully.
- No CFI target was found that safely ORs 0x10 (CTLFLAG_ANYBODY) into an
  OID-adjacent address; the only second-order `or [ptr+0x128], 0x10`
  (0x80c94060) dereferences a pointer chain that is not controllable from
  the OID.

### Sysctl write permission, read exactly (2026-12-17) [I]

`sys_sysctl` (0x807611f0) -> sysctl_root (0x80760da0). For a write
(req.newptr != 0) the checks are, in order:
1. `oid_kind & 0x40000000` (CTLFLAG_WR) must be set, else error;
2. if `oid_kind & 0x08000000` (SECURE): a prison allow check with the
   caller's cred;
3. else if `oid_kind & 0x10000000` (ANYBODY): allowed;
4. else `priv_check(td, PRIV_SYSCTL_WRITE-ish 0xf1/0xf2)`.
So OR 0x40 alone is NOT enough for an unprivileged WebContent process; the
top byte needs 0x40|0x10 (0x80 -> 0xD0 keeps RD and works for reads too),
or the target OID must already have ANYBODY. CTLFLAG_RD does not need to
be cleared.

### Static sysctl tree scan (2026-12-17) [I]

`tools/oid_scan.py` enumerates the 2791 static sysctl_oid structs in the
14.22 ELF by structure (name pointer into rodata, plausible kind, handler
in text). 13 have CTLFLAG_ANYBODY; most already have WR too. The two
ANYBODY-without-WR OIDs are:
- `ptc` 0xffffffff81d13468 kind=0x90040009 arg1=0 handler=0x80478a48;
- `contentversion` 0xffffffff827a4f98 kind=0x90040001 arg1=0
  handler=0x80479010.
`ptc` is interesting: its handler (0x8074ae60) takes req->newptr as a
function pointer, validates it against a 4-entry CFI table ending at
0xffffffff80471d58 and calls it with (req, curthread+0xcc0, 8). The four
allowed targets are 0x80760cc0, 0x80761140, 0x80ae2fc0, 0x80ae2ff0. If
`ptc`'s kind gets WR (one OR 0x40), WebContent can invoke that dispatch.
`contentversion` reads *(int*)arg1 with arg1=0, so a call would fault -
not useful.

### Next actions from this analysis (ranked)

1. **Heap leak first.** Every strong gadget needs rdi to point at
   attacker-controlled memory. The proven GPU stale-PTE read can leak
   kernel heap pointers; use it to locate a sprayed `struct kqueue`.
2. **Win the kq task race.** Setup: kqueue K with a knote owned by K on a
   pipe; another thread polls/kevents K so kq_sel.si_note [K+0x60] is
   non-empty; close(K) races a pipe write that runs `knote_enqueue(K)`.
   Saturate the kqueue taskqueue so the task waits. Reclaim the 0x128 slot
   with a 320-byte `kevent()` changelist spray (fully data-controlled).
3. **Fake-object gadget.** Build the fake object for 0x806b1ea0
   (`or dword [[rdi]+0x78], 0x40`) and validate it in the Unicorn harness
   before any console run. It needs [rbx]=target-0x78, zeros in its state
   machine words [rbx+0x12c+idx*4], and benign values at +0x80/+0x310/
   +0x320.
4. **ANYBODY problem.** Either find a safe `or [ptr+X], 0x10` gadget
   (none yet; the one at 0x80c94060 derefs NULL at the OID), or target an
   OID that already has ANYBODY (`ptc` after step 3).
5. Keep the OID target as one option only: a repeatable bit-set primitive
   can equally aim at credential caps (bit 62) or static gate variables,
   which may pay off earlier than the sysctl detour.

## Session 2026-12-17 evening (console: kqueue-spray heap leak)

**Probe-harness fixes (bench, measured)**
- `BEACON_CAPACITY = 128`: the hook emitted the PROBE_CALL block and the
  256-entry DST dump in ONE unflushed batch, so every PROBE_BUF was silently
  dropped. Fixed in `build_recon_stage.py`: flush before the buffer block and
  after every buffer. Dumps now arrive.
- `setrlimit(RLIMIT_NOFILE, 1024)` from the sandbox returned **0** - the fd
  limit can be raised. It is no longer a constraint for sprays.
- `gpu_stale_read` gained `kq_spray` (kqueue syscall 362).

**Kqueue-spray results (gpu_kq_leak, warm-up read arm)**
- 32 kqueues: all succeeded (fds 12..43); DST stayed PAT - no reclaim.
- 80 kqueues with the raised fd limit: still no reclaim, every page PAT.
- Earlier runs in the same boot: the `thr_new` kstack spray DID reclaim one
  of the four freed pages (kernel stack contents incl. `__stack_chk_guard`
  `0xffffffffd133c310` -> that boot's slide `0x4d7e0000`). So page-granular
  kernel allocations do take the freed pages; the 320-byte kqueue slab
  pages do not (cached free slots, or slabs from other pages).

**Interpretation:** kqueue slabs are a poor reclaim target for this read.
The 320-bin needs to be exhausted (hundreds of allocations, beyond the
one-pivot ROP budget of ~190 calls) or a different reclaim object is
needed.

**The address-feedback problem (new, structural).** Even when a dump leaks
a heap address, the one-pivot plan cannot use it: the ROP chain is fixed at
build time and has no arithmetic or memory-to-immediate dataflow into later
call arguments. Consequences:
- KASLR slide CAN be used across runs: the slide is stable per boot, so a
  first run's leaked slide can be baked into a second run's payload (each
  Guide reload is a fresh WebContent process, same boot).
- Heap addresses CANNOT: two kstack leaks in one boot differed
  (`0xffffa4ac...` vs `0xffffa4a8...`), so a leaked heap pointer is stale by
  the next process.
- Possible same-plan dataflow: a leaked qword in a stage buffer can be
  routed through a pipe into a kernel-read buffer (e.g. the GPU IB
  descriptor's src address). The GPU then DMAs from a runtime-chosen kernel
  address into DST - a VA-selective kernel read. No arithmetic, but the
  leaked value itself is a valid address of interest.

### Pre-fill result and why small-malloc reclaim is impractical (2026-12-17)

`gpu_kq_leak_pre` (60 kqueues before the free, 60 after, fd limit raised):
no kqueue reclaim again; the `thr_new` kstack took page 0x3000 (same
`__stack_chk_guard` 0xffffffffd133c310, same boot). The pre-fill did not
force the 320 bin onto fresh pages.

Reading `malloc` (0x80e34bd0) explains it: for sizes below the kmem
threshold the allocator picks a slab from pre-mapped arena space indexed by
size class (and a NUMA/zone selector); it only calls `kmem_malloc` when the
arena itself must grow. The malloc arena grew during WebContent startup, so
small allocations - kqueue slabs included - are served from that existing
mapped space and never reach the VM free list where our freed pages sit.
Exhausting the arena from a one-pivot ROP chain (hundreds of KB) is not
feasible.

Consequence: cross-type reclaim of small malloc objects (the kqueue 0x128,
knote, namedobj 0x20/0x18, IPv6 pktopts, ...) cannot be forced from this
bench. Only page-granular kernel allocations reliably take the freed
pages: pipe buffers (controlled content, unknown address), kthread stacks
(uncontrolled content, address leaked only in the dump), and similar.
Any UAF route that depends on reclaiming a small-malloc object with
controlled data is therefore blocked on this setup, independent of the bug.

CORRECTION, same day: that last sentence is too strong. It blocks the
*address leak* through the GPU read, not a UAF reclaim. A freed kqueue
goes back to the 320-bin freelist and the next 320-byte allocation reuses
it without touching the VM free list at all. Whether a 320-byte M_TEMP
allocation (`kevent` changelist) can reclaim it depends only on malloc
zone/subzone assignment, which is still unresolved: the 500h/500k/500o
corpus runs sprayed 256B and 512B iovs at a 0x128 (320) object - the wrong
size class - so their "zone isolation" verdict does not test the actual
pair. The malloc disassembly indexes zones by size class plus a per-type
selector byte that malloc_init leaves 0, which is consistent with types
sharing a zone per class; needs a console test or a 320-class spray to
settle.

SMAP is ON (14.22 ELF: 17 stac / 46 clac in text, in the copyin/copyout
region), so userland memory cannot be used as a fake kernel object.

### namedobj same-bin double-free (2026-12-17 static audit) [I]

`sys_namedobj_create` (0x80ceee40): name = malloc(0x20) + copyin(0x20 user
bytes) - fully controlled; entry = malloc(0x18) with [0]=name, [8]=user
value; id = idtable_alloc; idtable_insert. `sys_namedobj_delete`
(0x80ceefc0): lookup (0x805a2e90, own lock) -> release (0x805a2a20, own
lock) -> free(entry[0]) -> free(entry). The lookup validates the id as
`((entry+0x28) << 13) | index`, requires entry+0x26 == 3 (live state) and
the flags word to match; release sets entry+0x26 = 1 and bumps the
generation. A sequential second delete therefore FAILS.

CORRECTION to the probe comment: the archived P20 run shows del1 and del2
both as hex=0xffffffffffffffff (-1); the summary's ret=0 was a signed-parse
artifact. No double delete has been measured. What remains is the
lookup/release TOCTOU between two threads (both look up before either
releases) - that is what `thr_new_namedobj_race` tests, and a kernel panic
would be the positive signal. 0x18 and 0x20 are the same 32-byte bin, so a
successful double free there would be a same-bin, fully controlled-content
primitive, but it is unproven.

Console attempt 2026-12-17: `P47_namedobj_race` ran through many cycles
and produced only calibration failures and post-pivot hangs (console up,
no panic). No child-delete return was ever dumped, so the TOCTOU remains
untested rather than negative. The race probe is unreliable on this bench
as written; it needs a marker/dumper that survives the child's hang.

### Web research: prior art (2026-12-17)

Public landscape for 14.00: **nothing public exists.** Relapse
(`aio_multi_wait` UaF + get_aio_debug_request_info leak + osem chain)
covered 7.00-13.60 and was patched exactly in 14.00. The kqueueex
`cr_ref` overflow was fixed in 13.00 and the IPV6_2292PKTOPTIONS UaF is
7.02-era. Private 14.00 kernel exploits are claimed but unpublished. So
no public shortcut exists for our firmware.

Transferable patterns:
- **Fill-then-free reclaim** (PS4 ioctl bad-fd spray, kevent changelist):
  a transient allocation filled with attacker data and then freed leaves
  the data in the chunk. A later kernel consumer of the freed chunk reads
  it. This makes the kqueue task race reclaim viable without a persistent
  320-byte object - the queued task reads ta_func/ta_context from residual
  changelist bytes.
- **Same-type reclaim** (pktopts UaF): reclaim with an object of the same
  type carrying controlled option data.
- **Relapse pattern** (Jordy, patched): cached array base + cleanup that
  unlinks by an overwritable node field -> dangling waiter pointers; the
  waker does a controlled 32-bit write, a lock on a controlled pointer and
  an arbitrary 32-bit decrement; the freed array is reclaimed by an
  `osem` object in the same zone to corrupt a refcount at +0x54; a
  separate syscall (727) leaks kernel addresses to userland.
- PS4 namedobj/BPF: type confusion (fixed here), UAF -> controlled
  reclaim -> function pointer -> kROP.

Not transferable: userland fake objects (our target has real SMAP; note
our ROP chain still runs from user memory, so only kernel *derefs* of user
pointers are blocked).

### AIO 14.22 audit pass (2026-12-17) [I]

`_aio_multi_wait` (0x805b8fa0-0x805b9d90): the 0x38-byte waiter array is
per-id (the node pointer advances by 0x38 each iteration), and the copyout
path is mode-independent - the Relapse shared-node flaw is absent. The
array is freed at 0x805b9d74 after per-entry releases. `_aio_multi_delete`
and `_aio_multi_cancel` (2.2-2.5 KB each) are not yet read in full; the
P9-2 submit_cmd error path still needs a dedicated read.

## Session 2026-12-17 late (continuation after the handoff)

**AIO lane re-closed, with reasons [I, 14.22 ELF]**
- `_aio_multi_delete` (0x805b86a0) already carries the 14.20 token fix: it captures
  `[entry]` while holding the id read lock (capture 0x805b8bfc), drops it, re-looks-up
  under the write lock and bails unless `[entry2] == token` (compare 0x805b8c26). The old
  entry cannot be freed while the read lock is held, and the token is a 64-bit global
  counter, so a 3-bit generation ABA cannot defeat it. The teardown (free entry+0x18,
  +0x28, +0x30, then the entry) runs under the write lock.
- P9-2 (`_aio_submit_cmd` 0x805bae30, error tail 0x805bb47f): after a failed identifier
  copyout it re-looks-up the id under id_wlock and uses the result with no NULL check
  (`movq 0x30(%r14)` at 0x805bb4bc) and no comparison against the group this call created
  (`id_delete` at 0x805bb4a4, then the group is torn down). Sequentially it finds its own
  group; a race needs the entry deleted and the slot generation wrapped inside the
  window - unverified and panic-prone, not a clean primitive.
- `sys_get_aio_debug_request_info` (0x805bbe50): copies {fd, nbytes, offset} from the
  caller's own copyin'd SceAioRWRequest array - E+0x28 is the count*0x28 command array,
  stored from the copyin buffer at 0x805bb0fb. Not a kernel-pointer leak; the 14.00
  audit (subagent_aio_debug_siblings.md) reaches the same verdict for 726/727.

**netgetsockinfo (102) 14.00 credential bypass - low value [I]**
- 14.00 skips the ucred bit-62 check when `flags` has 0x10000 (fixed in 14.22 by a
  second mask 0x7ffcef9c). The gated payload is a 0x20-byte copy from socket+0x4c0
  (flag 0x2) or a global epoll walk (flag 0x20).
- socket+0x4c0 is `socketName[32]` (14.00 corpus audit_socket_options.md: family at
  +0x4f4; sosetopt 0x1202 and socketex write it). In 14.22 the builder does
  `memcpy(record, sock+0x4c0, 0x20)` at 0x80aa7172 under `testb $2`.
- `soalloc` (0x80710480) allocates the socket with flags 0x101 (includes M_ZERO), so the
  name is zeroed at creation. The bypass therefore leaks only names that were set -
  strings, not stale pointers. Not KASLR-grade; no console run spent on it.

**kqueue task race - 14.22 window verified [I]**
- `kqueue_close` (0x8051d9a0): the drain check on `kq_state & 0x20` (msleep "kqtqdr" if
  set) happens under kq_lock; the lock is released at 0x8051dcce and the kq is freed at
  0x8051de38 (`free(rbx, M_KQUEUE)`).
- `knote_enqueue` (0x8051abc0): requires `[kq+0x60] != 0` and `kq_state & 0x20 == 0`,
  calls `taskqueue_enqueue(kqueue_taskq, kq+0xd0)`, then sets 0x20.
- An enqueue landing in (0x8051dcce, 0x8051de38) queues a task whose ta_func/ta_context
  (kq+0xe0/+0xe8) are read after the free. Remaining blockers unchanged: race timing,
  the unresolved 320-bin cross-type reclaim, and no way to observe the reclaim without
  a heap leak.

**kqueue reclaim spray correction [I, 14.22 ELF]**
- `kern_kevent` (0x8051df30) contains no malloc at all (no call to 0x80e34bd0); the
  changelist is consumed through a uio built by `sys_kevent` over the user buffer
  (iovec {changelist, nchanges*32 capped}; cloneuio at 0x8051bd61/0x8051bd8a). So the
  proposed "10-entry kevent changelist = 320-byte M_TEMP fill-then-free spray" does not
  exist in this build. A 320-byte controlled allocation is still available elsewhere
  (e.g. setsockopt IPV6_RTHDR allocates a user-length M_IP6OPT buffer with controlled
  contents), and a persistent allocation may be better than fill-then-free: the worker
  reads ta_func/ta_context after the kq is freed, so reclaimed live data is enough.

**GPU va_read**
- The va_read/va_patch_user plans have never returned; every executed attempt hangs
  after the pivot. The warm-up arm's DST dumps show 0x4d pipe markers, so the
  pipe-reclaim read path itself works - the likely blocker is the GC channel wedged by
  an earlier GPU fault (the handoff's warning). A console reboot is the next step
  before another attempt.
- fd model is not stable across runs [M, 2026-12-17]: in the returned warm-up run the
  first probe allocations are 8/9 (open /dev/gc = 8, CMD shm = 9, pipe = 10/11), i.e.
  fds 5-7 were already held by the inline KASLR block; in a stop=1 run (only pipe())
  the return was 5, i.e. fd 5 was free. So hardcoded fd maps in a probe spec
  (fd_pipe=5, fd_gc=7, fd_cmd=8) are unreliable per run, and a wrong fd can block in
  read/write - consistent with the va_read hangs. Fix direction: force determinism in
  the plan (close 5-7 first, then allocate) rather than guessing.
- The Sony pipe stub does not write an fd pair (corpus) - the stop=1 return of 5 and
  the missing pipefds dump agree; the warm-up's pipe-marker reclaim still worked, so
  the pair may be implicit (fd, fd+1) with fd returned.
- Measured 2026-12-17 late with the fill-first kernel_src plan (returned run, fds off
  by two): shm fill = 5, /dev/gc = 8, CMD shm = 9, DST shm = 10. fds 6/7 are consumed
  by something else, so every spec must be calibrated against a returned run's
  PROBE_CALL list, not assumed. The first kernel_src run used 6/7/8 and the ioctl went
  to a non-gc fd (ret -1) while DST was mapped from /dev/gc.
- kernel_src arm added: no pipe at all; DST is backed by its own shm object and read
  back through that fd. IBA3 points at CMD+0x1c (the second 7-dword packet), so the
  second IB is a DMA from a build-time source into DST.
- PROVEN 2026-12-17 late [M]: with fd_shm=5, fd_gc=8, fd_cmd=9, fd_dst=10 and the
  second IB DMA source = P (0x600100000), both ioctls return 0 and the DST readback
  through its shm fd shows the 0x41 PAT from P (dst00/01/03 = 41414141...). So the
  second submit executes, the DMA copies, and shm-backed readback observes GPU
  writes. A NOP-only second IB also returns cleanly. A second DMA source = FILL
  (MAP_SHARED victim mapping) black-screened the Guide instead - source mapping
  choice matters (P is MAP_PRIVATE).
- CLOSED 2026-12-17 late [M]: the kernel-VA test (kernel_src = &__stack_chk_guard,
  0xffffffffd050c310 in that boot) black-screened the Guide exactly like FILL. The GPU
  does not translate kernel VAs - the kernel (U/S=0) PTE faults it. VA-selective
  kernel read through the GPU is dead; the GPU stays a page-granular stale-PTE read
  over reclaimable user-page content only.

**evf_* family static audit (2026-12-17 late) [I, 14.22 ELF]**
- Handlers read: create 0x80ddaee0, delete 0x80ddb150, wait 0x80ddb2b0, trywait
  0x80ddb460, set 0x80ddb580, clear 0x80ddb600, cancel 0x80ddb6b0, open 0x80ddb760,
  close 0x80ddb8c0; plus the internal set/cancel/destroy/trywait (0x80dda940/ab70/
  acb0/a870) and the common wait helper (0x80dda340).
- Object: 0x58 bytes, mtx +0x20, cv +0x28, waiter TAILQ +0x38/+0x40, state word +0x48,
  waiter count +0x4c, refcount +0x50, pid +0x54. The name is a separate 0x20 malloc
  owned by the id-table entry.
- No bug found in this pass: flags are whitelisted (create 0x133), ids are looked up
  and revalidated under the id-table locks, the +0x50 refcount is only touched under
  the name-table lock, free happens only on the last reference, and every waiter-list
  unlink has the full prev/next integrity checks with panics. The wait helper is a
  correct cv-timedwait_sig shape (waiter published, mutex dropped for the sleep,
  reacquired, node removed, count decremented, broadcast on last waiter).

**thr_*_ucontext family static audit (2026-12-17 late) [I, 14.22 ELF]**
- sys_thr_suspend_ucontext 0x80641c80, sys_thr_resume_ucontext 0x80641eb0:
  state machines only (tdfind by lwpid, thread lock, validate td_state/flags, set or
  clear the suspend bit 0x20, wakeup, unlock). No user-data copy.
- sys_thr_get_ucontext 0x80641f90: bzero of a 0x500 stack buffer, bounded fill from
  the thread (0x80c1e970 writes only small offsets), then copyout 0x4c0 - no uninit
  leak, no overflow.
- sys_thr_set_ucontext 0x806421e0: 11-byte stub returning 0x4e (ENOSYS).
- No bug found in this pass.

**Sampling of other reachable surfaces (2026-12-17 late) [I, 14.22 ELF]**
- getsockopt: sys_getsockopt 0x8073bc60 is a standard wrapper (copyin optlen,
  non-negative check, sogetopt 0x807150d0, copyout optlen). sogetopt's generic
  value path copies out min(optlen,4) from a 4-byte local (0x807156e2) - capped;
  leak surface at worst, not corruption.
- batch_map: sys_batch_map 0x80ce3940 validates every 0x20-byte descriptor
  (16 KiB alignment, base+len overflow via `add/jb`, flag masking against the
  process/cred mask, type dispatch 0..4), and the aux zone list is freed on all
  exits. No unvalidated length reached a kernel destination.
- mmap_dmem: sys_mmap_dmem 0x80ce5020 has the same pattern (flag whitelists
  0xfffffc0c/0x9fdf2f, alignment, range and capability checks).
- These three are consistent with the hardened-kernel picture: no direct
  OOB/overflow in the sampled handlers.

**kqueue task-race probe (2026-12-17 late) [code added, not yet calibrated]**
- New probe `kq_task_race` in probes.js: socketpair + a writer child that loops
  write(SP1, 1 byte) to keep the EVFILT_READ knote firing, then N x {kqueue,
  kevent(EV_ADD on SP0), close} - each close is one race window. `no_close` is the
  fd calibration mode; the catalog entries are `kq_task_cal` and `kq_task_race` in
  kq_poll_catalog.json.
- `knote` (0x8051c460) verified: it takes kq_lock, runs f_event, calls
  knote_enqueue (0x8051c57a) and unlocks - so the enqueuer serialises against
  close's unlock at 0x8051dcce exactly as the race model needs.
- Status: kq_task_cal hung 3x (runner gave up); no calibration data yet. Next
  step is a stop-bisect of the calibration plan (socketpair, thr_new, kqueue,
  kevent) to find the hanging call before the race entry is usable.
- Bisect result 2026-12-17 late [M]: stop=1 (socketpair only) returned - fd pair
  {5,8}; stop=4 returned - open /dev/gc = 8, kqueue = 9, kevent(EV_ADD EVFILT_READ
  on fd 5) = 0. So the calibration plan works end to end once the fds are right.
- Race run [M]: kq_task_race with 30 close windows (writer child hammering the
  knote) returned with no panic and no visible UAF. Either the race was not won
  in 30 windows or a win was silent. Before more attempts, prove that the knlist
  can still be non-empty in the window: kqueue_close detaches knotes in the
  0xc0/0xc8 loops BEFORE the drain check, and knlist_destroy runs at 0xdd99 inside
  the window - if the detach loops already emptied si_note (+0x60), knote_enqueue
  can never pass its [kq+0x60] != 0 test and the race is unwinnable as designed.
- CLOSED 2026-12-18 [I, 14.22 ELF]: the pre-unlock loop is knlist_remove
  (0x8051cd20): it takes kq_lock, walks the knlist hash table (kl_hashtbl +0xc8,
  kl_hmask +0xc0, or the +0xb8 head when unhashed), unlinks each knote and calls
  f_detach. So the knlist is empty before the drain check, [kq+0x60] is 0 in the
  window after 0x8051dcce, and knote_enqueue can never enqueue there. The
  enqueue-after-drain-check design is unwinnable; the returned race run agrees.
  Do not spend more console time on this race shape; a different kqueue UAF
  would need a different window (e.g. a knote added concurrently after the
  unlock), which is unproven.

## Session 2026-12-18 (diff pass -> netcontrol notify UAF recovered; gpu_ksrc_sock made self-diagnosing)

**Recovered lead: netcontrol(99) notify-path UAF (14.00-only, fixed in 14.22).**
Source: `derive/incoming_2026-12-13/PS5-14.00-Kernel-Research-main/research/subagent_netcontrol.md`
(that lineage had the 14.00 kernel ELF locally - `dump/kernel_1400/kernel_1400.elf` - so its
14.00/Oct-27 pair is instruction-level; the image itself is not in this workspace).

- 14.00 notify (`0x80cf3a70`) copies the slot's `struct socket *` under the table locks,
  releases both locks, then uses the bare socket: `[S+0x76]=4`, read `[S+0x448]`,
  `mtx_lock(S+0xf0)`, then `0x80b2d650(S, S+0x88)` and the same pair on the peer. `cmd 7`
  (+ a concurrent `close`) can drop `f_count` to 0 in that gap -> use of a freed socket.
- 14.22 fix, **re-verified in our own ELF** at `0xffffffff80cf6000`: `0x80cf60dc`
  `lock addl $1, 0x28(%rbx)` (fhold on the file) before the locks drop; the socket then sits
  in `r13` and is used at `0x80cf6178` (`movw $4, 0x76(%r13)`) and `0x80cf618c`
  (`movq 0x448(%r13), %r14`). The peer at `r14` is still used without its own reference -
  that is the in-flight peer window the corpus later chased, not this fix.
- Reachability from WebContent is the one unprobed gate: the handler has no cred/authid/
  capability check, `ifindex = -1` works for cmd 3/7, and `socketpair` is enough for the
  register path. notify needs a real `if_index` (returns 5 for NULL ifp).
- New bench probe `netctl_reach` (probes.js) + catalog `P60_netctl_reach`
  (probe_catalog.json): balanced only - `netcontrol(-1,3,sv,8)`, `netcontrol(-1,7,sv,8)`,
  then `netcontrol(i,0x20000010,dummy,4)` for i=1..8. No close, no race, refcount-balanced.
  reg=0 and rel=0 -> lane open; reg=0xa3 -> the socket flag byte rejects WebContent sockets;
  all -1/ENOSYS -> syscall 99 filtered.
- If open, the race shape needs a notifier thread, a racer doing cmd 7 + close, a widened
  gap (notify's `mtx_lock(S+0xf0)` can block on the freed object), and socket-zone reclaim.
  The peer-link (`cmd 0x24`) follow-ons are probes 108-127 in the same tree.

**gpu_ksrc_sock diagnostic fix.** The 2026-12-17 23:58 return had fd landmarks matching the
spec (victim shm 5, /dev/gc 8, CMD 9, DST 10) and DST held exactly 0x41 (the warm-up's 256
bytes = dst00-03), but the patch calls were ambiguous (socket write ret 0, lseek ret 8 rather
than 8/8/28/28), so the PM4 rewrite cannot be trusted. probes.js now also dumps `sp2` (the
real socketpair fd pair) and `pm4k` (the packet after the rewrite) for the ksrc_sock arm:
one returned run calibrates the fds and shows whether `read()` landed. Needs a console
power cycle first - the last three arms hung after PROBE_ENTER.

**Bench results 2026-12-18 [M]:**
- `P60_netctl_reach` RETURNED on 14.00: socketpair = {5,8}; `netcontrol(-1, 0x20000003, sv, 8)`
  = **0**; `netcontrol(-1, 0x20000007, sv, 8)` = **0**; `notify(i, 0x20000010)` = **0** for
  ifindex 1..4 and -1 for 5..8. So syscall 99 is in the WebContent allow-list, a socketpair
  socket passes the register validation, and the netevent table is usable. The corpus's
  notify-UAF premise is reachable from our sandbox - the race design is now the gate, not
  reachability.
- `gpu_ksrc_sock` PARKED: after a console power cycle it produced 4 calibration failures then
  3 hangs after PROBE_ENTER/PC_PRE pass=2, with no returned run. Across both boots the arm has
  now hung at the pivot every time it reached it; the strategy's "GPU fault wedges the
  channel" remedy (reboot) did not change the outcome. No DST/sp2/pm4k data. Do not spend
  more console runs on this arm until the pivot instability itself is understood.
- `P61_netctl_race` (new probe: looping notify threads + racer looping
  socket -> register(1,fd) -> unregister(1,fd) -> close(fd)): first execution reached
  PROBE_ENTER and the console went DOWN (runner: hang(console_DOWN); no panic text captured).
  Bisect so far - caveat: a falsy-zero bug in the probe made `"racers": 0` run one racer
  until it was fixed on 2026-12-18, so the early "notifier-only" arms were not pure:
  - getpid loop (1 thread) RETURNED cleanly -> the tight pop_rsp syscall loop shape is safe;
  - slow notify loop (1 thread, 1 ms gap) RETURNED cleanly -> notify at low rate is safe;
  - fast notify hammer (3 threads, no racer, after the fix) RETURNED (VERDICT 132) ->
    hammering notify alone does NOT kill the console;
  - racer + 1 notifier (getpid or slow notify) RETURNED;
  - racer + 3 fast notifiers: console DOWN, twice.
  So the console loss needs BOTH the register/unregister/close churn and the fast notify
  hammer - the shape of the notify UAF firing, though still ambiguous with a lock-up in
  that combination (no panic text has been captured; the runner detects "console down" by
  ping). Next: racer + 1 fast notifier, and a no-free control (same threads, close removed
  but with a non-leaking socket source) - if those return, the free is the required ingredient.
  UPDATE: racer + 1 fast notifier = console DOWN. So one notifier suffices, and the crash
  needs fast-notify use racing the register/unregister/close churn (3 fast notifiers alone
  and racer + slow/getpid notifier both returned). No-free control (same threads, socket
  opened once by the main plan, racer loops only register/unregister): RETURNED cleanly
  (rm0=0, fd=5, VERDICT 89). With the close it crashes, without it it does not - the
  free is the required ingredient, i.e. the measured signature of the notify UAF.
  Determinism: P61g crashed 2/2 identical runs (2026-12-18).

### Next session (handoff 2026-12-18 late)

Start in `ps5-1400-bench`, probe family `netctl_race` (catalog `P61*`). State: the 14.00
notify UAF crashes deterministically and only when the socket is freed (P61g 2/2 crash;
no-free control returned), but the reclaim never lands inside the window - every oracle arm
(P61i/P61j) crashed before the SO_ERROR readback.

Goal: land the reclaim.
1. **Parked-notifier widening.** notify does `[S+0x76]=4`, reads `[S+0x448]`, then
   `mtx_lock(S+0xf0)`. If `S+0xf0` is held by a helper thread when notify arrives, the stale
   notifier blocks inside the object and the racer's `close -> socket()` can reoccupy the
   slot before notify continues on OUR socket. Static question first: which
   userland-reachable syscall blocks while holding the SOCK mutex (`0xf0`)? Check
   accept/soo_close/solisten paths in the 14.22 ELF (`tools/elf_disasm.py` +
   `kernel-14.22-function-names.tsv`). If no path holds it, fall back to more notifiers and
   a tighter close->socket window.
2. **Oracle.** P61i/P61j already do `getsockopt(5, SO_ERROR)` after the park;
   `soerr=4` means the stale notifier wrote into our live socket - the first controlled UAF
   hit, to chase before any reclaim spray.
3. **After the oracle hits:** content-controlled reclaim is limited (socket zone is
   same-type), so look at the notifier's peer path (`[peer+0x76]=0xa5`, `mtx_lock(peer+0xf0)`,
   `0x80b2d650(peer, peer+0x88)`) on a reallocated socket. The corpus peer-link work is
   probes 108-127 in `derive/incoming_2026-12-13/PS5-14.00-Kernel-Research-main`.

Bench recipes: `PS5_IP=192.168.1.184`; one runner at a time; reopen the Guide after every
HANG; power-cycle after any `console_DOWN`. Catalog knobs (`tools/probe_catalog.json`):
`notifiers`, `racers`, `fd`, `oracle`, `no_close`, `no_socket`, `gap_ms`, `warm_ms`,
`op` (notify|getpid), `park_ms`. Do not repeat the plain crashing arm - it is already 6/6.

Also this session: GPU `ksrc_sock` parked (hangs at the pivot every time; `sp2`/`pm4k`
diagnostics are in place); QEMU kept (~1.2 GB, disk ~935 MB free - prune logs, not QEMU;
next QEMU move is applying `tools/arena_extend_cave.py` to the kit image).

### SOCK mutex (`socket+0xf0`) holders - 14.22 static scan (2026-12-18, next session)

Method: region-by-region capstone scan of the whole 14.22 exec segment (13.5 MB, 25k mapped
functions) for `lea rdi,[reg+0xf0]` within 6 instructions of a direct `call mtx_lock`
(`0x806cf8d0`/`0x806d0770`); for each site, every direct call up to the first `mtx_unlock`
(`0x806cfe70` family) was classified by symbol name and by 2-deep direct-call reachability to
`sleepq_wait_block_thread_switch`/`msleep_spin_sbt`/`sbwait_timed_receive_locked_loop`.
Text is disassembled in symbol-bounded regions (streaming), so no full-file capstone sweep
(OOM at 13.5 MB).

11 `mtx_lock(reg+0xf0)` sites in the entire text. Userland-reachable holders that matter:

- `soclose` (close(2)) `0x80711451` / `0x80711571`: holds `S+0xf0` across the socket-list
  teardown, taking global mutex `0x837b0b18` and making CFI-checked calls while held.
- `soclose` last-reference path `0x80711658`: SOCK_LOCK is held into `sofree`
  (`0x80710d90`); `sofree` **unlocks `S+0xf0` at `0x80710e57`**, then clears the peer
  (`0x80710eba`/`0x80710ecc`), drains the callout (`0x80710ef0` on `S+0x450`), and only
  later `0x80559920` (the socket zfree) - all AFTER the unlock.
- `sonewconn` (accept side) `0x80710b74`: holds listener `+0xf0` across
  `so_unlink_from_listen_queue_and_free` and a nested `mtx_lock`.
- `sce_net_sock_connect_tcp_path_check` `0x80aea392`: holds `S+0xf0` across `rw_wlock_hard`
  (a rw lock that can block for a long time if contended).
- `tcp_pcb_teardown_and_release` `0x80ced008`, `tcp_tw_2msl_release_tw` `0x80931533`,
  `raw_input_ext` `0x80c7daf7`: same lock in TCP teardown / input paths.
- `kern_accept4` `0x80739b62`: locks `r14+0xf0` but makes no call while held - nothing to
  park on there.
- Non-socket holders (`ufs_indir...`, icmp6 output): irrelevant.

Structural conclusions (these revise the parked-notifier plan in the handoff):

1. An external helper holding `S+0xf0` **blocks `close(S)` itself** - `sofree` runs with
   SOCK_LOCK held - so "helper holds `S+0xf0` while the racer frees S" cannot work.
2. The only natural park is close's own hold: the notifier blocks on `S+0xf0` while close
   frees S. But `sofree` unlocks before the zfree, so the woken notifier runs while S is
   still allocated (peer clear / callout drain happen after the unlock); the racer's
   `socket()` cannot realloc before the zfree, so the notifier always has a head start.
   This is consistent with every oracle arm crashing.
3. Revised directions: (a) time-slice the oracle to bracket when the race wins
   (`P61k..P61o`, 10/30/60/120/200 ms); (b) use the peer half as a **persistent** oracle
   (`0xa5` written into a live peer we own, read back later - survives zeroed realloc);
   (c) aim at the wide in-flight peer window `0x80715b40`, which needs no `S+0xf0` parking.

Bench code: `netctl_race` now stores per-stage racer returns in `rm_sock`/`rm0`/`rm_unreg`/
`rm_close` (sentinels `0xdead0001..4`) so a returned run shows how far the racer got;
`P61k..P61o` are the oracle time-slices. Peer oracle added on top: knobs `peer`/`peer_fd`/
`link_ms` make the racer link its re-created socket to a persistent peer every round
(`rm_link` marker), and the final `getsockopt(peer, SO_ERROR)` dumps `peererr`; `gap_ns`
allows sub-ms notify gaps. Arms: `P61p` (1 ms gap, 2 s park), `P61q` (100 us gap, 1 s park).
Catalog validates (172 probes) and the probe fragment parses.

**P61k was run (2026-12-18 03:04) and CRASHED**: `hang(console_DOWN)` at attempt 4
(PC_PRE pass=2, pivot), no POC dump. So the race wins in under 10 ms - end-of-park
oracles can never return data for this shape, and the `P61l..P61o` ladder is stopped.
Next oracle must either fire before the crash or be persistent across it (peer half:
0xa5 written into a live peer we own, read back later).

**P61p was run (2026-12-18 03:17) and HUNG 3/3** (`hang(console_up)`, page dead, console
alive), no `peererr` dump. The per-round `cmd 0x24` peer-link churn is not survivable at a
1 ms notify gap - likely lock churn between link (both sockets) and notify (S then peer).
A link-once variant (link after spawn, not per round) or a different sibling window
(`0x80715b40`, shutdown/close) avoids the per-round lock traffic.

**Pivot to the wide peer window (2026-12-18).** New probe `netctl_peer_win` + arms
`P62_netctl_peer_win` (close_ns 0), `P62a_..._20us`, `P62b_..._200us`: socketpair {5,8},
cmd `0x20000024` link (callout delay 60 s so it cannot fire), T1 `shutdown(5)`, T2
`close(8)` -> `socket()` -> fd 8, park, then `getsockopt(8, SO_ERROR)` as the `peererr`
oracle. The 14.22 sequence is confirmed locally at `0x80716110`: peer captured
`0x80716264`, wakeup call `0x80716291`, stale write `0x8071630c`, stale lock `0x8071631c`,
CFI call `0x8071633e` (second block at `0x8071639d`+). Catalog 175 probes, fragment parses.
This window spans a full wakeup call, so a reclaim has far more time than in notify.

**P62 ran (2026-12-18 03:31) and RETURNED** (VERDICT 111) - the first non-fatal run of this
bug family, and full machinery validation: `rm_shut=0` (shutdown(5) ok), `rm_close=0`
(close(8) ok), `rm_sock2=8` (socket re-created fd 8), `sv={5,8}`, `peererr=0`. But
`link24` returned -1: cmd `0x20000024` requires **ifindex < 0** (`ifp == NULL`, corpus
`P108_IFINDEX = -1`) and its delay field is **microseconds**, with `-1` skipping the
callout (`subagent_netcontrol_kernel_timer.md`, hardware_results 1865). The probe now
uses ifindex -1 and delay -1 (no callout, no false-positive peer write), and
`P62c_netctl_peer_validate` was added as the safe validation: with `no_close` the peer
write into the live L must read back as `peererr=0xa5`.
**P62c ran (03:37) and RETURNED with `peererr=0xa5`** - link=0, shutdown=0: the peer-write
oracle is validated end to end. A second `P62` run also returned (`peererr=0`, no hit yet);
the shape is non-fatal, so it can be repeated without reboot cost.
**P62d (prewrite) and P62e (EVFILT_READ knote + prewrite)**: 6+6 cycles all RETURNED with
`peererr=0` - every stage ran (link 0, prewrite 1 byte, shutdown 0, close 0, socket fd 8
re-created), but the close never lands inside shutdown's capture->use window in 18 attempts.
`knotes` knob added (each kqueue takes fd 9+ and is walked in the wakeup call) to lengthen
the window; `P62g_netctl_peer_kn16` uses 16 knotes.
### fd-table allocator shape (2026-12-18, 14.22 ELF) [E]

From `filedesc_grow_table` (`0xffffffff8093acc0`) and `fdalloc` (`0xffffffff809392e0`):

- `fd_ofiles` is one malloc block: `want * 0x30 + 0x18` bytes - **48 bytes per fd entry**
  plus a 0x18 header whose first dword is the table size.
- Growth is rounded up to 64 entries and **doubles** on demand (capped by a global max).
- A separate chunk-pointer array at `fdp+0x20` is reallocated as `want/64` chunks appear.
- On every growth the new table is allocated with `M_ZERO | M_WAITOK`-style flags, the old
  entries are memcpy'd over, and **the old table is freed whenever the new size >= 0x80**
  (`jmp free` at `0xffffffff8093ade1`).
- Consequence for us: an fd storm such as 800 `dup()` calls produces a sequence of
  page-allocator-backed allocations/frees up to ~72 KB - the same allocator class our GPU
  stale PTE reclaims (pipe buffers proved it). This is the target for the fd-table stage.
- Entry layout, from `fd_table_lookup_ref_entry` (`0xffffffff8093bd70`): table header
  `{u32 size; ...}` at +0; entry for fd N at `table + 8 + N*0x30`; the `struct file *` is at
  **entry+0x08**, and the lookup refcounts it at `file+0x28`. The forged-write target is the
  qword at `table + 8 + N*0x30 + 8`.
- `dup` identified: sysent slot 41 -> thunk `0xffffffff8046dc28` -> `sys_dup`
  `0xffffffff80937b40` -> tail-jump to `kern_dup` `0xffffffff80937890`.
- Forged-file target map (14.22): `struct file` has `f_data` at +0x00, `f_ops` at +0x08,
  `f_count` at +0x28. The shm fileops table is at `0xffffffff8277fc98` (same address as
  the reference's 14.00 `P714_SHMOPS`), `fo_close` at +0x38. shm `fo_ioctl` (`0x80a1bb40`): reads
  `f_data = *(u64*)fp`, cmd `0x4004a101` returns the dword at `f_data+0xbc` to user, cmd
  `0x4004a100` returns `f_data+0xb8 != 0`. That is why the public payload aims fake
  `f_data` at `target - 0xbc` - it turns the shm ioctl into an arbitrary kernel read.
- ROP budget: `ROP_H 0x4000`, `ROP_LIMIT ROP_H+0x7C00` -> at most 0x7C00 bytes of chain
  (~170 dup calls). A 200-dup plan stops with `STAGE_STOP|ROP_TOO_LONG|36880`.
- `gpu_fdtable_160` run (2026-12-18): RETURNED; the dup storm grew the fd table (a dup
  returned fd 97), but the DMA dump of the single victim page still read the 0x41 fill -
  the page was never reused by any allocation during the run. Added a `victim_pages`
  knob (SZ multiplier) so the next arm frees 8 pages for the same one-page fd-table
  allocation to land on.
- `gpu_fdtable_160p8` run (2026-12-18, 8 marked victim pages, 120 dups): RETURNED; every
  dumped page still read 0x41 - no reclaim of any victim page by the fd table. Cause: the
  ROP emitter costs 17 qwords per call (rax + six arg pops + result store), so the
  31.7 KB chain caps the fd table at ~256 entries (~12 KB), and UMA serves that size from
  cached slabs instead of fresh VM pages. Next design: a lean call encoding
  (`pop rax; pop rdi; wrapper`, no result store) to fit ~700 dups -> a ~49 KB table that
  must come from the kmem/page path.

**P62g (16 knotes, prewrite): 6/6 RETURNED, `peererr=0`** - all 16 kqueues attached
(fds 9..24 logged), so the wakeup call is long, yet the close still never lands inside the
capture->use window: 24 attempts of this shape, 0 hits, 0 crashes. Next lever: `close_spin`/
`shut_spin` (getpid-call delays) to sweep the relative thread timing (`P62h` 16, `P62i` 64,
`P62j` 256 spins).
**P62h (16 spins before close): 6/6 RETURNED, `peererr=0`** - 30 attempts, no hit. The
window is long but the two threads' relative timing is still not landing in it; the spin
sweep (P62i/P62j) continues the search. The peer-write oracle itself is solid (P62c).

### 13.60 vs our research - three-way picture (2026-12-18)

13.60 is the oldest image we can read end to end, 14.00 is the console we measure on (no image),
14.22 is the newest image we can disassemble. The corpus already ran a Ghidra diff 13.60 vs 14.22
(`V14.00-v14.23-Research-master/findings/kernel/kernel_diff_13.60_vs_14.22.md`): 25,913 vs
25,991 recovered functions, 25,627 matched pairs, 474 changed functions with a net new
conditional reviewed. Our job is the middle column - which of those changes were already in by
14.00 - and only our 14.00 measurements can answer that.

Inputs and coverage:

- 13.60 live dump `C:\ps5-derive\kernel-13.60\kernel-13.60-live.bin` (98.7 MB, text at
  `0xffffffff9e3f0000` in that capture), 25,611-symbol map
  (`ps5-firmware-research-main/reports/kernel-13.60-text_symbols.tsv`), sysent (679-entry
  compat capture / 735-entry native table).
- 13.60 text dump package `.../PS5-V13.60-Research-main/docs/dumps_13.60/` (15,132,096 B at
  base `0xffffffff8a9c0000`, plus 4 MiB data sample, complete sysent, 145 x 4 KiB handler
  windows).
- Whole-image sweep with our own tooling (2026-12-18, next session): zero analysis of the text
  blob = 12.5% zeros, longest run 3992 B, **no all-zero 4K page** (no sign of wholesale failed
  reads); the data sample has 26 all-zero 4K pages but no failmap, so zero-filled vs failed
  read cannot be distinguished. Seeded with all 25,611 symbols + sysent + in-blob pointers,
  recursive descent decodes **8,415,710 / 15,132,096 B = 55.6%** of the blob
  (**62.9% of the .text prefix**). 25,890 `push rbp; mov rbp,rsp` prologues, matching the
  ~26k function estimate. The read map's "1%" is a different metric (functions read in
  depth), not machine coverage.

What changed 13.60 -> 14.00 (attributable through our 14.00 evidence):

- **`_aio_multi_wait` (663) Relapse UAF**: 13.60 is the Relapse target, and our 14.00 note
  says it is patched in 14.00 - so this fix landed between 13.60 and 14.00.
- **AIO debug 726/727**: the 13.60 write-up claims two 64-bit kernel pointers per record
  (KASLR defeat) at 727; our 14.00 measurement says they echo the caller's own request fields
  and are not a kernel-pointer leak. Either the body changed between 13.60 and 14.00 or the
  13.60 analysis over-read an echo as pointers. Unresolved - the 13.60 decompilation would
  settle it.
- The native sysent table went from 735 entries (13.60) to a 677-entry live table at 14.10;
  where 14.00 sits is unknown, but our console reached 726/727 at 14.00, so 14.00 still had
  more of the tail than 14.10 does.

Same across all three (stable ground for our primitives):

- **netcontrol notify UAF**: present in 13.60 (verified in our own disasm of RVA `0xace2b0`:
  `[rbx+0x76]=4`, peer `+0x448`, lock `+0xf0`, **no `+0x28` fhold**), present at 14.00 (corpus
  ELF + our deterministic crash), fixed at 14.22 (`fhold 0x80cf60dc`). The "14.00-only" label
  was wrong: it is a three-version-old bug.
- **Credential capability bit 62** at `cred+0x60`: 13.60 docs find the same gate on 611/613/615
  that our 14.00/14.22 target analysis uses.
- **struct socket offsets** (`+0x76`, `+0xf0`, `+0x178`, `+0x448`): identical shape in 13.60
  notify and 14.22 notify - the layout is stable across three versions.

What changed 14.00 -> 14.22 (from the diff doc, filtered by what we know):

- notify fhold (present 14.00, fixed 14.22).
- `_aio_multi_delete` generation id: our note places the token guard at 14.20, i.e. after
  14.00; 14.22 has it.
- `_get_aio_debug_request_info` index bound: 14.22 adds it; 14.00 state unverified.
- Plus (unverified at 14.00): dynlib DAG refcount, MSG_PEEK SCM_RIGHTS OOB write, devstat
  kernel-pointer disclosure, pslink callout drain, unix-domain listen-queue lock, etc. Each
  is a candidate 14.00 bug until measured - exactly how we found netcontrol.

Caveats: no 14.00 image exists, so the middle column is inference from corpus + console
measurements + 14.22 static. Absolute addresses differ per capture (KASLR slide), only RVAs
compare. The compiler changed between 13.60 and 14.22, so many of the 3,289 "logic changes"
are codegen noise, not security changes.

13.60 sources read (2026-12-18): `dumps_13.60/README`, `rea_13.60/README` + `ANALYSIS` +
`BROAD_KERNEL_SECURITY_REVIEW_2026-10-14` + `REA_COVERAGE_AND_14.10_TEST_MATRIX`,
`kernel_diff_13.60_vs_14.22`, `AIO_DEBUG_726_727_13_60`, `CFI_CENSUS_13_60`,
`KASLR_ENTROPY_ANALYSIS_13_60`, `UMTX_OPS_13_60`, `THR_CREATE_PANIC_PATH_13.60`.

- **Image extent.** Live capture 103,546,880 B = 13,369,344 text at `0x9e3f0000` +
  90,177,536 at `0x9f0b0000` (RVA `0xcc0000`). Real handler code extends to RVA `0x34f4fe4`
  (kernel image >= 55 MB), so the full kernel code lives in the live dump's data span, not
  in the 15 MB text package. 688 data pages (2.8 MB) are zeroed/missing. 13.60 is therefore
  readable essentially end to end from the live capture, with that one hole.
- **Function inventory** is heuristic: 25,890 prologue matches (23,512 after a
  preceding-byte filter), 25,611 in the symbols TSV, 25,913 Ghidra-recovered in the diff -
  not a validated semantic inventory.
- **CFI census**: 16,396 indirect call sites; 4,794 (29.2%) have a `ror rax,3` check within
  0x60 B. The whitelist admits only 8-byte-stride dispatch stubs, so a hijack yields "call
  another legitimate handler with the hijacked arguments", not arbitrary code - the same
  constraint our kqueue CFI primitive faces.
- **KASLR (13.60 era)**: 256 KB alignment (`0x40000`), ~11.9-12.9 bits, fully PIC kernel -
  no absolute pointers in text/data; dispatch tables are patched at boot. No safe oracle
  existed then; our PF_ROUTE RTM_GET over-read (14.00) is the improvement on our side.
- **UMTX (454)**: 27-entry op table, CFI range check in the dispatcher, ops 0/1 are stubs,
  op 25 is the SHM family. Our bench's umtx_shm arms (P27/P28) touch the same family at 14.00.
- **thr_create (430)**: missing `SEL_RPL_MASK` in `set_mcontext` -> a zeroed ucontext panics
  the kernel. 14.10 probe 189a showed CS is forced to user, so it is panic-only (matches our
  P24/P24d `console_DOWN` arms), not a privilege path.
- **AIO**: 13.60 wait-side locking observed; no confirmed double-free in the artifact - the
  older `ANALYSIS.md` claim is disowned by the same project's broad review. The 13.60 project
  states explicitly that nothing establishes 14.10 applicability; 14.00 remains the
  unmeasured middle.

More 13.60 material read (2026-12-18, batch 3 - `AIO_FAMILY_13_60_DECODE`,
`MAGIC_GATE_CENSUS_13_60`, `SYS_601_MDBG_SERVICE_LIMITS_13_60`, `HV-RELAPSE-13.60`):

- **AIO family 13.60**: 661/668 are nosys; 662-670 real. Relapse (fw <= 13.60) raced
  `aio_multi_wait` (663, node free) against `aio_submit_cmd` (669, spray) - "14.00
  reportedly closed the race", patch location unknown. `aio_init` (670) accepts zeros
  (matches 14.10). This is the same family our bench's AIO arms target at 14.00.
- **Magic-gate census (13.60)**: method = magic compares on argument-derived values that
  zeroed arguments cannot pass (the 674 calibration). Top hits: sys 605 five-word service
  whitelist, sys 532 `0x7802xxxx` dispatcher, state gates on `[obj+0x5d8]` for 362/141/547,
  and the Sony `0xa002xxxx` status switch. Coverage caveat: only 8.2% of function starts are
  reachable from sysent by direct edges at depth <= 6 - most of the kernel hides behind
  indirect dispatch even in a fully readable image.
- **sys 601 mdbg**: a 40-command debugger/service multiplexer. The 40-entry jump table at
  RVA `0x1a51160` is **not in the 13.60 dump**, so 31 of 40 command bodies have no
  attributable evidence; the verified commands are paired store/load on `proc+0x568`
  keyed by `+0x528` bit `0x400`. **Concrete cross-version follow-up: our 14.22 ELF should
  contain the same 40-entry table - recovering it there fills the 13.60 gap.** Our bench's
  `P61_mdbg_leak_601` returned (VERDICT 138), so the syscall is live at 14.00.
- **HV/Relapse context**: Relapse is the kernel stage for 7.00-13.60 and Byepervisor-Reborn
  the HV stage for 13.60 - that is the other 13.60 console's stack, not our 14.00 bench. It
  explains why the 13.60 community had full-text access: HV defeat + kernel text dump.

Batch 4 (`EXPLOIT_SURFACE_ANALYSIS_13.60`, `SYSENT_TAIL_677_734_CONTRACTS_13_60`):

- The 13.60 exploit-surface draft is explicitly historical: its headline CVE-2019-5607
  (SCM_RIGHTS fd leak) claim was superseded by the same project's corrected binary audit.
  Our 14.00 result already closed that lane (only an empty-SCM_RIGHTS NULL-page DoS). Its
  other hypotheses (IPv6 setsockopt race, SO_SNDBUF TOCTOU, UMTX_OP_SHM CVE-2024-43102) are
  13.60-only and were never verified on 14.x. Our 14.00 measurement closed the UMTX_OP_SHM
  one: op 25 is `_usem2`, op 26 ENOSYS - the 13.60-era SHM assumptions do not survive to
  14.00.
- Sysent bookkeeping: the 13.60 *captured* table is the 679-entry compat table; the
  735-entry native table exists only as a CSV. Our 14.22 ELF has native sysent at
  `0xffffffff810aa958` (**737 entries**) and compat at `0xffffffff810a20c8` (679). So
  13.60 -> 14.22: native 735 -> 737, compat unchanged at 679 - and the 14.10 live dispatch
  ended at 676, so the console's dispatch is not simply the whole table.

- **mdbg(601) table recovered (2026-12-18).** 14.22 native sysent located by scanning rw
  segments for 48-byte-strided thunk pointers: `0xffffffff810aa958`, **737 entries**
  (13.60 native table: 735; 14.10 live dispatch: 677). Slot 601 -> thunk `0x8046e1a8` ->
  handler `0x80ecdbf0`, which does `cmp rcx,0x27; ja ENOSYS` and jumps through the 40-entry
  table at `0x81c89010`. Cross-check against the nine 13.60 mappings the corpus could
  attribute: 0x05/0x06 are ENOSYS in both, 0x24/0x25 share a target in both, and
  0x07/0x09/0x0c/0x0d/0x10/0x11/0x12 are all distinct bodies in both - the multiplexer is
  structurally stable 13.60 -> 14.22. The 31 unattributed 13.60 commands can now be read
  from the 14.22 table. (Careful: `0x80eca0dd` is a different mdbg dispatcher with a
  64+-entry table at `0x81c88f0c` - not sys 601.)

### Prior art: the reference 14.00 Debug Settings unlock (2026-12-18, external)

Public repo `the reference/PS5-14.00-Debug-Menu` + `PS5-14.00-Kernel-Research` README, read
this session. Verified on retail 14.00: kernel R/W, uid 0 + cap62, PTE remap of the
`security_flags` page, Debug Settings menu unlocked (temporary per boot). Same entry chain
as ours (Galberik CSSFontFace UAF -> CFI callback -> ROP -> raw syscalls). Their kernel path:

- **Stale-GPU-PTE, now as a write**: shm pages mapped `PROT_GPU_R`, COW split with
  `mprotect(R|W|GPU_R)`, then `PROT_GPU_W` makes the still-live GPU PTEs writable, then the
  backing shm is freed/truncated. The freed physical pages are reclaimed by kernel
  allocations while the GPU PTEs still point at them - GPU DMA into them is a kernel write.
- **fd-table forgery**: grow the fd table with `dup()` to 8220 descriptors, reclaim retired
  fd-table pages, leak a direct-map pointer + KASLR slide, place forged `struct file`
  objects in a reclaimed page via GPU DMA; swapping fd-table entries gives kernel
  read/write via ioctl and `fchown`/`fchmod` on shm file ops.
- **Escalation**: patch `ucred` (uid/euid/gid/egid 0 + capability bit 62), then walk
  `proc -> vmspace -> pmap -> pml4` with forged-fd reads, find the debug-flag page PTE and
  remap it to a user copy page (the target physical page is NPT write-protected - direct
  writes crash - so they remap instead of writing).
- **Their netcontrol peer UAF verdict**: closed ("needs a 3-thread race; payoff is a 2-byte
  write") - the lane we parked today.

Why it matters to us:

1. It confirms the GPU stale-PTE primitive can be a kernel **write**, by DMA into a
   reclaimed *kernel* page whose GPU PTE is still live and made writable. Our "GPU is
   read-only" conclusion came from write attempts against GPU buffers, not this shape.
2. The reclaim target is **page-allocator memory** (fd-table pages, page tables), which our
   own notes say is reclaimable (pipe buffers worked) - it escapes the malloc quarantine
   that blocks every UAF lane. This is the first route we've seen around that wall.
3. PTE remap (rather than a physical write) is the trick for NPT-protected pages - relevant
   to our own `LOAD2`-style targets.
4. It independently corroborates the 125-deep quarantine model and the EVFILT -15 write
   thunk lane from our strategy.

### Bench bug fixed (2026-12-18): GPU probe dump phase

`gpu_stale_read`'s buffer registration referenced an undefined `oracle` variable, so every
GPU run since that block was added threw `POC_ERR Can't find variable: oracle` at the dump
phase and lost all `PROBE_BUF` output even when the probe itself ran to completion. The dead
block was removed. `BEACON_CAPACITY` was also raised 128 -> 512 (served
`web-recon/.../arw.js` and the bench copy) so long GPU plans keep their dumps in the beacon
stream.

### GPU-driven kernel WRITE landed (2026-12-18) [M]

`gpu_dma_write` (gpu_stale_read, kwrite + dma_write): socketpair-style victim shm mapped at
P with GPU_R, COW split, freed, reclaimed by 16 pipe buffers filled 0x4d, LATEGPUW
(`mprotect` adds GPU_W to the stale PTEs), then a DMA_DATA packet with src = DST (filled
0x41 by the warm-up read) and dst = P. Result (VERDICT 130): `pk01 = 0x4141...` (the
marker), all other pipes 0x4d, `p_after = 0x41`. The GPU wrote through the stale PTE into
kernel memory. This is the write half of the the reference primitive reproduced on our bench,
with the same quarantine-irrelevant property (page-allocator reclaim, not malloc). Next:
fd-table growth/reclaim and forged `struct file` placement, then the PTE remap.

### fd-table stage: shmops verified, plan shortened, page-allocator reclaim proven (2026-12-18 late) [E]/[M]

**shm fileops table (14.22 ELF, verified entry by entry).** `0xffffffff8277fc98` really is
shmops (the symbol map's names for its thunks are misleading). Resolved targets:
fo_read `0x80a1b9f0`, fo_write `0x80a1ba80`, fo_truncate `0x80a1bb30` (tail-jumps to
`shm_truncate_object_pages` `0x80a1c540`), fo_ioctl `0x80a1bb40`, fo_poll `0x8093d720`,
fo_kqfilter `0x8093d730`, fo_stat `0x80a1bb80`, fo_close `0x80a1bc70`,
fo_chmod(+0x40) `0x80a1bc90`, fo_chown(+0x48) `0x80a1bd10`, seek(+0x58) `0x80a1bdc0`,
stat2(+0x60) `0x80a1be70`.
- fo_ioctl re-read: `f_data = *(u64*)file`; cmd `0x4004a101` returns the dword at
  `f_data+0xbc`, cmd `0x4004a100` returns `f_data+0xb8 != 0`.
- fo_chmod writes `mode & 0x1ff` as a u16 at `f_data+0x1c` after an ownership check
  (`0x80755ad0`, compares `cred+4` against `f_data+0x14`).
- fo_chown writes uid at `f_data+0x14` and gid at `f_data+0x18` (the checks only pass for
  values equal to our own cred uid/gid, so this is a constrained write).
- fo_truncate's tail `0x80a1c946` stores the new length at `f_data+0` - a controlled
  8-byte write, but the path first locks/dereferences `f_data+8` as a vm_object.

**Lean dup encoding was 40 B, not 24.** The `lean` call emitted `pop rax; pop rdi; wrapper`
(5 qwords). The wrapper is `lk_close+7` (a raw `syscall; ret`), which only clobbers
rcx/r11 - rdi survives. Added `keep_args` to rop.js: `pop rax; wrapper` = 3 qwords = 24 B.
The 600-dup plan now fits: measured `ROP_TOO_LONG|36216` with the old encoding vs a
~26.6 KB chain now (limit 0x7C00 = 31744; the builder raises 0x1800 -> 0x7C00 in the
served copy; the hard ceiling is `RESULT_OFF` 0xc000, i.e. at most +0x8000).

**Reclaim measured [M] (run 2026-12-18 16:01, 8 victim pages, 600 dups all after the
free):** `pre0` (DST page 0 read back before the storm) = `0x41...`, proving the warm-up
DMA and the readback pipe. After the storm every `dpg<i>` = `0x00`. The fd-table growth's
M_ZERO allocations therefore do reclaim our victim pages (a first: earlier 120/160-dup
runs read `0x41`), but the *live final* table is not in the dumped windows - each growth
frees the previous table, so the last allocation reuses those just-freed pages instead
of ours. First dup returned 12 (fresh process, table 64 -> 1024 across the storm).

**Next design (reference-compatible interleave):** `free_at_dup` pre-grows with 450 dups
(fd 12 -> 461, table 512), frees the victim pages, then 150 more dups cross the
512 -> 1024 boundary so the ~48 KB table allocation is the first page-allocator
consumer after the free.

**filedesc_grow_table decoded (14.22 ELF).** `malloc(want*0x30 + 0x18, type,
M_WAITOK|M_ZERO)`; the u32 `want` is written at table+0, entries are memcpy'd to
table+8 from the old table, the bitmap array at fdp+0x20 is malloc(want/8) and
copied, and the old table is freed when `want >= 0x80`. The fd-table allocation is
therefore fully M_ZERO - an all-zero window is a plausible table tail, not proof
of anything by itself.

**dup2 is a one-call table grower - but the sandbox denies it.** sysent[90] ->
`sys_dup2` `0xffffffff80937810` -> `kern_dup(mode=2)`, and the F_DUP2FD path calls
`fdalloc(fdp, target, &out)`: on 14.22 `dup2(8, N)` would grow fd_ofiles to cover N
in a single call. Measured on the console (2026-12-18, ladder arm): `dup2(8, 20)`,
`(8, 64)`, `(8, 256)`, `(8, 1023)` all returned -1, and `fcntl(8, F_DUPFD, 128/512/2048)`
all returned -1 as well - both syscalls (or at least these commands) are denied by
the WebContent sandbox, so the one-call growth route is closed. The plain `dup`
(41) remains the only fd allocator, and `setrlimit(8, 4096)` also fails (-1), so
RLIMIT_NOFILE must be measured from the dup storm's last return (the `lastdup`
result-slot dump).

**Mid-storm snapshots (2026-12-18).** With `pre0` (DST page 0 before the storm)
proven 0x41, a fresh DMA of P right after the free reads `0x00` when 450 dups ran
first, but `0x41` in the no-dup control - i.e. the pre-grow changes which
allocation takes the pages, and the pages are being reused by assorted zeroing
allocations before the fd table. A no-dup control dump showed the freed pages
reclaimed by WebKit JS-source strings (UTF-16), random heap data and zeros, so the
fd table competes with heavy process-local allocation noise.

**Reference payload mechanics confirmed from the extracted source (prior art):** fd-table
entries match `{file_ptr, 0x20007ffffffffff, 0x4000000001fffff}`; their `kBase` is a
page-aligned direct-map pointer at +8 of a mostly-zero page; fake files are placed at
`kBase + 24*0x4000 + offsets`; `shmops+0x40` (fo_chmod) is itself used as a write
target; `f_data` is aimed at real `struct file` fields with `-0xbc` offsets to turn the
ioctl into a read of f_count etc.

### Multi-round pivot ported (2026-12-18 late) [M]

The 14.00 Debug-Menu repo (full source drop, `derive/incoming_2026-12-18/`) proves the
pivot is re-triggerable: its boot re-arms the same fake graph every round, re-captures
the native frame, rebuilds the chain from the previous round's results, and fires again
(`POC_ROUNDS`, 72 rounds in the successful run). Our `boot.js` had only the 3-pass
(capture x2 + pivot) flow; it now has the same round loop (`POC_ROUNDS` global, per-round
`poc_run()` with `POC_ROUND`/`POC_PREV`, re-capture on rounds > 0, arena reset per round).
Measured: `gpu_fdtable_r4` ran rounds 0..3 (`PC_PRE pass=2..5`, `STACK_CAPTURED
c0==c1`, VERDICT 168) - four pivots in one page load, first try. This is the
infrastructure that makes reference-scale fd storms reachable with a 0x7C00 chain per round.

Other facts from the drop: WebContent runs as **uid 1**; their fd storm reached
`preEndFd=4013` after 4000 pre dups (so RLIMIT_NOFILE is at least ~4000); the kernel
debug-flag page is `S = 0xffffffff81c94064 + slide`; the final step rewrites S's PTE to
the user copy page (`newPteS = copyPhys | original S flags | user`) because the LOAD2
physical page is NPT write-protected.

### fd-table reclaim CONFIRMED on our bench (2026-12-18 18:50) [M]

`gpu_fdtable_r8` with the real 800-dup storm per round: `dpg0_0` starts with the fd-table
header `want=0x800` (2048) followed by a `struct file *` (`0xffffa5274356eca0`) and
`0x20007ffffffffff`; many windows repeat the same file pointer every 0x30 bytes (dense
dup entries); `dpg4_0` holds `0x20007ffffffffff`/`0x4000000001fffff` back to back. So an
fd-table generation really does occupy our freed victim pages.

### Forged-file stage design (next, uses round dataflow)

The chain is static, so any address derived from a leak must be computed in JS between
rounds (this is what POC_ROUNDS exists for):

1. Leak round: free + spray target objects (kqueue slabs, fd-table growth) + DMA P->DST.
2. Scan round (`poc_run`): read DST back with `read_memory` (works between pivots),
   find a kqueue page with a self-pointer (`kl_lockarg` +0x88 / `ta_context` +0xe8) ->
   the page's kernel VA; find an fd-table entry offset. Compute:
   `fakeVA = kqPageVA + fakeOff`, `shmops = 0xffffffff8277fc98 + slide` (slide from the
   KASLR reply at REPLY+0x170, readable via stage_view in JS).
3. Write round: DMA read P->DST; patch DST via the pipe (fake `struct file`:
   f_data aimed at target-0xbc, f_ops = shmops, f_count >= 1; fd entry file pointer =
   fakeVA); DMA write DST->P (the proven gpu_dma_write shape); then `ioctl(0x4004a101)`
   = kernel read and `fchown`/`fchmod` = kernel write on the forged fd.
4. Final round: read back the ioctl output buffer and beacon it.










