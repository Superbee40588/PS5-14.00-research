# Part 10 - accept1 exit tree and the connector timing

> Split from `SA26102_LISTEN_RACE_2026-12-14.md`, source lines 818-852.
> Index and reading order: [`00-INDEX.md`](00-INDEX.md).
> Grades: **[M]** measured on the console, **[R]** reported, **[I]** inferred.

Static disassembly of accept1: the SO_ACCEPTCONN test, the still-unidentified so_state & 0x20000 early return (0xa7), the NBIO/queue-empty check, the queue head at +0x48 and length word at +0x76, and the TAILQ integrity checks whose failure paths end in ud2. This is the map of which early return explains the observed -1, and which path would turn the silent triple fault into a printable panic. Ends with the P134 connector timing test.

---

## accept1 exit tree mapped from the 13.60 dump (2026-12-14, static)

Disassembled at 0xffffffff8aef08a0 with tools/k1360_map.py (capstone):

- SO_ACCEPTCONN test: `test byte [so+8], 2` -> EINVAL (0x16) if clear.
- `test [so+0x10], 0x20000` (SS_INCOMP) -> branch that clears a bit at
  [so+0x12], wakeups, and RETURNS 0xa7. (0xa7 is not a stock errno - it is the
  raw value userspace saw as -1.)
- `test [so+0x10], 0x100` (SS_NBIO): if set and the queue head [so+0x48] is
  NULL -> RETURNS 0x23 = EAGAIN. This is why nonblocking accept is observable.
- Otherwise it locks accept_mtx [so+0x74] and reads [so+0x48] (sol_incomp
  head) and word [so+0x76] (queue length field):
  - head != 0, len != 0 -> returns the len word as the error;
  - head != 0, len == 0 -> TAILQ_REMOVE: checks next->tqh_last == &head and
    head->... -> on mismatch jumps to `ud2` (panic, addresses 0xffffffff8aef
    f84 / 0xffffffff8aef1029). THIS is the printable-fault path.
  - head == 0, len == 0 -> [so+0x118] & 0x20 -> EAGAIN, else accept-filter /
    timeout path (can return -1).

Design consequence: with SS_NBIO set, accept returns EAGAIN when the aliased
head is NULL, returns the raw qlen word when it is not, and panics via ud2 if
the head is a garbage non-NULL pointer. So a converted socket whose so_rcv
front has a non-zero head gives a *readable* panic, not the silent triple
fault - the next arm should set nonblock, record the raw accept return, and
vary the sockbuf-front fields to steer [so+0x48].

### P134 connector timing test (2026-12-14)

The same-port reconnect was moved from +8 s to +3 s (conversion is proven by
+1 s: peer FIN at +0.5 s, RST at +2 s). CONNECT2 still timed out, while the
P121 shape got a SYN-ACK at +8 s. So the reconnect timeout is not only the
page lifetime: on this boot the converted listener no longer matches the
same-port SYN at all. P121-style matching may depend on the inp still being in
the pre-conversion state at SYN time (inp_faddr/lastack), which a wedged pivot
may have changed. Unmeasurable without a dump; revisit with a clean bench.
