# Part 7 - The same-port reconnect crash and the control sweep

> Split from `SA26102_LISTEN_RACE_2026-12-14.md`, source lines 601-736.
> Index and reading order: [`00-INDEX.md`](00-INDEX.md).
> Grades: **[M]** measured on the console, **[R]** reported, **[I]** inferred.

The strongest kernel-level result: a SYN from the same 4-tuple completes a connection on the converted listener, and the console goes down - reproduced multiple times. Then the control matrix: SO_RCVBUF=4096 with 8 KB queued survives (the connection is aborted) while default buffers, 0 B, 1 KB, 32 KB and 64 KB crash - the first attacker-controlled branch on the corrupted-state path. This is the part that shows real kernel corruption.

---

## P121: same-4-tuple reconnect COMPLETES a connection - console went down (2026-12-14)

One live run (pid 716). Telemetry: SHUT_WR=0, SHUT_WR2=0, listen(8,1)=0
(no accept report - the accept at +10s never ran). The connector bound local
port 40000, and at +8s, after the first connection was reset, it reconnected
from the SAME source port:

```
CONNECT2 1797285889.227 ok (same-port SYN answered)
```

So a SYN matching the converted inp's original 4-tuple is processed in the
socket's converted LISTEN state and the handshake completes - the first time a
connection was queued on the converted listener. That path runs
sonewconn()/TAILQ_INSERT_TAIL(&sol_comp, ...), which writes through
sol_comp.tqh_last - a field living in the sockbuf side of the union.

Immediately after, the console stopped answering ping and the console shows a
panic (user report). Attribution is not yet final: the panic message and
backtrace have not been read, and the TT_2MSL timer armed at conversion is a
second candidate if the panic came a minute later instead of seconds. What is
established: the same-port SYN completes, and the console panicked in that
run. The panic text is the next evidence to capture.

**Reproduced 2/2 (2026-12-14, second run):** CONNECT2 ok again and the console
went down again. Both panics happened within seconds of the reconnect (child
C's datagram at +10s never arrived), which rules the ~60s TT_2MSL timer out
as the trigger: completing a connection on the converted listener is what
panics the kernel.

**The panic leaves no visible message (2026-12-14):** the screen goes blank
and the console reboots almost instantly (user report: "not showing anything,
damn near instant"). A normal PS5 panic prints and holds a message; an
instant blank reboot is the triple-fault signature - the kernel died inside
the fault/panic path itself, so nothing was ever printed and filming cannot
recover it. Behavioral evidence instead pinpoints the crash: the SYN-ACK was
sent (CONNECT2 succeeded), so tcp_input/syncache ran on a live kernel, and
the machine died right after the handshake completed - in the
sonewconn/accept-queue insert over the corrupted union.

To characterize without the panic text, the next session should vary the
sockbuf-side state before the conversion (data queued vs drained, SO_RCVLOWAT
and other sockbuf knobs set on fd 8 before listen, different backlog) and
compare crash behavior - a shape where the kernel survives with a connection
queued is the path to an accept() primitive; every shape that triple-faults
is still a reliable kernel-crash proof of the SA-26:102 corruption.

### Control sweep so far (2026-12-14)

| arm | lever | return | console |
|---|---|---|---|
| P122 | SO_RCVTIMEO=3600s after listen | 0 | down after CONNECT2 |
| P123 | SO_RCVLOWAT=0 after listen | **-1** (never applied) | down after CONNECT2 |
| P124 | SO_RCVLOWAT=0 before the disconnect | **-1** (never applied; that run's SHUT_WR2 and listen also returned -1, so no conversion happened and the console survived) | up |
| P125 | MSG_PEEK recv (16) then accept | peek=16; accept **-1**, no panic | up |
| P127 | SO_RCVBUF=4096 before disconnect, same-port reconnect | first run: setsockopt=0, listen=0, CONNECT2 ok, peer got RST, C alive at 10 s, accept=-1; **console survived** | up (unconfirmed: repeat run was a dud, connector never connected) |

P127 reading (hypothesis): with RCVBUF set, sonewconn took the queue-over-limit
ABORT path (peer RST, no crash) instead of the insert (which triple-faults).
If sol_incqlen (+0x6c) aliases sb_hiwat, RCVBUF makes qlen+incqlen exceed
qlimit=1 and the new connection is aborted before/without the fatal insert.
That would be the first attacker influence over the corrupted-state code
path. Confirmation needs the same run again with a live connector, and then
a two-point RCVBUF sweep (small vs default value).

**Confirmed 2/2 (2026-12-14, later runs):** two more valid runs (live connector,
CONNECT2 ok) with RCVBUF=4096 both ended with the peer RST, child C alive at
10 s (accept=-1) and the console UP. Against 5/5 triple faults with the
default buffer size, this is the first attacker-controlled branch in the
corrupted state: the buffer size decides whether sonewconn aborts the new
connection (survivable) or performs the fatal queue insert.

**P128 sweep point 2 (RCVBUF=65536, with getsockopt readback):** the kernel
stored exactly 0x10000 (UDP 0x10f), setsockopt returned 0, the gate ran
(listen=0), CONNECT2 ok - and the console went DOWN again. So the outcome
flips between 4096 (survive, 2/2) and 65536 (crash). That is a real
attacker-controlled threshold on the corrupted-state path, not a
correlation.

**P129 sweep point 3 (RCVBUF=32768, readback 0x8000):** gate ran, CONNECT2
ok, console DOWN. The surviving/crashing boundary is now bracketed to
4096 < flip <= 32768.

**P130 (RCVBUF=4096, 0 bytes sent):** CONNECT2 ok, console DOWN. With P127
(RCVBUF=4096, 8 KB sent = survive 2/2) the matrix is:

| RCVBUF | sent | outcome |
|---|---|---|
| default | 0 B | crash (P126) |
| default | 8 KB | crash (P121) |
| 4096 | 8 KB | survive (P127 x2) |
| 4096 | 0 B | crash (P130) |
| 4096 | 1 KB | crash (P131) |
| 32768 | 8 KB | crash (P129) |
| 65536 | 8 KB | crash (P128) |

So neither the buffer size nor the queued byte count alone decides: the one
survivable shape is 4096 with 8 KB sent - the case where the data does not
fit the window and part stays unacked/in flight at shutdown. 1 KB (fits,
nothing in flight) and 0 B both crash, as does everything with a larger
buffer. The working hypothesis is now that the pending-ACK / partially
queued state at tcp_usrclosed is what routes the later SYN into the
survivable abort instead of the fatal insert.

The 64 KB attempt (P132) was a dud in a useful way: with 64 KB sent, TCP still
had most of it queued at +0.3 s, so the socket was not yet in FIN_WAIT_2 and
the second SHUT_WR and listen returned EINVAL (accept had returned 8, so the
connection itself was fine). A longer settle would fix the arm, but by the
time FIN_WAIT_2 is reached the receive queue is the same window-full state as
in the 8 KB run, so that branch adds little. The more valuable next arms are
(a) retry accept in the surviving shape (4096 + 8 KB) and (b) sweep the
backlog (listen(8, big)) to see whether qlimit changes the insert/abort
decision.

P125 read: the peek really claims data (16 bytes returned, chain still queued),
but accept still failed cleanly, so sb_ccc is not the accept-queue head (or
accept1 rejects the socket before reading the queue at all - the early
`so_state & 0x20000` path remains the prime suspect and is still
unidentified). Either way, accept-based aliasing observation is blocked;
the same-port reconnect (which completes a connection and triple-faults)
remains the only confirmed kernel-level effect.

The panic display in these runs: black and white stripes across the middle
of the screen, then reboot - the console buffer itself is corrupted, which is
again the triple-fault signature. No lever has changed the outcome yet; P123
is not a valid data point because setsockopt failed on the converted socket.

### P126: the crash does not need queued data (2026-12-14)

Same arm as P121 but the connector sends 0 bytes, so so_rcv is empty at the
conversion (sb_mb NULL, sb_cc 0). Telemetry: SHUT_WR=0, SHUT_WR2=0,
listen=0; then CONNECT2 ok and the console went down again. So the pointer
the queue insert writes through is NOT derived from the queued mbuf chain -
it is a sockbuf field with a non-zero default value (or the insert's own
bookkeeping). The queued-data variable is eliminated.

