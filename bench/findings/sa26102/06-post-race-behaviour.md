# Part 6 - After the conversion: what each follow-up operation does

> Split from `SA26102_LISTEN_RACE_2026-12-14.md`, source lines 415-600.
> Index and reading order: [`00-INDEX.md`](00-INDEX.md).
> Grades: **[M]** measured on the console, **[R]** reported, **[I]** inferred.

The follow-up arms on a converted socket: a listen loop kills the process within ~1 s; a single conversion plus accept survives with accept = -1; a second connection gets no SYN-ACK; SHUT_RDWR (unlike a second SHUT_WR) flushes so_rcv; close, read, full drain and the 2MSL timer are each tried and characterized. Read together these separate 'process died' from 'thread wedged' and map which operations are survivable.

---

### Attribution run: delayed-B (2026-12-14)

B's listen loop was delayed 1.2 s, i.e. past the end of A's shutdown. One live
run (pid 409) delivered the complete sequence:

```
0x101 SHUT_WR -> 0   0x104 getpid -> 409   0x103 SHUT_RDWR -> 0
0x105 listen  -> 0   0x107 child C alive at 1.2 s -> 409
```

The connector's connection got RST ~0.6 s after connect while the process was
still alive at 1.2 s, so that RST was the socket having become a listener (data
to a listener is reset), not process death. Conclusion: a post-disconnect
listen - even repeated listens from a second thread after the fact - leaves the
process alive. The tight race (listen inside the shutdown window) is what stops
all telemetry. That is the corruption window to hunt in.

### Repeat-listen is fatal within ~1 s (2026-12-14)

Same delayed-B shape, but child C now wakes at 2.0 s, reports alive, then calls
accept(8) and reports its return. The run delivered 0x101/0x104/0x103/0x105
(A's complete sequence again: SHUT_WR=0, SHUT_RDWR=0, listen=0, pid 429). Child
C was silent: no 0x107, so accept never ran. In the earlier delayed-B run C
reported at 1.2 s, just as B's listen loop started; by 2.0 s - 0.8 s into the
loop - nothing runs any more. The Guide shows its renderer memory-error /
not-responding UI, and the console stays up, so this is process-level again.

Reading: re-listening on the converted socket (queue aliased over so_rcv while
TCP still owns the buffers) is the destructive operation. One conversion is
survivable; a loop of them ends the process within a second. Next arms:
- B does exactly ONE listen at 1.2 s, C does accept(8) at 2.0 s and reports:
  separates "one conversion" from "loop hammering" and finally exercises the
  aliased accept queue.
- If accept returns an fd, operate on it; if the console panics, the panic
  address is the first kernel-side corruption artifact.




### One conversion + accept: accept returns -1, process survives (2026-12-14)

B does exactly ONE listen at 1.2s (no loop); C at 2.0s reports alive then calls
accept(8). Telemetry from one run (pid 449):

    0x101 SHUT_WR -> 0   0x104 getpid -> 449   0x103 SHUT_RDWR -> 0
    0x105 listen -> 0    0x107 alive at 2s -> 449
    0x108 accept(8) -> -1

So a single conversion plus accept does NOT crash and does NOT hand back an
mbuf as a socket: accept fails cleanly. Next questions: why -1 (empty queue vs
EINVAL on a half-converted socket), and whether the queued so_rcv mbufs were
already drained by the shutdown. If the queue head never aliases the live mbuf
chain, the aliasing needs a connection actually queued in the accept path
(e.g. the PC connecting again after the conversion) before accept is retried.

### Second connection to the converted listener: no SYN-ACK (2026-12-14)

Retry with the connector's CONNECT2 at +8s (after the conversion) and C's
accept at 10s. Telemetry: 0x101/0x104/0x103/0x105 all normal, 0x107 alive,
0x108 accept -> -1 again (C ran at the default 2s - the accept_at spec did not
take effect through the runner state cache). CONNECT2 at +8s: refused=timed out
- the SYN got no answer, so the converted listening socket does not serve new
connections even though listen() returned 0 and the process is alive.

Implication: the "queue a connection after conversion, then accept" route needs
a different shape - queue the connection BEFORE the conversion (accept queue
populated first), or find why the converted inp is not matchable for new SYNs
(inp_faddr/inp_flags still tied to the old connection). The aliasing primitive
has to be reached through the pre-existing queue contents, not a new connection.

### Why accept returned -1: SHUT_RDWR flushes so_rcv (13.60 dump, 2026-12-14)

syscall 134's handler (0xffffffff8ac259f0) is a trampoline to sys_shutdown
(0xffffffff8aef2af0), which calls soshutdown at **0xffffffff8aecadf0**. Control
flow there:

- it calls a pr_usrreqs hook, then: `cmp how, 1; je skip` - i.e.
  **for every `how != SHUT_WR` it calls sorflush(so)** (0xffffffff8aecaf00)
  before the final usrreq call, and SHUT_RD returns right after the flush;
- `how == SHUT_WR` skips the flush entirely.

So the earlier SHUT_RDWR arm drained so_rcv in sorflush after tcp_usrclosed had
already run: by the time listen() TAILQ_INITs the accept queue over the sockbuf,
the PC's mbufs were gone and accept() saw an empty queue (-1). The no-flush
shape is a SECOND `shutdown(fd, SHUT_WR)`: in FIN_WAIT_2 tcp_usrclosed still
calls soisdisconnected() (so_state is disconnected, inp stays alive) but
soshutdown never flushes, so the mbuf chain is still queued at conversion.

Arm P114_finwait2_noflush_accept: SHUT_WR -> 0.3s -> SHUT_WR -> listen(8,1) ->
accept(8) -> park 75s (TT_2MSL ~60s fires on a live process). Expect listen=0
again; the new question is what accept() and the 2MSL timer do to the socket
whose so_rcv was recycled as a listen queue.

### P114 result: no-flush conversion also gives listen=0, accept=-1 (2026-12-14)

One live run (WebContent pid 532), UDP telemetry in order:

```
0x101  SHUT_WR            -> 0
0x104  getpid            -> 532
0x103  SHUT_WR (second)  -> 0
0x105  listen(8, 1)      -> 0     <-- gate passes again, without any flush
0x108  accept(8)         -> -1
0x107  child B alive     -> 532   (1.2 s later)
```

The connector saw the peer FIN at the first SHUT_WR, a successful poke at
+1 s, and a RST at +2 s (data to the converted listener). So the no-flush
shape confirms the gate on the second path too, and accept still fails
cleanly: the accept queue does not see the queued mbufs as queue entries.

Caveat: accept returning -1 does not yet separate "queue empty and socket
non-blocking (EWOULDBLOCK)" from "accept1's state checks reject the socket".
A follow-up arm reads fcntl(fd, F_GETFL) before accept to settle it.

Follow-up result (same shape, plus fcntl): F_GETFL on fd 8 = **2** (O_RDWR, no
O_NONBLOCK), and accept still returned -1 immediately. A blocking socket with
an empty accept queue would sleep in accept, so accept1 is taking an early
error path, not EWOULDBLOCK. accept1 (0xffffffff8aef08a0) has, in order: the
SO_ACCEPTCONN test, then `test so_state, 0x20000` (SS_INCOMP) -> cleanup with
return 0xa7, then the SS_NBIO/queue-empty check, then the dequeue with TAILQ
integrity checks whose failure paths end in `ud2` (0xf84/0x1029) - i.e. a
kernel panic if the queue head is ever a non-null mbuf pointer. Which early
check fired is not yet identified (the raw 0xa7 return is unnumbered in stock
errno); capturing SO_ACCEPTCONN via getsockopt and trying close(8)/read(8) on
the converted socket are the next discriminators.

### P115 close and P116 read on the converted socket (2026-12-14)

Both ran the no-flush shape (SHUT_WR=0, SHUT_WR2=0, listen=0). One live run each:

- **P115 close(8)** -> 0; child B alive at 1.2 s; console up. The detach path
  survives the franken-socket (listener socket + live tcpcb) in this shape.
- **P116 read(8, buf, 16)** -> **16**. The data side still delivers the queued
  TCP bytes after the socket became a listening socket. So so_rcv is live and
  readable while the listener fields occupy the same union - the two
  interpretations coexist.

P117 then drains the whole queued chain with read(8, 8KB) and calls accept(8):
if any accept-queue field aliases a sockbuf field the drain rewrites, accept's
TAILQ integrity checks (which end in ud2, i.e. a kernel panic) fire.

### P117 result: full drain works, accept unchanged (2026-12-14)

One live run (pid 632): SHUT_WR=0, SHUT_WR2=0, listen=0,
**read(8, 8KB) = 8192** (the entire PC chain), accept(8) = -1, child B alive
at 1.2 s, console up. So the data side of the converted socket reads out all
queued mbufs (sb_cc/sb_mb go to zero) without disturbing whatever accept
consults: no TAILQ panic, same -1. accept1 errors out before the queue
dereference (the -1 is immediate on a blocking fd), so the queue-head
aliasing question is still not directly observable through accept.

Next: the TT_2MSL timer armed in FIN_WAIT_2 fires in kernel context on a tp
whose t_state listen() set to TCPS_LISTEN (P118, parent waits 120 s so the
page survives past the ~60 s timeout).

### P118 result: no console drop in the 2MSL window - inconclusive (2026-12-14)

One live run reached the full sequence (0x101/0x104/0x103/0x105 all normal,
pid 647, child B alive at 1.2 s), then the page was declared hung and the
runner reloaded. The console pinged UP after the ~60 s timer window, so no
kernel panic was observed - but the page's lifetime past 60 s is not
guaranteed by the runner (it gives up and reloads), so this does not prove
the timer path is safe. To make it decisive the page must be prevented from
reloading for >60 s (e.g. --reload-ms above the timer) while the child parks.
No such artifact has been seen yet on any arm.

### P119 result: the race kills the renderer WITHOUT the flush (2026-12-14)

Shape: A: SHUT_WR -> 0.3s -> second SHUT_WR (soisdisconnected + tcp_output,
no sorflush); B loops listen(8,1) from 0.25 s; C reports at 2 s; the connector
pokes every 100 ms. One live run (pid 673): the main chain dumped normally
(accept(5)=8, thr_new A/B/C = 0) and the RES buffer in the dump shows only
marker=16 and SHUT_WR=0 - the second SHUT_WR slot was still the 0xdead
sentinel at dump time (parent wait 0). UDP telemetry then delivered exactly
one datagram: 0x101 SHUT_WR=0. No 0x103, no 0x104, no 0x107 (C at 2 s is
silent). The connector got RST at ~1 s.

So the concurrent listen loop ends the renderer even when the disconnect
path never calls sorflush. Combined with the earlier P113/P112 data this
attributes the corruption window to listen() interleaving with
tcp_usr_shutdown/tcp_output after soisdisconnected(), not to the receive
buffer flush. (The flush variant was already known to kill; this removes
the flush as a necessary ingredient.) The failure is still process-level:
the console stays up and the Guide shows its renderer error UI.

