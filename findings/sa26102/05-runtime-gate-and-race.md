# Part 5 - Runtime gate confirmed, then the race

> Split from `SA26102_LISTEN_RACE_2026-12-14.md`, source lines 308-414.
> Index and reading order: [`00-INDEX.md`](00-INDEX.md).
> Grades: **[M]** measured on the console, **[R]** reported, **[I]** inferred.

The child-thread redesign made the FIN_WAIT_2 sequence executable (shutdown wedges the main ROP plan). With UDP telemetry as the observation channel, listen(2) returned 0 on a TCP socket with SS_ISDISCONNECTED set - the pre-fix behaviour proven at runtime on 14.00 - and the process survived. The race arm (one thread looping listen while another shuts down) then goes completely silent right after SHUT_WR: the corruption window.

---

## Runtime instrumentation, 2026-12-14 (child-thread redesign)

The handoff point was: shutdown(2) wedges the main ROP plan, so run the sequence
in a thr_new child. Implemented as stage `finwait2child` in probes.js (arms
P104-P111). The child ROP chain does marker write -> SHUT_WR -> settle ->
SHUT_RDWR -> marker -> listen(8,1), storing every return into a RES buffer
(pre-filled with 0xdead sentinels, so a stored 0 is distinguishable from "never
ran"). The parent does thr_new, an optional nanosleep, an optional listen,
getpid, then the normal dump. The original listener (fd 5) is closed after
accept so the port has a single possible owner afterwards.

Measured (console <redacted-ip>, 14.00 bench):

| arm | parent wait | child tail | outcome |
|---|---|---|---|
| P107 nowait | 0 s | full incl. listen | RETURNED. Dump: socket=5, bind=0, listen(5)=0, accept=8, thr_new=0 (ctid=0x18a6b), getpid=189; res+0=16 = marker write |
| P108 wait1 | 1 s | full incl. listen | RETURNED. Same shape; nanosleep=0, getpid=183 |
| P109 gate2 | 2 s | full incl. listen | no dump |
| P104 child | 5 s | full incl. listen | no dump |
| P106 | 4 s | no child listen, parent listen | not attributable: its hung attempt failed calibration before accept (connector never connected, no PROBE_ENTER in the host log) |
| P110 negctl | 2 s | no child listen | runner CALFAIL x6, but a connector did connect and receive the child marker + FIN, so at least one page ran the probe |

Connector oracle (it holds the connection open): SHUT_WR produces EOF at the
peer; later pokes are invisible until the receive side is gone. In P107 and P108
the poke at +3 s succeeded and the poke at +6 s failed with ECONNABORTED (RST),
proving the child executed SHUT_RDWR (or listen) at ~2 s and the renderer
survived it. A second connection to the same port at +8 s timed out in both P109
and P110, including the negative control, so that oracle is inconclusive as
implemented (a closed port should refuse, not time out).

Conclusions: thr_new plus a parent wait of 1 s or less dumps reliably; waits of
2 s or more did not dump in this session. The child definitely runs and
SHUT_RDWR definitely executes. Whether listen() then returns 0 is still
unmeasured; P111 (settle 0.2 s, parent wait 1 s) is the arm staged to read
res+40 in the shape that has dumped reliably.

Tooling changes this session: tcp_connector.py keeps poking after EOF (RST
oracle) and can attempt a second connection (8th arg); the finwait2child stage
supports spec.cstop / spec.plisten / spec.settle / spec.wait.

## GATE CONFIRMED at runtime: listen(2) returns 0 after FIN_WAIT_2 + SHUT_RDWR (2026-12-14)

The child-thread redesign made the sequence executable, and a UDP telemetry
channel made the result observable without relying on the flaky dump. The
telemetry works like this: the main chain creates a UDP socket (deterministic
fd 9), and each child stores every syscall return into a 16-byte RES slot
(value + step tag) and sendto()s the slot to the PC. tools/udp_oracle.py prints
each datagram.

One live run (WebContent pid 318) reported, in order:

```
tag=0x101  SHUT_WR            -> 0
tag=0x103  SHUT_RDWR          -> 0
tag=0x104  getpid pre-listen  -> 318
tag=0x105  listen(8, 1)       -> 0     <-- the gate
tag=0x107  child-B pid        -> 318   (process alive 1.2 s later)
tag=0x105  re-sent by child B -> 0     (stored value read back)
```

The same run also produced a normal POC dump: accept -> 8, socket(UDP) -> 9,
thr_new(child A) -> 0, thr_new(child B) -> 0, getpid -> 318.

This is the first runtime proof on this console that listen(2) accepts a TCP
socket with SS_ISDISCONNECTED set - the pre-fix solisten_proto_check - i.e. the
SA-26:102 precondition is reachable on PS5 14.00, not just present statically.
A fixed kernel returns EINVAL here.

Side observation: an earlier arm wrote a marker to fd 8 between SHUT_RDWR and
listen and never reported listen's return; removing that write let listen run.
The wedge was the write on the disconnecting socket, not listen itself.

Next: the corruption step named by the upstream commit - a child looping
listen(8) while the parent's shutdown(SHUT_RDWR) is inside tcp_output() after
soisdisconnected(), with the PC connector flooding data so TCP is actively
using the buffers that listen recycles.

## Race arm P113: post-SHUT_WR silence (2026-12-14)

Shape: child A: SHUT_WR -> 0.3 s -> SHUT_RDWR; child B: loops listen(8,1);
child C (added after the first two runs): sleeps 1.2 s then sends an alive
datagram; the PC connector pokes every 100 ms so TCP data keeps arriving.

Three race runs (two with A+B, one with A+B+C) delivered exactly one datagram
each - tag 0x101, SHUT_WR = 0. There was no 0x104 (alive right before
SHUT_RDWR), no 0x103 (SHUT_RDWR return), and no 0x107 (child C alive). The
connector's connection received FIN at t0 and RST about 0.8 s later.

Reading: in the race shape the WebContent process stops executing our child
chains right after SHUT_WR, while the console itself stays up (runner:
hang(console_up), no panic). That is consistent with the process dying - or
all its threads wedging, or the UDP path being corrupted - at the concurrent
listen/shutdown. It is NOT yet proof of memory corruption: telling process
death from a wedged thread needs an external observation (what the Guide shows
on screen) or a telemetry path that survives.

On-screen observation (2026-12-14): the Guide shows either "not enough
memory" or "the page stopped responding" (with an option to stop it), then
reloads. Both are process-level renderer failure UIs, so the corruption is
contained in the WebContent process, not the kernel.

Contrast: in the sequential arm (P112, no listen loop) SHUT_WR, SHUT_RDWR and
listen all returned normally and the process stayed alive >1.2 s. The only
difference in P113 is child B hammering listen concurrently with the shutdown.
So a post-disconnect listen alone does NOT kill the process - the failure needs
the concurrency, which is exactly the advisory's race.

