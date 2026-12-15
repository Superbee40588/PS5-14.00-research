# SA-26:102 investigation - reading guide


This directory splits the single 45 KB chronicle file
`../SA26102_LISTEN_RACE_2026-12-14.md` into ten named parts so each can be
read, cited, or extended on its own. The original file remains untouched;
each part carries its source line range and an intro written after the fact.

**One-line status:** the listen-after-disconnect gate is confirmed at runtime on
14.00, a same-port reconnect on the converted listener reliably crashes the
kernel (silent triple fault), and one attacker-influenced shape (RCVBUF 4096 +
8 KB queued) survives - but there is no controlled primitive yet, and the
accept side is blocked by an early return we have not identified.

## The parts

### Part 1 - [The advisory and reachability](01-advisory-and-reachability.md)

Source lines 1-56.

The primary source for the whole investigation: FreeBSD-SA-26:102.socket (CVE-2026-127762). It states the bug (listen(2) permitted after disconnect while TCP may still own the data buffers), why 14.00 is affected (it shipped 2026-09-16, the fix is 2026-12-02), what is reachable from WebContent (socket/bind/listen proven, connect denied), and the design of the first probe P90. Read this first - every later part assumes it.

### Part 2 - [Binary confirmation and the inp_flags gate](02-binary-confirmation-and-inp-gate.md)

Source lines 57-139.

Confirms the pre-fix check in the console's own 13.60 kernel: solisten_proto_check tests only SS_ISCONNECTED|CONNECTING|DISCONNECTING (0xe) and ignores SS_ISDISCONNECTED. Then it locates the TCP callers and identifies the earlier gate - inp_flags & (INP_TIMEWAIT|INP_DROPPED) - which explains why every naive shutdown->listen shape returned -1 before the vulnerable check was even reached. This part is the static proof the bug is present plus the map of what must be avoided at runtime.

### Part 3 - [The FIN_WAIT_2 gate: the state that passes both checks](03-finwait2-gate.md)

Source lines 140-251.

Derives the reachable state that satisfies both gates: FIN_WAIT_2 followed by shutdown(SHUT_RDWR) calls soisdisconnected() while the inp is still alive (no TIMEWAIT/DROPPED). It then confirms that path line by line in the 13.60 dump (tcp_usrclosed arms on t_state >= FIN_WAIT_2 and calls soisdisconnected; t_state == 9 arms TT_2MSL) and stages the probe ladder. This is the theoretical bridge from 'bug present' to 'triggerable'.

### Part 4 - [The union premise: accept queue over so_rcv](04-union-premise.md)

Source lines 252-307.

Records the original reason to expect an aimable write: the idea that a listening socket's accept queue and its receive sockbuf share storage. It assembles the 13.60 accept-path evidence for the aliasing and cross-checks it against a 14.22 kernel image. IMPORTANT: this part documents the union model as it was believed at the time; the later header check (11.0's socketvar.h has no such union) and the binary anchors in the strategy doc put it in doubt. Read it as 'the hypothesis and its evidence', not as settled fact.

### Part 5 - [Runtime gate confirmed, then the race](05-runtime-gate-and-race.md)

Source lines 308-414.

The child-thread redesign made the FIN_WAIT_2 sequence executable (shutdown wedges the main ROP plan). With UDP telemetry as the observation channel, listen(2) returned 0 on a TCP socket with SS_ISDISCONNECTED set - the pre-fix behaviour proven at runtime on 14.00 - and the process survived. The race arm (one thread looping listen while another shuts down) then goes completely silent right after SHUT_WR: the corruption window.

### Part 6 - [After the conversion: what each follow-up operation does](06-post-race-behaviour.md)

Source lines 415-600.

The follow-up arms on a converted socket: a listen loop kills the process within ~1 s; a single conversion plus accept survives with accept = -1; a second connection gets no SYN-ACK; SHUT_RDWR (unlike a second SHUT_WR) flushes so_rcv; close, read, full drain and the 2MSL timer are each tried and characterized. Read together these separate 'process died' from 'thread wedged' and map which operations are survivable.

### Part 7 - [The same-port reconnect crash and the control sweep](07-sameport-crash-and-control-sweep.md)

Source lines 601-736.

The strongest kernel-level result: a SYN from the same 4-tuple completes a connection on the converted listener, and the console goes down - reproduced multiple times. Then the control matrix: SO_RCVBUF=4096 with 8 KB queued survives (the connection is aborted) while default buffers, 0 B, 1 KB, 32 KB and 64 KB crash - the first attacker-controlled branch on the corrupted-state path. This is the part that shows real kernel corruption.

### Part 8 - [Field mapping from the source](08-union-field-mapping.md)

Source lines 737-771.

Maps the modern socket union from the FreeBSD source onto the measured PS5 offsets (queue fields over the sockbuf front, qlen/qlimit/timeo/error positions) and disassembles solisten_proto in 13.60 to show it writes only qlimit and SO_ACCEPTCONN - it never re-initializes the queue heads. This is the model the crash interpretation rested on; see part 4's caveat.

### Part 9 - [Bench state and the blocking-accept hypothesis](09-bench-observability.md)

Source lines 772-817.

Why the late-session results are missing rather than negative: calibration drift (THENABLE_TABLE_RANGE / CAL_INDEX_DRIFT) across reboots, the blocking accept that can wedge the pivot, and the nonblock fix applied to the arm. Also corrects one runner report: a single lost ping was mistaken for a console crash.

### Part 10 - [accept1 exit tree and the connector timing](10-accept1-exit-tree.md)

Source lines 818-852.

Static disassembly of accept1: the SO_ACCEPTCONN test, the still-unidentified so_state & 0x20000 early return (0xa7), the NBIO/queue-empty check, the queue head at +0x48 and length word at +0x76, and the TAILQ integrity checks whose failure paths end in ud2. This is the map of which early return explains the observed -1, and which path would turn the silent triple fault into a printable panic. Ends with the P134 connector timing test.

## How they fit together

- Parts 1-3 are the *static case*: the advisory, the binary proof, and the state that passes the gates.
- Part 4 is the *model under test* (accept queue over so_rcv) - currently unproven and contradicted by
  the 11.0 header check recorded in `../KERNEL_RW_STRATEGY_2026-12-15.md`.
- Parts 5-7 are the *runtime results*: gate proven, race window shown, same-port reconnect crashes.
- Parts 8-10 are the *interpretation and tooling*: field mapping, bench limits, accept1 exit tree.

## Honest read

The kernel-level effect is real and reproducible (parts 5-7), but nothing yet
turns it into a read or a write. The two open questions are: (1) what exactly
aliases what at the socket union (parts 4/8 vs the 11.0 header), and (2) which
check makes accept return early (part 10). Both are answerable statically before
another console run.