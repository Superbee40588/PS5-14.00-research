# Part 9 - Bench state and the blocking-accept hypothesis

> Split from `SA26102_LISTEN_RACE_2026-12-14.md`, source lines 772-817.
> Index and reading order: [`00-INDEX.md`](00-INDEX.md).
> Grades: **[M]** measured on the console, **[R]** reported, **[I]** inferred.

Why the late-session results are missing rather than negative: calibration drift (THENABLE_TABLE_RANGE / CAL_INDEX_DRIFT) across reboots, the blocking accept that can wedge the pivot, and the nonblock fix applied to the arm. Also corrects one runner report: a single lost ping was mistaken for a console crash.

---

## Bench state and a blocking-accept hypothesis (2026-12-14, late session)

Calibration drift dominated this session: nearly every staged run ended in
INCONCLUSIVE_THENABLE_TABLE_RANGE / CAL_INDEX_DRIFT (got=1517 want=1516) or a
page-load hang, across a console reboot too. P133's retry budget was raised in
the catalog (retries 40, hangs 8) but 9 hangs still ended a run before any
successful pivot completed. This is bench flakiness, not a new kernel result.

Correction to a runner report: "CONSOLE NOT PINGING -- power-cycle" during a
P133 run was a single lost ping. The console never rebooted (user confirmed);
it stayed up. Do not count that as a crash.

Observation from the armed connector during failed pivots (port 33899):
CONNECTED + 8192 sent, EOF at +0.6 s (first SHUT_WR), poke ok at +1 s, RST at
+2 s (second SHUT_WR), CONNECT2 at +8 s timed out. No UDP telemetry arrived
from the children at all, although the same shape delivered datagrams in
earlier sessions - consistent with the pivot wedging before/inside the child
sequence.

Hypothesis for the wedge: `accept(8)` runs on a BLOCKING fd (F_GETFL = 2 seen
in P114's follow-up). With an empty queue accept1's early error path returned
-1 in those runs; if that early check no longer fires, accept sleeps forever,
wedging child A and the dump. Fix applied in probes.js: with `spec.nonblock`
the arm now does fcntl(fd, F_SETFL, O_NONBLOCK) before accept (UDP tag 0x10f is
the readback; 0x10b = F_GETFL; 0x10a = F_SETFL return; accept still tag 0x108).
P133's spec sets `"nonblock": true`. If accept was the wedge, the pivot now
completes and the RES buffer finally shows F_GETFL/F_SETFL/accept returns.

## End of 2026-12-14 session: P133 with nonblock still wedges

After the nonblock fix (fcntl F_SETFL O_NONBLOCK before accept): one more
40-retry P133 run, 9 hangs, no dump. During the pivots the armed connector saw
CONNECTED + 8192 sent, EOF at +0.5 s (first SHUT_WR), poke ok, RST at +2 s
(second SHUT_WR), and CONNECT2 timed out - but the UDP oracle received nothing
at all, not even the 0x101 SHUT_WR datagram. So the child executes the socket
syscalls while its telemetry never reaches the PC, and the pivot never
finishes. Whether the nonblock setfl took effect is unmeasured (no dump).

Bench state: calibration drift (THENABLE_TABLE_RANGE / CAL_INDEX_DRIFT) on the
majority of loads, across a console restart. Next session should first verify
the console really restarted (a lost-ping earlier was misreported as DOWN, and
a restart that did not happen would explain the persistent drift), close all
Guide tabs / power-cycle fully, and only then re-run P133. If the bench still
drifts, treat it as an environment day and continue static work (the accept1
early-return path and sonewconn insert remain the open questions).

