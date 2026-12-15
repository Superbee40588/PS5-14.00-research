# PS5 14.00 Research

Open research notes and tooling for the PS5 14.00 bench.

**Entry:** WebKit User's Guide chain (userland code execution, ROP, native syscalls,
kernel threads). **Status:** kernel R/W not achieved - the kernel half is active
research: socket-family corruption leads, AIO, and static analysis against the
13.60 live dump and a 14.22 kernel image.

## Layout

| Path | Contents |
|---|---|
| `findings/` | Dated research notes: triage, strategy, per-lead results (SCM_RIGHTS, SA-26:102/, unix sockets, AIO, fs/sandbox, PUP) |
| `tools/` | Probe definitions (`probes.js`), catalog, runner, connector, UDP oracle, kernel-dump mapping |
| `README-BENCH.md` | How the bench is run |

## Grading

Claims are graded **[M]** measured on the console, **[R]** reported, **[I]** inferred
from static analysis. Kernel R/W has not been demonstrated.

## Privacy

LAN addresses and the local username have been replaced before publication.
