# PS5 14.00 Research

Open research notes and tooling for the PS5 14.00 bench.

**Entry:** WebKit User's Guide chain (userland code execution, ROP, native syscalls,
kernel threads). **Status:** kernel R/W not achieved - the kernel half is active
research: socket-family corruption leads, AIO, and static analysis against the
13.60 live dump and a 14.22 kernel image.

## Latest checkpoint - 2026-12-17

| Item | State |
|---|---|
| Kernel **read** | **confirmed in-harness** - stale GPU PTE + PM4 DMA reads reclaimed physical pages (pipe-buffer reclaim, controlled marker readback) |
| KASLR | deterministic per-boot slide via `PF_ROUTE` `RTM_GET` over-read |
| GPU memory **write** | blocked - `NOP`/`DMA_DATA`/`WRITE_DATA` packets do not execute in the gc ring |
| Next strongest write lead | knote CFI call primitive: 2251 CFI-valid targets, 280 reachable functions store through a controlled `rdi` |
| Kernel write | **not achieved** |

Details: `findings/KERNEL_RW_STRATEGY_2026-12-15.md`,
`bench/tools/gpu_probe_notes.md`.

## Layout

| Path | Contents |
|---|---|
| `findings/` | Dated research notes: triage, strategy, per-lead results (SCM_RIGHTS, SA-26:102/, unix sockets, AIO, fs/sandbox, PUP) |
| `tools/` | Probe definitions (`probes.js`), catalog, runner, connector, UDP oracle, kernel-dump mapping |
| `README-BENCH.md` | How the bench is run |

## Grading

Claims are graded **[M]** measured on the console, **[R]** reported, **[I]** inferred
from static analysis. Kernel R/W has not been demonstrated.

## Attribution

**Original work in this repository:** the bench framework (`probe_runner.py`,
`build_recon_stage.py`, catalogs, the probes added to `probes.js`), the GPU
probe reconstruction and its measurements (`bench/tools/gpu_probe_notes.md`),
the SA-26:102 characterization, the static analysis against the 14.22 kernel
ELF, and all findings documents under `findings/`.

**Derived / third-party:** `galberik-userland/` is the WebKit entry harness
built on the upstream Galberik Userland project (MIT). Background research
draws on the public PS5 kernel research corpus (the reference's PS5-14.00-Kernel-
Research, pastawithpesto's PS5-14.10 research) and FreeBSD source knowledge.
Kernel binaries are not included.

## Privacy

LAN addresses and the local username have been replaced before publication.
