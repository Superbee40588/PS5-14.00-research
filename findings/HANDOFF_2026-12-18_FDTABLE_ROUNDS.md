# Handoff - 2026-12-18 late: multi-round pivot ported; fd-table capture still open

> **Later same day: Debug Settings UNLOCKED on the bench console** by serving
> the reference's 14.00 physical-release tree (payload.probe722.js) from our host.
> After a console power cycle, the winning run (pid 79) logged
> `P722$ ... ready=1|hit=14|rootOk=1|verifyOk=1|rootFinal=1|gpuDirect=1` and the
> console's Settings shows `★Debug Settings`. Our own tree is backed up at
> `C:\ps5-derive\research-1400\web-recon-backup-ours`.

Read with `KERNEL_RW_STRATEGY_2026-12-15.md` (2026-12-18 sections) and
`HANDOFF_2026-12-18_GPU_KERNEL_WRITE.md`.

## 0. State in one glance

- **PROVEN: the pivot is re-triggerable on our bench.** `boot.js` now supports a
  reference-style synchronous round loop (`POC_ROUNDS`). `gpu_fdtable_r4` ran four
  rounds in one page load (`PC_PRE pass=2..5`, `STACK_CAPTURED c0==c1`,
  VERDICT 168). This is the infrastructure that makes thousands of dups (and
  therefore huge fd-table allocations) reachable within a 0x7C00 chain per round.
- **The fd table is still not captured in a dump.** The whole-range JS scan
  (`PROBE_SCAN_SUM`) of the DMA'd victim range showed `tableHits=0` and
  `zeroPages=0`: the freed victim pages are reused by assorted WebKit/kernel
  data (JS source strings, HTTP header text such as
  `Cache-Control: max-age=300`, `/app0/AlternativeServices/altsvc-cache.txt`),
  not by `fd_ofiles`.
- The full the reference 14.00 Debug-Menu source drop is in
  `derive/incoming_2026-12-18/PS5-14.00-Debug-Menu-main/` and is the reference
  design.

## 1. What changed in the bench (ps5-1400-bench)

- `galberik-userland/document/en/ps5/src/native/boot.js`: 3-pass flow replaced by
  two capture passes + a `POC_ROUNDS` loop. Each round: optional re-capture,
  `poc_run()` with `POC_ROUND`/`POC_PREV`, per-round arena reset, chain build,
  pivot, result collection. Round 0 keeps the old PIVOT_POST checks. `rounds`
  is injected from the probe spec as a load-time `globalThis.POC_ROUNDS`.
- `galberik-userland/document/en/ps5/src/native/rop.js`: `keep_args` lean calls
  (3 qwords = 24 B) - rdi survives a syscall, but a normal call's result store
  clobbers rdi, so the first lean call after a normal one must re-pop it (the
  probe tracks this).
- `tools/build_recon_stage.py`: probe-spec `rounds` injection; `pspec.off`
  raw-offset dumps; PROBE_CALL flush every 64; a whole-range scan hook
  (`meta.probe_scan`) matching fd-table entry words `{file_ptr,
  0x20007ffffffffff, 0x4000000001fffff}` and counting kernel pointers / zero
  pages.
- `tools/probes.js`: `mode: fdtable_rounds` (per-round setup/free/dup/dump),
  `free_at_dup`, `snap`, `precheck`, `quiet_calls`, `dump_sub` (multiple 0x40
  windows per victim page), `keep_args` dup runs.
- `tools/fdtable_scan.py`: classifies `dpg*`/`pre0`/`snap*` windows from an
  archive log.

## 2. Results measured today (console)

| arm | result |
|---|---|
| `gpu_fdtable_dup2` (dup2/fcntl ladder) | both syscalls denied in sandbox: `dup2(8,20/64/256/1023)` and `fcntl(F_DUPFD,128/512/2048)` all -1 |
| `gpu_fdtable_160p8` (600 dups, all after free) | pre0=0x41; dpg all 0x00 (pages reused); no table |
| same, interleaved (450 pre / 55 post, snapshots) | pre0=0x41, snap1=0, snap2=0, dpg all 0; pages taken before the 512->1024 growth |
| `gpu_fdtable_r4` (4 rounds, 1600 pre / 1600 post) | rounds all executed; dump all 0; JS scan tableHits=0, zeroPages=0 |
| `gpu_fdtable_r8` (8 rounds, 4000 pre / 2400 post) | rounds all executed; JS scan tableHits=0; one window held a heap struct with stage-shaped pointers (0x1024fca90/aa0) |
| `gpu_fdtable_big` (120 victim pages, 10 rounds, ~8000 dups) | see log |
| `gpu_fdtable_r8`, fixed storm (2026-12-18 18:50) | **FD TABLE RECLAIMED**: `dpg0_0` = header `want=0x800` (2048) followed by a `struct file *` (`0xffffa5274356eca0`), `0x20007ffffffffff`; many windows repeat `0xffffa5274356cfc0` every 0x30 (dense dup entries); `dpg4_0` holds `0x20007ffffffffff`/`0x4000000001fffff` back to back |

The 18:50 run is the first confirmed fd-table-on-victim-page result: the round loop plus a real
800-dup storm per round put a table generation (and dense dup entries) into the freed pages. The
`PROBE_SCAN_SUM` beacon errored on that run (`buf.charCodeAt is not a function`); the scan now
normalizes byte arrays to strings, so later runs get the automated count too.

**kqueue self-pointer leak arm (`gpu_kq_leak`, 2026-12-18 18:55): no hit.** Round 1 did
64 pre-spray kqueues, the victim free, 64 post kqueues and a DMA; round 2 scanned DST in JS
and beacons `KQSCAN pat=0|kptrs=0|none` - the kqueue slabs did not land on the victim pages
(and DST held neither PAT nor kernel pointers). The round-to-round JS dataflow itself
worked: round 2's scan ran on round 1's DMA output, which is the mechanism the forged-file
stage needs.

## 5. Known bugs found and fixed this session

- lean dup calls omitted `args`, which the boot call validator requires - storms were
  silently truncated to one dup. Fixed in both the shared helper and the rounds branch.
- `subarray`/string handling in the scan hook; `pspec.off` for result-slot dumps;
  beacon ring overflow (per-64 flush + quiet_calls knob).

The whole-range scan is the reliable oracle now: raw `dpg` windows mostly show assorted process
heap data (JS source strings, HTTP header text, WebKit cache files, zeros), never
`fd_ofiles` so far.

Notes: `pipe()` returns 10 on this kernel (not 0) and `PIPEFDS` is not filled;
`setrlimit(RLIMIT_NOFILE)` fails; the shm pages are 16 KB units (`SZ = 0x4000 *
victim_pages`).

## 3. Reference facts from the reference drop

- WebContent runs as **uid 1**.
- Their fd storm reached `preEndFd=4013` after 4000 pre dups -> RLIMIT_NOFILE
  is at least ~4000 there. 8220 dups total across 72 rounds.
- fd entries: `{file_ptr, 0x20007ffffffffff, 0x4000000001fffff}`.
- `kBase` = page-aligned direct-map pointer at +8 of a mostly-zero page;
  fake `struct file`s at `kBase + 24*0x4000 + off` (0x100-step offsets, fake
  fileops at +0x1200).
- shmops `+0x40` (fo_chmod) is used as a write target; `f_data` aims at real
  `struct file` fields with `-0xbc` offsets for reads.
- Target page `S = 0xffffffff81c94064 + slide`; final PTE remap to a user copy
  page because the LOAD2 physical page is NPT write-protected.

## 4. Next

1. `gpu_fdtable_r8` (rounds 8, pre 5 = 4000 pre dups, then free, then cross 4096
   -> ~393 KB table) - in flight as this file is written.
2. If still no table: scale the victim range with rounds (fill 8 pages per round
   across the pre rounds; SZ up to ~1-2 MB) and keep `dump_sub`/scan.
3. If the table is captured: forged entry via `gpu_dma_write`, then
   `ioctl`/`fchown`/`fchmod` on the forged fd (shmops verified at
   `0xffffffff8277fc98`; read `0x80a1bb40`, chmod `0x80a1bc90`, chown
   `0x80a1bd10`).
