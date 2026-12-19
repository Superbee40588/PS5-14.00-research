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

## 6. Session 2026-12-18 evening: scan fixed; fd plumbing is the open problem

**Hard facts measured (console logs, no interpretation):**

- `POC_R1` = 12 + total dups executed (5612 at 5600 dups, 7212 at 7200,
  8812 at 8800). The fd base is 12 and the numbers are deterministic.
- Lean calls have **no result slot** at all (`rop.js`: `if (call.lean) ...
  continue;` before the store). `POC_PREV[lastSlot]` is null, so the round JS
  cannot read the fd count through it.
- `SETUP_RET` (POC_PREV slots 1..60 in round 1): slot 1 = 5 (`shm_open`),
  2-3 = 0 (ftruncate/mmap), then a long run of `0x4000` (successful fill
  writes) from slot 19. Slot order does not match the plan order 1:1.
- Direct stage-slot readback (`meta.probe_bufs` with `{off}`) in a later run:
  `dupA` (first dup of round 10) = **5**, `dupZ` (last dup) = **0xdeadbeef
  sentinel** (never stored). fd 5 was free by round 10, i.e. the hardcoded
  fd constants (shm 5, gc 8, cmd 9, pipe 10) do not describe the process at
  that point in every run.
- Whole-range scan is now string-native and works: `PROBE_SCAN_SUM` with
  `kptrs`, `tails`, `pages` and `wants` is emitted every run. A mostly-zero
  page with two kernel pointers repeats in almost every run (e.g.
  `0xffffff8013a98000` / `0xffffff8011154008`); the first pointer is stable
  across runs, so this page is probably **not** the fd table (a per-process
  table would move). `wants=p0:0x800` also repeats; no `0x2000`/`0x4000`
  header has ever been seen.

**Arms:** 48 victim pages + 512 KB DMA returns reliably. 64 victim pages
(1 MB DMA) crashes the Guide after the stack capture. An 8 MB mlock drain
before the free changed nothing. The free is placed 4 dups before the 8192
crossing (`FD_FREE est=8188`) and the crossing is reached, yet no live table
page has appeared in the victim range since 2026-12-18 18:50.

**Next:** establish the real fd layout inside the run (the fixed fd
constants are the prime suspect), e.g. by a rounds=1 arm that beacons the
setup call slots in the same round; then re-derive which fd the shm/gc/cmd/
pipe actually are before the next reclaim attempt.

**Later same evening (post-reboot):**

- `dupA` (first dup of the DMA round, read directly from the stage) is
  reproducibly **5**, and `dupZ` (last dup) is the **0xdeadbeef sentinel**:
  the last call never stores. `dup(8)` returning 5 means fd 5 was free in
  that round in every measured run, so the hardcoded fd constants cannot be
  trusted at reclaim time even though `SETUP_RET` shows `shm_open=5` in
  round 0. `POC_PREV` indexing is still unexplained (slot 1 of the final
  round does not match either the first or last dup).
- Geometry filter: the reference's verified formula `kfake = kBase +
  24*0x4000 + off` requires the tail page to sit at least 0x60000 into the
  DMA range. Our recurring mostly-zero page always appears at 0x14000-
  0x1c000, so it is a decoy, not the fd-table tail. `FORGE_PLAN` now only
  reports `kbase` when that geometry holds.
- `wants=` repeatedly shows `p0:0x800` (a 2048-entry table header) but never
  `0x2000`/`0x4000`; no live table page has been seen.
- 48 victim pages + 512 KB DMA is the largest configuration that returns
  reliably; 64 pages crashes the Guide after the stack capture (with the
  1 MB DMA). A `rounds=1` layout arm cannot get through WebKit calibration;
  the flakiness is per page load, not per arm.
- Two-round layout run (22:22, returned): `dupA=12` (fd base confirmed),
  `s16=5` shm_open, `s20=8` gc, `s21=9` cmd, `s19=0x4000` fill write, and
  `s1=812` (the last dup). The constants are right, but they appear ~15 slots
  after plan position 1 - `poc_run` carries a prefix of ~15 calls before the
  probe's own calls, which explains every scrambled slot/POC_PREV reading in
  this session. Any slot math must account for that prefix.
- Entry-page matcher is now a faithful port of the reference's
  `p722FindTablePage` (phase detect, 0x30 walk, >=30 entries, most-common
  file pointer, candidate fds `(k*0x4000 + s - 8)/0x30` intersected with the
  measured dup range). It has not matched yet: no live table page has been
  in the victim range.

## 7. Next session plan (in order)

1. **Read §6 first** - the slot prefix and decoy-tail facts will otherwise
   burn a day again.
2. **Nail the slot prefix.** `poc_run` pushes ~15 calls before the probe's
   own. Dump slots 1..40 in a 2-round run (`dump_setup_slots`) and map each
   slot to its syscall by value (shm_open=5, gc=8, cmd=9, fill=0x4000).
   Only then trust any `POC_PREV`/`meta.probe_bufs` index. Do not use
   `POC_R1` or the last lean dup as an fd measurement - lean calls have no
   result slot (`rop.js`) and the last call never stores.
3. **Enable bigger victim ranges via split DMA.** 64 victim pages crash the
   Guide with a single 1 MB DMA while 512 KB works. Add a second PM4 DMA
   packet (pattern: `blkCmd2D`/`PM4D` in probes.js) and submit two 512 KB
   copies in the DMA round, then scan 1 MB in the scan round. This is the
   single biggest coverage lever: the live table is ~768 KB.
4. **Port the dual-donor free.** The reference frees BOTH donor shms (P and
   P2) in the same round immediately before the growth
   (`derive/incoming_2026-12-18/PS5-14.00-Debug-Menu-main/document/en/ps5/src/poc/payload.probe722.js`,
   the R9/R10 round logic around lines 470-580, 880-1010).
5. **Keep retrying `gpu_fdtable_r10w48`** in between: it returns reliably
   and every returning run now yields wants/tails/tb data. Success looks
   like `FORGE_PLAN ... tb=<page>|s=0x<off>|cnt>=30|fd=<n>+...` with a
   `want=0x4000` page in the scan.
6. **When the table is captured**, implement the write round:
   - fake `struct file` at `kBase + 24*0x4000 + fakeOff`: `f_data =
     target-0xbc`, `f_ops = shmops + slide`, `f_count >= 1`, marker in
     `f_flags`;
   - broadcast-patch every `0x30` entry slot in the DMA range to the fake
     file pointer;
   - write the patch buffer into DST (pipe write/read), DMA-write DST->P
     (the proven `gpu_dma_write` shape);
   - sweep candidate fds with `fcntl(F_GETFL)` for the marker, then
     `ioctl(0x4004a101)` = kernel read and `fchmod`/`fchown` = write.
7. Then ucred (uid/euid/gid/egid 0, caps high dword `0x60000380`) and the
   debug-page PTE remap, per §3 of this file and KERNEL_RW_STRATEGY.

Practical: one runner at a time; calibration drift is per page load (retry
batches of 12, reopen the Guide after a hang/crash); power-cycle when the
console stops answering; the reference payload still unlocks Debug Settings
per boot if the practical goal is needed.

Credits for every external contribution are in `PS5-14.00-research/CREDITS.md`.

## 8. Addendum (2026-12-18 late, after §7): slot prefix mapped - KASLR block was closing the victim fd

**Slot prefix is now fully mapped** (22:22 `gpu_fd_layout` log + the
`AGGRESSIVE_PAYLOAD` source in `tools/build_recon_stage.py`). Slots 1..15 are
exactly the KASLR block:

| slot | call | value seen |
|---|---|---|
| 1 | socket(AF_ROUTE, SOCK_RAW) | 5 |
| 2 | setsockopt(SO_USELOOPBACK) | 0 |
| 3 | setsockopt(SO_RCVTIMEO) | 0 |
| 4 | fcntl(F_SETFL, O_NONBLOCK) | -1 |
| 5 | write(RTM_GET, 0x1f0) | 0x1f0 |
| 6 | nanosleep(2 ms) | 0 |
| 7 | read(reply) | 0x1c8 (456) |
| 8..14 | read x7 | -1 |
| 15 | close(5) | 0 |

The probe's own calls start at **slot 16** (shm_open=5, ftruncate=0, mmap,
fill write=0x4000, gc open=8, cmd=9, pipe=10, first dup=12 at slot 31). So
`POC_R1`/`POC_PREV` confusion is not a boot artifact: it is this block.

**The bug this exposes.** The KASLR block hardcodes `FD = 5` and runs at the
top of `poc_run()` in EVERY round. In round 0 that is harmless: fd 5 is free,
the block closes it, then the victim shm gets fd 5. From round 1 on fd 5 *is
the victim shm*: the block writes its route request into it, reads it back and
`close(5)`s it. Consequences (hypothesis, pending the `freeRet` run):
- every later `ftruncate(SHM_FD, 0)` fails EBADF, so the victim pages are
  never freed in the free round - consistent with the empty `wants`/`tails`
  since the 18:50 reclaim;
- one AF_ROUTE socket leaks per round (close targets 5, not the socket's real
  fd);
- the first dup of every later round returns 5 (`dupA=5`), so `FD_EST` was
  off by -7 and the free-before-8192 placement was wrong.

**Changes made this session** (`ps5-1400-bench`):
- `tools/build_recon_stage.py`: KASLR block wrapped in
  `if (!globalThis.POC_ROUND)` - round 0 only.
- `tools/probes.js`: the victim free records `FREE_SLOT`; the scan round dumps
  `freeRet` (`0` = free executed, `0xffffffff` = failed).
- `tools/probes.js`: `dma_split: 2` - second 512 KB DMA packet at `CMD+0x1c`
  submitted through `IARG3`; `gpu_fdtable_r10w64` now uses it (1 MB in two
  submits).
- `tools/gpu_read_catalog.json`: `gpu_fd_layout` dumps slots 1..40; new
  `gpu_free_check` arm (3 rounds, no dup storm) that just reports `freeRet`.

Queued run: `gpu_fdtable_r10w48` (needs the User's Guide open on the console).

## 10. Later runs and the next direction

Post-fix runs (all returned, `freeRet=0`):
- 56 pages / 56-packet IB: `dupZ=8611`, table matched (`cnt=342/342`,
  `file=0xffffcbe448aee920`), but the whole range is table/zero pages - no
  direct-map pointer.
- 49 pages (exact 0x4000-entry table size 0xC0018 = 49 pages): table matched,
  tail page dumped - first 0x40 bytes zero. No kBase.
- 4096-crossing arm (384 KB table, 56 pages): same, no direct-map pointer.

So the fd table reclaim itself is solved and reproducible; the wall is the
missing **kernel VA of a page we control**.

New direction from mja00's public writeup (gist f9c4c2d5..., "PS5 14.00 -
Kernel Memory Read from the WebKit Sandbox"): reclaim the freed pages with
**parked `thr_new` kernel stacks**, not only the fd table. The leaked
`select()` frame contains `TD`, saved return addresses and `rbp`/`SP78`
pointing INTO the stack page (`rbp=ffffff809df6f530`, `SP78=...f550`) - a
self-pointer that reveals the kernel VA of a page we control. The same frame
also carries kernel return addresses, so the KASLR slide falls out of it
(`S - 0xffffffff80e32b24` etc.; shmops = 0xffffffff8277fc98 + slide).

Plan: add a `kstack_spray` to `fdtable_rounds` right after the free (port the
existing `thr_new` + parked-`select` chain from the full mode), then scan the
DMA range for a stack frame, derive the page VA from `rbp & ~0x3fff`, place
the fake `struct file` in that page's unused stack area, patch fd entries to
point at it, DMA-write DST->P and sweep fds. This replaces the missing
table-trailer kBase with a self-pointer we can actually force.

**Built and confirmed (2026-12-18 ~23:50).** `kstack_spray` / `kstack_at_fd`
are in `fdtable_rounds` (8 children parked in select(), sprayed 8 dups after
the 8192 growth). The scan bucketed kernel-map pointers by 16 KB page base and
found whole stack pages on consecutive runs, e.g.
`stk=p45:0xffffff809e16c000:n21;p46:0xffffff809e174000:n21;p47:0xffffff80a0cfc000:n21;...`
- that is the kernel VA of pages we control, from a self-pointer.

**Slide carry works too.** Round 0's AF_ROUTE reply is read at the start of
round 1 through `POC_PREV` (the reply is a byte array, so it is normalized to a
string first). Last run: `slide=0x7f40000` from `g=0xffffffff8ba9c310`
(len 456 at `0x1000294220`) -> shmops = `0xffffffff8277fc98 + slide` =
`0xffffffff8a6bfc98` that boot. Slide granularity is 64 KB, matching the
reference's `0x413f0000`.

**Later (28-round arm, reference-shaped schedule).** `gpu_fdtable_r25w56`
(28 rounds x 320 dups) reached round 24 and the scan in one returning run:
`FORGE_WRITE kfake=0xffffff80a6d8c100|tb=0x8000|s=0x8|stk=0xffffff80a6d8c000|fops=0xffffffffd664fc98|exp=0xd48ebb40`.
The sweep missed (all `sw=2`) and the page crashed to the home screen - the
dump showed a live stack pointer at `o=0x8008` whose value is exactly
`stkBase+0x100`, so the fake file had been placed on an address a live frame
points at. Fix: the stack scanner now records the lowest live offset per
page (`:m0x..`) and the fake goes below it (`fo=` in FORGE_WRITE).

**Kernel R/W offsets from the public V14.00-v14.23-Research repo (2026-12-19):**
- `ioctl(fd, 0x4004a101, out)` reads 4 bytes at **`f_data + 0xbc`**.
- `fchown(fd, lo, hi)` writes one qword at **`f_data + 0x14`** - so the write
  target is `f_data = target - 0x14`, NOT `-0xbc`.
- fake `struct file`: `f_data`, `f_ops = shm_ops + slide`, `f_flag =
  FREAD|FWRITE + per-slot id`, `f_count = 16`; `shm_ops RVA = 0x8277fc98`.
- fd-table entries are `filedescent` (0x30 bytes): `fde_file` at +8,
  `fde_caps` after it.
- their working PM4 DMA packet: `0xc0055002 | 0x8c00c000 | src | dst |
  0x4000`; `ioctl(gc, 0xC0108102)` works once any PROT_GPU mapping exists.
- hit fds reported across runs: 1024-8192 (integrated run hit 1024).

**Last run of the night (2026-12-19 01:43, 29-round arm).** The forge round ran:
`FORGE_WRITE kfake=0xffffff80a18af300|tb=0x8000|s=0x8|stk=0xffffff80a18ac000|fo=0x3300|wantPg=-1|fops=0xffffffffd585fc98|exp=0xd3afbb40`.
The sweep slots were never dumped (the page died in the same round), so no
kernel-read proof yet. `wantPg=-1` means the fd-table base page was not in this
dump, so only the candidate sweep applied. The console was crashing after most
runs; the loop was stopped. Next session: start from a fresh boot, then
(a) keep only the candidate sweep, (b) dump `sw*` even when the page dies by
putting the sweep slots first, (c) once a hit is seen, run the one-fd ioctl read
(`f_data+0xbc`), then the `fchown` write (`f_data+0x14`).

Next build: the write round. Needs (a) LATEGPUW `mprotect(P, ..., GPU_W)` after
the free so the stale PTEs are writable, (b) a multi-packet DMA write
DST->P, (c) an fd-entry patch via pipe writes (2 calls per entry), (d) an
`ioctl(0x4004a101)` sweep whose result slots identify the hit fd.

**Write round built; first forged fd hit (2026-12-18 23:56).** With 56 pages,
`forge_write` now: places a fake `struct file` at `stkBase+0x100` (f_data,
f_ops = shmops+slide, f_count), patches one table entry to that VA via
`write(pipe); read(pipe, DST+off)`, rewrites CMD with two DMA-write packets and
re-submits the same IB, then sweeps the 8 candidate fds with `fcntl(F_GETFL)`.
Result: `sw1=0x7b7b7b7a` - candidate fd 2048 returned the fake file's flags.
That is a forged fd on our own chain.

Then: `mprotect(P, ..., GPU_W)` (LATEGPUW) turned out NOT to be needed (the DMA
write landed without it) and every run that added it died before the scan; it
was dropped. An `ioctl(0x4004a101)` sweep over all candidates also killed the
page twice (real gc fds), so the sweep stays `fcntl` and the kernel-read ioctl
must run in a later round on the identified fd only (rounds 13, `use_fd`).

## 9. Same night, continued: FD TABLE CAPTURED

Three more fixes, each verified by a returning run:

1. **KASLR block closed fd 5 every round** (see §8) - wrapped in
   `if (!globalThis.POC_ROUND)`. After the fix `freeRet=0` (the victim
   `ftruncate` executes).
2. **The free's full call clobbers rdi** but `rdiValid` stayed true, so every
   lean dup after the free called `dup(<slot address>)` and failed EBADF; the
   last full dup then returned the first free fd (8188). Fixed by resetting
   `rdiValid = false` right after the free. After the fix `dupZ=0x226b`
   (8811) - the 8192 generation is really reached.
3. **The reference's fixed entry payload words are file-specific**; the scan
   now matches a page whose 0x30 stride repeats one kernel file pointer.

Result of `gpu_fdtable_r10w48` (2026-12-18 23:01):
`wants=p0:0x4000|pages=KKKK...KKZZZZZZ` - the 16384-entry fd table landed at
**victim page 0**: 26 pages of populated entries followed by 6 zero tail
pages. The matcher/forge plan still reports `tb=-1` in that run because the
run predates the generic matcher.

Reference geometry confirmed from MotoSquid's successful logs: kBase is a
direct-map self-pointer at +8 of a sparse page in the c2/P2 range **past the
table** (`c2tails=p167:...` while `tbPg=158`), and `kfake = kBase + 0x60000 +
off`. That is why a range larger than the table is needed; a 64-page / 1 MB
multi-packet DMA run crashed the Guide before the scan beacons, so 48 pages
is still the reliable ceiling.

## 11. NEXT SESSION - start here (2026-12-19 ~04:00)

**Bench.** `$env:PS5_IP='192.168.1.184'`. Host (if nothing listens on 443 -
that is the white screen): from `ps5-1400-bench\galberik-userland`,
`python host.py --ip 192.168.1.219 --port 443 --dns-port 53 --doc-root
C:\ps5-derive\research-1400\web-recon`.
Run: `python tools/probe_runner.py --catalog tools/gpu_read_catalog.json
--only gpu_fdtable_r10w56u --once --repeat-all --retries 12`.

**State.** All three reclaim conditions have landed together twice
(`slide`, `tb`, `stk` in one run). The exact fd-100 entry is located on the
table base page (`wantPg=0`, `wantEs=0x188` -> fd 100 entry at page offset
`0x12C8`). `FORGE_WRITE` executes; round 11 then dies after the DMA write,
so no sweep value has been dumped yet in this build.

**Do in order.**
1. Run `gpu_fdtable_r10w56u` (`exact_only` + `no_restore`). Read `sw0`.
   - `0x7b7b7b7a` = fd 100 points at the fake file. Then add, in the same
     round after the fcntl, `ioctl(100, 0x4004a101, out)` with
     `f_data = shmops + 0x18 - 0xbc`. Expect
     `(0x80a1bb40 + slide) & 0xffffffff` = **kernel read**.
   - anything else = the entry was not live; fall back to the candidate sweep.
2. If round 11 still dies: shrink it further (only the stack-page fake and
   the base-page entry, no second write/restore) or split it: round 11 =
   patch + write, round 12 = fcntl sweep (short chain), round 13 = ioctl on
   the fd found through `POC_PREV`.
3. Kernel write once read is proven: same fake file, `f_data = target-0x14`,
   `fchown(fd, lo, hi)` writes one qword at `f_data+0x14`.
4. Root: the reference reads the cred pointer from `realFp+0x10/+0x14`
   (`struct file -> f_cred`), then patches `ucred` with fchmod/fchown:
   uid/euid/gid/egid 0 and cap bit 62.
5. Debug page: `S = 0xffffffff81c94064 + slide`. A direct write crashes
   (NPT). Use the probe714 PTE remap or the probe722 GPU-vmid leaf
   (`KERNEL_RW_STRATEGY_2026-12-15.md`).

**Known-good facts (do not re-derive).**
- `shm_ops` RVA `0x8277fc98`; ioctl read at `f_data+0xbc`; fchown write at
  `f_data+0x14`.
- `struct file`: `f_data` +0x00, `f_ops` +0x08, `f_flags` +0x24, `f_count` +0x28.
- fd-table entry 0x30 bytes, `fde_file` at +8, want header at +0, phase 8.
- Slide from round 0's AF_ROUTE reply, carried through `POC_PREV` in round 1.
- Stack self-pointer pages from the parked-thread spray; put the fake below
  the page's lowest live offset (`minOff`).
- fd 100 entry offset: `wantEs + (100 - (wantEs - 8) / 0x30) * 0x30`.

**Traps already hit (keep in mind).**
- KASLR block must run only in round 0 (otherwise it closes fd 5).
- A full call clobbers rdi: reset `rdiValid` after the free.
- The last lean dup never stores: make the last dup a full call.
- No LATEGPUW needed for the DMA write; adding the GPU_W mprotect killed runs.
- ioctl on real fds is unsafe; `fcntl(F_GETFL)` is the safe sweep.
- The host dies silently (white screen = nothing on 443): restart it.
- Disk refills fast from logs/session files; the 7.7 GB Windows update cache
  needs admin. Watch `(Get-PSDrive C).Free`.
