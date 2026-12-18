# Handoff - 2026-12-18 late: netcontrol(99) notify UAF on 14.00

Long-form handoff for the next session. Read this first, then the 2026-12-18
section of `KERNEL_RW_STRATEGY_2026-12-15.md`. Grades: [M] measured on console,
[I] inferred from static analysis, [R] reported by an external lineage.

## 0. One-paragraph state

We recovered a genuine 14.00-only kernel UAF in `netcontrol(99)`'s notify path
from the ingested 14.00-Kernel-Research lineage, verified the 14.22 fix in our
own kernel ELF, proved the syscall is fully reachable from WebContent, and built
a bench probe that crashes the console deterministically when - and only when -
the notified socket is freed underneath the notifier. The crash is 2/2 on the
minimal shape and 0/2 on the identical threads with the free removed. What is
missing is an *observable controlled hit*: every attempt to reclaim the freed
socket inside the window has crashed before the readback. The next session's
job is to widen/aim that window (parked notifier), not to re-confirm the crash.

## 1. Where things live

- Strategy + session record: `PS5-14.00-research/findings/KERNEL_RW_STRATEGY_2026-12-15.md`
  (2026-12-18 section). Local working tree has uncommitted additions - keep
  local; remote repo head is 3fdc20a.
- Bench: `ps5-1400-bench/`
  - runner: `tools/probe_runner.py`
  - probes: `tools/probes.js` (`netctl_reach`, `netctl_race`, `gpu_stale_read`)
  - catalogs: `tools/probe_catalog.json` (P60/P61 family), `tools/gpu_read_catalog.json`
- Corpus source for the netcontrol analysis:
  `PS5-14.00-research/derive/incoming_2026-12-13/PS5-14.00-Kernel-Research-main/`
  - `research/subagent_netcontrol.md` (ABI, table, 14.00 vs Oct-27 diff)
  - `research/subagent_netcontrol_siblings.md` (peer path)
  - `document/en/ps5/src/poc/payload.probe228.js` and `INDEX.md` (14.00-only bug note)
  - That lineage had a private 14.00 kernel ELF (`dump/kernel_1400/kernel_1400.elf`);
    it is NOT in this workspace, so its 14.00 claims are [R] here, not re-verified.
- 14.22 kernel ELF: `C:\ps5-derive\kernel-14.22\kernel.elf`;
  function map `ps5-1400-bench/kernel-recon/kernel-14.22-function-names.tsv`.
- Console: 192.168.1.184, firmware 14.00 - never update it. PC/host: 192.168.1.219,
  serves the exploit page on 443 (python host already running).

## 2. The bug (what we know)

`netcontrol(ifindex, cmd, data, len)`, syscall 99. For cmd `0x20000010` (notify):

14.00 notify `0x80cf3a70` [R, corpus 14.00 ELF]:
1. locks the global netevent mutex (`0x83f01840`) and, if `ifp != NULL`, the
   ifnet address lock (`ifp+0x278`);
2. copies the slot's `struct socket *` (`rbx = [slot+8]`) and ORs event bits;
3. **unlocks both**;
4. uses the bare socket with no reference:
   `mov word [rbx+0x76], 4` (so_error), `r13 = [rbx+0x448]` (so_peer),
   `mtx_lock(rbx+0xf0)` (SOCK mutex), sockbuf wake path;
5. then the same on `r13` (peer): `mov word [r14+0x76], 0xa5`,
   `mtx_lock(r14+0xf0)`, sockbuf wake path.

`cmd 0x20000007` (unregister) clears the slot and drops the slot's file
reference; `cmd 0x20000003` (register) takes one. A concurrent `close(fd)`
drops the descriptor reference. If the notifier copied the socket pointer
before the clear and the close drops the last reference in the gap, the
notifier continues on freed memory.

14.22 fix [M, our own ELF, `elf_disasm.py 0xffffffff80cf6000 0x230`]:
- `0x80cf60dc`: `lock addl $1, 0x28(%rbx)` - fhold on the stored `struct file`
  (slot payload changed from socket to file);
- `0x80cf60e1`: `movq (%rbx), %r13` - socket pinned through the file;
- `0x80cf6178`: `movw $4, 0x76(%r13)`;
- `0x80cf618c`: `movq 0x448(%r13), %r14`;
- peer path at `0x80cf61e0`: `movw $0xa5, 0x76(%r14)`, lock `r14+0xf0`,
  call `0xffffffff80b2ed20(r14, r14+0x88)`.
Note the peer at `r14` still has no reference of its own in 14.22 - that is the
separate in-flight peer window (corpus: `shutdown` at `0x80715b40`), not this fix.

## 3. Reachability [M] - P60_netctl_reach (2026-12-18 00:47)

Probe: `socketpair(135,[1,1,0,sv])`; `netcontrol(-1,3,sv,8)`;
`netcontrol(-1,7,sv,8)`; `netcontrol(i,0x20000010,dummy,4)` for i=1..8.

Result: `sv = {5, 8}`; register = 0; unregister = 0; notify = 0 for ifindex
1..4 and -1 for 5..8. Conclusions:
- syscall 99 is allowed in the WebContent filter;
- a socketpair end passes the register validation (f_type/f_data/flag byte);
- ifindex 1 is a valid interface for notify.
No credential, authid, capability or capsicum check exists in the handler [R].

## 4. The race probe (`netctl_race` in probes.js)

Threads are raw ROP children via `thr_new(455, param, 0x68)`:
- param layout: `+0x00` start_func = `pop_rsp`; `+0x10` stack base;
  `+0x18` stack size; `+0x30` child_tid.
- child stack 0x800, every qword pre-filled with loop address `L`
  (`L = stack + 0x800 - 0x200`), chain written at `L`; the chain ends with
  `pop_rsp; L` so the child loops forever.
- **notifier loop**: `pop_rax 99; pop_rdi 1; pop_rsi 0x20000010; pop_rdx DUMMY;
  pop_rcx 4; syscall_wrapper; pop_rsp L`.
- **racer loop**: `socket(97,[2,1,0]) -> netcontrol(1,3,FDBUF,8) ->
  netcontrol(1,7,FDBUF,8) -> close(5) -> loop`. `FDBUF` holds the constant fd 5;
  after each close the next `socket()` reuses the lowest free fd, so one
  constant serves every iteration. The register return is stored to a marker
  (`rm0`) each round.
- **main plan**: optional `socket(97)` (no_socket control), `thr_new` arms,
  optional warm sleep, `nanosleep(park_ms)`, optional
  `getsockopt(118,[5,0xffff,0x1007,OUT,LENP])` oracle; dumps `fd`, `rm0`,
  `soerr`, `solen`.

Spec knobs (all in `probe_catalog.json`): `notifiers`, `racers`, `fd`,
`oracle`, `no_close`, `no_socket`, `gap_ms`, `warm_ms`, `op` (`notify|getpid`),
`park_ms`.

## 5. Bisect results [M] (all 2026-12-18)

| arm | shape | result |
|---|---|---|
| P61 | 3 fast notifiers + racer w/ close | console DOWN |
| P61a (old, before bug fix) | 3 fast notifiers + 1 racer (accidental) | console DOWN |
| P61d | 1 getpid-loop notifier + racer | RETURNED |
| P61e | 1 slow notify (1 ms gap) + racer | RETURNED |
| P61a (new) | 3 fast notifiers + 0 racers | RETURNED (VERDICT 132) |
| P61g | 1 fast notifier + racer w/ close | console DOWN, **2/2** |
| P61h | same threads, NO free (register/unregister only) | RETURNED (`rm0=0`, `fd=5`, VERDICT 89) |
| P61i | oracle arm (= P61g + SO_ERROR readback) | console DOWN, no `soerr` |
| P61j | oracle + 150 ms racer warm-up | console DOWN, no `soerr` |

Interpretation: the crash needs the fast notify use racing the free; neither
half alone does it; the free is required. Still no panic text, and "console
down" is ping-based, so the exact fault is unattributed - but fast notifiers
alone and slow notify + racer both returned, which argues against pure
network-stack starvation.

Harness bug found and fixed: `(A.spec && A.spec.racers) ? ... : 1` treated
`0` as "unset" - every early "notifier-only" arm silently ran one racer. Fixed
with explicit `!== undefined` checks. `op`, `gap_ms`, `warm_ms`, `oracle`,
`no_close`, `no_socket` were added afterwards.

## 6. Why the reclaim misses (current hypothesis)

Sony's `free` pushes to a ~125-deep quarantine (`cache[0]`), while `malloc`
serves from a separate stock bucket (`cache[1]`) - so the `socket()` right
after `close()` does not get the just-freed socket; the notifier therefore
keeps hitting a freed-but-unreclaimed chunk and faults there. The warm-up arm
(150 ms of racer-only churn before the notifier starts) did not change the
outcome.

## 7. Next steps, in priority order

1. **Parked notifier (window widening).** notify's post-copy path does
   `mtx_lock(S+0xf0)`. If a helper thread holds that SOCK mutex when notify
   arrives, the notifier parks *inside* the object; the racer can then
   `close -> socket()` and the notifier continues on OUR reallocated socket.
   Static research first: which userland-reachable syscall blocks while holding
   the SOCK mutex (`socket+0xf0`)? Candidates to disassemble in the 14.22 ELF
   (`tools/elf_disasm.py`, function map): `accept1`/`kern_accept4`
   (`0xffffffff80739890`), `soo_close`, `solisten_proto`, `soshutdown`,
   `soreceive`. If no path holds it, alternatives: more notifiers + tighter
   close->socket window; or force a block in the sockbuf path
   (`0x80b2ed20`) instead.
2. **Oracle readback.** `P61i/P61j` already call `getsockopt(5, SO_ERROR)`
   after the park; `soerr=4` is the first controlled UAF hit (notify writes 4
   into `so_error` of the socket it no longer owns). Treat `soerr=4` as the next
   milestone before any reclaim spray.
3. **Peer path.** After the oracle hits: notify also writes `0xa5` to
   `[peer+0x76]`, locks `peer+0xf0` and calls `0x80b2ed20(peer, peer+0x88)`.
   `sodealloc` clears `so_peer` and drains callouts on free, so only in-flight
   uses are exposed (corpus `subagent_netcontrol_siblings.md`; `shutdown`
   wide window `0x80715b40`). The corpus peer-link work is probes 108-127.
4. **Content-controlled reclaim**: the socket zone is same-type only, so
   "controlled content" means another socket's kernel-initialized fields -
   plan around what notify can do to a live socket (so_error write, mutex
   lock, peer walk) rather than a fake object.

## 8. Bench hygiene / recipes

- `$env:PS5_IP='192.168.1.184'`; one runner at a time.
- `python tools/probe_runner.py --only <NAME> --once --repeat-all`
  (add `--catalog tools/gpu_read_catalog.json` for GPU probes).
- Any `console_DOWN` = power-cycle the console. A HANG needs the User's Guide
  reopened (the page cannot reload itself).
- Reopen the Guide once the runner says "waiting for a page load".
- Trust `hex=` over the summary's signed `ret=` (a -1 prints as `ret=0|sval=0`).
- Do NOT repeat the plain crashing arm - it is already 6/6.

## 9. Other lanes this session

- GPU `gpu_ksrc_sock`: PARKED. It hangs at the pivot on every real attempt
  (two boots, with power cycles). `probes.js` now dumps `sp2` (the actual
  socketpair fd pair) and `pm4k` (the rewritten packet) next to DST for that
  arm, so if it ever returns we learn whether the PM4 rewrite landed. The one
  returned run showed DST = warm-up 0x41 in dst00-03 and ambiguous patch
  returns.
- QEMU: KEPT. ~1.2 GB at `C:\Users\benso\qemu`, disk ~935 MB free - prune
  bench logs instead. Next QEMU move remains applying `tools/arena_extend_cave.py`
  to the kit image.
- Disk: prune `ps5-1400-bench/logs/archive` and shell `.out` files when tight.

## 10. Files changed this session (local only, nothing committed/pushed)

- `ps5-1400-bench/tools/probes.js`: `netctl_reach`; `netctl_race` with the
  knobs in §4; `sp2`/`pm4k` diagnostics in the gpu `kernel_src` branch.
- `ps5-1400-bench/tools/probe_catalog.json`: `P60_netctl_reach`,
  `P61_netctl_race`, `P61a`-`P61j`.
- `ps5-1400-bench/tools/gpu_read_catalog.json`: updated `gpu_ksrc_sock` note.
- `PS5-14.00-research/findings/KERNEL_RW_STRATEGY_2026-12-15.md`: 2026-12-18
  session section + next-session block.
