# thr_create(430) zeroed-ucontext KERNEL PANIC — PS5 14.00 bench, 2026-12-12

Status: **CONFIRMED on the retail 14.00 bench, reproduced 2x** — the pivot entered,
the console left the network during the pivot, and it did not return. This is the
`hang(console_DOWN)` signature: kernel panic / hard console fault, not a
renderer-only death (a renderer death leaves the OS answering ping).

## What was run

- Catalog entry: `P24_thr_create_zero_ctx` (rank 150)
- Registry probe: `thr_create_zero_ctx` in `tools/probes.js`
- Served payload: `C:\ps5-derive\research-1400\web-recon\document\en\ps5\src\poc\payload.js`
- Payload selector verified by the runner before waiting:
  `var AGGR_PROBE = "thr_create_zero_ctx";`
- Inline blocks: all skipped except the proven KASLR block
  (`AGGR_SKIP=namedobj,reclaim,ipv6,pipe,sockpair,mmap,sysctl,thr_self,aio_init,notify,ipmi`)
- Runner: `python probe_runner.py --only P24_thr_create_zero_ctx --once --no-wait --reload-ms 4500`

Probe chain (after the unchanged KASLR slots):

```js
ctx = malloc(0x800); zero(ctx, 0x800);      // CS/RIP/RSP/SS all 0
id  = malloc(0x40);  zero(id, 0x40);
ts  = malloc(16);    write64(ts, 4); write64(ts+8, 0);
syscall(430, [ctx, id, 0]);                  // thr_create(ctx*, id*, flags)
syscall(240, [ts, 0]);                       // nanosleep 4s: yield to child
// variant B (only if A returns): same, with magic +0x108=0x480,
// flags +0x0d0=0, type +0x110=0x10000, CS/RIP/RSP still 0
```

`thr_create` arg order is FreeBSD/Sony `(ctx*, id*, flags)`, sysent narg = 3.
The target firmware mcontext offsets are documented as
`MC_RIP=0x90, MC_CS=0x98, MC_RSP=0xA8, MC_SS=0xB0` (CHANGELOG Phase 19).

## Second and third console losses (2026-12-12)

**20:24:5x — stale payload, not the control.** The console was powered on and the
Guide opened *before* the runner staged `variant c` at `20:25:12`. The
still-served payload from the 20:18 run (`variant "both"`) was therefore
auto-reloaded and executed variant `a` again; ping was already `alive=False` at
the control watcher's first sample (`20:25:13`), so the console died before the
new payload was ever served. The runner correctly refused to join that load.
=> variant `a` panic is now **2/2**.

**20:28:2x — the actual `variant c` run.** The console auto-rebooted (ping
returned at `20:27:19`). After that reboot, the host log shows a fresh document
load with a new ASLR base (module `0x8182a8000`, pivot target `0x81ad6021e`)
and `GET .../src/poc/payload.js?v=1797125494999`. The file on disk at that
moment was the `variant c` payload (mtime `20:25:12`), and `host.py` serves
files with `SimpleHTTPRequestHandler` (read per request, no cache), so the page
ran the control. Console ping dropped at `20:28:28`.
=> **`CS=0x43/SS=0x3B` does NOT prevent the panic on 14.00** (1/1). This
diverges from the 14.10 probe-80a result, or 80a's CS attribution was wrong —
the corpus itself already called that attribution inferential.

### Fix applied

`tools/probe_runner.py` now writes an inert stub over the served
`payload.js` in a `finally:` block when a run ends (`neutralize_payload()`), so
a stale open page can no longer pivot/re-panic. The next run restages from the
pristine source via the builder. The runner already refused to attribute a page
load that started before staging (its `saw_boot` guard); the missing piece was
stopping the stale page from re-executing on its own.



```
2026-12-12 20:18:53  staged P24, attempt 1 -> calibration fail
2026-12-12 20:18:58  staged P24, attempt 2 -> page load
2026-12-12 20:19:07  PC_PRE pass=2|mode=pivot|target=0x00000008409a021e|stage=0x00000010002a9000
2026-12-12 20:19:12  ping alive=True   (last good ping)
2026-12-12 20:19:18  ping alive=False
2026-12-12 20:19:24  ping alive=False
2026-12-12 20:19:30  ping alive=False
2026-12-12 20:19:32  runner: CONSOLE NOT PINGING after hang on P24
2026-12-12 20:19:36  ping alive=False
2026-12-12 20:19:42  ping alive=False
```

Runner verdict:

```
{"ts":"2026-12-12 20:19:32","probe":"P24_thr_create_zero_ctx",
 "outcome":"hang(console_DOWN)","attempt":2,
 "summary":"PC_PRE pass=2|mode=pivot|target=0x00000008409a021e|stage=0x00000010002a9000",
 "archive":"logs/archive/probe-20261212-201932-hang(console_DOWN).log"}
```

Archive tail contains `PC_PRE pass=2` and no `POC_DUMP` / `SETTER_RETURN pass=2`
(no post-pivot oracle). The console was continuously pingable for the entire
prior session and for the first 10 s after the pivot.

## Why this is attributed to the probe

- The KASLR slots are the proven, unchanged leak that has returned cleanly many
  times (P03/P12/P13/P17/P20/P21/P22/P23 all pivoted on it).
- The only new work in this pivot is `thr_create(430)` with a fully zeroed
  ucontext, followed by `nanosleep`.
- This exactly matches the corpus's measured 14.10 result: a **zeroed ucontext
  panics** (CS=0), while `CS=0x43/SS=0x3B` returns `-1` with real TIDs and no
  panic (CHANGELOG "Phase 19", probes 58e/76c/76d/76e/80a; CONTRIBUTORS: Cruby,
  "first confirmed thr_create(430) kernel panic on fw 14.10"). We have now
  reproduced it on **14.00**.

## Caveats

- Because the console died inside the pivot, the `thr_create` return value is
  not visible. Attribution is by differential (the KASLR block is proven safe)
  and by the matching corpus result, not by a captured return.
- **Alternative explanations not eliminated yet.** The corpus notes that a
  child fault on a *user-space* address kills the loader process (1556a). We
  cannot yet prove the console loss is a kernel panic rather than a fatal
  WebContent/loader fault that trips the OS watchdog. The console also stayed
  off the network for >4 min after the event, which looks like a panic or a
  power-off, not a normal renderer crash — but the differential below is what
  settles it.
- We cannot yet distinguish a synchronous fault inside `thr_create` from a fault
  when the child's `iretq` frame is used with CS=0. Both are consistent.
- A kernel panic is a DoS primitive, not kernel R/W. It proves the kernel uses
  caller-controlled ucontext fields without full validation only if the control
  below returns cleanly.

## Follow-up prepared (2026-12-12, added to catalog)

Two entries now exist, to be run on separate fresh WebContent processes:

1. `P24c_thr_create_cs43_control` (rank 149, `spec={"variant":"c","park":4}`)
   — SAFE CONTROL. Gate fields set **plus** `MC_CS(+0x98)=0x43`,
   `MC_SS(+0xb0)=0x3B`, RIP/RSP still zero. Corpus 80a (5 runs, 14.10) got
   `rv=-1` with real TIDs and **no panic**. A visible `rv=-1` here proves our
   ROP call really enters the kernel `thr_create` path with our context, and
   that the console survives. Run FIRST.
2. `P24b_thr_create_gated_cs0` (rank 148, `spec={"variant":"b","park":4}`)
   — ISOLATION. Gates only, CS/RIP/RSP/SS zero. If P24c returned `-1` and this
   panics, the unchecked field is CS and the earlier event is attributable to
   `thr_create` consuming a caller-controlled ucontext. If this also returns
   `-1`, the P24 attribution must be revisited (the console loss would not have
   been the CS=0 path).

Variant `c` support was added to the `thr_create_zero_ctx` probe in
`tools/probes.js` and both payloads validate via esprima.

## Next step after reboot

`P24d_thr_create_valid_entry` (rank 147, probe `thr_create_valid`) is built and
validated. It removes the three remaining confounds at once:

- **Arg order**: both `thr_create` pointers are filled with an identical,
  complete gated context, so it does not matter whether the real signature is
  `(ctx, id, flags)` or `(id, ctx, flags)`.
- **Null entry**: `MC_RIP(+0x90)` points at the proven ring-3 syscall stub
  (`native_context.targets.syscall_wrapper = libkernel lk_close+7`) and
  `MC_RSP(+0xa8)` at a real stage stack pre-filled with
  `[pop_rax, 240, syscall_wrapper]`, with `RAX=240` (`SYS_nanosleep`). A started
  child parks in a 1-hour sleep instead of faulting at 0.
- **Which spec ran**: the dispatcher now emits
  `PROBE_ENTER name=...|spec=...` and flushes it before the pivot, so the host
  log records the exact variant even when the console dies.

Interpretation:
- `ret=0` + nonzero TID in either dumped buffer => a real thread started from
  WebContent on 14.00. The earlier console losses were the `RIP=0` child (or a
  context-shape problem), not a ucontext legalisation panic. That is the
  substrate the UMTX/AIO races need.
- `ret=-1` => the kernel rejected the context and the console should survive;
  we then walk the field set until acceptance.
- Panic => 14.00 mishandles even a fully valid gated context; the fault then
  needs to be characterised as a controlled kernel dereference, which is the
  only route from this crash to R/W.

Procedure: power on, stay at the home screen, start the runner, then open the
Guide once. The served payload is currently an inert stub, so an early Guide
open cannot crash anything.

## P31: RFLAGS variant also panics (2026-12-12)

The last cheap field hypothesis was `MC_RFLAGS(+0xa0)`: every earlier context
left it 0, and an `iretq` to user mode with RFLAGS bit 1 clear raises #GP in
kernel mode. P31 ran the fully valid gated context (RIP=libkernel syscall stub,
RSP=stage stack, CS=0x43, SS=0x3b, RAX=nanosleep) with `RFLAGS=0x202`.
Outcome: `hang(console_DOWN)` - the console panicked again.

So thr_create panics on 14.00 for all four context shapes tried (zeroed,
gated+CS43, valid entry, valid entry+RFLAGS). It is not CS, not RIP/RSP, not
RFLAGS. The remaining difference from the documented 14.10 success is either a
14.00 kernel regression or a structural requirement we have not identified.
thr_create is parked; thr_new is the working thread path (THR_NEW_THREAD doc).



