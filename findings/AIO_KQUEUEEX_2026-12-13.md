# Sony-handler lane (AIO / kqueueex) - 2026-12-13

Third lane of the continuation. No new primitive claimed.

## What was reviewed

- `findings/kernel/aio_deep_analysis.md` (corpus): AIO is well-locked; the only
  candidate is P9-2 in `aio_submit_cmd` (669), a static hypothesis. The 2026-12-10
  clarification downgrades "teardown of the wrong group" to same-object cleanup
  with a possible dangling ID; hardware already confirmed the error path is
  reachable and the sequential path produces no UAF. Cross-group teardown needs
  the 3-bit generation to wrap and the ID slot to be reused by a live group -
  unproven.
- `details/kernel-decomp/decomp_syscalls_new/aio_queue_5bc880.c` and
  `aio_copyout_5bc830.c` (14.22 decomp): the queue path takes fget/maybe_fget
  references with capability rights, drops them on failure, and only then
  publishes the request. No asymmetry was identified in this pass; the file
  reference handling is on every observed branch.
- The bench already ran `thr_new_aio_doublefree` (P50): 669(count=2,class=3)
  plus child/parent 662 on the same id. It hung at the pivot with the console
  up and no dump, so it neither confirms nor refutes the double free.

## kqueueex

No decompilation is available locally (the P2JB `cr_ref` leak is documented
only in prose: crhold() without crfree() on the copyinstr error path, fixed in
13.00). Auditing for a *new* asymmetry needs the 14.00/14.22 handler body,
which the corpus does not contain.

## Status

- No reachable memory-corruption primitive was produced.
- Remaining AIO option is the P9-2 race with a second thread and slot reuse -
  panic-prone and low odds; it needs a dedicated build.
- kqueueex is parked until a handler decompilation or the 14.00 kernel image is
  available.
