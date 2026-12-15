# thr_new(455) from WebContent works on PS5 14.00 - thread substrate + kernel base leak

Date: 2026-12-12 (retail 14.00 bench, WebContent renderer)

## Result

- `thr_new(455)` with a `thr_param` block returned **ret=0** and the kernel stored a
  nonzero TID in `child_tid` (`0x18ebf`, `0x18a5f`, `0x18ddd`, `0x18e23`,
  `0x18e7a`, ... across runs). The console stayed up.
- This is the first proven second thread inside WebContent on 14.00 in this bench.
- The same payload emits `KR_KBASE` (kernel text base from a sysctl-reply kernel
  pointer); it is the bench's known 14.00 KASLR leak and changes per boot
  (`0xffffffff824c0000`, `0xffffffff8cf90000`, `0xffffffffd68c0000`).

## thr_param layout used (0x68 bytes)

| off | field |
|-----|-------|
| +0x00 | start_func |
| +0x08 | arg |
| +0x10 | stack_base |
| +0x18 | stack_size |
| +0x20 | tls_base |
| +0x28 | tls_size |
| +0x30 | child_tid |
| +0x38 | parent_tid |
| +0x40 | flags (32-bit) |
| +0x44 | rtp |

Call: `syscall(455, param, 0x68)` then `nanosleep` so the child is scheduled.

## Child execution (confirmed)

The child starts at `start_func` with its stack at `stack_base + stack_size`.
Strategy: fill the whole stack with `L`, where the chain lives at `L`, so
wherever the kernel's initial RSP lands the child runs our chain.

- Pure-gadget chain `pop_rax(0xcafebabe); pop_rdi(marker); store_rax; spin`
  wrote `0xcafebabe` into the marker buffer. The child executes our gadgets.
- `getpid` chain (marker before / marker after):
  `m1 = 0xcafebabe`, `m2 = 0x10f` (= 271, the child's pid). The child executes a
  real syscall and returns to the chain.

## What hangs the renderer (console stays UP)

Chains containing `nanosleep`, `_umtx_op(454, WAKE)`, `pipe`, or
`sysarch(AMD64_SET_FSBASE)` all failed to return and left the console up
(`hang(console_up)`), i.e. the renderer died, not the kernel.

Best explanation: the child thread has **TLS base 0** (`tls_base` in thr_param).
Syscall stubs that cannot fail (`getpid`) are safe, but any stub that takes an
error path writes errno through `%fs` and faults on the null TLS. The
`sysarch(SET_FSBASE)` workaround to point TLS at stage memory also hung.

## UMTX SHM reachability and race attempts

- P27 (private stage address): CREAT/LOOKUP/DESTROY/LOOKUP all returned `-1`.
- P28 (after `mmap(MAP_SHARED|MAP_ANON)` at `0x32000000`): CREAT(size 0x1000),
  LOOKUP, DESTROY, LOOKUP-after-destroy, CREAT(size 0), CREAT on stage memory,
  LOOKUP and DESTROY all returned `0`. SHM operations succeed on 14.00.
- P29 race v0 (child loops SHM LOOKUP, parent 8x DESTROY/CREAT): returned
  clean, no panic, no hang, child thread created.
- P29 race v1 (16x DESTROY/CREAT pairs): returned clean.
- P30 waiter-vs-destroy (child blocks in `_umtx_op(SHM WAIT)` with a 5 s
  timeout, parent DESTROYs the SHM and then WAKEs the futex): returned clean.
  After fixing the wake to `UMTX_OP_WAKE` (op 3, val 1), the waiter stored
  `waiter_ret = 0`: the child really blocked in the kernel and the parent
  really woke it. This is proven cross-thread kernel block/wake on 14.00.
  No panic, so the SHM object is refcounted correctly against the waiter.

No SHM race shape produced a panic or a hang, so the destroy path appears to
be refcounted correctly against a waiter.

## Next steps

1. Find a way to give the child a real TLS base, or restrict race workloads to
   syscalls that cannot fail.
2. Build the threaded SHM destroy/lookup race on the shared page now that SHM
   returns 0.
3. Keep the per-boot kernel base for any future KASLR-dependent primitive.
