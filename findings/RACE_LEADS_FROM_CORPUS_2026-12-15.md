# Race leads recovered from the corpus - 2026-12-15

Offline pass over the V14 corpus documents that describe kernel race
hypotheses which were parked **because the corpus project could not create
threads**. Our bench now has `thr_new` threads from WebContent on 14.00, so
each one is re-checked against what we can actually do. Grades: **[M]**
measured, **[R]** reported, **[I]** inferred.

Source docs: `THREAD_RACE_ATTACKS.md`, `DESCRIPTOR_RACES_14_10.md`,
`research/race_condition_analysis.md`, `kernel/CRITICAL_thread_block.md`,
`kernel/concurrency_options_ranked.md`, `THREADING_ALIVE_14_10.md`.

## The leads and their status on our bench

| # | Lead | Corpus state | Our bench |
|---|---|---|---|
| 1 | SA-26:102 TCP listen/shutdown + same-port reconnect | not in corpus (found later) | **[M] kernel triple-fault, reproducible** - only measured kernel corruption we have |
| 2 | accept()+RST teardown race (probe 52b shape) | designed, multi-process, "highest historical success on FreeBSD" [R] | untested locally; same neighbourhood as #1 |
| 3 | mmap/munmap PTE race (stale TLB -> recycled page) | contaminated by child death; needs "death is the datum" design [R] | P33 msync/remap wedged, no panic [M]; 16 KB pages widen the window |
| 4 | IPv6 output-options teardown (`inp_outputopts`) | 60 close/setsockopt overlaps, no hit [R] | untested; only untested sub-shape of the descriptor family |
| 5 | SCM_RIGHTS send/close race on `struct file` | partially tested [R] | leak closed [M]; race is a different shape but the cleanup presence argues the refcount path is sound |
| 6 | Signal/timer reentrancy in callout | medium priority [R] | sigaction works for IGN/DFL only; handlers have caveats |
| 7 | AIO multi_delete two-thread race | barrier never landed [R] | delete hangs [M]; no reclaim strategy - parked |
| 8 | UMTX SHM refcount (CVE-2024-43102) | highest priority in corpus | **closed [M]**: SHM ops are sandbox stubs on 14.00 |

## Ranking for us

1. **#1 SA-26:102 family.** It is the only lead where a kernel memory
   corruption has actually been measured on 14.00. The static work this
   session established the mechanism: `tcp_usr_listen` flips the *existing*
   tp to TCPS_LISTEN in place (no detach), so a FIN_WAIT_2 tp with armed
   timers and stale TCP state lives on behind a listener. The next shaping
   question is which of the three downstream consumers of that tp we can
   steer: the 2MSL timer (P118: console survived its window [M]),
   `syncache_expand` on a same-tuple SYN (the triple fault [M]), or
   `accept1` (still rejects early).
2. **#2 accept+RST.** Cheap to add to the connector (connect, send, RST)
   and it exercises the same accept-queue teardown from the peer side; if
   any shape hands back a half-destroyed socket instead of panicking, that
   is a primitive rather than a DoS.
3. **#3 VM race.** Needs the heartbeat-page design from the corpus before
   it can produce a usable verdict; currently it only kills children.
4-8. Lower odds or already closed; do not spend console runs.

## Concrete next arm

P137-style: on the converted listener, PC connector sends a normal
connection then an abortive RST while the probe (a) parks and (b) keeps a
heartbeat marker flowing over UDP; the probe records whether `accept`
returns a socket, an error, or the kernel dies, with the RCVBUF lever held
at the one survivable setting found so far (4096 with 8 KB queued).
