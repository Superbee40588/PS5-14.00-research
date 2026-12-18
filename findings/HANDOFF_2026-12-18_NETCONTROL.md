# Handoff - 2026-12-18 late: netcontrol(99) notify UAF on PS5 14.00 (long form)

Self-contained brief for the next session. Read this first; it does not require the
strategy file to make sense, though `KERNEL_RW_STRATEGY_2026-12-15.md` (2026-12-18
section) carries the same record in the master document.

Grades used throughout:

- **[M]** measured on the console (bench run, actual return values)
- **[E]** observed directly in our own 14.22 kernel ELF (`C:\ps5-derive\kernel-14.22\kernel.elf`)
- **[I]** inferred from static analysis, corpus reading, or reasoning - not verified on hardware
- **[R]** reported by the external 14.00-Kernel-Research lineage; its 14.00 ELF is NOT in
  this workspace, so these claims cannot be re-verified here

---

## 0. State in one glance

We recovered a genuine 14.00-only kernel UAF in `netcontrol(99)`'s notify path from the
ingested 14.00-Kernel-Research lineage, verified the corresponding 14.22 fix in our own
kernel ELF, proved the syscall is fully reachable from WebContent, and built a bench probe
that crashes the console deterministically when - and only when - the notified socket is
freed underneath the notifier.

What we have:

- **A deterministic, free-dependent kernel crash.** The crashing shape (fast notify loop +
  racer doing `socket -> register -> unregister -> close`) has taken the console down in
  6 of 6 runs across arms. The same threads with the `close()` removed return cleanly. [M]
- **The 14.22 fix verified locally.** `fhold` at `0xffffffff80cf60dc`, `fdrop` at
  `0xffffffff80cf627c`. [E]

What we do NOT have yet:

- **No panic text.** "Console down" is decided by ping, so the crash is attributed by
  differential (free required), not by a fault message.
- **No controlled hit.** Every attempt to reclaim the freed socket inside the window has
  crashed before the SO_ERROR readback. The notifier keeps landing on freed-but-not-yet-
  reclaimed memory.
- **No reclaim, no steerable write, no kernel R/W.** The notify write (`[S+0x76]=4`) is a
  fixed value; the peer path is the only route to a richer operation.

Next session's job is to **widen/aim the window (parked notifier)**, not to re-confirm the
crash. Do not repeat the plain crashing arm - it is 6/6 with no new information.

---

## 1. Where things live

- **Strategy + session record**: `PS5-14.00-research/findings/KERNEL_RW_STRATEGY_2026-12-15.md`
  (2026-12-18 section, plus the "Next session (handoff 2026-12-18 late)" block).
  The local working tree has uncommitted additions - keep them local.
- **Bench**: `ps5-1400-bench/`
  - runner: `tools/probe_runner.py`
  - probes: `tools/probes.js` (`netctl_reach`, `netctl_race`, `gpu_stale_read` with the
    `gpu_ksrc_sock` arm)
  - catalogs: `tools/probe_catalog.json` (P60/P61 family), `tools/gpu_read_catalog.json`
  - archived run logs: `logs/archive/probe-YYYYMMDD-HHMMSS-<outcome>.log`
  - runner ledger: `logs/probe-runner-status.log`
- **Corpus source** for the netcontrol analysis:
  `PS5-14.00-research/derive/incoming_2026-12-13/PS5-14.00-Kernel-Research-main/`
  - `research/subagent_netcontrol.md` - ABI, the `ifp+0x570` table, 14.00 vs Oct-27 diff
  - `research/subagent_netcontrol_siblings.md` - the peer path and other sibling windows
  - `research/subagent_netcontrol_probe_design.md` - the lineage's probe designs
  - `document/en/ps5/src/poc/payload.probe228.js` and `INDEX.md` - the 14.00-only bug note
  - That lineage had a private 14.00 kernel ELF (`dump/kernel_1400/kernel_1400.elf`);
    it is NOT in this workspace, so all its 14.00 claims are [R] here.
- **14.22 kernel ELF**: `C:\ps5-derive\kernel-14.22\kernel.elf`;
  function map `ps5-1400-bench/kernel-recon/kernel-14.22-function-names.tsv`;
  helper `ps5-1400-bench/tools/elf_disasm.py <addr> <len>`.
- **Console**: 192.168.1.184, firmware 14.00 - **never update it**.
- **PC/host**: 192.168.1.219, serves the exploit page on 443 (python host already running).
  Set `PS5_IP=192.168.1.184` for the runner.
- **GitHub**: `github.com/Superbee40588/PS5-14.00-research`, remote head `3fdc20a`.
  Nothing from this session has been committed or pushed.

---

## 2. The syscall: ABI, table and reference model

### 2.1 Entry and arguments [R] (14.00 addresses)

`netcontrol(ifindex, cmd, data, len)` - syscall 99, `narg = 4`.

| role | 14.00 | Oct 27 / 14.22 |
|---|---|---|
| sysent thunk | `0xffffffff80470810` | `0xffffffff8046dce0` |
| uap trampoline | `0xffffffff80738670` | `0xffffffff80738d00` |
| real handler | `0xffffffff80cf40a0` | `0xffffffff80cf6780` |

The trampoline loads `uap[0]` (ifindex, 32-bit), `uap[1]` (cmd, 32-bit, zero-extended),
`uap[2]` (data pointer), `uap[3]` (len, 32-bit) and jumps to the handler. Handler
guards: `data == NULL` -> EINVAL; `len > 0xa0` -> EINVAL; it `malloc(0xa0, M_ZERO)`,
`copyin`s when `cmd & 0x30000000`, and `copyout`s unless `cmd & 0x30000000 == 0x20000000`
(so cmd 3 is copy-in only).

### 2.2 ifindex -> ifnet [R]

- `ifindex < 0` -> `ifp = NULL` (global table path).
- Else walk `ifnet_list` under `ifnet_list_lock` (`0xffffffff837776d8`) matching the
  `u16 if_index` at `ifnet+0x5c`. No match -> `ifp = NULL`. There is no "invalid
  ifindex" rejection.
- Per-interface state at `ifp+0x570`; `ifp == NULL` falls back to the **global** table
  at `0xffffffff83f018e0` (event flag word `0xffffffff83f018d8`).
- Only notify (`0x20000010`) rejects `ifp == NULL` (returns 5). Register/unregister
  accept NULL and use the global table.
- Locks: global netevent mutex `0xffffffff83f01840` always; plus the ifnet address
  lock at `ifp+0x278` when `ifp != NULL`.

### 2.3 The three-slot table [R]

Three slots, stride `0x20`, base `ifp+0x570` (global fallback `0xffffffff83f018e0`):

| slot | base | +0x00 | +0x08 | +0x10 | +0x14 |
|---|---|---|---|---|---|
| 0 | 0x570 | u64 event mask | payload pointer | u32 fd | u32 flags, bit0 = occupied |
| 1 | 0x590 | same | same | same | same |
| 2 | 0x5b0 | same | same | same | same |

- `+0x14` bit 0 is the only occupied bit tested/set by register, unregister, notify.
- `+0x00` event mask is OR-ed on register and never cleared by unregister
  (unregister memsets the whole 0x20-byte slot).
- `+0x08` payload: **`struct socket *` in 14.00**, **`struct file *` in 14.22**.
- `+0x10` fd passed to cmd 3 - informational only, no kernel reader.
- Slot selection: first free slot; all three occupied -> cmd 3 returns 5.

### 2.4 Register / unregister semantics [R]

`cmd 0x20000003` (register): `fget(fd)` -> file; key = `file->f_data` = socket;
store in the slot; keep the `fget` reference (f_count +1 per registration).
Only cmd 7 releases it. `close(fd)` does NOT release the slot's reference - the slot
pins the file/socket until cmd 7 or reboot (this leak exists in 14.22 too).

`cmd 0x20000007` (unregister), 14.00 caller `0xffffffff80738d10`:

```
fp = fget(fd);                 /* +1 */
err = unregister(ifp, fp->f_data, userdata);   /* clears slot */
if (err == 0) fdrop(fp);        /* drop #1: the slot's reference */
fdrop(fp);                     /* drop #2: the fget reference */
```

14.22 caller `0xffffffff807393a0`: unregister itself drops the **stored file**, and
the caller drops the **fget** file once - same total drop count, different objects.

fd -> file validation (`0xffffffff80738140`, 14.22 `0xffffffff807387d0`):
`fget`, then `f_type` must be one of {2 (AF_INET/etc), 15 (Sony AF_UNIX), 18 (socketex)}
(mask `0x48004`), `f_data != NULL`, and `(*(u8*)(socket+0x12) & 8) == 0` else errno
`0xa3`.

### 2.5 Object layouts observed [R]

`struct file`:

| off | field |
|---|---|
| 0x00 | f_data (socket) |
| 0x08 | f_ops (fo_close at +0x38) |
| 0x18 | f_cred-class |
| 0x20 | u16 f_type |
| 0x24 | u32 f_flag |
| 0x28 | int f_count |

`struct socket` (offsets touched by this bug family):

| off | field |
|---|---|
| 0x10 | flags dword (bit 0 tested before peer half) |
| 0x12 | flag byte (bit 3 gates register with 0xa3) |
| 0x76 | u16 state/queue word - notify writes 4 (self), 0xa5 (peer) |
| 0xf0 | SOCK mutex |
| 0x178 | u16 state bits (tested against 0x1bc) |
| 0x190 | function pointer read via the wakeup path [I] |
| 0x238 | second mutex used by the peer block |
| 0x440 | own fd |
| 0x444 | peer fd |
| 0x448 | so_peer |
| 0x450 | callout |
| 0x490 | ifp back-pointer (write-only in practice) |
| 0x4c0 | socketName[0x20] |

`soo_close` (`0xffffffff805fcab0`): `f_data = NULL; f_ops = &dead_fileops;
sofree(socket)` - the socket is freed exactly when the last file reference drops.

---

## 3. The bug: notify uses the socket after unlocking

### 3.1 14.00 notify path [R]

Notify is `0xffffffff80cf3a70`; the critical instruction range is
`0x80cf3b33..0x80cf3bf4` (confirmed by the lineage with objdump, not just a decompiler):

```
call lock(global_mutex 0x83f01840)      ; and ifp+0x278 when ifp != NULL
rbx = [slot + 8]                        ; struct socket *, copied under the lock
... mask |= event ...
call unlock(global_mutex)
if (ifp) call unlock(ifp + 0x278)
if (rbx != NULL) {
    mov word [rbx + 0x76], 4            ; <-- USE after both locks are gone
    r13 = [rbx + 0x448]                 ; so_peer, no reference
    call mtx_lock(rbx + 0xf0)           ; <-- mutex operation on possibly-freed memory
    if ([rbx+0x178] & 0x1bc) call 0x80b2d650(rbx, rbx+0x88)
    if (r13 && !([rbx+0x10] & 1)) {
        mov word [r13 + 0x76], 0xa5     ; peer write
        call mtx_lock(r13 + 0xf0)
        ... call 0x80b2d650(r13, r13+0x88)
    }
}
```

There is **no `fhold`/`fdrop` anywhere in 14.00's notify** - it never touches `+0x28`.
The locks protect the slot read, not the use.

### 3.2 The race [R]/[I]

Three participants:

```
T1: netcontrol(ifidx, 0x20000007, &fd, 8)   ; fget(+1), then clears slot, drops twice
T2: close(fd)                                ; drops the descriptor reference
T3: netcontrol(ifidx, 0x20000010, &dummy, 4) ; copies S under the lock, unlocks, uses S
```

If T3 copies `S` before T1 clears the slot, and T1's two drops plus T2's close reach
`f_count == 0` (`soo_close` -> `sofree`) before T3's first use, T3 operates on freed
memory. T1 must pass `fget` before T2's close; T3 must copy the slot pointer before
T1 clears it. Serialisation by the table locks does not help, because T3's *read* is
protected and its *use* is not.

### 3.3 The 14.22 fix, verified in our ELF [E]

`python tools/elf_disasm.py 0xffffffff80cf6000 0x230`:

```
ffffffff80cf60d2: movq    8(%rax,%r15), %rbx     ; slot payload = struct file *
ffffffff80cf60d7: testq   %rbx, %rbx
ffffffff80cf60da: je      0xffffffff80cf60e4
ffffffff80cf60dc: lock addl $1, 0x28(%rbx)       ; fhold(file)
ffffffff80cf60e1: movq    (%rbx), %r13           ; socket, pinned through the file
...
ffffffff80cf6178: movw    $4, 0x76(%r13)         ; use the pinned socket
ffffffff80cf618c: movq    0x448(%r13), %r14
ffffffff80cf61b4: callq   0xffffffff80b2ed20     ; wakeup(S, S+0x88)
ffffffff80cf61e0: movw    $0xa5, 0x76(%r14)      ; peer half (still unreferenced!)
ffffffff80cf620e: callq   0xffffffff80b2ed20     ; wakeup(peer, peer+0x88)
...
ffffffff80cf625d: lock xaddl %eax, 0x28(%rbx)     ; fdrop at end of slot iteration
ffffffff80cf627c: callq   0xffffffff80939110     ; fdrop()
```

The socket is now pinned for the whole unlocked use. **The peer at `r14` still has no
reference of its own in 14.22** - that is the separate in-flight peer window (see 3.5),
not this fix.

### 3.4 What the stale notifier does to the object

Assuming the notifier's use lands after the free:

1. `[S+0x76] = 4` - fixed 2-byte write.
2. read `[S+0x448]` - a pointer from the (possibly reused) object.
3. `mtx_lock(S+0xf0)` - lock operation on the object; can block.
4. test `[S+0x178] & 0x1bc`; if set, `0x80b2d650(S, S+0x88)` - a wakeup call that
   reads a function pointer from the object [I].
5. if peer: `[peer+0x76] = 0xa5`, `mtx_lock(peer+0xf0)`, wakeup on the peer.

If the memory is reallocated as another socket (same UMA zone), the second half becomes
an operation on an attacker-influenced live object. Immediately it is a reliable panic
vector; escalation needs heap shaping and a way to widen the gap.

### 3.5 Sibling windows that survive in 14.00 (and in Oct) [R]

The fixed primitive is generic: "pointer read out of a shared table, locks dropped,
object used with no reference". The same shape exists on `so_peer` (`+0x448`):

- `netcontrol cmd 0x20000024` (`0xffffffff80738860`) links two sockets through
  `+0x448` and arms a callout on `+0x450`, dropping both `fget` refs.
- `sodealloc` (`0x807107c0`) stops A's callout (`callout_stop`, not drain), clears
  both peer pointers under the bnet mutex (`0x807108ea mov [peer+0x448],0`), and
  drains B's callout - a **quiescent** link is safe.
- The surviving bug is the **in-flight** consumer. Best case:
  `0xffffffff80715b40` (byte-identical in Oct at `0xffffffff80716110`), reachable from
  `shutdown(134)`, `netabort(101)` and `netcontrol(99)`:
  `0x80715c94 mov r14,[rbx+0x448]` -> `0x80715cc1 call 0x80b2d650` (long call while
  `r14` is stale) -> `0x80715d3c mov word [r14+0x76],0xa5` -> `mtx_lock(r14+0xf0)` ->
  `call 0x80b2d650(r14, r14+0x88)` (CFI-checked indirect call through `[peer+0x190]`).
  The read->use window spans a full wakeup call, far wider than notify's.
- Corpus trigger: `netcontrol(1, 0x20000024, {a,b,delay_ms}, 0xc)` to link A<->B, widen
  B's receive queue, then `shutdown(a)` racing `close(b)`.
- The corpus peer-link work is probes 108-127 in the incoming tree.

---

## 4. Reachability [M] - P60_netctl_reach (2026-12-18 00:47)

Probe (`netctl_reach`, probes.js 2443):

```
socketpair(AF_UNIX,[1,1,0,sv])      ; sv = 2 x u32
netcontrol(-1, 0x20000003, sv, 8)   ; register sv[0]
netcontrol(-1, 0x20000007, sv, 8)   ; unregister
netcontrol(i, 0x20000010, dummy, 4) ; notify, i = 1..8
```

Measured return (archive `probe-20261218-004717-returned.log`, VERDICT 80):

| call | index | return |
|---|---|---|
| socketpair | PROBE_CALL i=0 | 0, `sv` = 0500000008000000 -> fds {5, 8} |
| register(-1, cmd3, sv) | i=1 | **0** |
| unregister(-1, cmd7, sv) | i=2 | **0** |
| notify ifindex 1 | i=3 | **0** |
| notify ifindex 2 | i=4 | **0** |
| notify ifindex 3 | i=5 | **0** |
| notify ifindex 4 | i=6 | **0** |
| notify ifindex 5 | i=7 | -1 (0xffffffffffffffff) |
| notify ifindex 6 | i=8 | -1 |
| notify ifindex 7 | i=9 | -1 |
| notify ifindex 8 | i=10 | -1 |

Conclusions:

- **Syscall 99 is in the WebContent allow-list.** [M]
- **A socketpair end passes the register validation** (f_type 15, f_data, flag byte). [M]
- **ifindex 1..4 are valid interfaces for notify**; 5..8 return 5 internally (no ifp). [M]
- No credential/authid/capability/capsicum check exists in the handler [R]; the only
  privileged hook is a ktrace log conditioned on a proc flag.

Notes: the runner summary prints `sval=0` for -1 returns (signed-parse artifact) -
always trust `hex=` over the signed summary. The first attempt of this run hung with
the console up and only returned on the retry (groom flakiness, not the probe).

---

## 5. The race probe (`netctl_race`, probes.js 2478)

### 5.1 Thread mechanics

Children are raw ROP threads via `thr_new` (syscall 455), called as
`thr_new(param, 0x68)`. `param` layout (0x68 bytes):

| off | value |
|---|---|
| +0x00 | start_func = `T.pop_rsp` |
| +0x10 | stack base |
| +0x18 | stack size (0x800) |
| +0x30 | child_tid pointer |

Child stack is 0x800 bytes. **Every qword is pre-filled with the loop address `L`**
(`L = stack + 0x800 - 0x200`), then the real chain is written at `L`. Any gadget that
pops more than the chain provides lands on `L` again. The chain ends with
`pop_rsp; L` so the child loops forever.

Gadgets used from `native_context.targets`: `pop_rax, pop_rdi, pop_rsi, pop_rdx,
pop_rcx, syscall_wrapper, pop_rsp, store_rax`.

### 5.2 The two loops

Notifier (per child):

```
pop_rax 99; pop_rdi 1; pop_rsi 0x20000010; pop_rdx DUMMY; pop_rcx 4;
syscall_wrapper; pop_rsp L
```

(`op: "getpid"` instead does `pop_rax 20; syscall_wrapper; pop_rsp L`.)
`gap_ms` inserts `nanosleep(GAPTS, 0)` between notify calls.

Racer (per child):

```
socket(97, [2,1,0]) -> netcontrol(1, cmd3, FDBUF, 8)
  -> marker = register return (store_rax)
  -> netcontrol(1, cmd7, FDBUF, 8)
  -> close(6, fd)      [unless no_close]
  -> pop_rsp L
```

The fd is a **constant** (`FD`, default 5) held in `FDBUF`: after each `close(5)` the
next `socket()` reuses the lowest free fd, so one constant serves every round.
`no_socket` skips the racer's `socket` and the main plan opens one socket at fd 5
first, so register/unregister churn runs on a live object that is never freed.

### 5.3 Main plan

1. optional `socket(97)` (when `no_socket`).
2. spawn racers and notifiers - default order notifiers then racers; with `warm_ms`
   the order is racers -> `nanosleep(warm)` -> notifiers.
3. `nanosleep(park_ms)` (default 250 ms) - the race runs while main sleeps.
4. optional oracle: `getsockopt(118, [FD, 0xffff, 0x1007, OUT, LENP])` (SOL_SOCKET,
   SO_ERROR, LENP initialised to 8).
5. dump buffers: `fd`, `rm0` (register return marker), `soerr` (OUT), `solen` (LENP).

### 5.4 Spec knobs (probe_catalog.json -> `netctl_race`)

| knob | default | meaning |
|---|---|---|
| `fd` | 5 | constant racer fd |
| `notifiers` | 3 | notify-loop child count |
| `racers` | 1 | racer child count |
| `op` | `notify` | `notify` or `getpid` (loop-shape control) |
| `gap_ms` | 0 | sleep between notify calls |
| `warm_ms` | 0 | racer-only warm-up before notifiers start |
| `park_ms` | 250 | main sleep before oracle / return |
| `oracle` | false | append the SO_ERROR getsockopt |
| `no_close` | false | racer skips `close(fd)` |
| `no_socket` | false | racer skips `socket()`; main opens fd 5 once |

### 5.5 Catalog arms

| arm | spec |
|---|---|
| P61_netctl_race | fd 5, notifiers 3, racers 1, park 250 |
| P61a_netctl_notify_only | notifiers 3, racers 0, park 250 |
| P61b_netctl_racer_noclose | notifiers 0, racers 1, no_close, park 250 (never run) |
| P61c_netctl_racer_close | notifiers 0, racers 1, park 250 (never run) |
| P61d_netctl_loop_getpid | notifiers 1, racers 0, op getpid, park 250 |
| P61e_netctl_notify_slow | notifiers 1, racers 0, gap 1 ms, park 250 |
| P61g_netctl_race_1notif | notifiers 1, racers 1, park 250 |
| P61h_netctl_race_nofree | notifiers 1, racers 1, no_close, no_socket, park 250 |
| P61i_netctl_race_oracle | notifiers 1, racers 1, oracle, park 250 |
| P61j_netctl_oracle_warm | notifiers 1, racers 1, oracle, warm 150 ms, park 250 |

---

## 6. Bench results: the bisect [M]

### 6.1 Ledger (2026-12-18, console 14.00, all runs on the arch:

| time | arm | spec as run | outcome |
|---|---|---|---|
| 01:07 | P61 | 3 notif + 1 racer | console_DOWN |
| 01:14 | P61a (old) | 3 notif + 0 racers -> **actually 1 racer** (harness bug) | console_DOWN |
| 01:19 | P61d | 1 getpid notifier + 0 racers -> **actually 1 racer** | RETURNED, VERDICT 88, rm0=0, fd=5 |
| 01:23 | P61e | 1 slow notify (1 ms) + 0 racers -> **actually 1 racer** | RETURNED, VERDICT 101, rm0=0, fd=5 |
| 01:28 | P61a (new) | 3 fast notifiers + 0 racers (true) | page HANG (console up), then RETURNED, VERDICT 132 |
| 01:32 | P61g run 1 | 1 fast notifier + 1 racer | console_DOWN |
| 01:46 | P61h | 1 fast notifier + 1 racer, no close, no per-round socket | RETURNED, VERDICT 89, rm0=0, fd=5 |
| 01:56 | P61g run 2 | 1 fast notifier + 1 racer | page HANG (console up) -> console_DOWN on next load |
| 02:04 | P61i | 1 fast notifier + 1 racer + oracle | console_DOWN, no `soerr` dump |
| 02:14 | P61j | same + 150 ms racer warm-up | console_DOWN, no `soerr` dump |

All crashes die after `PROBE_ENTER`/`PROBE_SELECT` and before any `POC_` dump - i.e.
inside the 250 ms park.

### 6.2 The falsy-zero harness bug

The probe code originally read spec fields with truthiness, e.g.
`(A.spec && A.spec.racers) ? A.spec.racers : 1`. In JS `0` is falsy, so
`"racers": 0` silently ran **one** racer. Consequences:

- the first "notifier-only" arm (P61a-old) was actually notifier + racer and crashed -
  which was briefly read as "the notify hammer alone kills the console";
- P61d/P61e, intended as pure loop-shape controls, also carried one racer with close.

Fixed with explicit `!== undefined` checks (for `notifiers`, `racers`, `fd`,
`park_ms`, `gap_ms`, `warm_ms`). After the fix, P61a = 3 fast notifiers, 0 racers
RETURNED (VERDICT 132) - which reversed the earlier reading. `op`, `oracle`,
`no_close`, `no_socket` were added afterwards.

Lesson for the next session: **any 0-valued spec knob is a trap** unless the probe
tests `!== undefined`.

### 6.3 What each control establishes

| observation | rules out |
|---|---|
| getpid loop returns | the looping child chain / `pop_rsp` shape is safe |
| slow notify (1 ms) returns, even with a racer | notify at low rate is safe; not network starvation |
| 3 fast notifiers, no racer, returns | hammering notify alone does not kill the console |
| racer + getpid/slow notifier returns | racer churn with close is not sufficient |
| racer + 1 fast notifier crashes | one notifier is enough; needs concurrency |
| no-free control (same threads) returns | **the free is the required ingredient** |

The last row is the differential that attributes the crash to the UAF shape: the
only difference between P61g and P61h is that the socket is closed/recreated every
round (P61h keeps one live socket and never closes it).

### 6.4 Tally and determinism

- Crashing shape (fast notify + racer with close): **6/6 runs console_DOWN**
  (P61, P61a-old, P61g x2, P61i, P61j), never a clean return.
- P61g specifically: **2/2** identical runs - deterministic, not a one-off.
- Control returns: P61a-new 132, P61d 88, P61e 101, P61h 89.

### 6.5 What the crash is not (yet)

- **No panic text has been captured.** The runner decides `console_DOWN` by ping.
  A kernel panic and a network-stack livelock look the same from the host; the
  bisect argues against pure starvation (notify-only and slow-notify both survive),
  but attribution rests on the differential, not a fault message.
- The runner also distinguishes **HANG(console_up)** (page/JS thread dead, console
  alive) from **console_DOWN**. P61a-new and P61g run 2 each had a console-up page
  hang first; only the following load took the console down.
- The exact faulting instruction/path is unknown. If a future run can show the panic
  screen, that text is the single most valuable missing datum.

---

## 7. Why the reclaim never lands

### 7.1 The allocator model [R]/[I]

Sony's kernel malloc is a quarantine-plus-stock design:

- `free` appends the chunk to a per-CPU quarantine `cache[0]`;
- `malloc` pops a **separate** stock `cache[1]` (LIFO within it);
- when the quarantine fills, it dumps into the stock in PRNG-random order.

So a just-freed chunk is **not** returned by the next `malloc` - a single free is
invisible.

Corpus numbers disagree across audits, so treat exact depths as uncertain:

- `hardware_results.md`, `KERNEL_ROADMAP.md`, `README.md`: 125-deep quarantine,
  7-item dumps, PRNG order.
- `subagent_evfilt_dump_probe.md`: the "125-deep" premise is wrong for 14.00's
  class-3 free path (cache[0] is something else there).
- `subagent_free_reclaim_anomaly.md`: measured cache[0] ~23-deep, low-water 17,
  7-item dumps, per-CPU quarantine up to ~16 chunks; the miss is largely **CPU
  split** - the process has no affinity, so frees and allocations land on
  different CPUs.

The invariant that matters for us is stable across all audits: **the next
allocation does not see the last free**, and dumps are randomized and per-CPU.
(Also note `struct socket` is a UMA-zone object; the audits above are mostly about
malloc'd objects, so applying them to the socket zone is [I], not proven.)

### 7.2 The warm-up arm

P61j runs the racer alone for 150 ms before starting the notifier, hoping the
quarantine fills/dumps and `socket()` starts reusing recent frees. Result: console
still went down with no oracle dump - the warm-up changed nothing.

### 7.3 The window is the real problem [I]

Even with a perfect allocator, the notifier's first use is ~2 instructions after the
unlock. For a controlled hit the racer must, inside that window: finish cmd 7
(fget, table mutex, memset, two fdrop), close the fd (`soo_close` -> `sofree`), and
`socket()` again to occupy the chunk. That is a microsecond-scale sequence versus a
nanosecond-scale use - the notifier essentially always touches the object before it
can be reallocated. The crash evidence is consistent with exactly this: the
notifier hits freed memory, the racer never gets there in time.

Conclusion: more loop tuning won't fix it. The notifier has to be **parked** inside
the object.

### 7.4 Open questions

- Which syscall can hold `S+0xf0` from a helper thread (see 9.1)?
- Does the socket zone zero the whole object on alloc (`M_ZERO`)? If yes, a write
  that lands before reallocation is wiped, and the oracle must key on something
  the notifier does **after** the park.
- Does re-initialising the mutex memory while a thread waits on it behave (or
  wedge)? This needs care in the parked design.

---

## 8. The oracle

P61i/P61j append `getsockopt(fd 5, SOL_SOCKET, SO_ERROR, OUT, &len=8)` after the
250 ms park. `so_error` is the u16 at `socket+0x76` that notify writes 4 into.
`soerr = 4` would mean the stale notifier wrote into the socket our racer re-created
- the first observable controlled UAF hit, before any reclaim spray.

Both oracle arms crashed before the dump, so no data.

Weaknesses of this oracle [I]:

- The readback is a single shot at the end of 250 ms of churn; fd 5 at that moment
  is the last round's socket, which may not be the one the notifier hit.
- `getsockopt(SO_ERROR)` also clears the value, and a concurrent notifier can write
  after the read.
- A zeroed socket on reallocation wipes an earlier write.

Improvements to consider [I]: move a getsockopt into the racer loop (e.g. right
before `close`, storing any nonzero SO_ERROR into a marker), and/or use the peer
half as the oracle: link the racer's socket to a helper-held peer via cmd
`0x20000024`, then read SO_ERROR on the peer fd - the notifier writes `0xa5` into
the peer *after* the park, so it survives a zeroed realloc of the main socket.

---

## 9. Next steps, ranked

### 9.1 Parked notifier - widen the window (top priority)

Idea: notify does `mtx_lock(S+0xf0)` right after the write/peer read. If a helper
thread holds that SOCK mutex when notify arrives, the notifier parks *inside* the
object; the racer can then `close -> socket()` and the notifier continues on OUR
reallocated socket.

Static question first: **which userland-reachable syscall blocks while holding the
SOCK mutex (`socket+0xf0`)?** Candidates in the 14.22 ELF (`tools/elf_disasm.py`
plus `kernel-recon/kernel-14.22-function-names.tsv`):

- `accept1`/`kern_accept4` (`0xffffffff80739890` in 14.22),
- `soo_close`, `solisten_proto`, `soshutdown`, `soreceive`.

Method: disassemble each, find `mtx_lock` calls whose argument is `socket+0xf0`
(typically `lea rdi,[r13+0xf0]`), then check whether any call while held can sleep
(sbwait, msleep, sleepq, callout, accept waitqueue).

If no path holds it: alternatives are more notifiers with a tighter close->socket
window, or forcing a block in the sockbuf path (`0x80b2ed20` in 14.22 /
`0x80b2d650` in 14.00) instead.

Design wrinkle to resolve [I]: the first write `[S+0x76]=4` happens *before* the
park. If the racer reallocates the object during the park, socket init may zero that
write, so the end-of-run SO_ERROR may read 0 even though the notifier is provably
running on our object. Prefer an observable tied to the post-park continuation (the
peer write 0xa5, or the wakeup call on a socket we have a thread blocked in).

**Update from the next session's static scan of the 14.22 ELF (see the strategy doc,
"SOCK mutex holders"):** the parked-notifier plan as phrased above has a structural
conflict - an external holder of `S+0xf0` also blocks `close(S)` (`sofree` runs with
SOCK_LOCK held), so the free cannot happen while a helper parks the notifier. The
only natural park is close's own hold, and `sofree` unlocks `S+0xf0` at `0x80710e57`
*before* the zfree, giving the woken notifier a head start over any realloc. The
current directions are therefore: time-sliced oracle arms (`P61k..P61o`) to bracket
when the race wins, a persistent peer oracle (0xa5 into a live peer), or the wide
in-flight peer window at `0x80715b40`.

### 9.2 Oracle readback

Treat `soerr=4` (or the peer variant) as the next milestone before any reclaim
spray. Improve the oracle as in section 8 so a hit is not lost to timing.

### 9.3 Peer path

After the oracle hits: notify also writes `0xa5` to `[peer+0x76]`, locks
`peer+0xf0` and calls the wakeup on the peer. `sodealloc` clears `so_peer` and
drains callouts on free, so only in-flight uses are exposed (corpus
`subagent_netcontrol_siblings.md`; the wide window is `shutdown` at
`0x80715b40`). The corpus peer-link work is probes 108-127.

### 9.4 Content-controlled reclaim

The socket zone is same-type, so "controlled content" means another socket's
kernel-initialised fields. Plan around what notify can do to a live socket
(so_error write, mutex lock, peer walk) rather than a fully fake object.

### 9.5 What not to do

- Do not repeat P61g or the oracle shape unchanged - 6/6 and 0 data.
- Do not run multiple runners at once.
- Do not assume any 14.22 offset is valid on 14.00 without re-verification.

---

## 10. Static tooling

```
python tools/elf_disasm.py 0xffffffff80cf6000 0x230     # 14.22 ELF around notify
python tools/elf_disasm.py 0xffffffff80739890 0x400     # accept1, etc.
```

`kernel-recon/symbols_named_14.22.csv` and `kernel-14.22-function-names.tsv` map
names to 14.22 addresses. The corpus's 14.00 addresses are [R] and off by a build-
dependent delta from 14.22 (the two builds differ throughout, e.g. notify
0x80cf3a70 vs 0x80cf6000).

---

## 11. Bench hygiene and exact recipes

```
$env:PS5_IP='192.168.1.184'
cd ps5-1400-bench
python tools/probe_runner.py --only P60_netctl_reach --once --repeat-all
python tools/probe_runner.py --only P61g_netctl_race_1notif --once --repeat-all
python tools/probe_runner.py --only gpu_ksrc_sock --once --repeat-all --catalog tools/gpu_read_catalog.json
```

- One runner at a time. The runner detects a prior `returned` record and skips with
  `--once` - use `--repeat-all` to force a rerun.
- The console gives one clean native pivot per page load. On HANG the page cannot
  reload itself: **reopen the User's Guide** by hand; the runner waits and re-runs.
- Any `console_DOWN` = power-cycle the console. A GPU fault can wedge the GC channel
  across page reloads; reboot is the documented remedy.
- Trust `hex=` over the summary's signed `ret=`: -1 prints as `ret=0|sval=0`.
- Keep a noop control in mind to separate harness noise from probe behaviour.
- Disk is tight (~935 MB free): prune `ps5-1400-bench/logs/archive` and shell `.out`
  files when needed.

---

## 12. Other lanes this session

- **GPU `gpu_ksrc_sock`: PARKED.** It hangs at the pivot on every real attempt
  (two boots, with power cycles; 4 calibration failures then 3 hangs). The last
  returned run (23:58) had fd landmarks matching the spec (victim shm 5, /dev/gc 8,
  CMD 9, DST 10) and DST held exactly the warm-up's 0x41 (256 bytes = dma_len), but
  the patch calls were ambiguous (socket write ret 0, lseek ret 8 instead of 28), so
  the PM4 rewrite cannot be trusted. `probes.js` now dumps `sp2` (real socketpair fd
  pair) and `pm4k` (post-rewrite packet) for that arm - one returned run settles
  whether the fds were wrong or the read/write missed. Do not spend more runs until
  the pivot instability itself is understood.
- **QEMU: KEPT.** ~1.2 GB at `C:\Users\benso\qemu`, disk ~935 MB free - prune bench
  logs, not QEMU. It is the only venue where a debug kernel runs (full boot,
  inspectable memory). Next move: apply `tools/arena_extend_cave.py` to the kit
  image (rewrite `0x3F1A0830`, `0x3F1A1000`, `0x3F740000`), boot, then un-stub
  `cpu_switch` (cave43) for a real scheduler hand-off.
- **Disk**: prune `ps5-1400-bench/logs/archive` and shell `.out` files when tight.

---

## 13. Files changed this session (local only - nothing committed or pushed)

- `ps5-1400-bench/tools/probes.js`:
  - new `netctl_reach` probe;
  - new `netctl_race` probe with the spec knobs in 5.4;
  - `sp2`/`pm4k` diagnostics in the gpu `kernel_src` branch of the GPU arm.
- `ps5-1400-bench/tools/probe_catalog.json`: `P60_netctl_reach`, `P61_netctl_race`,
  `P61a`..`P61j`.
- `ps5-1400-bench/tools/gpu_read_catalog.json`: updated `gpu_ksrc_sock` note.
- `PS5-14.00-research/findings/KERNEL_RW_STRATEGY_2026-12-15.md`: 2026-12-18
  session section + next-session block.
- This file: the long-form handoff.

Git state: `PS5-14.00-research` remote head `3fdc20a`; local tree has uncommitted
additions that are intentionally kept local. The bench is not a git repo.

---

## 14. Glossary

- **notify**: `netcontrol` cmd `0x20000010`, walks the three slots and pokes each socket.
- **register / unregister**: cmd `0x20000003` / `0x20000007`; fill / clear a slot.
- **racer**: the looping child doing `socket -> register -> unregister -> close`.
- **notifier**: the looping child calling notify forever.
- **no-free control**: same threads, but `close()` removed and a live socket held at fd 5.
- **oracle**: end-of-run `getsockopt(SO_ERROR)` readback of the racer's fd.
- **park**: `nanosleep(park_ms)` in the main plan while the race runs.
- **console_DOWN**: the console stops answering ping - panic or livelock, unattributed.
- **VERDICT n**: the probe's numeric completion beacon (not a crash code).

---

## 15. Cold-start checklist for the next session

1. Read section 0 and 9 of this file.
2. Console reachable? (`ping 192.168.1.184`; power-cycle if down from the last run.)
3. Host serving on 443? (`python host` already running on 192.168.1.219.)
4. Static work first (no console needed): disassemble the candidate blocking paths
   for `S+0xf0` (9.1) in the 14.22 ELF.
5. Then build the parked-notifier arm in `netctl_race` (new spec knob for the mutex
   holder) and run it with the runner.
6. Success criterion for the next run: a `soerr` (or peer) dump that proves the
   notifier continued on a socket we own - not another console_DOWN.
