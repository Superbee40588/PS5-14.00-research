# Part 3 - The FIN_WAIT_2 gate: the state that passes both checks

> Split from `SA26102_LISTEN_RACE_2026-12-14.md`, source lines 140-251.
> Index and reading order: [`00-INDEX.md`](00-INDEX.md).
> Grades: **[M]** measured on the console, **[R]** reported, **[I]** inferred.

Derives the reachable state that satisfies both gates: FIN_WAIT_2 followed by shutdown(SHUT_RDWR) calls soisdisconnected() while the inp is still alive (no TIMEWAIT/DROPPED). It then confirms that path line by line in the 13.60 dump (tcp_usrclosed arms on t_state >= FIN_WAIT_2 and calls soisdisconnected; t_state == 9 arms TT_2MSL) and stages the probe ladder. This is the theoretical bridge from 'bug present' to 'triggerable'.

---

## Reachable state that passes: FIN_WAIT_2 + shutdown(SHUT_RDWR)

`SS_ISDISCONNECTED` is set by `soisdisconnected()`, which clears
SS_ISCONNECTED|SS_ISCONNECTING|SS_ISDISCONNECTING - exactly the three bits
`solisten_proto_check` tests. The remaining gate is the inp: it must not be
TIMEWAIT/DROPPED.

FIN_WAIT_2 satisfies both. In 11.0:

- `tcp_usrclosed()` (tcp_usrreq.c:1978) calls `soisdisconnected()` whenever
  `tp->t_state >= TCPS_FIN_WAIT_2`, and arms the 2MSL timer in FIN_WAIT_2.
- FIN_WAIT_2 is reached by `shutdown(fd, SHUT_WR)` (FIN sent) + the peer's ACK,
  with the peer keeping its side open (no FIN). The inp is still a live
  connection, so inp_flags is clear.
- A following `shutdown(fd, SHUT_RDWR)` runs `tcp_usrclosed()` in FIN_WAIT_2:
  `soisdisconnected()` sets SS_ISDISCONNECTED while inp_flags stays clear.
- `listen(fd)` then passes the inp check and the pre-fix state check, and does
  `tcp_state_change(tp, TCPS_LISTEN)` + `solisten_proto()` - the socket becomes
  listening with a live TCP control block and an armed 2MSL timer.

The upstream fix commit (dbd0f4a71210, stable/14: "socket: Disallow listen on
SS_ISDISCONNECTED sockets") confirms the mechanism: "tcp_usr_shutdown() can
race with listen(): it calls tcp_output after marking the socket
disconnected. This can lead to corruption of the socket union." The window is
`tcp_usrclosed()` -> `soisdisconnected()` (takes and releases the socket
buffer lock) -> `tcp_output()`: so_state is already disconnected while TCP
still works on the buffers, and listen() only needs the same socket lock to
recycle them.

P92 stages exactly this (`spec.stage = "finwait2"`): listener 5, accept -> 8,
`shutdown(8, SHUT_WR)`, 2 s (peer ACK -> FIN_WAIT_2), `shutdown(8, SHUT_RDWR)`,
`listen(8, 1)`. The PC connector must hold the connection open (no
close_after) so the ACK arrives without a peer FIN:

```
python tools/tcp_connector.py <console-ip> 33835 8192 300
```

Expected vulnerable result: listen(8,1) returns 0.

Next after P92:
- If listen returns 0, the corruption step is the race the commit names: a
  child looping listen(8) while the parent's `shutdown(8, SHUT_RDWR)` is still
  inside `tcp_output()`.
- Confirm whether this kernel aliases the accept queue with so_rcv (the
  "socket union" from the commit message). PS5's `struct socket` is not stock
  11.0 layout (so_state at +0x10, so_pcb at +0x18, SOCK lock at +0xf0), so the
  union had to be established from the 13.60 dump rather than assumed - it is
  now confirmed (next section).

## Static confirmation of the FIN_WAIT_2 path in the 13.60 dump (2026-12-14)

Done without hardware, by following `soisdisconnected` from
`unp_disconnect` (0xffffffff8b34ecc0, which calls it twice) and then scanning
the dump for all call sites of it:

- `soisdisconnected` = **0xffffffff8aecd5b0**:
  `and byte ptr [so+0x10], 0xf1` - clears SS_ISCONNECTED|CONNECTING|DISCONNECTING (0xe);
  `or  byte ptr [so+0x11], 0x20` - sets SS_ISDISCONNECTED = 0x2000.
  This binary-confirms the value: 0x2000 is 0x20 in the high byte of so_state
  at +0x10 (the old note's "0x10" was the field offset, not the flag).
- `tcp_usrclosed` = **0xffffffff8b29baf0**, the only TCP caller
  (call at 0xffffffff8b29bb63):
  t_state is `[tp+0x38]`; the switch over 0..5 is a jump table; the FIN_WAIT_1
  and LAST_ACK cases call `tcp_state_change()` with 6 and 8. Then
  `cmp dword [tp+0x38], 9; jge 0x8b29bb5b` (TCPS_FIN_WAIT_2), and at 0xbb5b:
  `mov rax, [tp+0x30]` (inp), `mov rdi, [rax+0x58]` (inp_socket),
  `call soisdisconnected`. If `t_state == 9` it then arms TT_2MSL
  (`esi = 0x10`) through `tcp_timer_activate`.

So the FIN_WAIT_2 -> shutdown(SHUT_RDWR) -> soisdisconnected -> listen()
state is confirmed line by line in the console's own kernel; only the runtime
result (listen returning 0) still needs P92.

## Runtime bisect, 2026-12-14: shutdown(2) wedges the ROP call plan

Console results against the correct web-recon host (probe pipeline working:
P96 dumped POC_DUMP/PROBE_CALL/POC_R0, and P93/P101 logs show
`PROBE_SELECT ... have=true` and `PROBE_ENTER ... spec={"stage":"finwait2"...}`):

- P74 (socket/bind/listen) returned with a dump.
- P75 (through connect) returned, connect = -1.
- P76 (adds shutdown) hangs with the console up.
- P101 arm A (ends at shutdown(6,SHUT_WR)) also hangs after PROBE_ENTER.

Conclusion: `shutdown(2)` executed inside the ROP call plan wedges the page -
the plan's stack cannot carry the deeper TCP call chain. This is a chain
limitation, not a kernel finding, and it blocks reaching FIN_WAIT_2 from the
plan directly.

Next step: run the shutdown/settle sequence in a `thr_new` child (normal user
stack, as in the existing race stage), have the parent nanosleep, then call
`listen` from the parent and dump. P101/P102/P103 (`spec.stop` 1/3/4) are
staged for the bisect.

## Probe ladder staged for the next console session (2026-12-14)

- **P92** (accept + PC peer): FIN_WAIT_2 -> SHUT_RDWR -> listen. The connector
  now prints markers the probe writes on the accepted fd with PC-side
  timestamps (step 0 = accepted fd, step 1 = pre SHUT_WR), so a run that dies
  still reports fd order and step timing.
  `python tools/tcp_connector.py <console-ip> 33835 8192 300`
- **P93** (loopback, no connector): settle -> SHUT_WR -> settle -> SHUT_RDWR ->
  listen -> 70 s tail. Deterministic version of the same gate. The tail keeps
  the process alive through TT_2MSL, so a delayed console drop is attributable
  to the timer firing on a live process. No drop is NOT a negative - the
  timeout is TP_MAXIDLE (~10 min) unless fast-finwait2-recycle is on.
- **P94** (loopback, arm 1): settle 3 s -> single SHUT_RDWR -> listen.
  Prediction: -1 (EINVAL) and no console drop, because one shutdown stops at
  FIN_WAIT_1 with SS_ISCONNECTED still set. A drop here points at the
  exit/close path instead.

