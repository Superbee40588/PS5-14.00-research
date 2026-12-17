# Part 2 - Binary confirmation and the inp_flags gate

> Split from `SA26102_LISTEN_RACE_2026-12-14.md`, source lines 57-139.
> Index and reading order: [`00-INDEX.md`](00-INDEX.md).
> Grades: **[M]** measured on the console, **[R]** reported, **[I]** inferred.

Confirms the pre-fix check in the console's own 13.60 kernel: solisten_proto_check tests only SS_ISCONNECTED|CONNECTING|DISCONNECTING (0xe) and ignores SS_ISDISCONNECTED. Then it locates the TCP callers and identifies the earlier gate - inp_flags & (INP_TIMEWAIT|INP_DROPPED) - which explains why every naive shutdown->listen shape returned -1 before the vulnerable check was even reached. This part is the static proof the bug is present plus the map of what must be avoided at runtime.

---

## Binary confirmation in the console's own 13.60 kernel (2026-12-14)

The public 13.60 live dump was aligned against the corpus text slice
(`tools/k1360_map.py`; VA = 0xffffffff8a9c0000 + file offset for that dump) and
`solisten_proto_check` disassembled at 0xffffffff8aec81d0:

```
push rbp; mov rbp, rsp; xor ecx, ecx
test byte ptr [rdi + 0x10], 0xe     ; SS_ISCONNECTED|CONNECTING|DISCONNECTING
mov eax, 0x16                      ; EINVAL
cmove eax, ecx
pop rbp; ret
```

`so_state` is at +0x10 and the mask is 0xe. `SS_ISDISCONNECTED` is not tested -
the exact pre-fix check from SA-26:102, confirmed in PS5 kernel code. (The
`0x10` above is the *offset* of so_state, not the flag value: FreeBSD 11.0
`sys/sys/sockstate.h` defines SS_ISDISCONNECTED as 0x2000; 0x10 is
SBS_CANTSENDMORE in the socket-buffer state, a different field.)
`solisten_proto` follows at 0xffffffff8aec81f0 (sets qlimit [so+0x70] and
SO_ACCEPTCONN bit 2 at [so+8]).

The P90 sequential `shutdown -> listen` returned -1 because `tcp_usr_shutdown`
does not clear `SS_ISCONNECTED`; the disconnected state comes from TCP
teardown (peer FIN/RST). P91 tests that shape.

## Hardware shapes tried (all returned -1 for the second listen)

| shape | setup | listen after |
|---|---|---|
| P90 seq | accept PC connection, shutdown(8,2) | -1 |
| P91 peerclose | accept, PC graceful FIN, 3 s settle | -1 |
| P91 peerclose + RST | accept, PC abortive close (SO_LINGER 0), 3 s settle | -1 |

So the missing `SS_ISDISCONNECTED` check is confirmed in the 13.60 binary but
none of these shapes reaches it on hardware: either the bit is not set in these
paths, or `tcp_usr_listen` rejects the socket earlier (e.g. INP_DROPPED after
RST returns ECONNRESET). Next step is to disassemble `tcp_usr_listen` in the
aligned 13.60 dump (`tools/k1360_map.py`) and read its checks in order.

### Follow-up: the callers of solisten_proto_check (13.60 dump)

Scanning the dump for `call 0xffffffff8aec81d0` found three sites:

| call site | reading |
|---|---|
| 0xffffffff8b298c2a | TCP listen path |
| 0xffffffff8b29a2ea | second TCP path (v6?) |
| 0xffffffff8b34d66b | likely UNIX-domain `unp_listen` |

Both TCP-looking callers first do, right before the call:

```
test byte ptr [r14 + 0x6f], 5
je   ...
mov  r15d, 0x16          ; EINVAL
```

i.e. an `inp_flags` test that returns EINVAL before `solisten_proto_check` is
even reached. That is the likely reason all three hardware shapes returned -1.
Next: identify those flag bits, find a reachable state that passes them while
`SS_ISDISCONNECTED` is set, and only then build the listen/shutdown race.

## The inp_flags check: INP_TIMEWAIT | INP_DROPPED (confirmed)

`test byte ptr [r14 + 0x6f], 5` is `inp->inp_flags & (INP_TIMEWAIT | INP_DROPPED)`:

- At 0xffffffff8b298bb1 `r14 = qword ptr [so + 0x18]` = `so->so_pcb` (inp), so
  the tested dword is inp_flags at inp+0x6c - the stock 11.0 inpcb offset
  (byte 0x6f = bits 24 and 26).
- FreeBSD 11.0 `sys/netinet/in_pcb.h`: INP_TIMEWAIT = 0x01000000,
  INP_DROPPED = 0x04000000 -> 0x05 in the high byte.
- 11.0 `tcp_usr_listen()` (tcp_usrreq.c:390) returns EINVAL for this check,
  matching `mov r15d, 0x16` in the dump. The rest of the function matches 11.0
  source exactly too: `solisten_proto_check`, then `inp_lport == 0` ->
  `in_pcbbind`, then `tcp_state_change(tp, TCPS_LISTEN)` + `solisten_proto`
  (0xffffffff8b298c9d onward). The second call site (0xffffffff8b29a2ea) is
  `tcp6_usr_listen` with the same structure.

So the sequential shapes end at -1 because after peer FIN/RST teardown the inp
is INP_TIMEWAIT (or INP_DROPPED), and listen returns EINVAL before
`solisten_proto_check` runs.

