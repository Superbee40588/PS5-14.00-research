# Part 1 - The advisory and reachability

> Split from `SA26102_LISTEN_RACE_2026-12-14.md`, source lines 1-56.
> Index and reading order: [`00-INDEX.md`](00-INDEX.md).
> Grades: **[M]** measured on the console, **[R]** reported, **[I]** inferred.

The primary source for the whole investigation: FreeBSD-SA-26:102.socket (CVE-2026-127762). It states the bug (listen(2) permitted after disconnect while TCP may still own the data buffers), why 14.00 is affected (it shipped 2026-09-16, the fix is 2026-12-02), what is reachable from WebContent (socket/bind/listen proven, connect denied), and the design of the first probe P90. Read this first - every later part assumes it.

---

# SA-26:102 / CVE-2026-127762 - listen(2) after disconnect on TCP - 2026-12-14

New lead found by scanning the web in the continuation session. This is the
first candidate in this project that is (a) confirmed present in 11.0-era
source, (b) fixed after 14.00 shipped, and (c) reachable without connect().

## Advisory (FreeBSD-SA-26:102.socket, 2026-12-02)

"listen(2) permitted a socket to become a listening socket after it had been
disconnected. However, TCP may continue to operate on a socket's data buffers
for some time after marking it disconnected, for example while handling
shutdown(2). A concurrent call to listen(2) could thus cause TCP to operate on
the connection queue as if it were a data buffer."

Impact: unprivileged local privilege escalation via memory corruption.
Fix: `solisten_proto_check()` and the `solisten_proto()` KASSERT now also
reject `SS_ISDISCONNECTED`.

## Why 14.00 is affected

- 14.00 shipped 2026-09-16; the fix is 2026-12-02, outside any merge window.
- FreeBSD 11.0's `solisten_proto_check()` (releng/11.0 `sys/kern/uipc_socket.c`
  line 730) rejects only `SS_ISCONNECTED | SS_ISCONNECTING |
  SS_ISDISCONNECTING` - it does not test `SS_ISDISCONNECTED`, exactly the
  pre-fix code.
- `soisdisconnected()` clears SS_ISCONNECTED and sets SS_ISDISCONNECTED, and
  `shutdown(2)` reaches it once the TCP state is >= FIN_WAIT_2 (see the
  reachable-state section below), so a following `listen(2)` passes the check.

## Reachability

- `socket`, `bind`, `listen` are proven from WebContent (P74).
- `shutdown` and a second `listen` are in the shape that already produced a
  **console-DOWN** (kernel panic) in the earlier P72 run.
- A *connected* TCP socket is obtainable without connect(): the console
  listens, the PC connects, the console calls `accept()` (fd 8 on this bench,
  since fds 6,7 are held by the KASLR block). The PC can then queue data in
  so_rcv so `tcp_shutdown` has real mbufs to work on.

## Probe P90_tcp_sa26102

`tcp_accept_shutdown_listen` in tools/probes.js:
socket(5) -> bind 0.0.0.0:33831 -> listen(5,4) -> accept -> 8, then
shutdown(8, SHUT_RDWR) -> listen(8,1).
The PC side runs `tools/tcp_connector.py <redacted-ip> 33831 8192` which
queues 8 KiB on the accepted socket. `spec.stage = "race"` switches to a
thr_new child looping `listen(8)` while the parent calls `shutdown(8)`.

## Status

First run pending at time of writing. Positive signals, in increasing order:
- second listen returns 0 (state check missing, as in 11.0);
- wedge or panic (buffer actually reused while TCP is active);
- with the race stage, a panic/dump that is attributable to the concurrent
  listen/shutdown.

