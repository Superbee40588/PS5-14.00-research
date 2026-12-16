# Loopback TCP reachability for sendfile + MSG_OOB (CVE-2026-127748) - 2026-12-13

Continues SESSION_2026-12-13.md after SCM_RIGHTS was closed
(SCM_RIGHTS_2026-12-13.md).

## What the existing bench already measured

Re-read from the archived logs, not re-run:

- `tcp_loopback` spec `{calls:4}` (P74, probe-20261213-203617): socket -> 5,
  **fcntl(F_SETFL, O_NONBLOCK) -> -1** (blocked by the sandbox), bind -> 0,
  listen -> 0.
- `tcp_loopback` spec `{calls:7}` (P75, probe-20261213-203821): socket -> 5,
  fcntl -> -1, bind -> 0, listen -> 0, socket -> 8, fcntl -> -1,
  **connect(8, <redacted-ip>:0x8421) -> -1** even though fd 5 is listening on that
  address.

## New probe P87_tcp_loop_reach

`tcp_loop_reach` in `tools/probes.js`: socket, fcntl, bind <redacted-ip>:0x8425,
listen, socket, connect, accept. Two runs, both `hang(console_up)` at
`PC_PRE pass=2` with no probe beacons:

- probe-20261213-232053-hang(console_up).log
- probe-20261213-232105 (second attempt, same outcome)

## Interpretation

- The hang is `accept()`: the fcntl that was meant to make the listener
  non-blocking returns -1, so accept blocks once connect has failed.
- `connect()` to a local listening socket returns -1. Without errno we cannot
  distinguish EPERM (sandbox denies outbound TCP) from another error, but the
  listener is valid, so a policy denial is the leading explanation.
- The sendfile + MSG_OOB page-cache write needs a **local connected TCP pair**
  (both ends in WebContent) for the sf_buf-backed mbuf to exist. If connect is
  denied, this lane is not reachable from the sandbox.

## Open options before closing the lane

- `connectat(684)` / `accept4(686)` exist in the 13.60 table (684 connectat,
  686 accept4). 14.10 presence notes mark both "kills" on bad args. They share
  the same socket capability checks, so a sandbox connect denial should apply
  to them too, but they are the only alternate entry points.
- A safer accept: create the listener with `socket(AF_INET, SOCK_STREAM |
  SOCK_NONBLOCK)` (0x20000000) instead of relying on the blocked fcntl.
- Getting errno into a probe would settle connect's failure reason; the probe
  framework only supports syscalls, not calls to `errno_fn`, so this needs a
  small framework extension.

## Practical wall

Without a local TCP pair there is no sf_buf mbuf to corrupt, so
CVE-2026-127748 is not testable from WebContent as things stand. The remaining
candidates for this session are the sandbox wideners (P88) and the Sony
AIO/kqueueex error-path audit.
