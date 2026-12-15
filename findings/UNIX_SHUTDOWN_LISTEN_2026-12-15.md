# SA-26:83 unix-socket shutdown/listen arm - 2026-12-15

First kernel-level result from the unix-socket sibling of SA-26:102 on the
14.00 bench, via probe `unix_shutdown_listen` (catalog P136).

## Shape

```
socketpair(AF_UNIX, SOCK_STREAM) -> 5, 8     (measured fd order)
socket(AF_INET, SOCK_DGRAM)      -> 9        (UDP marker channel to the PC)
write(8, 16 bytes)                          (peer write while connected - no SIGPIPE)
shutdown(5, SHUT_WR)
listen(5, 1)
shutdown(5, SHUT_RDWR)
listen(5, 1)
recvfrom(5, MSG_DONTWAIT)                    (trimmed in the run below)
getpid; close(5); close(8)
```

Each step is preceded by a UDP marker carrying its index, so the last marker
on the PC names the call that never returned.

## Observed

- Run with the full chain: markers `tag=7` (twice, two attempts) - i.e. both
  `listen` calls returned and the chain was about to run `recvfrom`.
- Run with `recvfrom` trimmed (`steps=7`): last marker `tag=6` (about to run
  the second `listen`), then **CONSOLE NOT PINGING** - the console went down.
  That is the first kernel-level panic from this chain.

## Reading

- The two `listen` calls are not themselves a guaranteed wedge: in the full
  run both returned (marker 7 was sent).
- The console went down in the trimmed run after marker 6, so the fatal step
  is one of: second `listen`, `getpid`, `close(5)`, `close(8)`.
  `close()` on a socket that is a listener while its peer is still connected
  is the prime suspect - the detach path runs on the converted state.
- No return values were captured: the page never dumped in the fatal run.

## Next arms

1. `steps=7` with markers before each close (`tag=8` close(5), `tag=9`
   close(8)): last marker tells whether the panic is `listen` or `close`.
2. If `close(5)` is the killer: vary what fd 5 is (connected, shut down,
   converted) and the peer's state, and watch for a shape where the kernel
   survives - that shape is a UAF candidate rather than a clean panic.
3. Keep the UDP oracle running; it is the only channel that survives the
   page.

Console state after the run: down, needs a power cycle.
