# SCM_RIGHTS reference leak (CVE-2019-5607) - 2026-12-13

Continues the lead from SESSION_2026-12-13.md. The prior P85/P86 negatives are
**invalid tests**, not evidence against the bug; the probe wrote the fd to the
wrong cmsg offset. A corrected run is pending.

## Source baseline (new)

Fetched `releng/11.0` `sys/kern/uipc_usrreq.c` (FreeBSD 11.0 release). This is
the kernel generation the 14.00 image reports (`1100122` string).

### The 11.0 bug

`unp_internalize()` builds a *new* control chain in `*controlp` and `fhold()`s
each passed file in its second pass. On any later error it does:

```c
out:
	m_freem(control);      /* frees only the ORIGINAL mbuf */
	return (error);
```

The internal chain (holding the file references) is left to the caller,
`uipc_send()`, whose error path also only does `m_freem(control)`. Nothing
calls `unp_freerights()`, so every completed SCM_RIGHTS cmsg leaks one
reference per fd.

Trigger shape in stock 11.0: **a completed SCM_RIGHTS cmsg followed by any
error in a later cmsg** (bad length, bad level, unknown type, ...).

### The 2019 fix (FreeBSD-SA-19:17, CVE-2019-5607)

The fixed code adds, in the `out:` path:

```c
if (error != 0 && initial_controlp != NULL)
	unp_internalize_cleanup_rights(*initial_controlp);
m_freem(control);
```

`unp_internalize_cleanup_rights()` walks the internal chain and calls
`unp_freerights()` on every SOL_SOCKET/SCM_RIGHTS cmsg, which ends in `fdrop`.

## Why P85/P86 prove nothing

The probe wrote the fd at `cmsg + 12`:

```js
A.write32(cmsg, 0x14);        // cmsg_len = CMSG_LEN(4)
A.write32(cmsg + 12, 9);      // WRONG: this is alignment padding
```

On this ABI `CMSG_DATA = cm + _ALIGN(sizeof(cmsghdr)) = cm + 16`
(`_ALIGNBYTES == 7`). The kernel therefore read fd **0** from the zeroed
buffer, not fd 9.

- P85 (valid RIGHTS + malformed cmsg): kernel internalized fd 0; a leak would
  hold *fd 0's* file, while the oracle re-binds the TCP port. bind=0 is
  expected either way.
- P86 ([valid, invalid] in one cmsg): kernel read [0x40000000, 0] - the
  invalid fd comes first, pass 1 fails before any fhold. No leak on stock
  11.0 either. bind=0 is expected either way.

Fix applied in `tools/probes.js`: fd data now at +16 (and +20 for the second
fd). Corrected P85 run 2026-12-13 23:12 (log
`logs/archive/probe-20261213-231217-returned.log`):

| call | result |
|---|---|
| socketpair | 0, sv = [5, 8] |
| socket | 9 |
| bind(9, <redacted-ip>:0x8431) | 0 |
| sendmsg(5, RIGHTS[9] + malformed cmsg) | **-1** |
| close(9) | 0 |
| socket | 9 |
| bind(9, same addr) | **0** -> no leaked reference |

## Outcome

The leak is **not present** on 14.00: the corrected, source-matching trigger
produced no leaked file reference. This agrees with `subagent_scm_rights.md`
(fix present, cleanup at `0xffffffff80b9c207`). The lead is closed unless a
different SCM error shape is found that bypasses the cleanup; the two known
shapes (bad fd in one cmsg; malformed cmsg after a completed RIGHTS cmsg) are
now both negative with a valid oracle.

Remaining notes:

- P86's [valid, invalid] shape cannot leak on the 11.0 code either (pass 1
  validates every fd before any fhold), so it was never a good positive test.
- The empty-SCM_RIGHTS NULL-write panic hazard reported by the static document
  remains untested and should stay out of probes.
