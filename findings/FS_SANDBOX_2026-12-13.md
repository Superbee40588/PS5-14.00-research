# Filesystem / sandbox wideners on 14.00 - 2026-12-13

Continuation of SCM_RIGHTS_2026-12-13.md and TCP_SENDFILE_OOB_2026-12-13.md.

## P88_fs_survey (returned, probe-20261213-232806)

| call | path / flags | ret |
|---|---|---:|
| i=0 | open("/", O_DIRECTORY) | 5 |
| i=1 | open("/", O_CREAT\|O_DIRECTORY) | 8 |
| i=2 | open("/dev", O_DIRECTORY) | 9 |
| i=3 | open("/dev", O_CREAT\|O_DIRECTORY) | 10 |
| i=4 | open("/dev/fd/0", O_RDONLY) | 11 |
| i=5 | open("/system", O_DIRECTORY) | -1 |
| i=6 | open("/system", O_CREAT\|O_DIRECTORY) | -1 |
| i=7 | open("/app0", O_DIRECTORY) | -1 |
| i=8 | open("/app0", O_CREAT\|O_DIRECTORY) | -1 |

- CVE-2026-127746 (O_CREAT|O_DIRECTORY permission bypass): no success/failure
  difference on any path tried. /system and /app0 fail both ways, so either the
  bypass is not present or the sandbox path policy rejects them before VFS.
- **fdescfs is mounted** (/dev/fd/0 opened), so CVE-2026-127745's prerequisite
  is real.

## P89_fdesc_trunc (returned, probe-20261213-234613)

For /tmp/aggr_probe, aggr_probe (cwd) and /data/aggr_probe: create O_RDWR,
write, reopen O_RDONLY, truncate("/dev/fd/5", 0), read back.

Every call returned -1 (27/27) and the read-back buffer stayed 0xAA: the
initial O_CREAT open failed for all three paths, so no reference file ever
existed and the fdescfs truncate was never reached. The sandbox appears to
offer no writable scratch path (or blocks O_CREAT entirely).

## Status of this lane

- fdescfs present, but the truncate primitive cannot be tested without a
  regular file we own. Using an existing system file would be destructive.
- Missing errno in the probe remains the main blindness; the raw syscall stub
  returns -1 for EPERM, EACCES, ENOENT and EBADF alike.
- Parked. Next lane: Sony-specific kernel handlers (AIO / kqueueex), where the
  corpus has decompiled code to aim at.
