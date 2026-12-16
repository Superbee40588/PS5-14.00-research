# AFTERGLOW 14.04 Current State (evidence audit)

**Audit time (local):** 2026-12-12 00:58:03 -05:00 (20261212-005803)  
**Scope:** Read-only audit of existing logs/state/build artifacts. No exploit stages executed. No Guide reopen triggered. No rebuild performed. No console/settings/firmware changes.

## 1) Actual observed state

- **Orchestrator process:** RUNNING (confirmed)
  - PID 7080, command: `"C:\Users\benso\AppData\Local\Programs\Python\Python312\python.exe" -u aggr_orchestrator.py`
  - Start: 2026-12-12 00:47:09 AM (local, per WMI CreationDate)
  - CWD not recorded by WMI; command line matches `ps5-1400-bench/tools/aggr_orchestrator.py` deployment.
- **Host/DNS processes:** RUNNING (confirmed)
  - PID 15324: `host.py --ip <redacted-ip> --port 443 --dns-port 53 --doc-root C:\ps5-derive\research-1400\web-recon` (started 2026-12-11 16:42:39)
  - PID 9928: `fakedns.py -c ...\galberik-userland\config\dns.conf -p 53` (started 2026-12-11 16:42:40)
- **Active host log:** `C:\Users\benso\OneDrive\Documents\Default Project\ps5-1400-bench\logs\host-20261211-164239.out.log`
  - Size 178,423 bytes, 2,438 lines, mtime 2026-12-12 00:57:58 (at audit). File was actively written/locked by host process (hash taken from snapshot copy).
- **Orchestrator state (authoritative file):** `logs\aggr-orchestrator-state.json` (mtime 2026-12-12 00:56:52)
  - `good = [aio_init, ipv6, mmap, namedobj, notify, sockpair, sysctl, thr_self]`
  - `kb = []`
  - `r = [pipe]`
  - `test = [pipe]`
  - `done = false`, `final = false`
- **Staged/served payload (observed):** `C:\ps5-derive\research-1400\web-recon\document\en\ps5\src\poc\payload.js`
  - `AGGR_SKIP = 'namedobj,ipv6,sockpair,mmap,sysctl,thr_self,aio_init,notify'` (i.e. pipe-only aggressive test is staged)
  - `core.js` contains `setTimeout(function () { location.reload(); }, 10000);` (auto-reload on)
- **Last orchestrator-classified run:** `2026-12-12 00:57:13 RUN retry` (CAL_INDEX_DRIFT got=1507 want=1543) for test=`pipe` -> `logs/archive/aggr-auto-20261212-005713-retry.log`.
- **Latest observed page load in live host log (after that):** line 2404, `GET /document/en/ps5/ 200` (mtime context ~00:57:58). That run reached calibration and ended with `VERDICT INCONCLUSIVE_CAL_INDEX_DRIFT|got=1507|want=1543` (lines ~2425-2427). No pivot (`PC_PRE pass=2`) observed for this latest load. No new orchestrator RUN line was written yet at audit snapshot time (status log tail still ends at 00:57:13).

## 2) What the "IPv6-only run" actually shows

The user-reported "latest IPv6-only run reached `PC_PRE pass=2`" is **not the final state**.

Evidence shows the IPv6-only run completed and **RETURNED**:
- Archive: `logs/archive/aggr-auto-20261212-005652-returned.log` (2026-12-12 00:56:52)
- Test staged at that point: `ipv6` (skip namedobj,pipe,sockpair,mmap,sysctl,thr_self,aio_init,notify) per status log line `00:55:58 staged test=ipv6 ...` / `00:56:52 RUN returned ...`
- Key beacons: `SETTER_RETURN pass=2|returned=1`, `PIVOT_POST pivot=0x00000007eee1e678|result=0x0000009700000000|delta=0`, `POC_DUMP n=20`, `POC_R0 sval=151` (getpid), `RTHDR hdr=2b0a00055d646b72|pattern=ok`, `KR_KBASE guard=0xffffffff85e0c310|kbase=0xffffffff824c0000|64k=true`, `VERDICT 151`.
- Orchestrator then advanced bisect to `pipe` only (`00:56:52 staged test=pipe ...`) and marked `ipv6` good (state file).

**Conclusion:** IPv6-only = PASS/RETURNED (observed). It did not hang.

## 3) Console / network state (not directly verifiable)

- Console state: **UNKNOWN** (no direct console telemetry; only host-log observations). No new pivot reached after 00:56:52 return.
- Reported console IP `<redacted-ip>` / PC `<redacted-ip>` cannot be verified from logs in this audit; DNS log evidence in earlier context showed 185 querying, but this audit did not re-probe the network (passive only).
- No evidence of crash/panic in host logs; hang classification is JS/ROP non-return (page dead) per existing project convention, not a confirmed kernel panic.

## 4) Safety / boundary compliance

- No Guide reopen triggered.
- No exploit/payload/kernel-probe/crash test executed.
- No bisect/calibration run initiated by this audit.
- No rebuild/modification of exploit-bearing binaries. (Files were read/copied for evidence only.)
- No firmware/console settings/game data/config changes.
- Active orchestrator was left running; no intervention.

## 5) Evidence preserved

- Read-only snapshot folder: `C:\Users\benso\OneDrive\Documents\Default Project\ps5-1400-bench\logs\archive\evidence-snapshot-20261212-005803\`
  - Contains status/state/host log copies, all `aggr-auto-*` archives, and provenance copies of orchestrator/builder/payload/boot/core/rop/arw.
- Hash manifest: `C:\Users\benso\OneDrive\Documents\Default Project\ps5-1400-bench\AFTERGLOW_14.04_HASH_MANIFEST.txt`
- Run evidence CSV: `C:\Users\benso\OneDrive\Documents\Default Project\ps5-1400-bench\AFTERGLOW_14.04_RUN_EVIDENCE.csv`
- Hang analysis: `C:\Users\benso\OneDrive\Documents\Default Project\ps5-1400-bench\AFTERGLOW_14.04_HANG_ANALYSIS.md`

## 6) Recommended next safe action (no action taken)

1. **Do not attribute the hang to IPv6.** IPv6-only returned cleanly with RTHDR OK and KASLR match.
2. Let the running orchestrator continue passively; it is already staged on the next candidate (`pipe` only) and is auto-retrying calibration aborts. No user input needed unless a real hang occurs (page dead / JS thread blocked) — in that case the only required action is one Guide reopen; do not rebuild or change payload.
3. After the next decisive `pipe` result is captured by the orchestrator (returned or hang), snapshot/archive logs again before any manual changes.
4. If `pipe` hangs (reproduced), treat as "pipe is the blocking candidate" within this bisect model, but still record reproduction count/confounders before naming root cause. If `pipe` returns, bisect state becomes inconsistent with the single-culprit assumption and requires manual review of assumptions (possible multi-block interaction/order effect/timing sensitivity).
5. Keep `powercfg /h off` untouched (not run). Disk is ~1.26 GB free per prior report (not re-measured destructively). 
