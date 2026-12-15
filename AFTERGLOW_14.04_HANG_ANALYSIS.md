# AFTERGLOW 14.04 Hang Analysis (read-only audit)

**Audit time:** 2026-12-12 00:58:03 -05:00  
**Evidence base:** `logs/aggr-orchestrator-status.log`, `logs/aggr-orchestrator-state.json`, `logs/host-20261211-164239.out.log` (snapshot), `logs/archive/aggr-auto-*.log` (snapshot). See `AFTERGLOW_14.04_RUN_EVIDENCE.csv` and `AFTERGLOW_14.04_HASH_MANIFEST.txt`.

## Question

Do the observed hangs support blaming IPv6?

## Observed hang evidence

### Hang A — `aggr-auto-20261212-005259-hang.log` (00:52:59)
- Staged test (per status/state transition): `{ipv6, pipe, sockpair, mmap}`
- Skip: `namedobj,sysctl,thr_self,aio_init,notify`
- Last meaningful stage: reached `PC_PRE pass=2|mode=pivot|target=0x000000084225021e|stage=0x00000010002a6000` and `ROUNDTRIP_GATE ... exact=1`; `SETTER_RETURN pass=1` seen earlier; **no** `SETTER_RETURN pass=2`, **no** `PIVOT_POST`, **no** `POC_DUMP`.
- Classification: orchestrator marked `hang` (HANG_TIMEOUT=40s after PC_PRE pass=2; see `tools/aggr_orchestrator.py`).
- Interpretation: JS/ROP thread blocked after pivot entry. This is consistent with a blocking syscall/ROP-chain effect, but it does **not** identify which block inside the tested set caused it.

### Hang B — `aggr-auto-20261212-005558-hang.log` (00:55:58)
- Staged test: `{ipv6, pipe}`
- Skip: `namedobj,sockpair,mmap,sysctl,thr_self,aio_init,notify`
- Last meaningful stage: reached `PC_PRE pass=2|mode=pivot|target=0x000000083331c21e|stage=0x00000010002a6000`; `ROUNDTRIP_GATE exact=1`; **no** return/pivot-post/dump.
- Classification: `hang` by same rule.
- Interpretation: narrows candidate set to `{ipv6, pipe}` under the orchestrator's single-culprit bisect assumption. Still does **not** isolate IPv6.

## Contradicting / exonerating evidence

### IPv6-only return — `aggr-auto-20261212-005652-returned.log` (00:56:52)
- Staged test: `{ipv6}` only
- Skip: `namedobj,pipe,sockpair,mmap,sysctl,thr_self,aio_init,notify`
- Result: **RETURNED**
  - `SETTER_RETURN pass=2|returned=1`
  - `PIVOT_POST pivot=0x00000007eee1e678|result=0x0000009700000000|delta=0`
  - `POC_DUMP n=20`, `POC_R0 sval=151` (getpid)
  - `RTHDR hdr=2b0a00055d646b72|pattern=ok` (IPv6 RTHDR round-trip evidence present)
  - `KR_KBASE guard=0xffffffff85e0c310|kbase=0xffffffff824c0000|64k=true` (matches known 14.00 value)
  - `VERDICT 151`
- Interpretation: the IPv6 block executed and the chain returned cleanly in isolation. This directly contradicts "IPv6 alone caused the hang."

## Comparison and confounders

| Aspect | Hang A ({ipv6,pipe,sockpair,mmap}) | Hang B ({ipv6,pipe}) | IPv6-only return |
|---|---|---|---|
| Pivot reached | Yes (`PC_PRE pass=2`) | Yes (`PC_PRE pass=2`) | Yes |
| Returned | No | No | Yes (`SETTER_RETURN pass=2`, dump) |
| IPv6 present | Yes | Yes | Yes (only) |
| Pipe present | Yes | Yes | No |
| Sockpair/mmap present | Yes | No | No |
| RTHDR evidence | N/A (no dump) | N/A (no dump) | `pattern=ok` |
| KASLR | N/A | N/A | matches known kbase |

Confounders / limits:
- **Single-culprit assumption is baked into orchestrator** (`aggr_orchestrator.py`): it splits sets and assumes one blocking block. It cannot detect interaction/order effects (e.g., pipe only hangs when paired with some state, or a sequencing/timing interaction).
- **Calibration instability is high**: many `INCONCLUSIVE_CAL_INDEX_DRIFT` / `INCONCLUSIVE_THENABLE_TABLE_RANGE` retries before decisive runs. This indicates timing/layout sensitivity; hang reproduction count is small (1 per candidate set) and not controlled.
- **No post-hang console-side telemetry** beyond absence of return beacons. "Hang" means no return within 40s after PC_PRE pass=2; cause could be syscall block, bad pointer use in ROP chain, or other JS-thread stall. Not a confirmed kernel panic.
- **Build identity changed over bisect** by design (AGGR_SKIP mutated) but each run was rebuilt by the orchestrator; provenance snapshot captures current pipe-only build, not byte-identical historical per-run payloads except as reconstructable from status log + builder logic.
- **No independent reproduction count >=2 for the exact same build/config** except the two hangs involve different candidate sets (not identical tests).

## Assessment

- **IPv6 as culprit:** **NOT SUPPORTED**. Contradicted by the clean IPv6-only return (00:56:52) with RTHDR `pattern=ok` and normal KASLR.
- **`{ipv6,pipe}` contains a blocker (under bisect assumptions):** **SUPPORTED by two hang observations** (00:52:59 for superset, 00:55:58 for pair), but only as "candidate set contains blocker" — not root cause.
- **Pipe as current suspect:** **PLAUSIBLE / NEXT CANDIDATE**, not confirmed. Orchestrator correctly moved to `pipe` after IPv6 returned. Current state is testing pipe-only; latest pipe-only attempts were calibration aborts (no pivot), so pipe has **no decisive pass/hang result yet**.

## Missing telemetry / what would strengthen evidence

- A decisive pipe-only run (returned or hung after pivot) with archive.
- Reproduction: >=2 hangs for the same staged test/build hash.
- For any hang: capture whether console remained pingable / responsive (user-observed, not triggered by audit) to distinguish JS hang vs system panic.
- If pipe returns, re-evaluate for interaction effects (test pipe+ipv6 was already hung; but ipv6 alone returned — that would make pipe-alone-return vs pair-hang an interaction signal worth careful, controlled follow-up).

## Bottom line

**Do not label IPv6 the culprit.** The evidence exonerates IPv6 in isolation and points to `pipe` as the remaining un-exonerated candidate, but pipe is not yet decisively tested. Current run is unresolved (pipe-only calibration retries).