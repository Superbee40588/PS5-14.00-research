# Relapse 14.22 port vs the 14.00 AIO surface - 2026-12-14

Source: `ps5-1422-research-master/tools/jb1422/kernel/relapse1422.js`
(kernel stage of the public Relapse exploit 7.00-13.60, ported to 14.22).

## What the port actually uses

- Arm step = **AIO waiter vector**: `aio_multi_wait` (663) holds a
  `count * 0x38` waiter array inside the group, churned frees reclaim it,
  then a `sysctl_oid.oid_kind` flip (0x80048002 -> 0x70048002) turns the UAF
  write into a permission bypass.
- `aio_multi_delete` (662) is **not used by the chain** - the port says so and
  adds a separate `armViaMultiDelete` fallback. The 14.20 fix for the
  Prolapse delete bug therefore does not close the Relapse chain by itself.
- Structures are claimed stable 7.00-13.60: waiterSize 0x38, requestSize 0x28,
  group {num 0x00, state 0x08, waiters 0x50}.

## Status against 14.00

- **Waiter vector: likely closed.** The bench catalog note on
  `P11_aio_surface` records that 14.00 patched `aio_multi_wait`. If true, the
  main Relapse arm cannot run on the target. (Not re-measured here; the note
  predates this pass.)
- **Delete/double-free vector: exposed but unshaped.** The multi_delete fix is
  after 14.00 (Sony fixed it in 14.20), so 14.00 carries the bug. Bench
  evidence: P50, P50c, P64, P67 hang with the console up and only a PC_PRE
  line - live trigger, no attribution and no primitive. P50a/P50b return:
  `aio_submit_cmd` (669) accepted the request and wrote AIO id 0x9f, then
  delete/poll returned zeros.
- **`armViaMultiDelete` as written is not 14.00-ready**: it submits through
  `AIO_SUBMIT` (661), which the port's own comments call a nosys trampoline on
  13.60. The working 14.00 submit path is 669 (`aio_submit_cmd`,
  args cmd/request/count/prio/idOut) as used by the bench probes.
- **No reclaim stage.** `armViaMultiDelete` submits, deletes, polls and arms -
  it never reclaims the freed object with controlled data, so even a
  successful double free would not become a controlled write. The controlled
  reclaim is the actual exploit, and it is the missing piece.

## Useful for 14.00

- 14.00 Tier-1 constants are already available locally
  (`PS5-14.00-Kernel-Research-main/research/ws5_dumps.md`):
  TEXT = DATA - 0x0CE0000, allproc = D + 0x28D9EA0,
  security_flags = D + 0x0DA4064, rootvnode = D + 0x315B510.
  So if a primitive is obtained, the curproc/ucred stages are portable.
- The 14.22 kernel ELF (`disasm-main`) matches the port's offsets and can be
  used to study the AIO object layout.

## Verdict

No ranking change. AIO stays a live-but-unshaped lead: the delete vector is
open on 14.00 and already hangs the console, but the port adds no reclaim
primitive. The next useful work is a reclaim strategy for the freed AIO
request/waiter, not more offset hunting.
