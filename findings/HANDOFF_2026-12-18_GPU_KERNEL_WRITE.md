# Handoff - 2026-12-18 (afternoon): GPU kernel write landed; fd-table stage next

Brief for the next session. Read this with
`HANDOFF_2026-12-18_NETCONTROL.md` (the long netcontrol handoff) and the
2026-12-18 sections of `KERNEL_RW_STRATEGY_2026-12-15.md`.

Grades: [M] measured on console, [E] observed in our 14.22 ELF, [I] inferred,
[R] reported by external lineage.

## 0. State in one glance

- **GPU-driven kernel WRITE is proven on 14.00 [M].** `gpu_dma_write`
  (`gpu_stale_read` with `kwrite+dma_write`) returned VERDICT 130:
  `pk01 = 0x41...` (our DST marker), every other pipe `0x4d`, `p_after = 0x41`.
  The DMA wrote through a stale GPU PTE into a kernel pipe buffer that had
  reclaimed the freed victim pages. This is the write half of the
  the reference-style primitive reproduced on our bench.
- **The GPU probe had a latent dump-phase bug, now fixed.** `gpu_stale_read`
  referenced an undefined `oracle`, threw
  `POC_ERR Can't find variable: oracle` at dump time and lost every
  `PROBE_BUF`. That is why earlier GPU runs looked data-less. `BEACON_CAPACITY`
  was also raised 128 -> 512 in the served `web-recon/.../arw.js` and the bench
  copy.
- **fd-table stage: probe built and validated, not yet run to completion.**
  `gpu_fdtable` (mode `fdtable` in `gpu_stale_read`) grows `fd_ofiles` with 800
  `dup()` calls after freeing the victim pages, then DMA-reads the stale page
  back. Every attempt so far has died in WebKit calibration (calfail), never
  in the probe.
- Console: up. Runner: idle. Nothing is committed beyond the last push
  (check `git log`; this file and the strategy doc are local-only until
  committed).

## 1. Immediate next actions, in order

1. **Get `gpu_fdtable` to run.** It needs a fresh WebContent process:
   close/reopen the User's Guide, or power-cycle. Command:

   ```
   $env:PS5_IP='192.168.1.184'
   cd ps5-1400-bench
   python tools/probe_runner.py --catalog tools/gpu_read_catalog.json --only gpu_fdtable --once --repeat-all
   ```

   Calibration failures are WebKit groom drift; retry or power-cycle, do not
   change the probe for them.
2. **Read the DUMP.** Success signature for fd-table reclaim:
   - at page offset 0: a plausible `u32` table size (64, 128, ..., 1024) - the
     first dword of `fd_ofiles`;
   - entries every `0x30` bytes after `table+8`, each with a kernel pointer at
     entry+8 (the `struct file *`) and the constant words
     `0x20007ffffffffff` / `0x4000000001fffff` at entry+8/+0x10 (from the
     public probe's table-page matcher - confirm on our dump);
   - failure signatures: `0xee` poison (DMA did not run), `0x41` fill
     (nothing reclaimed the pages), or unrelated heap content.
3. **If reclaimed:** build the write arm - DMA-write forged `file` entries into
   the reclaimed table page (we already have `gpu_dma_write`, which writes DST
   through the stale PTE; the source buffer content is the only change), then
   drive `fchown`/`fchmod`/`ioctl` on the forged fds.
4. **If not reclaimed:** increase `dup_count`, and/or interleave the victim
   free inside the growth storm so the big table allocation is the next page
   consumer (currently the free happens before all 800 dups).

## 2. fd-table facts already established [E]

- `filedesc_grow_table` (`0xffffffff8093acc0`): table = `want*0x30 + 0x18`
  bytes; `want` rounded to 64; growth doubles, capped by a global max; chunk
  pointer array at `fdp+0x20` realloc'd per 64-fd chunk; old table freed
  whenever the new size >= 0x80.
- Entry layout from `fd_table_lookup_ref_entry` (`0xffffffff8093bd70`):
  header `{u32 size; ...}` at +0; fd N's entry at `table + 8 + N*0x30`;
  `struct file *` at entry+0x08; the lookup refcounts `file+0x28`.
- `dup` = syscall 41: sysent slot 41 -> `0xffffffff8046dc28` -> `sys_dup`
  `0xffffffff80937b40` -> tail-jump `kern_dup` `0xffffffff80937890`.
- 14.22 native sysent: `0xffffffff810aa958`, 737 entries (13.60: 735; 14.10
  live dispatch: 677). Slot addresses can be read from there directly.

## 3. The public mechanism to study (prior art, not copied)

Read from `the reference/PS5-14.00-Debug-Menu`'s `payload.probe714.js` (public):

- ~8220 `dup()` calls around the victim free grow the fd table onto the
  reclaimed pages; a GPU scan of the pages finds the fd table (constant entry
  words) and a page-aligned **direct-map pointer**, used as `kBase`.
- Fake `struct file` objects are placed at `kBase + 24*0x4000 + offsets`
  (linear direct-map assumption), fd-table entry file pointers are overwritten
  to point at them, and `fchown`/`fchmod`/`ioctl` on those fds become kernel
  reads/writes; `ucred` fields (incl. caps at `cred+0x60`) are patched.
- The debug-flag page PTE is remapped to a user copy page after a
  `proc -> vmspace -> pmap -> pml4` walk done with the forged fds; TLB flushed
  by mprotect plus a 32 MB `/dev/zero` read.
- Their KASLR slide comes from the RTM reply (same over-read we use).

Open static questions for us [I]:
- Our `struct file` layout: the corpus says `f_data` at +0x00; the public
  probe aims fields with `-0xbc` offsets. Verify the real 14.22 layout before
  porting anything.
- Find the shm `fileops` table address in our 14.22 ELF (public probe uses
  `0xffffffff8277fc98 + slide` on its build).
- Whether our reclaimed page set is linearly mapped in the direct map (the
  `kBase + fixed offsets` assumption). A returned fd-table dump will show
  whether neighbouring pages are contiguous.

## 4. Also pending from this session

- `P62i_netctl_peer_spin64` and `P62j_netctl_peer_spin256` are built but never
  run (peer-window lane; low priority while the GPU lane is hot).
- The netcontrol lane is parked: 6 crashes, 5 hangs, 0 oracle data. Do not
  re-run the plain crashing arm.
- The long-form netcontrol handoff is `HANDOFF_2026-12-18_NETCONTROL.md`.

## 5. Bench recipes

```
$env:PS5_IP='192.168.1.184'
cd ps5-1400-bench
python tools/probe_runner.py --catalog tools/gpu_read_catalog.json --only <ARM> --once --repeat-all
```

- One runner at a time. After a calfail storm, refresh the WebContent process
  (reopen User's Guide; power-cycle for a full reset).
- Trust `hex=` over the signed summary (`sval`).
- Prune `logs/archive` when the disk is tight.
