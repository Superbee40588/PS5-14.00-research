# GPU stale-PTE probe - reconstruction notes (2026-12-16)

Draft: `tools/gpu_probe_draft.js` (`gpu_stale_read`).
Source of truth: `PS5-14.00-research/findings/ps5-14.00-kernel-read.md` (the
original probe source is gone - not in the workspace, git history or Downloads).

Merge into the bench: `AGGR_PROBES.gpu_stale_read = AGGR_PROBES_GPU.gpu_stale_read;`
then run with `AGGR_PROBE=gpu_stale_read` and, for the first boots,
`AGGR_SKIP=namedobj,reclaim,ipv6,pipe,sockpair,mmap,sysctl,thr_self,aio_init,ipmi`
so no earlier block consumes fds before the probe.

## Documented constants (verbatim from the write-up)

| Item | Value |
|---|---|
| Victim mapping `P` | `0x600100000`, 4 pages (`SZ = 0x4000`) |
| Readback `DST` | `0x600010000` |
| Command buffer `CMD` | `0x600000000` |
| Shared fill mapping `FILL` | `0x600200000` |
| Protections | `PROT_RW = 0x3`, `PROT_GPU_READ = 0x10`, `PROT_GPU_WRITE = 0x20` |
| PM4 header | `pm4_type3_header(0x50, 6)` + `dma_data_header() = 0x8c00c000` |
| IB descriptor | `0xc0023f00`, command pointer, `7` |
| ioctl | `0xc0108102`, arg `{0, 1, ibd}` |
| Reclaim | 64-128 `thr_new` threads parked in blocking `select()`, 15-100 ms settle |
| Slide gate | `(K >> 32) == 0 && (K & 0xffff) == 0xc8f0`, anchor `0xffffffff83b5fa20` |
| Frame anchors | `S-0xffffffff80e32b24`, `sleepqRA-0xffffffff80e472c7`, `SP80-0xffffffff80e4710c` |

## Reconstruction decisions (NOT in the write-up - review before console)

1. **How memory outside the stage gets its bytes.** `write64()` only writes
   inside the stage arena (`arena.js` `stage_offset`), so no JS store can touch
   `P`/`CMD`/`DST`. Everything is done with syscalls: the victim object is
   filled with the PAT sentinel through `write(shm_fd, PATBUF, 0x1000) x4`,
   and `CMD` is a second shm object filled through its fd, then mapped
   GPU-readable at `0x600000000`.
2. **PM4 packet layout.** 7 dwords total, which matches the IB size `7`:
   `[0]=0xC0065000` (header), `[1]=0x8C00C000` (dma_data control),
   `[2..3]=P`, `[4..5]=DST`, `[6]=0x4000`. The write-up's wording ("header
   combined with dma_data_header") could instead mean `[0]=0xCC06D000`; the
   draft notes that alternative.
3. **IB array entry dw3 = `0x80000000 | 7`.** The corpus `/dev/gc` audit
   (`research/subagent_gc_audit.md` §5) shows the driver masks the qword and
   ORs `vmid<<56`, so the valid bit is cosmetic and the size field is what
   counts; the template's `0x80000000` is kept for fidelity.
4. **fd map.** Lowest free fd is assumed to be 5 at probe start (the KASLR
   block closes its socket). Order: victim shm 5 -> CMD shm 6 (opened while 5
   is held) -> `/dev/gc` 5 after `close(5)` -> pipe 7/8. All are spec
   overrides, and every return is dumped as `PROBE_CALL` for verification.
5. **DST protections** `0x33` (RW + GPU_R + GPU_W) on an anon private mapping,
   and **CMD** `0x13`. The write-up does not state them.
6. **When the GPU PTE is installed.** Assumed at `mmap(PROT_GPU_READ)` time
   (the paragraph in §2.1 reads that way), so no warm-up submit is needed
   before the COW/free. `CMD2` is not used by the draft.
7. **GPU is asynchronous.** A `nanosleep` (default 100 ms) runs between the
   ioctl and the readback; there is no fence in the chain.
8. **Getting the readback out.** `DST` cannot be hexdumped directly (the
   generic hook only reads the stage), so the chain copies it through a pipe
   (`write(pipe_w, DST, 0x1000)` + `read(pipe_r, DUMP, 0x1000)` x4) and the
   16 KiB is dumped as 256 `PROBE_BUF` entries (`dst00..dstff`, 0x40 each -
   the hook's per-buffer cap).
9. **Spray size.** The stage heap is 64 KiB (`STAGE_SIZE=0x20000`, heap
   from `0x10000`). A parked child never returns from `select` and syscall
   entry switches to the kernel stack, so all children share ONE user stack
   by default (`shared_stack`); that fits 24 threads (spec-tunable, 32 still
   fits) instead of the 8 of the per-child-stack version. The write-up used
   64-128 - going higher needs the stacks moved out of the stage.

## Stage budget (kids=24, shared 0x1000 stack)

stack 0x1000 + params/ctid ~0xB40 + DUMP 0x4000 + PATBUF 0x1000 +
EEBUF 0x1000 + packet/IB/arg/timespecs ~0x120 = ~0x7160 of 0x10000.

## Self-test harness (2026-12-16)

`gpu_probe_selftest.html` (workspace root) embeds the draft and runs it
against a mock `A` (arena allocator, `to_bigint`/`to_number` checks exactly
like `core.js`, call recorder) in the in-app browser. It caught a real bug:
the push helper was named `P`, colliding with the victim address constant
`P = 0x600100000`, which surfaced on console as
`STAGE_STOP|value must be a safe integer or BigInt`. Helper renamed to
`pushC`; map arm now builds `OK calls=16 heap_used=20640`.

## First on-console measurements (2026-12-16)

`gpu_stop1` and `gpu_stop10` returned (archive
`probe-20261216-222734-returned.log`, `probe-20261216-222543-returned.log`):

- `shm_open(SHM_ANON)` -> **fd 5** (the fd map is right)
- `ftruncate(fd, 0x4000)` -> 0
- `write(fd, PATBUF, 0x1000)` x4 -> 0x1000 each
- `mmap(FILL=0x600200000, ...)` -> **0x600200000 exactly** (the VA is free)
- `mlock(P, 0x4000)` -> 0
- COW `mprotect(P, 0x4000, RW|GPU_R)` -> 0

No hang through call 10. `gpu_stop12` returned: `shm_open #2` landed on
**fd 8**, not 6 (fds 6/7 are already open in WebContent), so
`ftruncate(6, ...)` returned -1 and the PM4 `write(6, ...)` went into a
foreign fd and blocked that pivot (the `stop13` hangs). Corrected fd map:
victim shm 5, CMD shm 8, `/dev/gc` 5, pipe 9/10.

Full map arm then RETURNED (`probe-20261216-224138-returned.log`):
`mmap FILL -> 0x600200000`, `mmap P -> 0x600100000`,
`shm_open #2 -> 8`, `ftruncate(8) -> 0`, `mmap DST -> 0x600010000`.
The whole victim setup + CMD + DST mapping is validated; the next run is
the read arm (free + spray + PM4 submit).

First full read arm (`probe-20261216-224302-returned.log`): the complete
chain executed - `ftruncate(0)` freed the pages, 8 `thr_new` children were
created (all ret 0), `/dev/gc` opened on fd 5, and the **ioctl submit
returned 0** (IB accepted and committed). The pipe copy-back also worked.
But every DST chunk read back zero, which is ambiguous: no DMA at all, or
a DMA that hit zero-filled kstack pages. The probe now poisons DST with
0xee through the pipe before the submit: 0xee = the GPU never executed the
packet, 0x41 = DMA ran and nothing reclaimed, anything else = reclaimed
kernel data.

## Packet format correction (2026-12-17)

The working builder in `ps5-freebsd-loader-main/source/gpu.c`
(`pm4_build_dma_data`) encodes **count-1** in the type-3 header:
`((3)<<30) | ((count-1)<<16) | (opcode<<8)`. For DMA_DATA (0x50, count 6)
that is **0xC0055000**, not the 0xC0065000 used so far. A wrong count makes
the CP misparse the stream and fault the channel - which fits every hang
seen after the first submit. Its control dword 0x8C00C000, descriptor
`{0xc0023f00, lo, hi, size_dwords}` and submit `{0,1,&ibd}` all match the
draft.

## Next step: NOP IB before DMA (from hardware_results.md)

The corpus' probe458 shows a user IB whose fetch faults **kills the
channel and crashes the browser** - the same shape as our post-pivot
hangs on the full/dma arms. The descriptor format
`{0xc0023f00, lo, hi, size}` is hardware-confirmed (the kernel ORs the
vmid into dword3), and the IB address is fetched as a GPU VA in the
process vmid (our CMD page is GPU-mapped, a plain malloc page is not).

Before another DMA attempt, submit a **NOP-only IB** (CMD filled with
`0x80000000`, the driver's own NOP): no DMA address exists to fault. If
that returns cleanly, IB fetch + execution works and the DMA packet is
the remaining suspect; if it hangs, the IB delivery itself is broken.

Result 2026-12-17: NOP-only and `WRITE_DATA` (dst_sel=2 memory, the form
the corpus executed on hardware) both hung on every pivot too, with no
return. Three distinct packet types hanging points at IB delivery
(CMD mapping / GPU VA), not the packet contents. Next candidates: CMD
backed by `/dev/dmem0` (openable from WebContent) and the window-relative
GPU VA (`va - gvmspace_start_va`).

Prepared next (2026-12-17): `gpu_dmem_cmd` - CMD backed by `/dev/dmem0`
(the VA class the GPU's vmid page table covers) instead of shm, packet
written into it through a pipe, then the WRITE_DATA marker into poisoned
DST. Sandbox-verified; not yet run.

Measured fd map in dmem mode (from the first dmem run's PROBE_CALLs):
`/dev/dmem0 -> 8`, pipe -> `5/9`, `/dev/gc -> 28` (many fds are open at
probe time). `mmap(0x600000000, MAP_SHARED, dmem_fd)` succeeds. The rerun
with these numbers did not get a clean load (pivot hangs), so the DMEM
question is still open.

Resolved 2026-12-17 from the 14.22 kernel: `ref_gbase_gvmsw_open`
(0xffffffff80bfaea0) calls the VA range allocator with start 0 and size
0x1000000000000 (2^48), so the GPU VA window is [0, 2^48) - start_va is 0
and GPU VA == process VA. The IB address needs no window conversion.

## Missing initialization: loader comparison (2026-12-17)

Comparing the draft with the working `ps5-freebsd-loader-main/source/gpu.c`:

1. **GPU buffers are DMEM-backed there.** The loader allocates every GPU
   buffer with `sceKernelAllocateMainDirectMemory` +
   `sceKernelMapNamedDirectMemory` (PROT_GPU_READ/WRITE), and the corpus
   says "a game's IB is normally a DMEM VA". Our CMD/IB is an ordinary shm
   mapping at 0x600000000 with GPU_R via gbase - whether the CP can fetch a
   non-DMEM VA is exactly the unproven part. `/dev/dmem0` is openable from
   WebContent (P34 mapped it), so a DMEM-backed CMD is potentially
   reachable.
2. **GPU VA is window-relative, not identity.** `gpu_get_relative_va`
   computes `va - gvmspace_start_va` before walking the GPU page tables.
   The GPU VA space is a window of the process VA space, so our IB address
   may need the same conversion - and `start_va` is unknown to us.
3. **The loader is not sandbox-only.** It already has kernel R/W
   (`kernel_setlong` on the GPU PTE, `kernel_copyout` for the walk), so its
   submit context is privileged - it does not prove the WebContent path.

No more submits until this is resolved: every IB submit hangs.

## Warm-up confirmed (2026-12-17)

`gpu_warmup` (a DMA submit while P is still alive, then the COW/free/spray and
the same DMA again) **returned** - the first submit arm in this harness to do
so without hanging - and DST read back the PAT sentinel (`0x4141...`), not the
0xee poison. So the GPU executed the packet and the DMA ran. The write-up's
wording was right: the GPU *fault* establishes the PTEs, so a pre-free GPU
touch is required. PAT in DST means the reclaim missed on that sample;
kernel data appearing there (while the CPU COW copies still hold PAT) would
prove the GPU PTE is stale rather than refreshed.

## Staleness confirmed (2026-12-17)

`gpu_refresh` overwrites P's COW copies with 0xbb through the pipe after the
free (all 8 pipe calls returned 0x1000 in the confirming sample,
`probe-20261217-140433-returned.log`), then DMAs again. DST came back PAT,
not 0xbb: the GPU PTE still points at the freed object pages. The stale-PTE
mechanism is confirmed in this harness; only the reclaim is missing.

Reclaim attempts after that: 24/32/64/96-thread shared-stack sprays and a
variant that munmaps FILL before the truncate - every sample still PAT.
Hypothesis for the zero hit rate: the kstack allocations may be served from
cached UMA/kmem pages (earlier sprays warmed them) rather than fresh pages
from the free list. Next lever: check vm_thread_new / kstack allocation in
the 14.22 ELF for a cache, or force fresh pages another way.

Checked: vm_thread_new (0xffffffff80743450) takes its stack pages through
plain vm_page_grab (0xffffffff80db7990) - no dedicated cache - so the
allocator's queue order is the likely reason our freed pages are never the
ones picked.

Next reclaim candidate: pipe buffers. Each pipe created after the free
allocates a 16 KiB kernel buffer (fresh pages from the free list) whose
contents we control by writing to the pipe. If DST then shows our marker,
the stale read is proven with controlled data rather than kstack guesses.

## Kernel read confirmed in-harness (2026-12-17)

`gpu_pipe_spray` (warm-up DMA, COW/free, 16 marker-filled pipe buffers,
second DMA) returned three times with the pipe marker `0x4d4d4d4d...` in
the DST dump (`probe-20261217-142351`, `-142459`, `-142541`). That is the
full primitive end to end: stale GPU PTE + executing PM4 DMA + reclaim of
the freed physical pages by kernel allocations + readback of their
contents. Pipe buffers (16 KiB each, fully controlled) are a reliable
reclaim; thread stacks were not (their pages are zero-filled and the
allocator did not pick our pages).

Practical consequences:
- kernel read = works; to read *kernel* data, spray objects whose contents
  matter (kstacks for frames, file slabs, etc.) - with the pipe marker as a
  positive control in the same run.
- kernel write is now testable: LATEGPUW attr-only mprotect + a
  WRITE_DATA packet aimed at P writes into whatever reclaimed the page.
  Aim it at one of our own pipe buffers first and read it back from the
  pipe: that proves a GPU-driven kernel write with no guesswork.

## kwrite first results (2026-12-17)

`gpu_kwrite` returned with the fd map matching (gc 8, CMD shm 9, warm-up
ioctl 0, LATEGPUW mprotect 0, second ioctl 0), yet neither the 16 pipe
buffers nor `p_after` (the COW copies, read back through the pipe) showed
the 0xdeadbeef marker. So the WRITE_DATA either did not execute or wrote
to a page outside the read-back set - the test is inconclusive, not
negative.
Next increment: make the second packet write to DST (not P) and read DST
back. If DST changes, the second IB executes and only the P aim remains;
if not, the second submit is the blocker.

## GPU write blocked (2026-12-17)

Control run: the second packet aimed at DST itself still left DST = PAT
(p_after), i.e. the WRITE_DATA did not execute even though the submit
ioctl returned 0. This matches the corpus verdict for the gc ring:
"GPU mem write BLOCKED - WRITE_DATA, COPY_DATA reg->mem, RELEASE_MEM,
DMA fill all fail on proven-mapped pages". GPU reads execute (proven by
the DMA marker readback); GPU writes do not.

Conclusion: the GPU stale-PTE route yields a kernel READ, not a kernel
write. The write hunt belongs to the kernel-bug tracks (dev_pager etc.).

## Open questions before trusting a hit

- Does the exploit's `0x600...` VA region stay free in this harness
  (hint-only mmap; the returns will show if it moved)?
- Is `shm_open(SHM_ANON)` here really `(char*)1` on 14.00?
- Does `mprotect` accept `PROT_GPU_WRITE` on a stale entry after the object
  was truncated (the `LATEGPUW` attr-only path)? That is the write path and is
  off by default.
- Cache coherence: the CPU read of `DST` right after the GPU DMA may be stale.

## Suggested test order

1. `mode=map`, `kids=0`: validates fd numbers, mapping VAs and the
   mlock/mprotect returns without freeing anything or touching the GPU.
2. `mode=full`, `write_path=false`, `kids=8`: the read path (documented as
   safe). Expect either PAT (no reclaim), kernel pointers in the frame at
   `DST+0x34b8` (reclaim) - classify with the slide gate.
3. Only after a clean read: `write_path=true` and a DMA write packet. The
   write-up warns this has hard-locked the console before.
