# PS5 14.00 Userland Bench

Working local bench for the **galberik-userland** WebKit chain on **PS5 firmware 14.00**,
extended into kernel research. The userland half is solid: sandboxed WebContent code
execution, arbitrary userland read, a CFI-valid native callback, a ROP pivot, and real
syscalls. The kernel half is active research - see the main [README](README.md) for the
current checkpoint (kernel read via GPU stale PTE, deterministic KASLR). There is **no
kernel write, no root, and no jailbreak** yet.

---

## Status (2026-12-11, userland baseline)

> Kernel-side progress is tracked in the main [README](README.md) and
> `findings/KERNEL_RW_STRATEGY_2026-12-15.md`. The table below is the original
> userland baseline and does not reflect later kernel work.

| Item | State |
|---|---|
| Target firmware | **14.00** (`Neko.1400`) |
| Chain | `galberik-userland` (upstream, MIT) |
| Host | Running on `0.0.0.0:443`, fake DNS on `udp/53` |
| LAN address | `<redacted-ip>` (Wi-Fi) |
| DNS test | `manuals.playstation.net -> <redacted-ip>` OK |
| HTTPS test | `index.html`, `main.js`, `14.00` offsets/calibration -> 200 |
| Firewall | existing inbound `python.exe` allow rules present |
| Console | **PS5 on 14.00** confirmed via UA at `<redacted-ip>` |
| UA logging | enabled (`[UA]` printed on the first Guide request) |
| DNS query logging | enabled (`>> DNS <name> from <ip>` per query) |
| **Last result** | **`VERDICT 82`** — full userland chain, 2026-12-11 16:32 |

### First confirmed run (2026-12-11)

```text
[UA] Mozilla/5.0 (PlayStation; PlayStation 5/14.00) AppleWebKit/605.1.15 ...
PIVOT_POST    pivot=0x00000007ef25e6f8|result=0x0000005200000000|delta=0
SETTER_RETURN pass=0/1/2 returned=1
POC ret=0x0000000000000000
VERDICT 82                       # getpid() inside sandboxed WebContent
```

- Log: `logs\host-20261211-163134.out.log`
- Parsed CSV: `logs\verdict-20261211-163224.csv`
- Notification shown on console: **“Galberik Userland. @Andriushkajs”**

Chain order observed: `BOOT → SETUP → LOAD_ENTER → MIX_DONE → RESOLVE →
SCAN_ENTER → WINNER → SINGLE/CAL → PACKED_SELF_READ → READER → STAGE_LOCATED →
ROUNDTRIP_GATE → PC_PRE/capture → PIVOT_POST → SETTER_RETURN → POC → VERDICT`.

A host instance is running now (`host-20261211-163134.out.log`). After a reboot,
start it again with `run-host.cmd -Background`.

The old PS4 14.04 server (`C:\ps4-derive\ug_server.py`) was stopped to free ports 80/443.
Restart it with `python C:\ps4-derive\start_ug_server.py` when needed.

---

## Layout

```text
ps5-1400-bench\
  galberik-userland\        # upstream chain + host (the thing we run)
  logs\                     # host stdout/stderr, one pair per launch
  tools\
    parse_beacons.py        # host log -> CSV / verdict summary
    extract_research.py     # selective extract of the research ZIP
    inspect_zip*.py         # ZIP size/type breakdown
  run-host.ps1              # start host (foreground or -Background)
  run-host.cmd              # wrapper: works under Restricted execution policy
  run-recon.cmd             # serve web-recon (proven galberik + safe krecon)
  run-research.cmd          # serve the research-fork tree (reference)
  check-bench.ps1/.cmd      # preflight + live smoke test
  stop-host.ps1/.cmd        # stop host + its fake-DNS child
  tools\build_recon_stage.py      # rebuild web-recon (recommended)
  tools\build_research_stage.py   # rebuild the research-fork tree
  README-BENCH.md           # this file

C:\ps5-derive\research-1400\ # text/code subset of the research repo (outside OneDrive)
  exploit\                  # upstream research sources (read only)
  web-recon\document\en\ps5\ # RECOMMENDED staged tree (run-recon.cmd)
  web\document\en\ps5\      # research-fork staged tree (run-research.cmd)
  POCs\ kernel-recon\ evidence\ details\STATE.md ...
```

`host.py` now takes `--doc-root <dir>` (default: `galberik-userland`), so the same
host/DNS/cert can serve either tree. `run-host.ps1` exposes it as `-DocRoot`.

The 205 MB research ZIP stays at
`%USERPROFILE%\Downloads\V14.00-v14.23-Research-master.zip`; only the small,
high-value directories were extracted so far.

---

## One-time console setup

The console and this PC must be on the same subnet, with AP/client isolation off.

1. **PS5 → Settings → Network → Set Up Internet Connection**
   - Pick the same network as the PC, then **Advanced Settings → DNS Settings → Manual**.
   - Primary DNS: `<redacted-ip>`
   - Secondary DNS: `0.0.0.0`
2. **PS5 → Settings → User's Guide** (or press the Guide button).
3. Accept the untrusted certificate once. The page then runs automatically.

The fake DNS answers `manuals.playstation.net` with this PC and blocks Sony/PSN
update hosts, so the console stays off PSN while the bench is active.

> Put the console back on automatic DNS when you are done.

### Confirm it is the right console

On the first Guide request the host prints a line like:

```text
[UA] Mozilla/5.0 (PlayStation 5 14.00) AppleWebKit/...
```

If it says **PlayStation 4** or **14.04**, you are on the wrong console/bench.
The only console previously seen on this LAN (`<redacted-ip>`) was a PS4 14.04.

---

## Run

From this folder use the `.cmd` wrappers — they bypass the PowerShell
execution policy for this script only, without changing any system setting:

```bat
REM foreground (logs stream in the window; Ctrl-C stops)
run-host.cmd

REM background, with log files under .\logs\
run-host.cmd -Background

REM explicit interface / alternate ports
run-host.cmd -Ip <redacted-ip> -Port 443 -DnsPort 53

REM preflight + live checks
check-bench.cmd
```

If your execution policy already allows local scripts, the `.ps1` versions are
equivalent (`.\run-host.ps1`, `.\check-bench.ps1`).

Stop a background host:

```bat
stop-host.cmd
```

or manually:

```powershell
Get-NetTCPConnection -LocalPort 443 -State Listen |
  ForEach-Object { Stop-Process -Id $_.OwningProcess -Force }
```

Only one process can own 443/53. `run-host.ps1` refuses to steal the port unless
you pass `-Force` (and the owner is Python).

---

## Expected result

On a good run the on-screen console and the host log show, in order:

| Marker | Meaning |
|---|---|
| `PIVOT_POST` | stack pivot completed, ROP chain is running |
| `SETTER_RETURN` | native callback returned to JavaScript |
| `POC ret=0x0` | the extra POC native call returned |
| `VERDICT <pid>` | success; `<pid>` is `getpid()` from the sandboxed process |

Plus a system notification: **“Galberik Userland. @Andriushkajs”**.

Summarise a finished log:

```powershell
python .\tools\parse_beacons.py .\logs\host-*.out.log --summary
```

Typical failures:

| Marker | Meaning |
|---|---|
| `INCONCLUSIVE_TIMEOUT` | chain stalled; usually heap state |
| `STAGE_BOOT\|...` | native stage could not boot |
| `STAGE_STOP\|...` | stage aborted; message carries the reason |

Reliability depends on WebContent heap state. Close and reopen the User's Guide
between attempts so each run starts in a fresh process. 14.00 is calibrated, but
not every boot lands.

---

## Troubleshooting

- **Guide page does not load / certificate prompt never appears**
  - Confirm the console's DNS is exactly the PC address and secondary `0.0.0.0`.
  - Reconnect the network so the new DNS takes effect.
  - `nslookup manuals.playstation.net <PC-IP>` should return the PC.
  - Check the Windows network profile is **Private** and Python is allowed inbound.
  - Reopen the Guide; a fresh profile may ask for the certificate again.
- **Port already in use** — stop the other listener or use `-Force`.
- **Guide refuses the certificate** — the committed `certs/localhost.pem` is
  self-signed and has **no CN or SAN**. If the Guide will not offer a bypass,
  regenerate it with `CN=manuals.playstation.net` and
  `subjectAltName=DNS:manuals.playstation.net` (openssl), replace the PEM, and
  restart the host.
- **Wrong LAN IP picked** (VPN / multiple adapters) — pass `-Ip`.
- **Chain runs but fails repeatedly** — reboot the console, then reopen the Guide;
  heap layout is boot- and process-dependent.
- **PSN / store stops working** — expected while the console uses the fake DNS.

---

## What this proves, and what it does not

**Proves:** the FontFace UAF, 192-byte reclaim, arbitrary userland read, CFI-valid
callback, stack pivot, ROP, and syscalls (`getpid`, `open/read/write`, sockets,
`mmap`, `nanosleep`, notification) inside the sandboxed WebContent process (uid 1).

**Does not prove:** kernel read/write, sandbox escape, credential patch, root, or
any persistent/tethered jailbreak. Firmware 14.20+ is patched upstream
(`Ref<CSSFontFace>` fix) and is out of scope for this chain.

---

## Research stage (staged, safe)

Two staged trees exist. Use **`web-recon`** — it is the proven chain plus safe
read-only recon.

### `web-recon` — proven galberik + single-pivot recon

Built by `tools\build_recon_stage.py` at
`C:\ps5-derive\research-1400\web-recon\document\en\ps5\`.

**Key constraint discovered on this chain: one clean pivot per boot.**

- `boot_native_stage` captures the callback stack slot and pass 2 pivots
  through it. After that the frame is gone.
- Re-triggering the font callback (a second `native_call`) returns to a stale
  frame or exhausts memory; the WebContent dies with a **memory error**. The
  userland chain still succeeds (`VERDICT`, notification) — only the extra pivot
  dies.
- Therefore post-boot `krecon_run()` is **not viable here**. Every recon
  syscall must be folded into the **same linear POC ROP chain** that already
  runs `getpid` + the notification, via `poc_run()` returning a call plan.

`build_call_sequence` runs calls linearly and stores each return value in a
stage slot, but it cannot feed one return value (a socket fd) into a later call.
So dependent probes are split across runs and fed back by hand.

Current phase (`PHASE = "probe"`):

| Executed call (index) | Purpose |
|---|---|
| 0 `getpid` (implicit) | sandbox syscall dispatch |
| 1 `getuid` | sandbox uid |
| 2 `socket(AF_ROUTE, SOCK_RAW, 0)` | is the KASLR leak reachable; learn fd |
| 3 `socket(AF_INET, SOCK_STREAM, 0)` | fd-increment control |
| 4 notification | visual confirmation |

The `boot.js` hook only **reads the stage result slots** and beacons
`POC_DUMP` + `POC_R0..R11` — no second pivot.

Run it (stops the galberik host, serves `web-recon` on 443):

```bat
run-recon.cmd -Force -Background
```

Expect: notification, `PIVOT_POST ...`, `POC_DUMP n=5`, `POC_R0..POC_R4`.
Switch back with `run-host.cmd -Force -Background`.

Next phases (each one pivot, run the builder with the phase name):

1. **KASLR** — `python tools\build_recon_stage.py kaslr`
   `socket → setsockopt → fcntl(O_NONBLOCK) → write → nanosleep → read×8 → close`
   using fd 5 learned in the probe; parse the reply after the pivot.
2. **dmem** — `python tools\build_recon_stage.py dmem`
   `open('/dev/dmem0') → ioctl(DMEM_SIZE) → ioctl(DMEMIOCQUERY)` using the
   learned fd; query/read only.
   **Confirmed:** `/dev/dmem0` opens O_RDWR as fd **5** on retail 14.00, but
   `DMEM_SIZE` returned 0 and `DMEMIOCQUERY` returned -1 (query struct zero).
   Per the corpus (`CHANGELOG.md` probes 42d/42f), dmem is strictly GPU-isolated
   (offset 0 = GPU register `0x80000000_C0012800`) and **cannot map kernel/CPU
   physical RAM** — so it is not a kernel R/W path. Raw log:
   `logs\archive\dmem-1400-20261211-172159.log`.
3. `kprobe.js` (MSG_PEEK SCM_RIGHTS) — same single-plan discipline.
4. `kernel.js` last — unproven, panic-prone.

### AF_ROUTE KASLR layout (measured on this 14.00 console)

The live reply proved `sizeof(struct rt_msghdr)` here is **0x98 (152)**, not the
92 the older recipe assumed (`rtm_inits` is `u_long` at +32, `rt_metrics` at
+40; `rmx_mtu` lands at +0x30). The 892-byte `addrs=0x59` request therefore put
its `DST` where the kernel never read it, resolved a default route, and returned
a clean 272-byte reply (`addrs=0x37`) with **no pointer** — expected, not a
failure of the technique.

Use the proven the reference **`0x1f0`/`0x41`** request instead
(`kernel-recon\KASLR_OFFSETS_POINTERS_GUIDE.md` §2a):

| Field | Value |
|---|---|
| `rtm_msglen` @ +0 | `0x1f0` |
| `rtm_version`/`rtm_type` @ +2/+3 | `5` / `4` (RTM_GET) |
| `rtm_addrs` @ +12 | `0x41` (DST\|AUTHOR) |
| `rtm_seq` @ +20 | `0x1234` (echoed) |
| `RTA_DST` @ **+0x98** | `sa_len=0x58`, AF_INET, `<redacted-ip>` — **load-bearing** |
| `RTA_AUTHOR` @ **+0xf0** | `sa_len=0xff`, AF_INET6 |
| after AUTHOR | 14 × `0x0000dead0000000N`, `0xaa` fill to `0x1f0` |

The oversized `DST` `sa_len=0x58` is what makes the copy run long so the AUTHOR
region reflects kernel stack data; without it `RTM_GET` discards AUTHOR.

Read the reply with `read()` (not `recvfrom`; its flag arg can pick up
`MSG_TRUNC` and zero the buffer). Use `SO_RCVTIMEO=0x1006` and/or
`fcntl(O_NONBLOCK)` so the single pivot never blocks. Expected reply:
~456 bytes, `addrs=0x47` (kernel sets AUTHOR), AUTHOR echo at +0xc8, kernel
data at +0xe0, pointers at **+0x110 / +0x138 / +0x170 / +0x180**.

Slide: `leaked = qword at reply+0x170` (low16 `c310`, `__stack_chk_guard`),
`slide = leaked - 0xffffffff83b5c310`, `kbase = 0xffffffff80210000 + slide`;
valid when `kbase & 0xffff == 0`. Treat +0x180 (low16 `8650`) as a cross-check
only — the corpus flags it as off by `-0x80000`. This is a read-only **slide**,
not absolute kernel R/W.

**Confirmed on this bench (retail 14.00, one clean pivot, 2026-12-11):**

```
KR_REPLY slot=7|len=456
KR_HDR   type=4|addrs=0x47|seq=0x1234|errno=0
KR_KPTR  @0x110=0xffffffff82c93db7
KR_KPTR  @0x138=0xffffffff84a2d910
KR_KPTR  @0x170=0xffffffff85e0c310   <- guard
KR_KPTR  @0x180=0xffffffff82fb8650
KR_KBASE guard=0xffffffff85e0c310|kbase=0xffffffff824c0000|64k=true
```

All four canonical low16 sites (`3db7/d910/c310/8650`) reproduced exactly, so
this is the real over-read, not coincidence. Raw log:
`logs\archive\kaslr-1400-20261211-171825.log`. The derived `kbase` is a
**per-boot** value from the 14.22 `__stack_chk_guard` RVA; it is 64 KiB-aligned,
which is the corpus's own self-check, but the 14.00 RVA itself remains carryover
`[I]` until independently anchored.



> `native/krecon.js` and `native/kprobe.js` are still copied into the tree for
> reference, but **nothing loads them**. They assume repeatable `native_call`,
> which this chain does not allow.

### `web` — research fork (reference, currently unproven here)

`tools\build_research_stage.py` stages the research fork's own chain at
`C:\ps5-derive\research-1400\web\document\en\ps5\` (served by
`run-research.cmd`). It replaces the aggressive "V11 RAGE" payload with a
benign notification and does **not** copy `native/kernel.js`.

It is a **distinct fork**, not a superset: `FACE_CARRIER_COUNT=300`,
`STREAM_PAIR_COUNT=800` vs galberik's `2000`/`1700`, so its 14.00 geometry
(`early_string_index: 670`, `early_dash_index: 673`) is its own — do **not**
swap in galberik's `1509/1510`. The WebKit/kernel **offsets are identical** to
galberik's (plus `wk_load_rax_rdi_ret`).

On this console the research fork aborts in calibration
(`EARLY_PLAN_GEOMETRY_DRIFT|branch=dash`, and after the post-boot hook,
`INCONCLUSIVE_DIRECT_DASH_INDEX_DRIFT|got=1515|want=1516`). Both are benign —
no panic, no stage. That is why `web-recon` is preferred.

### Order for anything beyond recon

All kernel-stage probes follow the same rule: **one pivot per boot, everything
in the POC plan**. Never call `native_call` after the POC.

1. `kprobe.js` (e.g. MSG_PEEK SCM_RIGHTS) — rewrite as a single-plan probe.
2. Then the IPMI H5 / AIO / sysctl candidates.
3. `kernel.js` last — copy it into the staged `src/native/` and wire it
   explicitly. It is the unproven, panic-prone half.

To pull more of the research corpus (details/findings/probes) later, edit the
prefix list in `tools\extract_research.py` and re-run it. Full extraction is
~423 MB; keep the heavy corpus outside OneDrive.

---

## Safety and legal

- Only run this on a console you own and are authorised to test.
- Use an isolated LAN; keep auto-updates off. The fake DNS blocks Sony update
  hosts, but do not rely on that alone.
- Expect panics and the occasional rebuild. Kernel-stage work can brick a console.
- The research corpus contains decompiled Sony code and dumped payloads. Keep it
  local, do not redistribute it, and do not build on game-specific offset tables.
