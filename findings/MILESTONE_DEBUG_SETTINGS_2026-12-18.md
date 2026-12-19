# Milestone - Debug Settings unlocked on retail 14.00 (2026-12-18)

**Result:** the bench console (retail PS5, firmware 14.00) now shows
`*Debug Settings` in the Settings menu. Temporary per boot (the change lives in
the User's Guide / WebContent process), lasting until reboot.

**How it was obtained.** We served the public PS5-14.00-Debug-Menu document tree
from our own HTTPS host (the same `manuals.playstation.net` DNS interception our
bench always uses) and ran `payload.probe722.js` on the console. After a console
power cycle, the winning run (pid 79) ended with:

```
P722$ leak=c2:p86:0xffffff8016938000:z2046|slide=0x4fd70000|ready=1|hit=14|
      rootOk=1|pid=79|dmap=0xffffc55f00000000|alias=0xffffc55f11a04064|
      pageOk=1|aliasOk=1|verifyOk=1|rootFinal=1|cleanup=8234|rangeEnd=8233|
      testOk=1|copyOk=1|gpuDirect=1|phase=cleanup|err=0
```

The run used the GPU-vmid physical write (`gpuDirect=1`), the method the
physical release describes as surviving Guide exit until reboot.

## Credit

This unlock is not our exploit chain: it is the published work of the public
PS5-14.00-Debug-Menu project, built on the **galberik-userland** WebKit chain by
**Andrew-dll**, and on the public 14.00 stale-GPU-PTE / PF_ROUTE KASLR write-up
by **mja00**. Additional 14.00/14.10 offsets and testing by **timytookatimber**
and **5a796d**.

Our contribution in this step was the bench integration: serving the tree from
our host and running it on our console.

## What it gives our own research

The successful run is a live reference for the method our independent chain is
reproducing:

- fd-table tail page (`kBase`) shape: a mostly-zero page with a kernel pointer
  at +8 (`c2:p86:0xffffff8016938000:z2046`);
- forged fd entry with fake `struct file`s at `kBase + 24*0x4000 + offsets`;
- ucred patch to uid/euid/gid/egid 0 + capability bit 62 (`rootOk=1`);
- final GPU-vmid / PTE write of the debug-flag page (`verifyOk=1`).

Our own chain's state is in `HANDOFF_2026-12-18_FDTABLE_ROUNDS.md`: multi-round
pivot ported and proven, fd-table reclaim confirmed in our own GPU dump, forged
file stage designed next.
