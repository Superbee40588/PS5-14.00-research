# Experimental userland break-through (test patch)

This directory contains a **non-destructive experiment** on top of the shipped
image. It does not modify `build_kernel.py` or `wp3_boot/kernel_raw.bin`.

## What was found

* `create_init()` runs during SYSINIT, but `fork1()` returns `ENOMEM (12)` and
  the WP18 guard at `0x9E401F80` skips the success body — PID 1 is never
  created. `allproc` contains only `proc0` (`p_pid = 0`).
* `mi_startup()` finishes the whole SYSINIT array (1236 slots, 0 pending,
  `being-run = 0`) but then spins in the original tail at `0x9E92AA50`:
  `msleep(..., "swprsus", ...)` waits on a flag at `0xA1979DE0` which never
  becomes 1. `cpu_switch` is stubbed (cave43), `gs:[8]` is reseeded to
  `thread0`, and CPUs 1–7 stay halted in SeaBIOS.
* There are **no patches** in `0x9E92AA50..0x9E92AD20` — the barrier is stock
  kernel code.

## Files

| File | Purpose |
|---|---|
| `pid1.elf` | minimal static ELF64 (OSABI=9, x86-64), entry `0x70001000`; prints an ASCII PlayStation logo followed by `ORBIS PID 1 ALIVE!` to debugcon `0x402` then spins |
| `serial.userland_success.log` | boot log with the logo, marker and no trap/panic |
`pslogo_screen.png` | QEMU `screendump` of the VGA text screen showing the logo |
| `../scripts/build_p1_elf.py` | rebuilds `pid1.elf` |
| `../scripts/patch_userland_test.py` | writes `wp3_boot/kernel_raw.userland.bin` |

## Reproduce

```bash
# from repo root; build the base image first if needed
bash fetch_and_build.sh
python3 scripts/build_p1_elf.py
python3 scripts/patch_userland_test.py

qemu-system-x86_64 -L ./bios -M pc -cpu EPYC -m 2G -smp 8 \
  -kernel wp3_boot/trampoline.elf \
  -initrd wp3_boot/kernel_raw.userland.bin \
  -display none -serial null -monitor none \
  -chardev file,id=dbg,path=serial.userland.log \
  -device isa-debugcon,iobase=0x402,chardev=dbg \
  -no-reboot
grep -a 'ORBIS PID 1 ALIVE!' serial.userland.log
```

To capture the VGA screen, start QEMU with `-monitor unix:/tmp/mon.sock,server,nowait`
and send `screendump screen.ppm` to the monitor; `pslogo_screen.png` is the
result converted to PNG.

GDB confirmation of the ring-3 transition (QEMU with `-s`):

```
break *0xffffffff9e4043c2     # the IRETQ in cave 0x9E4042DA
continue
stepi                         # executes IRETQ
info registers rip cs ss rsp eflags
# rip = 0x70001000, cs = 0x43 (DPL3, L=1), ss = 0x3b,
# eflags = 0x3002 (IOPL=3)
```

## Honest scope

This is a **synthetic** ring-3 entry: `proc0` is relabelled to PID 1 and a
hand-built IRETQ frame enters the static ELF directly. It does **not** go
through `create_init -> start_init -> kern_execve` with a mounted rootfs.
A real PID 1 still requires restoring `create_init`'s success body and
removing the `cpu_switch` / idle-thread stubs.
