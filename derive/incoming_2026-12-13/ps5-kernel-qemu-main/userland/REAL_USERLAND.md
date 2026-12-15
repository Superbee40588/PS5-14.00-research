# Real FreeBSD userland under the Orbis 13.60 kernel (partial)

## Where the userland came from

No public PS5/Orbis userland archive was found. The legal substitute is the
official FreeBSD 15.0-RELEASE `base.txz`:

```
https://download.freebsd.org/ftp/releases/amd64/15.0-RELEASE/base.txz
```

Its `/rescue/*` applets are a single **statically linked** FreeBSD ELF
(`OS/ABI = 9`, `ET_EXEC`, entry `0x724540`, four PT_LOAD segments covering
`0x200000..0x1900000`). We used `/rescue/echo` as the first real userland
program. It is **not committed** here (20 MB); fetch it as shown below.

## Reproduce

```bash
# 1. get the userland
mkdir -p /tmp/opencode/freebsd && cd /tmp/opencode/freebsd
curl -fsSL https://download.freebsd.org/ftp/releases/amd64/15.0-RELEASE/base.txz -o base.txz
tar -xf base.txz ./rescue          # all applets are hardlinks to ./rescue/[

# 2. put echo at the path expected by the GDB injector
cd /home/bogdan/ps5-kernel-qemu
mkdir -p userland/real
cp -a /tmp/opencode/freebsd/rescue userland/real/

# 3. build the test kernel (shipped base image is untouched)
python3 scripts/patch_freebsd_userland.py
# IRETQ cave is at 0x9E403819; gdb/inject_freebsd.gdb knows it

# 4. boot stopped, inject the real ELF segments via GDB, then let it run
qemu-system-x86_64 -s -S -L ./bios -M pc -cpu EPYC -m 2G -smp 8 \
  -kernel wp3_boot/trampoline.elf \
  -initrd wp3_boot/kernel_raw.freebsd.bin \
  -display none -serial null -monitor none \
  -chardev file,id=dbg,path=serial.real.log \
  -device isa-debugcon,iobase=0x402,chardev=dbg -no-reboot &
gdb -q -batch -x gdb/inject_freebsd.gdb
```

## Result (partial, but real)

* GDB injects all four PT_LOAD segments (20 MB) into guest physical memory,
  zeroes `.bss`, seeds a FreeBSD-style startup structure
  (`argc=2, argv={"/rescue/echo","HELLO_FROM_FREEBSD"}, envp=NULL`), sets
  `proc0.p_pid = 1` and executes `IRETQ`.
* Confirmed: `RIP=0x70524540`, `CS=0x43`, `SS=0x3B`, `RFLAGS=0x3002` — a real
  FreeBSD binary is executing in ring 3 on the Orbis kernel.
* It runs about **770 instructions** (C startup, TLS, libc init) and then takes
  a #GP at `RIP=0x3948d1048b48f489` — a garbage indirect target. The kernel's
  PS5-specific syscall/ABI surface does not satisfy FreeBSD 15 libc yet.
* No `HELLO_FROM_FREEBSD` line is printed: this is the honest half-success.

Bugs found and fixed along the way: PDPT page `0x500000` collided with the
user stack; the string writes clobbered the PD page; the ELF entry needed
relocation by `p_vaddr - 0x200000`; native absolute addresses in libc needed
PD aliases for `0x200000..0x1900000`.
