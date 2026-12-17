#!/usr/bin/env python3
"""Interrupt the running guest, then set software breakpoints and watch.

Fallback for stubs without hardware-breakpoint support: the guest must
already have paging on and the kernel VAs mapped before Z0 can be inserted,
so we run freely for --delay seconds, send the RSP interrupt (0x03), and
only then place breakpoints.

usage: qemu_stop_inspect.py [--port 1234] [--delay 90] [--caller 0x9e927430]
"""
import argparse
import sys
import time

from qemu_gdb import RSP

BP1 = 0x9F0A17B2
BP2 = 0x9F0A17ED


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=1234)
    ap.add_argument("--delay", type=int, default=90)
    ap.add_argument("--caller", type=lambda s: int(s, 0), default=0x9E927430)
    ap.add_argument("--max", type=int, default=40)
    args = ap.parse_args()

    g = RSP(port=args.port)
    print("connected", flush=True)
    g.s.settimeout(900)
    # run freely, then stop the guest with the RSP interrupt byte
    g.s.sendall(b"c")
    time.sleep(args.delay)
    g.s.sendall(b"\x03")
    stop = g.wait_stop()
    print("stop after interrupt:", stop, flush=True)
    regs = g.regs()
    print(f"rip={regs['rip']:#x} rsp={regs['rsp']:#x}", flush=True)

    for bp in (BP1, BP2):
        r = g.cmd(f"Z0,{bp:x},1".encode())
        print(f"Z0 {bp:#x}: {r!r}", flush=True)
        if r != b"OK":
            print("software breakpoint rejected - aborting", flush=True)
            g.detach()
            return 1

    hits = 0
    t0 = time.time()
    try:
        stop = g.cont()
        print("first stop:", stop, flush=True)
        while hits < args.max and time.time() - t0 < 900:
            regs = g.regs()
            rip, rbp, rax = regs["rip"], regs["rbp"], regs["rax"]
            ret = int.from_bytes(g.read_mem(rbp + 8, 8), "little")
            mark = " <== create_init" if ret == args.caller else ""
            print(f"hit rip={rip:#x} rax={rax:#x} ret={ret:#x}{mark}", flush=True)
            hits += 1
            if ret == args.caller:
                print("REACHED create_init's fork1 - stopping", flush=True)
                break
            stop = g.cont()
    finally:
        g.detach()
    return 0


if __name__ == "__main__":
    sys.exit(main())
