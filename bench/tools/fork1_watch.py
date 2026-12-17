#!/usr/bin/env python3
"""Watch fork1's allocation-failure exits for the create_init call.

Boots are expected to be started separately with the gdbstub:
  qemu-system-x86_64 ... -s -S

This sets a hardware breakpoint at the fork1 exit checks and reports, for
each hit, rax and the return address into fork1's caller ([rbp+8]), so we
know which caller hit which ENOMEM path.

usage: fork1_watch.py [--port 1234] [--caller 0x9e927430] [--max 12]
"""
import argparse
import sys
import time

from qemu_gdb import RSP

BP1 = 0x9F0A17B2   # after call 0x9ef80a40 (rax == 0 -> ENOMEM exit 0x1817)
BP2 = 0x9F0A17ED   # after call 0x9e6c07f0 (rax == 0 -> ENOMEM exit 0x1817)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=1234)
    ap.add_argument("--caller", type=lambda s: int(s, 0), default=0x9E927430)
    ap.add_argument("--max", type=int, default=40)
    args = ap.parse_args()

    g = RSP(port=args.port)
    print("connected", "no-ack" if g.no_ack else "ack")
    # hardware breakpoints: Z1 (software Z0 would need the VA mapped at insert)
    for bp in (BP1, BP2):
        r = g.cmd(f"Z1,{bp:x},1".encode())
        print(f"Z1 {bp:#x}: {r!r}")

    hits = 0
    t0 = time.time()
    g.s.settimeout(900)  # a full march can take minutes
    try:
        stop = g.cont()
        print("first stop:", stop)
        while hits < args.max and time.time() - t0 < 900:
            regs = g.regs()
            rip, rbp, rax = regs["rip"], regs["rbp"], regs["rax"]
            ret = int.from_bytes(g.read_mem(rbp + 8, 8), "little")
            mark = " <== create_init" if ret == args.caller else ""
            print(f"hit rip={rip:#x} rax={rax:#x} ret={ret:#x}{mark}")
            hits += 1
            if ret == args.caller:
                print("REACHED create_init's fork1 - stopping")
                break
            stop = g.cont()
    finally:
        for bp in (BP1, BP2):
            try:
                g.cmd(f"z1,{bp:x},1".encode())
            except Exception:
                pass
        g.detach()
    return 0


if __name__ == "__main__":
    sys.exit(main())
