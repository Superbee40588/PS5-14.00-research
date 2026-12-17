#!/usr/bin/env python3
"""Run the guest, stop it via the HMP monitor, set breakpoints, watch.

The gdbstub ignores the 0x03 interrupt on this QEMU/Windows build, but the
monitor can stop the VM. After that the stub accepts normal packets, so we
can insert software breakpoints (Z0) - the VAs are mapped by then - and
continue to them.

usage: qemu_bp_watch.py [--gdb-port 1234] [--mon-port 4446] [--delay 60]
                        [--caller 0x9e927430]
"""
import argparse
import socket
import sys
import time

from qemu_gdb import RSP

BP1 = 0x9F0A17B2
BP2 = 0x9F0A17ED


def mon_send(port, cmds, wait=1.0):
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.settimeout(1.5)
    out = b""
    try:
        while True:
            d = s.recv(65536)
            if not d:
                break
            out += d
            if out.endswith(b"(qemu) "):
                break
    except socket.timeout:
        pass
    for c in cmds:
        s.sendall(c.encode() + b"\n")
        time.sleep(wait)
        try:
            while True:
                d = s.recv(65536)
                if not d:
                    break
                out += d
                if out.endswith(b"(qemu) "):
                    break
        except socket.timeout:
            pass
    s.close()
    return out.decode("utf-8", "replace")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--gdb-port", type=int, default=1234)
    ap.add_argument("--mon-port", type=int, default=4446)
    ap.add_argument("--delay", type=int, default=60)
    ap.add_argument("--caller", type=lambda s: int(s, 0), default=0x9E927430)
    ap.add_argument("--max", type=int, default=40)
    args = ap.parse_args()

    g = RSP(port=args.gdb_port)
    print("gdbstub connected", flush=True)
    g.s.settimeout(900)
    g.s.sendall(b"c")
    print(f"running for {args.delay}s...", flush=True)
    time.sleep(args.delay)
    print(mon_send(args.mon_port, ["stop"]), flush=True)
    time.sleep(1.0)

    regs = g.regs()
    print(f"after monitor stop: rip={regs['rip']:#x} rsp={regs['rsp']:#x}", flush=True)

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
        while hits < args.max and time.time() - t0 < 600:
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
