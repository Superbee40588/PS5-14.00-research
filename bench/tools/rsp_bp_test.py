#!/usr/bin/env python3
"""Quick plumbing test: stop the parked VM, set a Z0 at the current loop
address, continue, and see whether the stub reports a breakpoint stop."""
import socket
import time

from qemu_gdb import RSP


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
        except socket.timeout:
            pass
    s.close()
    return out.decode("utf-8", "replace")


def main():
    g = RSP(port=1234)
    print("connected")
    mon_send(4446, ["stop"])
    time.sleep(0.5)
    r = g.cmd(b"Z0,9e400f00,1")
    print("Z0:", r)
    g.s.settimeout(30)
    g.s.sendall(b"c")
    try:
        stop = g.wait_stop()
        print("stop:", stop)
        regs = g.regs()
        print(f"rip={regs.get('rip', 0):#x}")
    except Exception as exc:
        print("no stop:", exc)
    finally:
        g.detach()


if __name__ == "__main__":
    main()
