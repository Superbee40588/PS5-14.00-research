#!/usr/bin/env python3
"""Talk to a QEMU HMP monitor over TCP and run commands.

usage: qemu_mon.py [--port 4444] [--wait 0.7] "cmd1" "cmd2" ...
"""
import argparse
import socket
import time


def mon(cmds, port=4444, wait=0.7):
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.settimeout(1.5)
    out = b""

    def drain():
        nonlocal out
        while True:
            try:
                d = s.recv(65536)
            except socket.timeout:
                return
            except OSError:
                return
            if not d:
                return
            out += d
            if out.endswith(b"(qemu) "):
                return

    drain()
    for c in cmds:
        try:
            s.sendall(c.encode() + b"\n")
        except OSError:
            break
        time.sleep(wait)
        drain()
    try:
        s.close()
    except OSError:
        pass
    return out.decode("utf-8", "replace")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=4444)
    ap.add_argument("--wait", type=float, default=0.7)
    ap.add_argument("cmds", nargs="*", default=["info registers"])
    args = ap.parse_args()
    text = mon(args.cmds or ["info registers"], args.port, args.wait)
    # Strip HMP line-editing noise: ESC[K, ESC[D and repeated echoes.
    import re
    text = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", text)
    print(text)


if __name__ == "__main__":
    main()
