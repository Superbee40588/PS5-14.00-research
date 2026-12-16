#!/usr/bin/env python3
"""Queue-filler connector for the SA-26:102 probes.

Connects to the console's listening port and holds one completed connection
open, so the converted listener's accept queue is non-empty when the same-tuple
reconnect completes. Needed to exercise sonewconn()'s abort branch: the check
is `so_qlen > 1.5 * so_qlimit` (0xffffffff807107b6), so with listen(backlog=0)
(qlimit=0) one queued connection makes the next completion abort instead of
TAILQ_INSERT.

Unlike tcp_connector.py it reconnects after a RST: before the probe converts
fd 8 to a listener, the only listener on the port is the short-lived original
one, and a connection queued there is reset when it closes. It also prints
every CONNECTED/RESET with a timestamp so a crash can be attributed to the
fill connection or to CONNECT2.

usage: tcp_fill.py <ip> <port> [retry_seconds] [hold_seconds]
"""
import select
import socket
import sys
import time

ip = sys.argv[1]
port = int(sys.argv[2])
retry = float(sys.argv[3]) if len(sys.argv) > 3 else 1800.0
hold = float(sys.argv[4]) if len(sys.argv) > 4 else 1800.0

deadline = time.time() + retry
end = time.time() + hold + retry


def connect():
    c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    c.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    c.settimeout(1.0)
    c.connect((ip, port))
    return c


while time.time() < deadline:
    try:
        s = connect()
    except OSError:
        time.sleep(0.2)
        continue
    print("FILL_CONNECTED %s:%d at %.3f" % (ip, port, time.time()), flush=True)
    try:
        s.sendall(b"B" * 16)
    except OSError:
        pass
    # Hold until reset/EOF, then reconnect (the early listener resets us).
    while time.time() < end:
        try:
            r, _, _ = select.select([s], [], [], 0.5)
        except OSError:
            r = [s]
        if not r:
            continue
        try:
            data = s.recv(4096)
        except OSError as exc:
            print("FILL_RESET %s at %.3f" % (exc, time.time()), flush=True)
            break
        if not data:
            print("FILL_EOF at %.3f" % time.time(), flush=True)
            break
    try:
        s.close()
    except OSError:
        pass
else:
    print("FILL_DONE no live connection before deadline", flush=True)
    sys.exit(1)

print("FILL_EXIT at %.3f" % time.time(), flush=True)
