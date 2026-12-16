#!/usr/bin/env python3
"""PC-side connector for the SA-26:102 listen/shutdown race probes.

Connects to the console's listening TCP socket, sends a chunk of data so the
accepted socket has real mbufs queued in so_rcv, then holds the connection
open (default) while printing markers the probe writes back, with timestamps.
Closing early would deliver a FIN/RST and change the socket state under test.

usage: tcp_connector.py <ip> <port> [bytes] [retry_seconds] [close_after] [rst]
                         [poke_interval] [connect2_after] [local_port]
                         [rst2_after]
  retry_seconds  how long to keep trying to connect (default 60)
  close_after    seconds to keep the connection after sending (default: never)
  rst            1 = abortive close (SO_LINGER 0) so the peer sees RST
  poke_interval  if > 0, send one byte every N seconds while holding and log
                 every send/recv result with a timestamp. This is the
                 screen-free oracle: ACK stays invisible, but a RST (socket
                 converted to a listener or console rebooted) shows up as
                 ECONNRESET, and a dead console shows up as a stalled send.
  connect2_after if > 0, close the first socket and reconnect from the SAME
                 local port (see local_port) after N seconds - the SYN then
                 matches the converted socket's still-hashed 4-tuple.
  local_port     fixed local source port for both connections (default:
                 ephemeral). Required for connect2 to reuse the 4-tuple.
  rst2_after     if > 0, abortively close (SO_LINGER 0 -> RST) the second
                 connection N seconds after CONNECT2 succeeded, so a queued
                 connection is torn down from the peer side while the probe
                 is parked on the converted listener.

Markers are 16-byte records written by the probe:
  'M','K', step, 0,0,0,0,0, <8-byte value little-endian>
They are printed as MARK <unix time> <hex> and decoded when aligned.
"""
import select
import socket
import struct
import sys
import time

ip = sys.argv[1]
port = int(sys.argv[2])
nbytes = int(sys.argv[3]) if len(sys.argv) > 3 else 8192
retry = float(sys.argv[4]) if len(sys.argv) > 4 else 60.0
close_after = float(sys.argv[5]) if len(sys.argv) > 5 else None
rst = bool(int(sys.argv[6])) if len(sys.argv) > 6 else False
poke = float(sys.argv[7]) if len(sys.argv) > 7 else 0.0
connect2_after = float(sys.argv[8]) if len(sys.argv) > 8 else 0.0
local_port = int(sys.argv[9]) if len(sys.argv) > 9 else 0
rst2_after = float(sys.argv[10]) if len(sys.argv) > 10 else 0.0

def make_conn(bind_port=None):
    c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    c.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    bp = bind_port if bind_port else local_port
    if bp:
        c.bind(('', bp))
    c.settimeout(1.0)
    c.connect((ip, port))
    return c

deadline = time.time() + retry
s = None
while time.time() < deadline:
    try:
        s = make_conn()
        break
    except OSError:
        time.sleep(0.2)
if s is None:
    print("CONNECTOR_FAILED no listener at %s:%d" % (ip, port), flush=True)
    sys.exit(1)

# The port the OS actually assigned to the first connection - the reconnect
# must reuse exactly this one for the SYN to match the converted 4-tuple.
first_lport = s.getsockname()[1]

print("CONNECTED %s:%d at %.3f" % (ip, port, time.time()), flush=True)
connect_at = time.time()
connect2_done = False
connect2_at = None
rst2_done = False
try:
    try:
        s.sendall(b"A" * nbytes)
        print("SENT %d at %.3f" % (nbytes, time.time()), flush=True)
    except OSError as exc:
        print("SENT_ERR %s at %.3f" % (exc, time.time()), flush=True)
    hold_until = deadline if close_after is None else time.time() + close_after
    buf = b''
    eof = False
    last_poke = time.time()
    while time.time() < hold_until:
        if connect2_after and not connect2_done and time.time() - connect_at >= connect2_after:
            # Reconnect from the SAME local port after the first connection
            # was reset: the SYN then matches the converted socket's still
            # hashed 4-tuple (inp_faddr/inp_fport unchanged by listen), so the
            # stack processes it against the franken-listener instead of
            # finding no listener at all.
            connect2_done = True
            try:
                s.close()
            except OSError:
                pass
            s = None
            eof = True
            # The first socket may linger in LAST_ACK (the converted listener
            # does not ACK its FIN), so the local port stays bound for a
            # moment. Retry the bind/connect for a few seconds instead of
            # giving up on the first EADDRINUSE.
            deadline2 = time.time() + 15.0
            last_exc = None
            while time.time() < deadline2:
                try:
                    s = make_conn(first_lport)
                    eof = False
                    connect2_at = time.time()
                    print("CONNECT2 %.3f ok (same-port SYN answered)" % time.time(), flush=True)
                    break
                except OSError as exc:
                    last_exc = exc
                    time.sleep(0.25)
            if s is None:
                print("CONNECT2 %.3f refused=%s" % (time.time(), last_exc), flush=True)
        if rst2_after and connect2_at and not rst2_done and s is not None and time.time() - connect2_at >= rst2_after:
            # Abortive close of the second connection: the queued connection
            # on the converted listener is torn down from the peer side (RST)
            # while the probe is parked. The probe's later accept() then runs
            # against a half-destroyed queue entry.
            rst2_done = True
            try:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                             struct.pack('ii', 1, 0))
            except OSError:
                pass
            print("RST2 %.3f abortive close of second connection" % time.time(), flush=True)
            try:
                s.close()
            except OSError:
                pass
            s = None
            eof = True
        if s is None:
            time.sleep(0.2)
            continue
        if poke and time.time() - last_poke >= poke:
            last_poke = time.time()
            try:
                s.send(b'P')
                print("POKE %.3f send=ok eof=%d" % (time.time(), eof), flush=True)
            except OSError as exc:
                # After the console shutdown()s its side (or converts the
                # socket to a listener) our data draws a RST and the next
                # send fails: this is the screen-free oracle.
                print("POKE %.3f send=%s eof=%d" % (time.time(), exc, eof), flush=True)
                poke = 0.0
        if eof:
            time.sleep(0.2)
            continue
        r, _, _ = select.select([s], [], [], 0.2)
        if not r:
            continue
        try:
            data = s.recv(4096)
        except OSError as exc:
            print("RECV_ERR %s at %.3f" % (exc, time.time()), flush=True)
            eof = True
            continue
        if not data:
            print("EOF at %.3f (holding)" % time.time(), flush=True)
            eof = True
            continue
        print("MARK %.3f %s" % (time.time(), data.hex()), flush=True)
        buf += data
        while len(buf) >= 16:
            rec, buf = buf[:16], buf[16:]
            if rec[:2] == b'MK':
                print("MARK_DECODED step=%d value=0x%x at %.3f"
                      % (rec[2], int.from_bytes(rec[8:16], 'little'),
                         time.time()), flush=True)
finally:
    if s is not None:
        if rst:
            try:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                             struct.pack('ii', 1, 0))
            except OSError:
                pass
        s.close()
    print("CONNECTOR_DONE rst=%d at %.3f" % (rst, time.time()), flush=True)
