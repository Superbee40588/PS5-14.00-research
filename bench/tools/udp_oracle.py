#!/usr/bin/env python3
"""PC-side UDP listener for the SA-26:102 child-thread telemetry channel.

The probe's child thread sendto()s 16-byte records to this host:
    [8-byte value little-endian][8-byte step tag little-endian]
so every syscall return (shutdown, listen, ...) reaches the PC live, even
when the console page wedges or the POC dump is lost.

usage: udp_oracle.py <port> [seconds]
"""
import socket
import struct
import sys
import time

port = int(sys.argv[1])
duration = float(sys.argv[2]) if len(sys.argv) > 2 else 1800.0

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(('0.0.0.0', port))
s.settimeout(1.0)
end = time.time() + duration
print("UDP_ORACLE listening on 0.0.0.0:%d" % port, flush=True)

while time.time() < end:
    try:
        data, addr = s.recvfrom(2048)
    except socket.timeout:
        continue
    t = time.time()
    if len(data) >= 16:
        val, tag = struct.unpack('<QQ', data[:16])
        sval = val - (1 << 64) if val >= (1 << 63) else val
        print("UDP %.3f tag=0x%x value=0x%x sval=%d from=%s"
              % (t, tag, val, sval, addr[0]), flush=True)
    else:
        print("UDP %.3f raw=%s" % (t, data.hex()), flush=True)
