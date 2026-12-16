#!/usr/bin/env python3
"""Emulate tcp_usr_listen() on a synthetic FIN_WAIT_2 connection.

This is the real conversion the console performs: a connected socket in
FIN_WAIT_2 (peer FIN not received), shutdown(SHUT_RDWR) done, then listen().
The function converts the existing tcpcb to TCPS_LISTEN in place and updates
inp flags. After the run we print the converted listener's fields - the real
values to feed into the syncache_expand completion test.
"""
import sys

sys.path.insert(0, "tools")
from emu_harness import Harness  # noqa: E402

TCP_USR_LISTEN = 0xffffffff80ae8c50

h = Harness()
so = 0x10000000
inp = 0x10001000
tp = 0x10002000
td = 0x10003000

h.write(so + 0x18, inp.to_bytes(8, "little"))       # so_pcb = inp
h.write(so + 4, (0xa).to_bytes(2, "little"))           # field gating the inp flag update
h.write(so + 0x10, (0x0800).to_bytes(4, "little"))  # so_state: SS_ISDISCONNECTED
h.write(inp + 0x30, tp.to_bytes(8, "little"))        # inp_ppcb = tp
h.write(inp + 0x58, so.to_bytes(8, "little"))        # inp_socket = so
h.write(inp + 0xc6, (0x8427).to_bytes(2, "little"))  # inp_lport != 0: skip bind
h.write(tp + 0x38, (9).to_bytes(4, "little"))        # t_state = TCPS_FIN_WAIT_2

h.stub(0xffffffff809e4af0, 0)  # rw_rlock
h.stub(0xffffffff809e52f0, 0)  # rw_runlock
h.stub(0xffffffff806cf8d0, 0)  # mtx_lock
h.stub(0xffffffff806cfe70, 0)  # mtx_unlock
h.stub(0xffffffff80c42f60, 0)  # early sockopt check
h.stub(0xffffffff80cece80, 0)  # tcp_state_change (stats-only; state applied below)

err = h.call(TCP_USR_LISTEN, {"rdi": so, "esi": 1, "rdx": td})
h.write(tp + 0x38, (1).to_bytes(4, "little"))  # the real state_change effect
print("listen ->", h.fault if h.fault else hex(err))
if not h.fault:
    rd = lambda a, n: int.from_bytes(bytes(h.read(a, n)), "little")
    print(f"so_options        = {rd(so + 8, 2):#x}")
    print(f"so_qlimit         = {rd(so + 0x70, 4):#x}")
    print(f"so_state          = {rd(so + 0x10, 4):#x}")
    print(f"tp->t_state       = {rd(tp + 0x38, 4):#x}   (1 = TCPS_LISTEN)")
    print(f"inp->inp_flags    = {rd(inp + 0x6c, 4):#x}")
    print(f"inp->inp_flags2   = {rd(inp + 0x21c, 4):#x}")
    print(f"inp->field_0x298  = {rd(inp + 0x298, 2):#x}")
