#!/usr/bin/env python3
"""First emulation target: call sonewconn() on a synthetic listener socket.

The harness reports the first unmapped access with PC + registers, which is
the readable fault trace the console cannot print. Iterate by stubbing the
reported call target with --stub-style entries in STUBS below.
"""
import sys

sys.path.insert(0, "tools")
from emu_harness import Harness, kaddr  # noqa: E402

SONEWCONN = 0xffffffff80710770
SO = 0x10000000

h = Harness()
h.uc.mem_map(0x10100000, 0x800000)  # backing for emulated allocations
# externals we emulate as plain returns: mtx_lock / mtx_unlock / sched pinning
h.stub(0xffffffff806cf8d0, 0)
h.stub(0xffffffff806cfe70, 0)
h.stub(0xffffffff808aeab0, 0)  # sched_thread_pin_inc
h.stub(0xffffffff808aeae0, 0)  # sched_thread_pin_dec (guess, adjacent)
# allocator: uma_zalloc_arg / uma_zfree_arg - real zone state needs a boot,
# so hand out distinct zeroed pages instead
_pages = iter(range(0x10100000, 0x10800000, 0x1000))
h.stub(0xffffffff806446e0, lambda uc: next(_pages))
h.stub(0xffffffff80644f20, 0)
h.stub(0xffffffff806d0c80, 0)  # mtx_init of the sockbuf locks
h.stub(0xffffffff80d9c890, 0)  # osd_method_invoke_all (rwlock on boot-time globals)
h.stub(0xffffffff80e786b0, 0)  # sx_init of the sockbuf locks (symbol map calls it camera_sx_init_wrapper)
h.stub(0xffffffff804b3300, 0)  # crhold on the socket credential (no cred in the synthetic socket)
h.stub(0xffffffff80b2f140, 0)  # soreserve - needs boot-time sockbuf/proto state
# synthetic listener: SO_ACCEPTCONN set, empty queue, qlimit 1
h.write(SO + 8, bytes([0x02, 0x00]))
h.write(SO + 0x68, (0).to_bytes(4, "little"))  # so_qlen
h.write(SO + 0x70, (1).to_bytes(4, "little"))  # so_qlimit
# empty accept queue: tqh_first at 0x38, tqh_last at 0x40 points at it
h.write(SO + 0x38, (0).to_bytes(8, "little"))
h.write(SO + 0x40, (SO + 0x38).to_bytes(8, "little"))
# fake protocol switch: so_proto -> pr_usrreqs -> pru slot. The slot must pass
# the CFI range check against 0xffffffff80470e18, so point it at the table edge
# and stub that address as a returning callee.
proto, usrreqs = 0x10700000, 0x10701000
h.write(SO + 0x28, proto.to_bytes(8, "little"))
h.write(proto + 0x58, usrreqs.to_bytes(8, "little"))
h.write(usrreqs + 0x10, kaddr(0xffffffff80470e10).to_bytes(8, "little"))
h.stub(0xffffffff80470e10, 0)

rax = h.call(SONEWCONN, {"rdi": SO, "esi": 0})
print("sonewconn ->", h.fault if h.fault else hex(rax))
