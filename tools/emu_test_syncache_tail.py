#!/usr/bin/env python3
"""Run syncache_expand's post-sonewconn completion block in emulation.

Starts at 0xffffffff8054a2ac (right after the inheritance reads) with a
synthetic new tp, syncache entry and listener, and runs to the function's
return. The cc pointers are made equal so the refcounted cc swap is skipped;
timers and the MSS helper are stubbed. What remains is the real code that
copies fields out of the converted listener's tp - the crash suspects.
"""
import sys

sys.path.insert(0, "tools")
from emu_harness import Harness, kaddr  # noqa: E402

BLOCK = 0xffffffff8054a2ac

h = Harness()
so = 0x10000000        # listener socket
tp = 0x10001000        # listener tp (so+0x18 -> tp)
inp = 0x10006000       # listener inp (tp+0x30 -> inp)
newtp = 0x10002000      # fresh connection's tp
newso = 0x10003000      # fresh connection's socket
sc = 0x10004000         # syncache entry
cc = 0x10007000        # shared congestion-control object
out = 0x10005000       # where the function stores the new socket
rbp = 0x7f00000fff00   # synthetic frame pointer for rbp-relative locals

h.write(so + 0x18, tp.to_bytes(8, "little"))
h.write(tp + 0x30, inp.to_bytes(8, "little"))
h.write(tp + 0x240, cc.to_bytes(8, "little"))
h.write(inp + 0x240, cc.to_bytes(8, "little"))
h.write(newtp + 0x240, cc.to_bytes(8, "little"))
h.write(rbp - 0x128, so.to_bytes(8, "little"))
h.write(rbp - 0x148, out.to_bytes(8, "little"))
# boot-assigned per-CPU offset global: force it 0x100 into our synthetic pcpu page
h.write(kaddr(0xffffffff83c74bb8),
        (kaddr(0xffffffff83e08f80) + 0x100).to_bytes(8, "little"))
h.write(kaddr(0xffffffff83c74dd0),
        (kaddr(0xffffffff83e08f80) + 0x108).to_bytes(8, "little"))

h.stub(0xffffffff80cece80, 0)  # tcp_state_change
h.stub(0xffffffff809ec810, 0)  # tcp_mss-ish helper
h.stub(0xffffffff8052a180, 0)  # tcp_timer_activate
h.stub(0xffffffff80644f20, 0)  # uma_zfree_arg (zone state needs a boot)

rax = h.call(BLOCK, {"r14": newtp, "rbx": sc, "r15": so, "r12": newso, "rbp": rbp})
print("completion block ->", h.fault if h.fault else hex(rax))
print("newso stored at out:", hex(int.from_bytes(bytes(h.read(out, 8)), "little")))
