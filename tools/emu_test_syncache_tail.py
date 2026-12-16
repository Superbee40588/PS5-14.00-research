#!/usr/bin/env python3
"""Run syncache_expand's post-sonewconn completion block in emulation.

Starts at 0xffffffff8054a2ac (right after the inheritance reads) with a
synthetic new tp, syncache entry and listener, and runs to the function's
return. The frame is set up the way the real function has it:
  - rbx points at the stack copy of the syncache entry at rbp-0x118,
  - r13 points at the stack canary, matched with [rbp-0x30],
  - the stack below our rsp is filled with the return sentinel so the
    epilogue's ret stops emulation.
The cc pointers are made equal so the refcounted cc swap is skipped; timers,
the MSS helper and the zone free are stubbed. What remains is the real code
that copies fields out of the converted listener's tp - the crash suspects.
Expected on success: rax=1 and the new socket pointer stored at out.
"""
import sys

sys.path.insert(0, "tools")
from emu_harness import Harness, kaddr, SENTINEL  # noqa: E402

BLOCK = 0xffffffff8054a2ac

h = Harness()
so = 0x10000000        # listener socket
tp = 0x10001000        # listener tp (so+0x18 -> tp)
inp = 0x10006000       # listener inp (tp+0x30 -> inp)
newtp = 0x10002000      # fresh connection's tp
newso = 0x10003000      # fresh connection's socket
cc = 0x10007000        # shared congestion-control object
canary_p = 0x10008000  # where r13 points for the stack canary
out = 0x10005000       # where the function stores the new socket
rbp = 0x7f00000fff00   # synthetic frame pointer for rbp-relative locals

h.write(so + 0x18, tp.to_bytes(8, "little"))
h.write(tp + 0x30, inp.to_bytes(8, "little"))
h.write(tp + 0x240, cc.to_bytes(8, "little"))
h.write(inp + 0x240, cc.to_bytes(8, "little"))
h.write(newtp + 0x240, cc.to_bytes(8, "little"))
h.write(rbp - 0x128, so.to_bytes(8, "little"))
h.write(rbp - 0x148, out.to_bytes(8, "little"))
# stack canary: r13 must point at the same value as [rbp-0x30]
canary = 0x1122334455667788
h.write(canary_p, canary.to_bytes(8, "little"))
h.write(rbp - 0x30, canary.to_bytes(8, "little"))
# the epilogue pops its way up the stack, so fill it with the sentinel
for off in range(0, 0x400, 8):
    h.write(0x7f00000ff000 + off, SENTINEL.to_bytes(8, "little"))
# boot-assigned per-CPU offset globals: force them into our pcpu pages
h.write(kaddr(0xffffffff83c74bb8),
        (kaddr(0xffffffff83e08f80) + 0x100).to_bytes(8, "little"))
h.write(kaddr(0xffffffff83c74dd0),
        (kaddr(0xffffffff83e08f80) + 0x108).to_bytes(8, "little"))

h.stub(0xffffffff80cece80, 0)  # tcp_state_change
h.stub(0xffffffff809ec810, 0)  # tcp_mss-ish helper
h.stub(0xffffffff8052a180, 0)  # tcp_timer_activate
h.stub(0xffffffff80644f20, 0)  # uma_zfree_arg (zone state needs a boot)

rax = h.call(BLOCK, {"r14": newtp, "rbx": rbp - 0x118, "r15": so,
                     "r12": newso, "r13": canary_p, "rbp": rbp})
print("completion block ->", h.fault if h.fault else hex(rax))
print("newso stored at out:", hex(int.from_bytes(bytes(h.read(out, 8)), "little")))
