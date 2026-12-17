#!/usr/bin/env python3
"""Run soisconnected() on a synthetic head/child socket.

The child is in the incomplete accept queue; the function should move it to
so_comp and bump qlen / drop q0len. Wakeups and locks are stubbed first, so a
fault here is a structural problem in our model, not a boot-time global.
"""
import sys

sys.path.insert(0, "tools")
from emu_harness import Harness, kaddr  # noqa: E402

SOISCONNECTED = 0xffffffff80716110
CHILD = 0x10000000
HEAD = 0x10001000
WAKE = len(sys.argv) > 1 and sys.argv[1] == "wake"

h = Harness()
# child state: in the incomplete queue, not marked complete
h.write(CHILD + 0x10, (0).to_bytes(4, "little"))       # so_state
h.write(CHILD + 0x15, bytes([0x08]))                    # SS_INCOMP-ish
h.write(CHILD + 0x09, bytes([0x00]))                    # clear the 0x10 option bit
h.write(CHILD + 0x30, HEAD.to_bytes(8, "little"))       # so_head
# child's so_list entry linked as the only element of head->so_incomp
h.write(CHILD + 0x58, (0).to_bytes(8, "little"))        # tqe_next
h.write(CHILD + 0x60, (HEAD + 0x38).to_bytes(8, "little"))  # tqe_prev
# head queues and counts
h.write(HEAD + 0x38, CHILD.to_bytes(8, "little"))       # incomp tqh_first
h.write(HEAD + 0x40, (CHILD + 0x58).to_bytes(8, "little"))  # incomp tqh_last
h.write(HEAD + 0x48, (0).to_bytes(8, "little"))         # comp tqh_first
h.write(HEAD + 0x50, (HEAD + 0x48).to_bytes(8, "little"))   # comp tqh_last
h.write(HEAD + 0x68, (0).to_bytes(4, "little"))         # qlen
h.write(HEAD + 0x6c, (1).to_bytes(4, "little"))         # q0len
h.write(HEAD + 0x448, (0).to_bytes(8, "little"))        # upcall ptr
h.write(CHILD + 0x178, (0x1bc if WAKE else 0).to_bytes(2, "little"))
h.write(HEAD + 0x178, (0x1bc if WAKE else 0).to_bytes(2, "little"))

h.stub(0xffffffff806cf8d0, 0)  # mtx_lock
h.stub(0xffffffff806cfe70, 0)  # mtx_unlock
h.stub(0xffffffff80658740, 0)  # prison/cred check-ish
h.stub(0xffffffff80e329b0, 0)  # wakeup
if not WAKE:
    h.stub(0xffffffff80b2ed20, 0)  # sorwakeup/sbwakeup

rax = h.call(SOISCONNECTED, {"rdi": CHILD})
print("soisconnected ->", h.fault if h.fault else hex(rax))
print("head qlen =", int.from_bytes(bytes(h.read(HEAD + 0x68, 4)), "little"))
print("head q0len =", int.from_bytes(bytes(h.read(HEAD + 0x6c, 4)), "little"))
print("comp first =", hex(int.from_bytes(bytes(h.read(HEAD + 0x48, 8)), "little")))
