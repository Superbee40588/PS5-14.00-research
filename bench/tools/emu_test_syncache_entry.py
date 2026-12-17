#!/usr/bin/env python3
"""Run syncache_expand() from entry in emulation.

Args reconstructed from the entry code:
  rdi = sc    syncache entry; its 4-tuple key at sc+4 is hashed and matched
              against entries' key at entry+0x14
  rsi = to    header-ish struct: [0] flags (0x10 = ACK), [4] ack number,
              compared with sc+0x44
  rdx = m     mbuf/segment
  rcx = lsop  out: listener socket pointer
  r8  = x5    extra pointer

The kernel hashes into a global table (base at 0xffffffff8369eae0, mask at
0xffffffff8369eaf4). We install a one-bucket table of our own and link a
synthetic entry into it, so the lookup actually finds it.
"""
import sys

sys.path.insert(0, "tools")
from emu_harness import Harness, kaddr  # noqa: E402
from unicorn.x86_const import UC_X86_REG_RDI  # noqa: E402

ENTRY = 0xffffffff80549540
SC = 0x10000000       # arg1 syncache entry (key at +4)
OPT = 0x10001000     # arg2 header-ish struct
MBUF = 0x10002000    # arg3
LSO = 0x10003000     # arg4 out socket pointer
X5 = 0x10004000      # arg5
E = 0x10005000       # entry linked into the hash bucket
TABLE = 0x10600000   # our fake hash table
SO = 0x10006000      # synthetic listener socket
INP = 0x10007000     # its inp (so_pcb)

h = Harness()
h.uc.mem_map(0x10100000, 0x800000)  # extra scratch for the fake table and structs
# one-bucket hash table: mask 0, base ours
h.write(kaddr(0xffffffff8369eae0), TABLE.to_bytes(8, "little"))
h.write(kaddr(0xffffffff8369eaf4), (0).to_bytes(4, "little"))
# key: 0x28 bytes at SC+4, mirrored at E+0x14 (what the lookup memcmp checks)
h.write(SC + 4, bytes(range(1, 0x29)))
h.write(E + 0x14, bytes(range(1, 0x29)))
# bucket TAILQ: head at TABLE+0x20, entry next = NULL, prev = &head
h.write(TABLE + 0x20, E.to_bytes(8, "little"))
h.write(E, (0).to_bytes(8, "little"))
h.write(E + 8, (TABLE + 0x20).to_bytes(8, "little"))
# sc fields read before sonewconn
h.write(SC + 0x44, (0x1000).to_bytes(4, "little"))   # rcv_nxt
h.write(SC + 0x68, (0).to_bytes(2, "little"))        # flags
# tcp header (arg3): seq at +4, ack at +8
SEQ = 0x1001
h.write(MBUF + 4, SEQ.to_bytes(4, "little"))
# [lsop] must hold the listener socket; it needs so_pcb at +0x18
h.write(LSO, SO.to_bytes(8, "little"))
h.write(SO + 0x18, INP.to_bytes(8, "little"))
# listener socket state sonewconn expects: SO_ACCEPTCONN, empty accept queue
h.write(SO + 8, bytes([0x02, 0x00]))
h.write(SO + 0x38, (0).to_bytes(8, "little"))
h.write(SO + 0x40, (SO + 0x38).to_bytes(8, "little"))
h.write(SO + 0x68, (0).to_bytes(4, "little"))
h.write(SO + 0x70, (1).to_bytes(4, "little"))
# fake protocol switch on the listener: so_proto -> pr_usrreqs -> a slot that
# passes the CFI range check (stubbed below)
h.write(SO + 0x28, (0x10008000).to_bytes(8, "little"))
h.write(0x10008000 + 0x58, (0x10009000).to_bytes(8, "little"))
h.write(0x10009000 + 0x10, kaddr(0xffffffff80470e10).to_bytes(8, "little"))


def _attach(uc):
    # pru_attach: install a tcpcb on the new socket so the caller can use it
    so2 = uc.reg_read(UC_X86_REG_RDI)
    uc.mem_write(so2 + 0x18, next(_pages).to_bytes(8, "little"))
    return 0


h.stub(0xffffffff80470e10, _attach)

h.stub(0xffffffff806cf8d0, 0)  # mtx_lock on the bucket
h.stub(0xffffffff806cfe70, 0)  # mtx_unlock
h.stub(0xffffffff809e4af0, 0)  # rw_rlock on the new inp
h.stub(0xffffffff809e52f0, 0)  # rw_runlock
h.stub(0xffffffff80585d70, 0)  # in_pcbbind-style helper on the new inp
h.stub(0xffffffff80583f70, 0)  # inpcb_resolve_bind_port (boot-time pcpu state)
h.stub(0xffffffff80644f20, 0)  # uma_zfree_arg (zone state needs a boot)
# sonewconn's dependencies (same set as emu_test_sonewconn.py)
_pages = iter(range(0x10200000, 0x10600000, 0x1000))
h.stub(0xffffffff806446e0, lambda uc: next(_pages))  # uma_zalloc_arg
h.stub(0xffffffff804b3300, 0)  # crhold
h.stub(0xffffffff806d0c80, 0)  # mtx_init
h.stub(0xffffffff80d9c890, 0)  # osd_method_invoke_all
h.stub(0xffffffff80e786b0, 0)  # sx_init
h.stub(0xffffffff80b2f140, 0)  # soreserve
h.stub(0xffffffff808aeab0, 0)  # sched_thread_pin_inc
# per-CPU stat counter used at 0xffffffff80549637
h.write(kaddr(0xffffffff83c74b68), (kaddr(0xffffffff83e08f80) + 0x110).to_bytes(8, "little"))

# The ACK check: digest = f(sc, seq-1, dl, secret+parity*0x10), then the ACK
# must satisfy (digest ^ (ack-1)) <= 0xff. Compute the digest by running the
# same helper the kernel calls, then choose an ack that passes.
HASH = 0xffffffff8054bbb0
secret = kaddr(TABLE + 0x78) + 0x34
for dl in range(4):
    for parity in (0, 1):
        digest = h.call(HASH, {"rdi": SC, "esi": SEQ - 1, "edx": dl,
                               "rcx": secret + (parity << 4), "r8": TABLE}) & 0xffffffff
        for k in range(256):
            x = digest ^ k
            full = ((x >> 24) ^ x) & 0xffffffff
            if (full & 0xff) == dl and (full & 1) == parity:
                h.write(MBUF + 8, (x + 1).to_bytes(4, "little"))
                # syncache ACK validation: th_ack == sc->irs+1, seq in (iss, iss+wnd]
                h.write(E + 0x54, x.to_bytes(4, "little"))
                h.write(E + 0x50, (0).to_bytes(4, "little"))
                h.write(E + 0x62, (0xffff).to_bytes(2, "little"))
                print(f"ack chosen: {x + 1:#x} (dl={dl} parity={parity} digest={digest:#x})")
                h.trace(ENTRY, ENTRY + 4573)
                rax = h.call(ENTRY, {"rdi": SC, "rsi": OPT, "rdx": MBUF, "rcx": LSO, "r8": X5})
                print("syncache_expand ->", h.fault if h.fault else hex(rax))
                print("lsop out =", hex(int.from_bytes(bytes(h.read(LSO, 8)), "little")))
                print("trace tail:")
                for a in h.trace_tail(30):
                    print("  ", a)
                sys.exit(0)
print("no ack found")
sys.exit(1)
