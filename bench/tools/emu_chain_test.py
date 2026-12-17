#!/usr/bin/env python3
"""End-to-end emulation chain for the SA-26:102 crash, plus a field sweep.

Phase 1: run tcp_usr_listen() on a synthetic FIN_WAIT_2 connection and read
         back the converted listener's fields (the real conversion values).
Phase 2: feed those values into syncache_expand's completion block and run it.
Phase 3: sweep one inherited field at a time (stale/garbage values) and record
         whether the completion block faults, and where.

The point is the fault attribution the console cannot give: FAULT rows name
the pc and the field that produced it.
"""
import sys

sys.path.insert(0, "tools")
from emu_harness import Harness, kaddr, SENTINEL  # noqa: E402

TCP_USR_LISTEN = 0xffffffff80ae8c50
BLOCK = 0xffffffff8054a2ac

SO = 0x10000000
INP = 0x10001000
TP = 0x10002000
TD = 0x10003000
NEWTP = 0x10004000
NEWSO = 0x10005000
OUT = 0x10006000
CANARY = 0x10007000
CC = 0x10008000
RBP = 0x7f00000fff00
STACK_TOP = 0x7f00000ff000
CANARY_VAL = 0x1122334455667788


def rd(h, a, n):
    return int.from_bytes(bytes(h.read(a, n)), "little")


def wr(h, a, v, n=8):
    h.write(a, int(v).to_bytes(n, "little"))


def run_conversion():
    h = Harness()
    wr(h, SO + 0x18, INP)                 # so_pcb = inp
    wr(h, SO + 4, 0xa, 2)                 # field gating the inp flag update
    wr(h, SO + 0x10, 0x0800, 4)           # so_state: SS_ISDISCONNECTED
    wr(h, INP + 0x30, TP)                 # inp_ppcb = tp
    wr(h, INP + 0x58, SO)                 # inp_socket = so
    wr(h, INP + 0xc6, 0x8427, 2)          # inp_lport != 0: skip bind
    wr(h, TP + 0x38, 9, 4)                # t_state = TCPS_FIN_WAIT_2
    h.stub(0xffffffff809e4af0, 0)         # rw_rlock
    h.stub(0xffffffff809e52f0, 0)         # rw_runlock
    h.stub(0xffffffff806cf8d0, 0)         # mtx_lock
    h.stub(0xffffffff806cfe70, 0)         # mtx_unlock
    h.stub(0xffffffff80c42f60, 0)         # early sockopt check
    h.stub(0xffffffff80cece80, 0)         # tcp_state_change (stats-only)
    err = h.call(TCP_USR_LISTEN, {"rdi": SO, "esi": 1, "rdx": TD})
    if h.fault:
        print("CONVERSION FAULT:", h.fault)
        return None
    wr(h, TP + 0x38, 1, 4)                # the real state_change effect
    conv = {
        "so_options": rd(h, SO + 8, 2),
        "so_qlimit": rd(h, SO + 0x70, 4),
        "so_state": rd(h, SO + 0x10, 4),
        "t_state": rd(h, TP + 0x38, 4),
        "inp_flags": rd(h, INP + 0x6c, 4),
        "inp_flags2": rd(h, INP + 0x21c, 4),
        "f298": rd(h, INP + 0x298, 2),
    }
    print("conversion ->", hex(err), {k: hex(v) for k, v in conv.items()})
    return conv


def run_completion(conv, overrides=None):
    """One completion-block run with the converted listener + overrides."""
    h = Harness()
    wr(h, SO + 0x18, INP)
    wr(h, INP + 0x30, TP)
    wr(h, INP + 0x58, SO)
    # converted listener fields
    wr(h, SO + 8, conv["so_options"], 2)
    wr(h, SO + 0x70, conv["so_qlimit"], 4)
    wr(h, SO + 0x10, conv["so_state"], 4)
    wr(h, SO + 0x38, 0)                    # tqh_first
    wr(h, SO + 0x40, SO + 0x38)            # tqh_last
    wr(h, TP + 0x38, conv["t_state"], 4)
    wr(h, INP + 0x6c, conv["inp_flags"], 4)
    wr(h, INP + 0x21c, conv["inp_flags2"], 4)
    wr(h, INP + 0x298, conv["f298"], 2)
    wr(h, TP + 0x240, CC)                  # cc object on the listener tp
    wr(h, NEWTP + 0x240, CC)               # equal -> cc swap skipped by default
    for (obj, off, val, size) in (overrides or []):
        wr(h, obj + off, val, size)
    wr(h, RBP - 0x128, SO)
    wr(h, RBP - 0x148, OUT)
    wr(h, OUT, 0)
    wr(h, CANARY, CANARY_VAL)
    wr(h, RBP - 0x30, CANARY_VAL)
    for off in range(0, 0x400, 8):
        wr(h, STACK_TOP + off, SENTINEL)
    # boot-assigned per-CPU stat offsets (see emu_test_syncache_tail.py)
    wr(h, kaddr(0xffffffff83c74bb8), kaddr(0xffffffff83e08f80) + 0x100)
    wr(h, kaddr(0xffffffff83c74dd0), kaddr(0xffffffff83e08f80) + 0x108)
    h.stub(0xffffffff80cece80, 0)          # tcp_state_change
    h.stub(0xffffffff809ec810, 0)          # tcp_mss-ish helper
    h.stub(0xffffffff8052a180, 0)          # tcp_timer_activate
    h.stub(0xffffffff80644f20, 0)          # uma_zfree_arg
    rax = h.call(BLOCK, {"r14": NEWTP, "rbx": RBP - 0x118, "r15": SO,
                         "r12": NEWSO, "r13": CANARY, "rbp": RBP})
    return h.fault, rax


def main():
    conv = run_conversion()
    if conv is None:
        return 1
    fault, rax = run_completion(conv)
    print("completion (converted values) ->",
          fault.splitlines()[0] if fault else f"OK rax={rax:#x}")

    sweep = [
        ("newtp cc = stale", [(NEWTP, 0x240, 0xdead00000000dead, 8)]),
        ("newtp cc = other valid", [(NEWTP, 0x240, 0x10009000, 8)]),
        ("listener cc = stale", [(TP, 0x240, 0xdead00000000dead, 8)]),
        ("t_state = FIN_WAIT_2", [(TP, 0x38, 9, 4)]),
        ("tp+0x200 = all-ones", [(TP, 0x200, 0xffffffff, 4)]),
        ("tp+0x204 = all-ones", [(TP, 0x204, 0xffffffff, 4)]),
        ("tp+0x208 = all-ones", [(TP, 0x208, 0xffffffff, 4)]),
        ("tp+0x20c = all-ones", [(TP, 0x20c, 0xffffffff, 4)]),
        ("tp+0x21c = 0x5000", [(TP, 0x21c, 0x5000, 4)]),
        ("tp+0x298 = 0xffff", [(TP, 0x298, 0xffff, 2)]),
        ("tp+0x3c = all-ones", [(TP, 0x3c, 0xffffffff, 4)]),
    ]
    print("\n--- sweep ---")
    for name, ov in sweep:
        fault, rax = run_completion(conv, ov)
        if fault:
            first = fault.splitlines()[0]
            print(f"{name:24s} -> {first}")
        else:
            print(f"{name:24s} -> OK rax={rax:#x}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
