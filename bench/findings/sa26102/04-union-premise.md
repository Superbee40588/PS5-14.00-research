# Part 4 - The union premise: accept queue over so_rcv

> Split from `SA26102_LISTEN_RACE_2026-12-14.md`, source lines 252-307.
> Index and reading order: [`00-INDEX.md`](00-INDEX.md).
> Grades: **[M]** measured on the console, **[R]** reported, **[I]** inferred.

Records the original reason to expect an aimable write: the idea that a listening socket's accept queue and its receive sockbuf share storage. It assembles the 13.60 accept-path evidence for the aliasing and cross-checks it against a 14.22 kernel image. IMPORTANT: this part documents the union model as it was believed at the time; the later header check (11.0's socketvar.h has no such union) and the binary anchors in the strategy doc put it in doubt. Read it as 'the hypothesis and its evidence', not as settled fact.

---

## Socket union confirmed in the 13.60 dump (2026-12-14)

The "corruption of the socket union" is structurally real in this kernel, not
just a logic bug. Evidence from the accept path:

- syscall 30 is a trampoline (0xffffffff8ac25858 -> 0xffffffff8aef1080 ->
  kern_accept -> accept1 at 0xffffffff8aef08a0).
- accept1 dequeues an accepted socket with TAILQ_REMOVE: the completed queue
  head fields are at `socket+0x58` (tqh_first) and `+0x60` (tqh_last), and the
  queued socket's `so_list` entry uses the same `+0x58/+0x60`. The partial
  queue therefore starts at `+0x48` (16 bytes before).
- `solisten_proto` (0xffffffff8aec81f0) writes `so_qlimit` at `+0x70`. That is
  exactly the listening-side union layout: `sol_incomp` +0x48, `sol_comp`
  +0x58, `sol_qlen` +0x68, `sol_incqlen` +0x6c, `sol_qlimit` +0x70 - matching
  the current FreeBSD `struct socket` union field order.
- The data side of the same union starts with `so_rcv` at +0x48: SOCK_LOCK in
  this kernel is the so_rcv mutex at `+0xf0`, and the so_snd mutex is at
  `+0x238` - the same +0xa8 offset inside two 0x148-byte sockbufs starting at
  +0x48 and +0x190.

So the accept queue aliases the first 0x20 bytes of so_rcv (and more). When
`listen()` succeeds on a disconnected socket whose so_rcv still holds TCP
data mbufs, the queue head and the mbuf chain are the same memory - exactly
the primitive the advisory describes.

## Cross-check against a 14.x kernel image (2026-12-14)

The `disasm-main` package contains a complete PS5 kernel ELF (`kernel.elf`,
47 MB, x86-64, no symbols/DWARF, base 0xffffffff80210000) plus a 110k-function
disassembly. The image identifies itself as **14.22**: its data section holds
`r230580/releases/14.22 Oct 27 2026 02:17:44` and
`SIE CONFIDENTIAL Copyright (C) 2026 Sony Interactive Entertainment`, even
though its README says 14.00-14.20. (The ORBISYS 2021 line is a legacy
constant - it appears verbatim in the 13.60 kernel too.) It is not 14.00, but
it is a genuine 14.x kernel two months newer, and the closest thing to a 14.00
image that exists locally.

Every fact from the 13.60 analysis reproduces in it unchanged:

| item | 13.60 | 14.x image |
|---|---|---|
| solisten_proto_check | 0xffffffff8aec81d0, `test [rdi+0x10], 0xe` | 0xffffffff80711250, identical |
| solisten_proto | qlimit +0x70, SO_ACCEPTCONN +8 | 0xffffffff80711270, identical |
| tcp_usr_listen | 0xffffffff8b298ba0 | 0xffffffff80ae8c50 |
| inp_flags gate | `test byte [inp+0x6f], 5` -> EINVAL | identical |
| inp_lport / SO lock | +0xc6 / +0xf0 | identical |
| tcp_usrclosed | 0xffffffff8b29baf0, t_state +0x38 | 0xffffffff80aebb10, identical |
| >= FIN_WAIT_2 arm | calls soisdisconnected, ==9 arms TT_2MSL | identical |
| soisdisconnected | 0xffffffff8aecd5b0 | 0xffffffff80716690 |
| state update | clear 0xe at +0x10, set 0x2000 at +0x11 | identical (`or` then `and`) |
| accept queue | head/entry +0x58/+0x60, lock +0xf0, send lock +0x238 | identical |

So the FIN_WAIT_2 precondition and the union aliasing are properties of the
14.x kernel family as well, not just 13.60. The runtime result (listen returns
0) still needs the console.

