# Part 8 - Field mapping from the source

> Split from `SA26102_LISTEN_RACE_2026-12-14.md`, source lines 737-771.
> Index and reading order: [`00-INDEX.md`](00-INDEX.md).
> Grades: **[M]** measured on the console, **[R]** reported, **[I]** inferred.

Maps the modern socket union from the FreeBSD source onto the measured PS5 offsets (queue fields over the sockbuf front, qlen/qlimit/timeo/error positions) and disassembles solisten_proto in 13.60 to show it writes only qlimit and SO_ACCEPTCONN - it never re-initializes the queue heads. This is the model the crash interpretation rested on; see part 4's caveat.

---

## Union field mapping from the FreeBSD source (2026-12-14)

The local corpus sources (freebsd-src-main in C:\ps5-derive\archive) confirm
the union: so_rcv/so_snd and the accept queues share storage by design
(sys/sys/socketvar.h struct socket). In that layout the listener fields are
sol_incomp (0x10), sol_comp (0x10), sol_qlen, sol_incqlen, sol_qlimit, then
the accept filter / upcall fields - the first ~0x30 bytes of the union.
Mapping onto PS5's measured offsets (union base 0x48): qlen +0x68,
incqlen +0x6c, qlimit +0x70, accept_mtx +0x74.

The corresponding sockbuf-front fields are sb_sel/sb_state/sb_flags and the
accounting fields (sb_ccc, sb_ctl, sb_hiwat, sb_lowat...), NOT sb_mb - the
mbuf chain pointer sits much deeper in the sockbuf. This matches every
hardware result: draining all queued mbufs (P117) cannot change the queue
head, and accept errors out before reading the queue.

Exploit shape this implies: get a connection COMPLETED on the converted
listener. sonewconn() then does TAILQ_INSERT_TAIL(&sol_comp, so2) which
writes through sol_comp.tqh_last - a value living in the sockbuf-side of the
union - so the insert is a kernel write through attacker-influenced state,
and accept() would dequeue the inserted socket. To queue a connection, a
SYN must match the converted inp: it still has the old 4-tuple, so the PC
has to reconnect from the SAME source port (tcp_connector.py needs an
optional local-port bind). That is the next arm.

### solisten_proto in 13.60 writes only qlimit + SO_ACCEPTCONN

Disassembled 0xffffffff8aec81f0: it clamps backlog to somaxconn, writes
so_qlimit at +0x70 and sets SO_ACCEPTCONN (bit 2 of so_options at +8). It does
NOT re-initialize sol_incomp/sol_comp - those head fields live over the first
bytes of so_rcv for the socket's whole life (initialized at socket creation).
So a converted socket's accept-queue heads are whatever so_rcv has left at
+0x48/+0x58 at conversion time, which is the union corruption the advisory
names.

