# Audit coverage record - 2026-12-13

**562 files inventoried does NOT mean 562 files audited.** The inventory is
completeness bookkeeping; the audit itself covers 14 files (2.49%), listed with
per-file scope below. This is a baseline record, not a completed kernel audit.

## File-set boundaries

- `kernel-decomp`: 417 .c files
- `kernel_handlers/decompiled`: 145 .c files
- Total: 562. The two sets do not overlap (different directories); repeated basenames
  across them are separate files and are listed separately.

## Direct inspection (14 files)

| File | Scope of inspection |
|---|---|
| `ioctl__gc.c` | full function |
| `conn_wait_f760.c` | full function read (sleep flags 0x3000, state checks) |
| `ipmicmd_8059de50.c` | partial: connect path around the conn_wait call sites |
| `mdbg_ec9fe0.c` | full function |
| `mdbg_eccd70.c` | full function |
| `mdbg_eccfe0.c` | full function |
| `fmem_count_helper_ce47a0.c` | full function read (container-byte stack index P9-3) |
| `app_c082f0.c` | full function (+1 at td+0x578+0x148) |
| `app_c08340.c` | full function (-1 at td+0x578+0x148) |
| `app_c083d0.c` | full function (u32 read at td+0x578+0x128) |
| `named_add_ba4310.c` | full function read (entry alloc, hash table insert, 0x28-byte entry) |
| `named_del_ba44b0.c` | full function read (hash lookup, checked unlink, free) |
| `sys_601_deep.c` | partial: grep around +0x578/+0x528 writes |
| `sys_646.c` | partial: DMAP region and neighboring-routine attribution |

Not .c but also read: the 13.60 text dump disassembly of sys 625 (handler at 0x603c90,
jump table resolution attempted); the trace_ctrl page at 0xfc890 was absent (int3 fill).

## Inherited evidence (NOT re-verified this session)

| Conclusion used | Source in corpus |
|---|---|
| IPMI H5 blocked (connect needs a server) | findings/kernel/ipmi_h5_exploitation_plan.md + ipmicmd_8059de50.c |
| AIO P9-2 is a hypothesis, not a primitive | findings/kernel/aio_deep_analysis.md |
| namedobj is grooming only | findings/kernel/BUG_SURFACE.md (kernel-recon) |
| UMTX PI mutex = DoS only | findings/kernel/BUG_SURFACE.md, cve_triage.md |
| msync CVE unreachable | findings/kernel/BUG_SURFACE.md, EXPLOITATION_STATUS.md |
| mdbg 601 ungated in kernel, commands gated in practice | findings/kernel/agent_reachability_601_622.md + live returns |
| 14.00 kernel not readable from WebContent | live: no image available; the corpus calls it encrypted [I] |

## Automated scanner and its limits

- Script: `hunt_unchecked.py` (this session). Patterns: `*(TYPE *)(param_N ...) =`,
  `param_N[...] =`, plus presence counts of memcpy/bcopy/copyin/copyout.
- Selection: files with >= 2 store-through-argument matches and zero copy* calls.
- Output: 155 candidates; dominated by large context files; only sys_646.c was read.
- Exclusions: none applied automatically; no file was marked 'clean' by the scanner.
- Blind spots: indirect calls, helper-mediated copies, stores through locals,
  decompiler artifacts (halt_baddata, missing globals), no reachability or
  argument-provenance reasoning.
- **False-negative rate: not measured** (no labelled sample exists). The scanner
  therefore supports no negative conclusion.

## Evidence grades

[M] means the specific behavior was measured under the stated conditions; it does
not by itself establish the interpretation or security significance.

| Conclusion | Grade | What was established |
|---|---|---|
| thr_new creates an executing child | [M] | child wrote a marker; ret=0, tid stored |
| cross-thread futex block/wake | [M] | child stored waiter_ret=0 after parent wake |
| thr_create works with the verified ucontext | [M] | ret=0, id 0x18c70, no panic |
| KR_KBASE per-boot disclosure | [M] leak / [I] absolute base | 6 distinct 64KiB-aligned slides, stable within a boot; absolute value rests on the 14.22 guard RVA |
| 734 trace_ctrl panics on an unchecked pointer | [M] crash / [I] cause | console panicked twice; the dereferenced target was not identified |
| 625 MSR writes bounded to -1..7 | [M] disassembly | caller check at 0x603d25, 13.60 text |
| mdbg commands gated | [M] | 0/1/5/0x10 return -1; 0x12 chain hung with no free |
| No reachable R/W path found | [I] | subset examined + inherited reviews; NOT exhaustive |

## Kernel image status (precise)

Observed: no 14.00 kernel image is available to this session. The locally available
kernel material is the 13.60 text/data dumps (partial; some pages missing) and the
14.22 analysis in the corpus. Inferred/reported: the on-console 14.00 kernel is
encrypted and unreadable from WebContent. 'Unavailable for this analysis' is the
accurate statement; 'encrypted' is the corpus's [I] claim and is not re-established here.

## Wording guarantee

No finding from the inspected subset is generalized into proof that no
vulnerability exists elsewhere. Every 'closed' lead above is closed for the
specific shape tested, on this firmware, in this sandbox.

## Inventory: kernel-decomp (417 files, path/size/sha256/status)

| # | Path | Bytes | SHA-256 | Status |
|---|---|---:|---|---|
| 1 | `details/kernel-decomp/decomp/bcopy.c` | 1804 | `f0ec7f54ec450f53c61f5f26283259e2b5c322725ebde6e87c6ae69b359315b4` | - |
| 2 | `details/kernel-decomp/decomp/btext.c` | 656 | `b9a9e68e6f6d0889b2899f4b97ec33588715963ae7cea1b0d32602a567acd81c` | - |
| 3 | `details/kernel-decomp/decomp/bzero.c` | 796 | `a508992775040e85de97ed4f4e26132d433029296396459b84eab9434c0a9ee0` | - |
| 4 | `details/kernel-decomp/decomp/copyin.c` | 1636 | `cb36535a35c0e30107151152597aaa893a47aad53f7528482b9060596e6482ff` | - |
| 5 | `details/kernel-decomp/decomp/free.c` | 6009 | `391b8e7c3ef55e52538213b74ccdbb8da8c7427e68df7ad4f4aaf5130fd477cb` | - |
| 6 | `details/kernel-decomp/decomp/hv_get_tmr_violation_error.c` | 1100 | `3319749ce3df0b4c5b1e0f293dcbe5165e9ecff77e2999c31379d9fd78124a83` | - |
| 7 | `details/kernel-decomp/decomp/hv_iommu_bind_pasid.c` | 162 | `b75527a7842f3dd235365f2b7404752134d9154aaf0f008c1e7ab20bfa3bb124` | - |
| 8 | `details/kernel-decomp/decomp/hv_iommu_enable_device.c` | 168 | `88c9acfa90c65a323889e8cb977a4e8e49571e948b01e20d8a28dd5de77c3235` | - |
| 9 | `details/kernel-decomp/decomp/hv_iommu_set_guest_buffers.c` | 339 | `7e2936285c3a80d3330992044fd59d74f5c56bbc26264962df3d4f5a50918848` | - |
| 10 | `details/kernel-decomp/decomp/hv_iommu_unbind_pasid.c` | 166 | `00edca4834d8b4a754fab855b86c564a9d635d28ff109d02b63dd85e612bf66a` | - |
| 11 | `details/kernel-decomp/decomp/hv_nptxo_load_area_map.c` | 1368 | `4a973a22ffd03fe7f5d071bb2d98a9d774b9936c2eb2b4aa3ea58aac9e254e09` | - |
| 12 | `details/kernel-decomp/decomp/hv_nptxo_load_area_unmap.c` | 1372 | `c9bf2b75610c373c834ab3a301c1d31ecfdd545694d41dbaa39e62fe9de8f99d` | - |
| 13 | `details/kernel-decomp/decomp/hv_nptxo_managed_tlb_flush.c` | 451 | `773fbe8e55737e7a60cef31a31d08776a48a9f777df7d94a0e8fac9a61078a70` | - |
| 14 | `details/kernel-decomp/decomp/hv_set_cpuid_ps4.c` | 156 | `db65892482cf74ff426ec80314d8a1c9d9de1eedaf5924a5b1dfe51d3c9da671` | - |
| 15 | `details/kernel-decomp/decomp/hv_set_npt_tmr_holing.c` | 1783 | `e73173fab5b7c5b71ad0f5822b40e52eccb4c49860ffd5f2d0430fcb5847f9e2` | - |
| 16 | `details/kernel-decomp/decomp/hv_startup_mp.c` | 272 | `009c7aaf26d35a078eee879688252e3504ff12291bbed1b5aed1dc34417ba8a6` | - |
| 17 | `details/kernel-decomp/decomp/hv_unset_npt_tmr_holing.c` | 1787 | `ea188589a37a1c93a37c66855e390a7fdab9fc21cb5dad37c5614a2cb14bd865` | - |
| 18 | `details/kernel-decomp/decomp/ip6_clearpktopts.c` | 3018 | `1db7130d9142fd74bae3f2d74b5746ab7d4ebe7d38241e8d35f36191ba429cc6` | - |
| 19 | `details/kernel-decomp/decomp/ip6_ctloutput.c` | 58023 | `029b6c7f79eef363101cc17bbfb01b574a6c177a8183a19a1eea1d06b67e1c4c` | - |
| 20 | `details/kernel-decomp/decomp/ip6_pcbopt.c` | 860 | `60d89a16a7918503e638c0c8cfe1aa0b887f9fd7489b13fbc46a4cff5b18fa60` | - |
| 21 | `details/kernel-decomp/decomp/ip6_setpktopt.c` | 8254 | `36d62a895da27d05b1d339664a27e4d84f3727449366b65d29f60edc44ba465a` | - |
| 22 | `details/kernel-decomp/decomp/jailed.c` | 166 | `80b678ada31fc08033dd8ba9102b83e353911ff73c0722c21d0154bffcbc88e7` | - |
| 23 | `details/kernel-decomp/decomp/malloc.c` | 3590 | `a0e5158e4adecce76140ffd5bb831432951efe0f1162ad467c5c6769af30200e` | - |
| 24 | `details/kernel-decomp/decomp/mtx_lock_flags.c` | 7818 | `5f1f7c18c7d369ecd287c2978e10d15d787a8bf54ffc37bff5edd34dc83c889e` | - |
| 25 | `details/kernel-decomp/decomp/mtx_unlock_flags.c` | 2572 | `a95609b089dbaf0d61b32759f5ce3274a514cb24507a3d9dd7567bbe054cb58b` | - |
| 26 | `details/kernel-decomp/decomp/p_cansee.c` | 1839 | `b23921c23850950e78fdcf447b35bf99943059f4d0091959ef2db4a00c5030cd` | - |
| 27 | `details/kernel-decomp/decomp/pfind.c` | 892 | `0380db91ee82c946e47e3e37fe734b391f104f3a12d43a9c0b47520721a92b94` | - |
| 28 | `details/kernel-decomp/decomp/printf.c` | 1192 | `c471efe8455d1229a99caa8fdf920a9b9615157d41e6aa63f2edf0d03c012f48` | - |
| 29 | `details/kernel-decomp/decomp/procinit.c` | 4195 | `cac0bc72920aa3cc9826f05adc34f72c9c980f7c85d8f6c412adb5eed5d7c6a5` | - |
| 30 | `details/kernel-decomp/decomp/set_rootvnode.c` | 2203 | `0e201019216c3e8c9e49e9b184be3fa7d15fe8ab3f19016f8663a7dbe23f6126` | - |
| 31 | `details/kernel-decomp/decomp/sooptcopyin.c` | 2096 | `8607828f2420b0087dbeb3a773e3d00f0f8ca93f3f1cc6ee3a52516fa2626128` | - |
| 32 | `details/kernel-decomp/decomp/sx_init_flags.c` | 565 | `643049f30a16a1da8f19dde1dc45510a3881a42a845627c9d8dc9b3685273d4a` | - |
| 33 | `details/kernel-decomp/decomp/sys_dup.c` | 4099 | `8fb7f1ad843a3b434ea7cc80a2cb8ea4a068ea4f77e9252fffc5d0036d054bee` | - |
| 34 | `details/kernel-decomp/decomp/sys_exit.c` | 1281 | `10d1c88a73499761035783209baece3ccbe96a691fec5804937c4bdf59f1606e` | - |
| 35 | `details/kernel-decomp/decomp/sys_geteuid.c` | 223 | `945fab90572ac7922c77baa4c807fb04fc83a47fbf815a0ac2c307c95c7fee3a` | - |
| 36 | `details/kernel-decomp/decomp/sys_getpid.c` | 217 | `84e9d17a93800e309e1f38f90e24388ffac36d114cb5a68fc8af4af94ab5fecf` | - |
| 37 | `details/kernel-decomp/decomp/sys_getppid.c` | 702 | `668907c7c3f99e77faf08ea4d24286816faa6cdf378b3f7e05cdb32358e04b71` | - |
| 38 | `details/kernel-decomp/decomp/sys_getsid.c` | 686 | `5191a3661223ca7a30731664d096601b1a744656ddbc393607205ad15fcfeb1b` | - |
| 39 | `details/kernel-decomp/decomp/sys_getsockopt.c` | 2561 | `77b440c78cbb8b6d584d816ed6f4a4adce50ff5314d75312edc8ddaee6743c86` | - |
| 40 | `details/kernel-decomp/decomp/sys_getuid.c` | 221 | `10784fb533083f07a38e91c3c0766ba9c21f7d854bbf0f4e7cfd5f73ce69ec0a` | - |
| 41 | `details/kernel-decomp/decomp/sys_ioctl.c` | 2439 | `addcb131aa098531329b88daef985e6f11deb08e1203f3b1d147e7cb387654dc` | - |
| 42 | `details/kernel-decomp/decomp/sys_mmap.c` | 972 | `6fdabc802cd1060bbe5fefd5ff103886e44a2a216850836543119014a20252c6` | - |
| 43 | `details/kernel-decomp/decomp/sys_open.c` | 300 | `61dc4936c0832ad0afe61d460c8c5326c5b211dee86e30921f84a168e0229382` | - |
| 44 | `details/kernel-decomp/decomp/sys_read.c` | 1847 | `3c60a1ed35df98d9d92058498685b21a69f09bf33e66911ce5e7c72b1d9945bb` | - |
| 45 | `details/kernel-decomp/decomp/sys_setsockopt.c` | 1912 | `b7be2fa6cd1caefd1549bf30b6e35f8edea0204d52a264729cbf0cfa9ca633cf` | - |
| 46 | `details/kernel-decomp/decomp/sys_setuid.c` | 2344 | `da4a51dca36593e17c9ccf0b73140a25c741921580ea804e55b965b156a7d5f7` | - |
| 47 | `details/kernel-decomp/decomp/sys_socket.c` | 2692 | `235d87d4336cf325e30fddd90e001594204faf92b6e1491faa6e94390edf1b71` | - |
| 48 | `details/kernel-decomp/decomp/sys_sysctl.c` | 4576 | `9dffdf9887016971663390d1b1ae34647c95d28d343cccf404de7153b0ecfecd` | - |
| 49 | `details/kernel-decomp/decomp/sys_write.c` | 1849 | `86bcded22072a3e0a2e69eab0870386b1f34c48055276e695ad59bc0205b4c1c` | - |
| 50 | `details/kernel-decomp/decomp_ioctl/FUN_808a0ee0_dce_ringqueue.c` | 9078 | `7eb9942d76bba4afe587e9d2b4149572f476ff70e28e9c4823c781bbf1b54e18` | - |
| 51 | `details/kernel-decomp/decomp_ioctl/bcopy.c` | 1741 | `1ac9fc196628c20c957c08ab58af7fb634749f341ca8ef721c967a825e9cdb02` | - |
| 52 | `details/kernel-decomp/decomp_ioctl/bzero.c` | 781 | `19712c4dae15d36e94756768f669341f786edce5c4f734795ffebec72d730ee0` | - |
| 53 | `details/kernel-decomp/decomp_ioctl/cloudsd_copyout_eaeb30.c` | 313 | `32e1bfda5eb77276aeccf6ccbe7638fbe10412e55b83c5754d8a138c5b6b57f7` | - |
| 54 | `details/kernel-decomp/decomp_ioctl/cloudsd_eae890.c` | 2901 | `375f76ee48ce9588d2abb8181b4ef69ad636935f7edf7703845e3a99da0a7117` | - |
| 55 | `details/kernel-decomp/decomp_ioctl/copyin.c` | 1692 | `73ec5995d8ffb8fded4600f4ea6018c0d154239ab668c157d1fd054bf6a16e50` | - |
| 56 | `details/kernel-decomp/decomp_ioctl/copyinstr.c` | 1868 | `d7e9b2ceba8899988075ea7d2bc3993fdea9d93645b771a6c54a770f8098265b` | - |
| 57 | `details/kernel-decomp/decomp_ioctl/copyout.c` | 1081 | `4df357695787a0e2fce9d9c756beed94bf76dfda781968edceb54ef64c4c6059` | - |
| 58 | `details/kernel-decomp/decomp_ioctl/free.c` | 1981 | `47c35438300934de7be486f4a65398c0d01dc7ef7824320f1757561472ef844d` | - |
| 59 | `details/kernel-decomp/decomp_ioctl/ioctl__a53io.c` | 11317 | `0dce8bbf3073af93f3bc359778c01880f30dcbca88b98690611f8444e9a2943e` | - |
| 60 | `details/kernel-decomp/decomp_ioctl/ioctl__a53mm.c` | 25267 | `ef20c1811e58188cfebc5c4b697275adeed11c5db74943ccb09c17ffa219afa4` | - |
| 61 | `details/kernel-decomp/decomp_ioctl/ioctl__a53mmsys.c` | 14246 | `cd175fe17619a44a3106f24bb0f623ccc8b08855b0d850b3d6ce87efd1e78ea1` | - |
| 62 | `details/kernel-decomp/decomp_ioctl/ioctl__acm.c` | 1719 | `652dfd38b639f9f99e6122a410818c5c3149c830b5e05c34749a5708c000dbbf` | - |
| 63 | `details/kernel-decomp/decomp_ioctl/ioctl__ajm__ajmi.c` | 7729 | `45210ac4a6b1f2de6f04699235dcf812c509e48279f419de1c528f6a4438b64d` | - |
| 64 | `details/kernel-decomp/decomp_ioctl/ioctl__aout.c` | 29600 | `79e50e650abc80ff41ffe527b99f7299d5cb15588c0b2d65b095a7e6adacd09e` | - |
| 65 | `details/kernel-decomp/decomp_ioctl/ioctl__auditpipe.c` | 5493 | `7efed19b6783bd75110733b43b78c06a5d46151a0d5bd36998ace54ba91489e1` | - |
| 66 | `details/kernel-decomp/decomp_ioctl/ioctl__authmgr.c` | 175 | `4a3515227f54be558350c5c2cd0625021216d52bcf13d3054568aab95886b528` | - |
| 67 | `details/kernel-decomp/decomp_ioctl/ioctl__av_control.c` | 5252 | `6d1773cd7e1d2cd5d22b896e0b90153a0dfb223099342c31f911f6de6465ed62` | - |
| 68 | `details/kernel-decomp/decomp_ioctl/ioctl__az.c` | 11431 | `bcd2a3377d30795b2e3dc5e09ac91ef34f71c1b9a943f1a66d330b5f7d3da654` | - |
| 69 | `details/kernel-decomp/decomp_ioctl/ioctl__azctl.c` | 170 | `4161a062829332dfc3cec5e13a0d003c4e985080880e5d7d82d3d211abff0666` | - |
| 70 | `details/kernel-decomp/decomp_ioctl/ioctl__bar.c` | 11340 | `118899fae86544f4cef578a0a50c04cb1ab01faaeb795223e3aab80f0f10ce56` | - |
| 71 | `details/kernel-decomp/decomp_ioctl/ioctl__bdemu.c` | 28232 | `965d204324600371cc98b105b73532d274e503d04a88ebae15eac8b5de71765e` | - |
| 72 | `details/kernel-decomp/decomp_ioctl/ioctl__bluetooth_hid.c` | 1046 | `c91dc05add744f7c8e28a1c7b244bbb74758de21bdb0985a8bf558a0b2934e4f` | - |
| 73 | `details/kernel-decomp/decomp_ioctl/ioctl__bt.c` | 9275 | `e301eea23227e84717fcccf52bfb10c60cb0120ea01de840100e35522b70e8cc` | - |
| 74 | `details/kernel-decomp/decomp_ioctl/ioctl__cloudsd.c` | 8710 | `80e16a5bb095ca2506d09f622c3d3037899dd6db217574c0c0568f9e12d09e72` | - |
| 75 | `details/kernel-decomp/decomp_ioctl/ioctl__cloudsd2.c` | 19375 | `4a4dcd3cf0ce0873eb4259870994954aad9e1614c984b18af5b41d003e8b20f6` | - |
| 76 | `details/kernel-decomp/decomp_ioctl/ioctl__cpuknob.c` | 905 | `ee9724196e207738fcf79919eb9e936d2e059fb150c52dc4ccbf5451cf10e2ea` | - |
| 77 | `details/kernel-decomp/decomp_ioctl/ioctl__crepo.c` | 2956 | `d1544305feaf23441526133e8362217e29b205a6e331ed82fb8ae530befffc2a` | - |
| 78 | `details/kernel-decomp/decomp_ioctl/ioctl__ctrlp.c` | 1974 | `3fdbe8ef212066495cc3f9683c537fa9cb824be65625e422b0a1e2cc7df4ce42` | - |
| 79 | `details/kernel-decomp/decomp_ioctl/ioctl__dbggc.c` | 7729 | `4a14986820b768caeb7922ca7df9e52117ba89fbc765d3963c1d394f9a9ead45` | - |
| 80 | `details/kernel-decomp/decomp_ioctl/ioctl__dbggc_wfdebug.c` | 7481 | `30a7216ecfc1bafcb344d800b5f5486049c1da8e82c7173a08e8747e84ab03e3` | - |
| 81 | `details/kernel-decomp/decomp_ioctl/ioctl__dce.c` | 2385 | `fcd28078cfd61b3b7f63c7260f866bc6914dc6473e5254fcae2db7397eca48e9` | - |
| 82 | `details/kernel-decomp/decomp_ioctl/ioctl__ddd.c` | 7417 | `6245a10cfd34b29d5743b1beb075bdc22774bde7a9f0c55358528c3633229654` | - |
| 83 | `details/kernel-decomp/decomp_ioctl/ioctl__dead.c` | 160 | `55464183fef79eb2206f424d196c9e316fc68b48d66a5b141d2266da09bc841b` | - |
| 84 | `details/kernel-decomp/decomp_ioctl/ioctl__devact.c` | 24736 | `19a0b26cf80c13088b574d6773df5a3d2fc24e5e15b47bdaae6ca8c642d36409` | - |
| 85 | `details/kernel-decomp/decomp_ioctl/ioctl__devctl.c` | 817 | `45502a0a8340ae25f3de5719b286c55e2b617b2f33ff016b5176cace8dee9db1` | - |
| 86 | `details/kernel-decomp/decomp_ioctl/ioctl__devstat.c` | 749 | `b011a30833b69e85894cc52b35fa88e14e8f27b0736e694d8b751949b3303098` | - |
| 87 | `details/kernel-decomp/decomp_ioctl/ioctl__diag.c` | 7924 | `74ae02e297fb79951d1f3630e0fc2c7a4c7d0dc7ca0f7d100788be00f6a3fb04` | - |
| 88 | `details/kernel-decomp/decomp_ioctl/ioctl__dipsw_dev.c` | 6616 | `41039d9f55b724ab076e7b7cace69baeb2ba0eca04da99c53a2e8acb43b94c8a` | - |
| 89 | `details/kernel-decomp/decomp_ioctl/ioctl__dldbg.c` | 1166 | `66df259fe69f75a990c0e51c6f687a637ae8376d8d7a70ab460ef7bc7a4c839d` | - |
| 90 | `details/kernel-decomp/decomp_ioctl/ioctl__dmem.c` | 11100 | `56b4d7e370ed20b238e6b8d6dba673fef6f082fa4c0f00b637088b3d95e425c9` | - |
| 91 | `details/kernel-decomp/decomp_ioctl/ioctl__dngl.c` | 9005 | `a95d3155ebc74c271da3f678c0b36e1676f07ef685cb43d1a8e786992dbcc74f` | - |
| 92 | `details/kernel-decomp/decomp_ioctl/ioctl__driveauth.c` | 11089 | `6c266ba2203b743f72b76da243a7dc4908087f12ee2b2afe13b3ede2daf9f184` | - |
| 93 | `details/kernel-decomp/decomp_ioctl/ioctl__duid.c` | 2533 | `c8d5cf1750a1a4d6052043a7d53888b1ca9b69b620b54cd075a1b18d7eea9a78` | - |
| 94 | `details/kernel-decomp/decomp_ioctl/ioctl__encdev.c` | 3099 | `7bd347a8912545a6123dc8714197625878e7b9662ce728130f5e3be29e51a509` | - |
| 95 | `details/kernel-decomp/decomp_ioctl/ioctl__envelope.c` | 1659 | `2f2fe24631d980b20ca4eb4a439f292c3bf2085b0414ad8cb57da34734792249` | - |
| 96 | `details/kernel-decomp/decomp_ioctl/ioctl__exthdd.c` | 1165 | `646e81ab9a4c84d2d0c16538b32c9b806eec2627b1688fe492d4ed62df98b487` | - |
| 97 | `details/kernel-decomp/decomp_ioctl/ioctl__ffs_susp.c` | 3076 | `389342a153c0945cac04e300092984c543cf50a147aa43acd087a9701bac122c` | - |
| 98 | `details/kernel-decomp/decomp_ioctl/ioctl__fsctrl.c` | 8810 | `4560551030bfd4287e46c1f2b5c06a9043b5e5a953f947f6fe70e1ac0bdd6f78` | - |
| 99 | `details/kernel-decomp/decomp_ioctl/ioctl__fttrm.c` | 6587 | `5c0c75f8406a660c94a26b8e8904d9549c936905eadbd5f903798a89f744ca39` | - |
| 100 | `details/kernel-decomp/decomp_ioctl/ioctl__full__zero.c` | 454 | `aade8eda52e7484c7d5c968fdd7c7e94da96f77bcb5dcab66ea01c49866c521a` | - |
| 101 | `details/kernel-decomp/decomp_ioctl/ioctl__g_ctl.c` | 9289 | `4db2deb83338cd65a174be0d7dead61efd400a9a556e16bb3eca3677e3590bea` | - |
| 102 | `details/kernel-decomp/decomp_ioctl/ioctl__g_dev.c` | 8818 | `8fc5412dca474f5740a9eb4eb97fd2d838195bdabae0fe86e7f9eec02cd30323` | - |
| 103 | `details/kernel-decomp/decomp_ioctl/ioctl__gbase.c` | 2642 | `26f8740a33d08723df38ac04651c2ef49ca28ad8b62416aac455c8d674c8c16d` | - |
| 104 | `details/kernel-decomp/decomp_ioctl/ioctl__gc.c` | 936 | `f732d2482425b14b500f66b5de20d5a988d73d63af24fa0434f03fa31b8182e1` | read |
| 105 | `details/kernel-decomp/decomp_ioctl/ioctl__gic.c` | 1588 | `cf93ba28aa6ed2a98b1704f5fb8b2e931770ecad865aeaab7ad80a7b2638489c` | - |
| 106 | `details/kernel-decomp/decomp_ioctl/ioctl__gsched_is.c` | 6228 | `ec489d007c9318e4cf330db26b6e5124071c001e733dbb7ad93e94c756f158d3` | - |
| 107 | `details/kernel-decomp/decomp_ioctl/ioctl__gvmlog.c` | 8542 | `d3521c782bdfc47b97bd81b68248140985f654f9fc379fb2af4e50f4d76a4d3b` | - |
| 108 | `details/kernel-decomp/decomp_ioctl/ioctl__hdmi.c` | 10148 | `f87b7a307e1f174845fe5e6691200b31a74c15291453601c579693f5a029157e` | - |
| 109 | `details/kernel-decomp/decomp_ioctl/ioctl__hid.c` | 38741 | `dd6c4d78bd9d4939d82d6e59f1c2423f673080d5614e85d8ba16f296235ec660` | - |
| 110 | `details/kernel-decomp/decomp_ioctl/ioctl__hmd2_cmd.c` | 22276 | `7e1e469daeda6a9db2746ef050db2322509440bc0c806b358a422f3710fb5b51` | - |
| 111 | `details/kernel-decomp/decomp_ioctl/ioctl__hmd2_dfu.c` | 956 | `0951518b595493f88f92cec65560f082aa9cb489a983b28a32726343c8e9d493` | - |
| 112 | `details/kernel-decomp/decomp_ioctl/ioctl__hmd2_gaze.c` | 1859 | `b85e01751fd5bd91164973ecf054c4292a196324c6343d44dfc9d07174e2d510` | - |
| 113 | `details/kernel-decomp/decomp_ioctl/ioctl__hmd2_gen_data.c` | 975 | `f69d49f51af4fbf9a002359544889ff565fe094c33ed4822b74f77ce51472ff9` | - |
| 114 | `details/kernel-decomp/decomp_ioctl/ioctl__hmd2_image.c` | 1173 | `ae6f74bfa3dd24e08a448b1d3be7690503766b77d85447eff5f18d3fae2579d4` | - |
| 115 | `details/kernel-decomp/decomp_ioctl/ioctl__hmd2_imu.c` | 4030 | `9a7e72a256949d00afd0c86fee95094b22cde7d11dec478f46e71efe1cbd3ddf` | - |
| 116 | `details/kernel-decomp/decomp_ioctl/ioctl__hmd2_leddet.c` | 1553 | `09fdab63258e08103bbb0f5e2d7c1a2b7362b4e235e3d54c16e96cf09fd91771` | - |
| 117 | `details/kernel-decomp/decomp_ioctl/ioctl__hmd2_reloc.c` | 1012 | `44b9d4be73c801ad128a510577c4446d1878e1a13113083905431f612c5af9b7` | - |
| 118 | `details/kernel-decomp/decomp_ioctl/ioctl__hmd2_slam_trace.c` | 671 | `2ec539f23f6db416c1200c94c2b43c76ddc5ba39e0214baeb03dcace82f60ca1` | - |
| 119 | `details/kernel-decomp/decomp_ioctl/ioctl__hmd2_track.c` | 1525 | `229f2912c329b31636fa82883536e519029c96cd68417868d4744fbbf3c22903` | - |
| 120 | `details/kernel-decomp/decomp_ioctl/ioctl__hmd_3da.c` | 1006 | `fe23ba95f6ec26df9e94ae1785126db388bc80d500cf27769cb4725f9ed55e55` | - |
| 121 | `details/kernel-decomp/decomp_ioctl/ioctl__hmd_cmd.c` | 10516 | `43b4493eef3ffdf5de7bd80a74b38ca23505e21b985d9ae75454cae28445f122` | - |
| 122 | `details/kernel-decomp/decomp_ioctl/ioctl__hmd_cr.c` | 1096 | `80914f6f7dc63445011c35ac2f1fff2d8fb47a440e5ce4f4187f335184c70f79` | - |
| 123 | `details/kernel-decomp/decomp_ioctl/ioctl__hmd_snsr.c` | 2029 | `2e1cb698b2b53d069ed420840b2a23e72e7aa166f94b690ef2c5b069b597d8c1` | - |
| 124 | `details/kernel-decomp/decomp_ioctl/ioctl__hmddfu.c` | 11004 | `82112d28e881f65679d56a367f7ddb39f68d99e11902b54dbe96a5c8e39e527d` | - |
| 125 | `details/kernel-decomp/decomp_ioctl/ioctl__icc_bddrive.c` | 5128 | `696cbebfc7272df3d3ccac59106b74ace42702fe47e0d00f8986a925c3ff2f71` | - |
| 126 | `details/kernel-decomp/decomp_ioctl/ioctl__icc_button.c` | 1304 | `06e98bdf3ad5f40c9f03ae0399bf869b3a7fc5401e668001cad8f6bc061d7b7e` | - |
| 127 | `details/kernel-decomp/decomp_ioctl/ioctl__icc_configuration.c` | 6950 | `cbdabbbe56b0a64d744eb67f491e5503a7144a67424e02de35812c66c5fd7ed8` | - |
| 128 | `details/kernel-decomp/decomp_ioctl/ioctl__icc_crash_report.c` | 1530 | `98d0f21e780358f02a6a4217cc7b5357d064002e0382e2810e204f8e2fb55b38` | - |
| 129 | `details/kernel-decomp/decomp_ioctl/ioctl__icc_device_power.c` | 1089 | `6b635d9be3d7f43860dd2280cab82e1292c33a9f5c7122bc49fd20d11f81b549` | - |
| 130 | `details/kernel-decomp/decomp_ioctl/ioctl__icc_fan.c` | 1636 | `9036b5dbbcd04b26af2af21aef3c8182d30ae8764e8a0d070dbdad7b2e57bdcf` | - |
| 131 | `details/kernel-decomp/decomp_ioctl/ioctl__icc_floyd.c` | 344 | `0826feb47ea30329b4ba0441b5f26354f588e6d8b9c7796d411d780ff3309db7` | - |
| 132 | `details/kernel-decomp/decomp_ioctl/ioctl__icc_hdmi.c` | 1326 | `987056d1dcebcb5d4f49dee59ef78509c630bd03e58d8b8c59f772b5e376145b` | - |
| 133 | `details/kernel-decomp/decomp_ioctl/ioctl__icc_indicator.c` | 8015 | `88902cf1e808fe94705bbe4af7fda78928fa99601d4c183d8beec99c48828210` | - |
| 134 | `details/kernel-decomp/decomp_ioctl/ioctl__icc_nvs.c` | 314 | `f88abb197f778ff31f234f4f129381799ed0eefe71c035257f85cfe304997538` | - |
| 135 | `details/kernel-decomp/decomp_ioctl/ioctl__icc_power.c` | 9542 | `ed1a912070b135515026d5eaf275f3d155ee2f59810f2926c1effc2c81db1a5b` | - |
| 136 | `details/kernel-decomp/decomp_ioctl/ioctl__icc_sc_config.c` | 1018 | `15dfb1bb41b18ae836b2462dc387d633f35f2150573a5fe04315612a430b0aea` | - |
| 137 | `details/kernel-decomp/decomp_ioctl/ioctl__icc_thermal.c` | 1279 | `ca381d5fee92d6f5bc47d011dbeb2531f744ad879d690c8cc0acafc91a364ce6` | - |
| 138 | `details/kernel-decomp/decomp_ioctl/ioctl__idata.c` | 2958 | `0709a6b187ea92f5e59f49cb033abd020d54135d794c2196d0739b96e6418e33` | - |
| 139 | `details/kernel-decomp/decomp_ioctl/ioctl__kmbp.c` | 9486 | `14a2fc07a2ef63dce7f8027bc8420f5f651a4d3d2bf37a7c894ee2e9bed478c8` | - |
| 140 | `details/kernel-decomp/decomp_ioctl/ioctl__log.c` | 1303 | `44edb7f04a605ab69e9d59d51017350bf945cfcfbf22e32d9ca97d3486bcf9a2` | - |
| 141 | `details/kernel-decomp/decomp_ioctl/ioctl__luke.c` | 42904 | `8f63acd1e8c1afc3290315e37bbbea02184bf17e28bd8515a7450d3fcd389d41` | - |
| 142 | `details/kernel-decomp/decomp_ioctl/ioctl__lvd.c` | 374 | `1347ee01830d95f6966fdf479600b880e5ca7f2b4e505ba9969e2921d1276a13` | - |
| 143 | `details/kernel-decomp/decomp_ioctl/ioctl__manuauth.c` | 4858 | `94bb742334a8bab9c01c19ede487033f35f83a4d79290c6c5b12860234c55607` | - |
| 144 | `details/kernel-decomp/decomp_ioctl/ioctl__mas.c` | 9468 | `61aae2c176c035f574926ba5f9f244cbc710be367eba58d0e8c09c9be71b5e68` | - |
| 145 | `details/kernel-decomp/decomp_ioctl/ioctl__mbus.c` | 3026 | `a4feff5134ba2fc736a2995e84d462342eff00d3b6019921959d9b1058721519` | - |
| 146 | `details/kernel-decomp/decomp_ioctl/ioctl__md.c` | 5697 | `3c46acb279ce1ee0c11e5b38332da5f64b26239dbc64295639ebd734ff0f5a7a` | - |
| 147 | `details/kernel-decomp/decomp_ioctl/ioctl__mixer.c` | 5012 | `0d114dff304c42fd07c85429d200929657c8f1f2969deda5a158b566198747a1` | - |
| 148 | `details/kernel-decomp/decomp_ioctl/ioctl__mp1base.c` | 5681 | `b70c7df4dc64b679b8925366e70c597348a9cf622b9077d1615e35a724853bd6` | - |
| 149 | `details/kernel-decomp/decomp_ioctl/ioctl__mp3.c` | 5269 | `08835977f7fc23820312b6641ee020bfeef44262433de1759a146ddeb48b5f80` | - |
| 150 | `details/kernel-decomp/decomp_ioctl/ioctl__mp4_dump_for_decid.c` | 2468 | `91cfef1df05d65e5fb27a47dffb4eaa7cc6e45e62fb6a9332c454618174f3da0` | - |
| 151 | `details/kernel-decomp/decomp_ioctl/ioctl__mp4_dump_for_syscore.c` | 4369 | `7c0a4d6defe46e9faae0fd825dec7d6363c147979dfdb6de1b5f56edc366085c` | - |
| 152 | `details/kernel-decomp/decomp_ioctl/ioctl__ncdt.c` | 3598 | `4bd6bf7307b864515e6b9f991aaa9aaf4225f75d1040e88230b3e4925945e5bf` | - |
| 153 | `details/kernel-decomp/decomp_ioctl/ioctl__npdrm.c` | 18776 | `7c23101b19c891cec56842f77f4d92602640a9322fd1f505d711bf7041776a28` | - |
| 154 | `details/kernel-decomp/decomp_ioctl/ioctl__nsfs.c` | 19795 | `1fecc4ed5cd2279b50ca48a6b56ab497a46dface302ba56168135df3bdf0f762` | - |
| 155 | `details/kernel-decomp/decomp_ioctl/ioctl__null.c` | 555 | `6fde98fcc2ab6173d93c79454bdd4182fa1a5faa79bd4a50c414837e09b32dea` | - |
| 156 | `details/kernel-decomp/decomp_ioctl/ioctl__otpaccess.c` | 2214 | `a45681a0fbebdded08a0b4ae8f263d838a273587151c80d475994554a93b94bc` | - |
| 157 | `details/kernel-decomp/decomp_ioctl/ioctl__otpctrl.c` | 3791 | `4e4dd378c8bea212ca89de3f044fff0043337cc9f8862751c300d147749757e6` | - |
| 158 | `details/kernel-decomp/decomp_ioctl/ioctl__pass.c` | 436 | `dd7f7e92bbcb3ec9b053ca5ce07a2ba7c8ac42529298c9ad00a1c5681f5d0b11` | - |
| 159 | `details/kernel-decomp/decomp_ioctl/ioctl__pfsctldev.c` | 13652 | `e9674188ad6d3d7a2c4239268e8920c89e696c468df7ab0c1bd6b6fd9d91a5f8` | - |
| 160 | `details/kernel-decomp/decomp_ioctl/ioctl__pfsmgr.c` | 14311 | `2751e32b789e0e19168714fdf9bc33f4654538c61a366276ba70681cb83c89c5` | - |
| 161 | `details/kernel-decomp/decomp_ioctl/ioctl__playgo_emu_params.c` | 6520 | `77cc45c8478c8fdc5c09dd0c9f31a673deb802a50d258e51f933e29b7086384c` | - |
| 162 | `details/kernel-decomp/decomp_ioctl/ioctl__pltauth0__pltauth1.c` | 5680 | `86db92e753bc970352ab9f0c14c3a1894411b436c4e2074ab93cc7cacffad926` | - |
| 163 | `details/kernel-decomp/decomp_ioctl/ioctl__pup_update.c` | 11702 | `c7787af63cf8eb9bc84b21496f84578d6d9ffb1a4cd5cbcae248c3cc48774b42` | - |
| 164 | `details/kernel-decomp/decomp_ioctl/ioctl__qafutkn.c` | 4432 | `f219ff661d3c92634952efb1462ebdd78e19629954d7f3c075088818e84af7a1` | - |
| 165 | `details/kernel-decomp/decomp_ioctl/ioctl__random.c` | 294 | `1bb851cd00fab8789d93743af871077561ef9fc7219653156ee493dae8afded4` | - |
| 166 | `details/kernel-decomp/decomp_ioctl/ioctl__rng.c` | 2482 | `78130d0fa7ffeeb32694f799cb8c0e6e39a6165c9a14f8d90f3def93a5e66904` | - |
| 167 | `details/kernel-decomp/decomp_ioctl/ioctl__rnps.c` | 946 | `090304c38c7b6b44f041dc64795fe2dfc640d681d2d82a16041bf1e3c915ebf5` | - |
| 168 | `details/kernel-decomp/decomp_ioctl/ioctl__rootparam.c` | 2060 | `1e37dc5f5177e63bd132e9481a9347375b1341d01ccac25afae1b214c9a8e0fd` | - |
| 169 | `details/kernel-decomp/decomp_ioctl/ioctl__s3da.c` | 1230 | `aaf0853b5c909e8cb0c1fc644d740d44f9af8503be3041f9b30d2b4e99e60729` | - |
| 170 | `details/kernel-decomp/decomp_ioctl/ioctl__sbi.c` | 1394 | `d14caf94f319840b3dc3b9e3a6882c1c0391bd6df0a6d87572d66873adc2a331` | - |
| 171 | `details/kernel-decomp/decomp_ioctl/ioctl__sbl_rp.c` | 2123 | `a68bc971728c647e12c5790e22dbf66a6ebda5c522e5a675238a042cd41c20b9` | - |
| 172 | `details/kernel-decomp/decomp_ioctl/ioctl__sbl_secreg.c` | 181 | `1220bc983534bd818cc20d9e07575cc0c1746c85493fa5f51874e9d15cab2810` | - |
| 173 | `details/kernel-decomp/decomp_ioctl/ioctl__sbl_srv.c` | 608 | `adabaa25729871151a3a07b17b61f99b3b16d3c0d9a1a38a68f22e9bab5adf5f` | - |
| 174 | `details/kernel-decomp/decomp_ioctl/ioctl__sc_fw_update.c` | 850 | `07b28e1634219af5f3103107e0b64fa2a68a90721ec00fe6ac3213c5a62e01c6` | - |
| 175 | `details/kernel-decomp/decomp_ioctl/ioctl__scanin.c` | 2519 | `ea4094f1631df9563d1d9604f002efbf53a098162788d1bad19820f7692a5305` | - |
| 176 | `details/kernel-decomp/decomp_ioctl/ioctl__sdma.c` | 2548 | `8ac7857337396670713918f2a6c3c25585dd7f683675b9277d973a18804421ed` | - |
| 177 | `details/kernel-decomp/decomp_ioctl/ioctl__srtc.c` | 8461 | `6e56145f81bacbc33e8eb02434060a2460cd702500f7f0a63b7a1525189384ce` | - |
| 178 | `details/kernel-decomp/decomp_ioctl/ioctl__sshot.c` | 50220 | `c21fe32724e0f927774b0970f564eadc1113aebcdc6aabeaf4d496d6c7589ef2` | - |
| 179 | `details/kernel-decomp/decomp_ioctl/ioctl__ttyconsdev__ttydev.c` | 2461 | `c0066106d8696184d1558351f2da28b6895929d06b8a049ced9525f569ee9f2d` | - |
| 180 | `details/kernel-decomp/decomp_ioctl/ioctl__ttyil.c` | 2016 | `a0a46b2f29a2484ccc9611b10172354c5e233a75251c0cb0aef019eb307b729c` | - |
| 181 | `details/kernel-decomp/decomp_ioctl/ioctl__usb.c` | 5285 | `f72952eddffbbd49c542fc1a8b176954559fcdeb01f20e0394eaf8d09657dab3` | - |
| 182 | `details/kernel-decomp/decomp_ioctl/ioctl__usbc.c` | 14873 | `280a7fe17ab35471f6b947a80f74270a8cdab3de157d35a570da10f264acac23` | - |
| 183 | `details/kernel-decomp/decomp_ioctl/ioctl__usbdev.c` | 5348 | `fbb467802124c9bad80c9f76dcc45ce50a216534a56ca947f4ea726d4efad330` | - |
| 184 | `details/kernel-decomp/decomp_ioctl/ioctl__vcn.c` | 10467 | `1ed7d76a8c50234094901163b969b691314cf36dc2c8cdc11812c23f2bcea504` | - |
| 185 | `details/kernel-decomp/decomp_ioctl/ioctl__xpt.c` | 446 | `cdbd067ca1ae8b4b8ebab1f5ac1d57908019d9d6d0fd11653367f7efaed56796` | - |
| 186 | `details/kernel-decomp/decomp_ioctl/ioctl__zlib.c` | 9320 | `3e4eefd5b1b74e3a5d5e66a1b1d2114133a917199ab4f40ea3ffaad1f6d8b010` | - |
| 187 | `details/kernel-decomp/decomp_ioctl/malloc.c` | 3516 | `1583c0b03f60cd7515d3e752ec70dd5f058b5ffc9c6a7845b7c767ec509220ab` | - |
| 188 | `details/kernel-decomp/decomp_ioctl/memcpy.c` | 1121 | `1794f512594a87e296a47a1eb7718c2adc8de084c0e31f37c99c440d50527104` | - |
| 189 | `details/kernel-decomp/decomp_ioctl/mtx_lock_flags.c` | 7676 | `1be71691b6ad3346a7df9ca572295e8406ba6da730bb57c46479983b926ce61f` | - |
| 190 | `details/kernel-decomp/decomp_ioctl/mtx_unlock_flags.c` | 2790 | `40b848f2e4eac45dd6a1c6fc7087f97f024760480f89e91f51eecc193d7ce68b` | - |
| 191 | `details/kernel-decomp/decomp_ioctl/priv_check.c` | 234 | `542aadadf132ee3e279eec39b15750beabd45091289cafdb0f89d946e7d28fe5` | - |
| 192 | `details/kernel-decomp/decomp_ioctl/rootparam_copyout_b2e9c0.c` | 317 | `f2488d5562ffabc9d4620f72a0d032eb918debbc5203a71c7be5abcaf1190fc7` | - |
| 193 | `details/kernel-decomp/decomp_ioctl/rootparam_verify_b2e600.c` | 3483 | `03375684bc6ff51cd2d0cb8a10295c429ee4c2b5e4610d343f58cdcb120797a3` | - |
| 194 | `details/kernel-decomp/decomp_ioctl/ucred_caps0_bit62.c` | 316 | `36dd3e97c3573a7d7e39befa4b5db8ad84a7379f2fede743ea8185bc4cdc93ef` | - |
| 195 | `details/kernel-decomp/decomp_ipmi/bcopy.c` | 1713 | `91e8a11ff8b1cee0dd7be03e13a341b0f5d31c307a7068d201ddaf6f4aa51856` | - |
| 196 | `details/kernel-decomp/decomp_ipmi/bzero.c` | 753 | `242f95366129816f57cced4a6c04a7364038678b553412d26f1d28a2460d3645` | - |
| 197 | `details/kernel-decomp/decomp_ipmi/chan_begin_recv.c` | 2834 | `07c60f917add83e7b7a75c764499fb4aaf450adec2845fe3239fc6b5b68d0b54` | - |
| 198 | `details/kernel-decomp/decomp_ipmi/chan_begin_send.c` | 2954 | `b7a4bce4b77773b0dafaf08196c0ea4c7201dfdfd9cc4121f7ca090e388ff069` | - |
| 199 | `details/kernel-decomp/decomp_ipmi/chan_end_recv.c` | 1791 | `b871afc306423185989d8d85999508549f7e83f837fc20531f978bf1b44b41d4` | - |
| 200 | `details/kernel-decomp/decomp_ipmi/chan_end_send.c` | 2392 | `9c961182215b8627b1d5b948f78ab59abe205b8ae021179967000a2448a87a90` | - |
| 201 | `details/kernel-decomp/decomp_ipmi/chan_read_impl.c` | 2278 | `9b2b77e0dd23c0681b296e2cbf2f27660de869b9d8ccab45a1f64244c5f58193` | - |
| 202 | `details/kernel-decomp/decomp_ipmi/chan_read_k.c` | 151 | `e55c79e1a713b8f9cf05e08e5221e293e645065489278a60e39f59691051e710` | - |
| 203 | `details/kernel-decomp/decomp_ipmi/chan_read_user.c` | 157 | `05f4bbfba168af609d1917b4fb877bfd71f134100f6b88b919cf22d7009eba22` | - |
| 204 | `details/kernel-decomp/decomp_ipmi/chan_write_impl.c` | 2318 | `0c243d0c8bf86f2ec3f1e67c2096283e9744db3b391132e9dee4a8b76e1a18da` | - |
| 205 | `details/kernel-decomp/decomp_ipmi/chan_write_k.c` | 153 | `637e308b427e772a0446ff5c50dfd8140ac4d0134f40b3ca9c7e10a089b18218` | - |
| 206 | `details/kernel-decomp/decomp_ipmi/chan_write_user.c` | 159 | `554bfe1c6b32a5da7c63decc5bfde9a92a9da2f2e6d3478b87a39c1a257a41ad` | - |
| 207 | `details/kernel-decomp/decomp_ipmi/chanbuf_7cc0.c` | 156 | `e4423da0a9947a38ba48e96caf7f56249aa6f0824efe927819459d642a0e318e` | - |
| 208 | `details/kernel-decomp/decomp_ipmi/chanbuf_free_7b90.c` | 2130 | `0d4ebf61a9b984e750dc5654b1b1f379ccfef3e93b9d2eca47dd2610f173b042` | - |
| 209 | `details/kernel-decomp/decomp_ipmi/conn_alloc_request_f0b0.c` | 5027 | `4ab9e32bebee0ed109bdec537358dcc4e5132c73d454f321367854f5ec116ccd` | - |
| 210 | `details/kernel-decomp/decomp_ipmi/conn_ec40.c` | 6150 | `a5b561a191d6a67075f496fdfeacae0322a13e4921cdb97d4222ae69b26cc026` | - |
| 211 | `details/kernel-decomp/decomp_ipmi/conn_f4a0.c` | 3944 | `abf2c3b4428684faaa970cc194e0c01ab6012dc544e2795b3b4878d7d82809d6` | - |
| 212 | `details/kernel-decomp/decomp_ipmi/conn_find_server_f430.c` | 552 | `837b3edb948214933025c51fcb21ac59a9f9a201a69498fa09adfb1dfb43465e` | - |
| 213 | `details/kernel-decomp/decomp_ipmi/conn_finish_fa70.c` | 5956 | `6cdabffaf165ef91f0fb84231c862cd10be72415b1b543c553a366eb1daf0d54` | - |
| 214 | `details/kernel-decomp/decomp_ipmi/conn_link_request_f670.c` | 917 | `8e290c2445a27be7694c3131d324818790e97231abcd7b2c6a1ed0da8e5a1d92` | - |
| 215 | `details/kernel-decomp/decomp_ipmi/conn_remove_request_74b640.c` | 11035 | `a887504031850e976fe827a93bbbe8ddae2fb296d3e61a8e36557aeb0fa2febf` | - |
| 216 | `details/kernel-decomp/decomp_ipmi/conn_wait_f760.c` | 5487 | `f71e70e53484a97948513da9f42a9360eba8a4d9604cc23600099ce183031f6a` | read |
| 217 | `details/kernel-decomp/decomp_ipmi/copyin.c` | 1630 | `525a43edc52051e1246059d63d2c543c0a49b5a8657be361b5350b736e321674` | - |
| 218 | `details/kernel-decomp/decomp_ipmi/copyinstr.c` | 1770 | `92d0129416a50052166f946ce46d440f258174960489ef4c99ca692fc7930ccf` | - |
| 219 | `details/kernel-decomp/decomp_ipmi/copyout.c` | 1053 | `7a9a32153d688a851d7ed6098a0e087817e90bcef4f699bf3fdebbac5bc40e73` | - |
| 220 | `details/kernel-decomp/decomp_ipmi/free.c` | 2002 | `17ebb04444916c26a0647ae02ff60814e2489e48af3140e6c329dde985fcd261` | - |
| 221 | `details/kernel-decomp/decomp_ipmi/id_alloc.c` | 5138 | `9c065e482a961bce08da9e0da0b79cf5cf1c3e91d12bac5d151f3097f5e91ec9` | - |
| 222 | `details/kernel-decomp/decomp_ipmi/id_delete.c` | 568 | `95509a40246c78a4d6f05f471ef272233a0b930abd69ec9f2bfc001a3ecafd65` | - |
| 223 | `details/kernel-decomp/decomp_ipmi/id_enumerate.c` | 1310 | `3ae03aca900671621694a9b217e494a60918a06b3d1982c5847801792ffdfd52` | - |
| 224 | `details/kernel-decomp/decomp_ipmi/id_rlock.c` | 1975 | `bb8e1404206e4c46f23454e8e8d7c0dda493cdd0045d5ba12e1b92872fa1f8a1` | - |
| 225 | `details/kernel-decomp/decomp_ipmi/id_set.c` | 354 | `cea421ed9b0df3ffc5639c6a9c379b870ef07ca91483d65c9bb1cf66d73968d6` | - |
| 226 | `details/kernel-decomp/decomp_ipmi/id_unlock.c` | 321 | `b08c34153e5b5e70f8533c414b3487df1f1d32a2cff1f52c8dec102b467f74f7` | - |
| 227 | `details/kernel-decomp/decomp_ipmi/id_wlock.c` | 1946 | `168f93ce4bf19b0a92ac8d9a9d51173e73c1289c864fbb94e3775fed3c7533f0` | - |
| 228 | `details/kernel-decomp/decomp_ipmi/ipmi_acquire_kid.c` | 1082 | `5f489d9175dd5d890ed6cf255535c70bfccd946b9f2440feb03057f3ab186a79` | - |
| 229 | `details/kernel-decomp/decomp_ipmi/ipmi_c7dee0.c` | 17146 | `3a844ea7c56144cf4af85dcadc4dfdf2447fbaad34ff06c19425e6252e72c4eb` | - |
| 230 | `details/kernel-decomp/decomp_ipmi/ipmi_c7eae0.c` | 18536 | `b12127327278087a5447df2212b1e1e5dd397bfdb29b3e813a3450faf5360fe4` | - |
| 231 | `details/kernel-decomp/decomp_ipmi/ipmi_client_cleanup_c7de80.c` | 537 | `d9d104c5eed0b2c7f29ff4666b36d12d307a646172c4cb56f0f97ebd63e28d44` | - |
| 232 | `details/kernel-decomp/decomp_ipmi/ipmi_copyin_params.c` | 310 | `03b680927b6bd5b4b6adc85a8392981a1e7718e2c9cb9bd45ce1437b64dc2169` | - |
| 233 | `details/kernel-decomp/decomp_ipmi/ipmi_copyout_cb2b50.c` | 314 | `624be9b9a6e2a1054e24c2200b5ecf3b62419a6dd907043d707fc76b1a71836d` | - |
| 234 | `details/kernel-decomp/decomp_ipmi/ipmi_create_kid.c` | 4268 | `3a3d1478ac65ef27da093f41287984d078345847ad10af6befebc0627c75b91a` | - |
| 235 | `details/kernel-decomp/decomp_ipmi/ipmi_d923c0.c` | 628 | `8a2dcf33b8610f769515c15e7418ac99bfee9c6a6beb71c44e5601eb94cf2a88` | - |
| 236 | `details/kernel-decomp/decomp_ipmi/ipmi_destroy_kid.c` | 1754 | `70812ae55fb00b640fb3805f18c1e84f47bba417cf7feb1bbf9b8a7f2c2ff037` | - |
| 237 | `details/kernel-decomp/decomp_ipmi/ipmi_e2cfd0.c` | 273 | `8609338ae07bf66ab31483bc9722a75cdbf6600a5afbffb4ac8adcf253f0761c` | - |
| 238 | `details/kernel-decomp/decomp_ipmi/ipmi_event_alloc.c` | 360 | `94c52732d0a18b3418c140e3094bcf159d908f4b99e060a05341ee7e9a48d508` | - |
| 239 | `details/kernel-decomp/decomp_ipmi/ipmi_event_free_d92560.c` | 2636 | `87d0ee8d1b94544efe5e2593f72353f45f5bb741cb504171fb3fb5590155221f` | - |
| 240 | `details/kernel-decomp/decomp_ipmi/ipmi_free_kid.c` | 746 | `91386bcc96e6c7726db04b8d2ba2bff975d1f9b40cfa67fd481881a6f883b914` | - |
| 241 | `details/kernel-decomp/decomp_ipmi/ipmi_kid_count_dec.c` | 1628 | `dc8d3f70060171632c8a11cadb5c6109c65c140bf89e9b47cc0f044adba1a902` | - |
| 242 | `details/kernel-decomp/decomp_ipmi/ipmi_list_filler_e2bd90.c` | 9404 | `56aa6c488ac2425129b700bcac583911f5686cb4fff1846cbd73822f75b92ed0` | - |
| 243 | `details/kernel-decomp/decomp_ipmi/ipmi_release_kid.c` | 2398 | `7ceb4d92874d5448568131c70d3549dcfb2b2d3e00c828edf8399a5b43649bbc` | - |
| 244 | `details/kernel-decomp/decomp_ipmi/ipmi_sleep_e322f0.c` | 4317 | `7f7b720ac57e7d6d1874239d0771f8ac001e60779967757ee293dacdbe931657` | - |
| 245 | `details/kernel-decomp/decomp_ipmi/ipmi_sync_recv_cb0a20.c` | 17941 | `9ee18c877fafd0814ab90f0201dd2ab91f1a760efd2042073280960d53c8d619` | - |
| 246 | `details/kernel-decomp/decomp_ipmi/ipmi_sync_send_cafd80.c` | 15438 | `415d497ecb50a270a86eea2600ba411df3b9d5f7227f88f4a41e45857ac42a8c` | - |
| 247 | `details/kernel-decomp/decomp_ipmi/ipmicmd_8049f910.c` | 3629 | `b14556f38ce5df8f1dd4f7a7b46fb34e4e80c90194431d2de2bf927231ae725e` | - |
| 248 | `details/kernel-decomp/decomp_ipmi/ipmicmd_804a1ed0.c` | 353 | `0981c5d332e5f16b39e48eb7ee49ee445a645c21e8b5cce1893e131147de8b07` | - |
| 249 | `details/kernel-decomp/decomp_ipmi/ipmicmd_804a1f10.c` | 6191 | `731936c98bac6f71d8679eee4198fee813d64b5725fb7db12b0bfd2153cc9b51` | - |
| 250 | `details/kernel-decomp/decomp_ipmi/ipmicmd_804a24e0.c` | 21061 | `118ec628b864d4565e4c6519129a32a4164ef6d6ebfee6012d0af3bae16de9d6` | - |
| 251 | `details/kernel-decomp/decomp_ipmi/ipmicmd_804c85d0.c` | 15642 | `f968b4f18e2bb36bf03d85843bae6785418c6fcd224338ba096a97be44a2c592` | - |
| 252 | `details/kernel-decomp/decomp_ipmi/ipmicmd_804c9370.c` | 5907 | `643674258dbce2406608c8fced71399795ea294e482f5a9ad5132b0ffe7da0aa` | - |
| 253 | `details/kernel-decomp/decomp_ipmi/ipmicmd_804c9910.c` | 14152 | `364dee96e1edaaff8c2b8b25d593d9797b70452e0011b3bb87ed80ce3535bb5d` | - |
| 254 | `details/kernel-decomp/decomp_ipmi/ipmicmd_804ca510.c` | 15108 | `d61cb1f8d8625deba73bdb86ce26d7ad5d5146740c262aa303b1c2a0287c628f` | - |
| 255 | `details/kernel-decomp/decomp_ipmi/ipmicmd_8059de50.c` | 15586 | `46b35a020a1dbd2b31f1a13cfa84b0dd9cdfc1695bee0197fd16d894416b57af` | read |
| 256 | `details/kernel-decomp/decomp_ipmi/ipmicmd_8059fe80.c` | 4236 | `9ef5f56862c8b619e785b2f05952df9d873b20cfdea6d44215e39ac1243fc95b` | - |
| 257 | `details/kernel-decomp/decomp_ipmi/ipmicmd_805a01f0.c` | 20764 | `080ccde059275c1c2e694427197f22e49ccd53792d47e9eaeb329fc5bfcb3453` | - |
| 258 | `details/kernel-decomp/decomp_ipmi/ipmicmd_805a13a0.c` | 19710 | `ac4d912bd38726291f68fa15a4c4a960605480f8e1a597f1b322defa6229b43d` | - |
| 259 | `details/kernel-decomp/decomp_ipmi/ipmicmd_808fd010.c` | 17757 | `b1c7814338f8009aae94f926e424affdee9c54475d9f2a9b01f725f5a9221cea` | - |
| 260 | `details/kernel-decomp/decomp_ipmi/ipmicmd_808fdaf0.c` | 16486 | `a819a72193a7b01864fbeda5825264844cf2528373850b49f75d8966c37afc58` | - |
| 261 | `details/kernel-decomp/decomp_ipmi/ipmicmd_80947ad0.c` | 283 | `a8d86d6c4cf288d1575023bece0ac32ffb8d8ce972fdf3d259ecc8d0a6c022f0` | - |
| 262 | `details/kernel-decomp/decomp_ipmi/ipmicmd_80947d60.c` | 283 | `7752bdf62a46cb26a740352ec02fa128bec58bc21a2e797f280d3122572fd2c6` | - |
| 263 | `details/kernel-decomp/decomp_ipmi/ipmicmd_80947d80.c` | 283 | `86bc96d98bc6b8a91af154b27b0b3c31a5c61cd560a5cfc45f43011feb124279` | - |
| 264 | `details/kernel-decomp/decomp_ipmi/ipmicmd_80947da0.c` | 285 | `5cb9ad3cdf24107a84acec8656d84487aa6fcabc04c231e34999c74fa3c7a8e0` | - |
| 265 | `details/kernel-decomp/decomp_ipmi/ipmicmd_80948030.c` | 285 | `7820f45e483dd3adeb026ac656f3459aace9e4a19027cdc52c3da2d58c37def1` | - |
| 266 | `details/kernel-decomp/decomp_ipmi/ipmicmd_80948050.c` | 283 | `e9adfbd047694c48b1d6fc36bf05c14888ae3911cdd7c117a0f49826eb71d468` | - |
| 267 | `details/kernel-decomp/decomp_ipmi/ipmicmd_80948070.c` | 2862 | `d2aa039b71ec1fff44193847e2c59dee3a3b8a774209a13718f85b1b3d1376b0` | - |
| 268 | `details/kernel-decomp/decomp_ipmi/ipmicmd_809482d0.c` | 1755 | `53a88b56efff9ff509528a16357e5a45118e9caa56409f9668d7783e66c09221` | - |
| 269 | `details/kernel-decomp/decomp_ipmi/ipmicmd_80948c60.c` | 1757 | `e9161018a4bbe2d8453848b034ba70020463a33e75fa2babc67ccea5941ce06b` | - |
| 270 | `details/kernel-decomp/decomp_ipmi/ipmicmd_80948e10.c` | 2144 | `f5f10ee4bedbbe6636156673fe4e9ffe72963ae8e6a30441ea2632bc34236c20` | - |
| 271 | `details/kernel-decomp/decomp_ipmi/ipmicmd_80948f90.c` | 3154 | `6df7b1a888d43cee0d58bee12118300b7a368011274648946e36899bf4f3fc45` | - |
| 272 | `details/kernel-decomp/decomp_ipmi/ipmicmd_80949220.c` | 4398 | `5379a34d7efc3e90474dd8534c45e1c94fb4a9f86fa4307b11dfdcad24b8460c` | - |
| 273 | `details/kernel-decomp/decomp_ipmi/ipmicmd_80949570.c` | 2773 | `6210fb8ecbb8a823713c5a27193a3aa04fd213c9e442af5409657d5b7dee3967` | - |
| 274 | `details/kernel-decomp/decomp_ipmi/ipmicmd_80949790.c` | 2276 | `19976b530f1e7c28cf45f5da466b9b01d1ef2e608675dfb109d5e697b93f789c` | - |
| 275 | `details/kernel-decomp/decomp_ipmi/ipmicmd_80949da0.c` | 2276 | `2de10a299bb052ad9bb5301d107b54616940ae2bb299bfe41d4e32caedfc4391` | - |
| 276 | `details/kernel-decomp/decomp_ipmi/ipmicmd_80949f50.c` | 3100 | `ede4f71c44f94c48128b835ebd93e8bdbe77cb7d8df1e8d86f8a86e4baf2ecbf` | - |
| 277 | `details/kernel-decomp/decomp_ipmi/ipmicmd_8094a1a0.c` | 5418 | `1ba9b480f7a6c5439400d1b42faf241fcc08c7b32e11dcb2a8c60e567c469175` | - |
| 278 | `details/kernel-decomp/decomp_ipmi/ipmicmd_8094acb0.c` | 1946 | `801b8d59e71c6c14fbfb1e9db77cb64f723fead7b79603fb1f0f162e6064d2ed` | - |
| 279 | `details/kernel-decomp/decomp_ipmi/ipmicmd_809cea20.c` | 17669 | `3955030267fd19155ee38e7871ff111f8aacdf5cd554df9cdb1699565b658b22` | - |
| 280 | `details/kernel-decomp/decomp_ipmi/ipmicmd_809cf9d0.c` | 5511 | `35effb3982aba10ad82fa5931441c485339896aff2d060b0614592d6fa287ebc` | - |
| 281 | `details/kernel-decomp/decomp_ipmi/ipmicmd_809cfeb0.c` | 8098 | `7b4bc4a4ba5e33d4dd5e8df61e0e90b3ace9bc5d0b240fffdc2ff0fe607644c6` | - |
| 282 | `details/kernel-decomp/decomp_ipmi/ipmicmd_809d0760.c` | 3717 | `eaf24c3b7b981b217b650adebdf6243ab7a992bc772bb4f921c7896945778e2c` | - |
| 283 | `details/kernel-decomp/decomp_ipmi/ipmicmd_809ee020.c` | 23490 | `0144f06440548ef1dad496c5d924124ee027d20d03e74a1fce3fd3983be04e6e` | - |
| 284 | `details/kernel-decomp/decomp_ipmi/ipmicmd_809ef5f0.c` | 3344 | `66c917678f99cf9d783098ddffe2013e374c427da7f7820c62ee9c260ee2296c` | - |
| 285 | `details/kernel-decomp/decomp_ipmi/ipmicmd_809ef910.c` | 4198 | `e2bf6bb2830500f1dc7ec55f989ac54eba4e6f3edc33c6a4b47a9da7ad1ee2b3` | - |
| 286 | `details/kernel-decomp/decomp_ipmi/ipmicmd_809efd10.c` | 4219 | `0c6c4c58db44356764b26d480b636231198c66a2a5f27631e13210e5a18e7406` | - |
| 287 | `details/kernel-decomp/decomp_ipmi/ipmicmd_809f0110.c` | 3704 | `7e12e0789b12a8bccac5dcf2ab7e11fc54390beac363dcb70ae99910fc3a292a` | - |
| 288 | `details/kernel-decomp/decomp_ipmi/ipmicmd_809f04b0.c` | 2647 | `5cd9d4a0691d65d66950f7ff441b4c948316b7ad44385e6f12d7081bf6711688` | - |
| 289 | `details/kernel-decomp/decomp_ipmi/ipmicmd_809f0730.c` | 3083 | `490e2e7ee17a2bc0f46688fcd3116e2cac768a87f5d7f12fbdcfd5afff44e702` | - |
| 290 | `details/kernel-decomp/decomp_ipmi/ipmicmd_809f0a10.c` | 3050 | `ac915f7576620bd03a6749e3290c3ede827353c7a9b36b0ba2b51dc94631daf3` | - |
| 291 | `details/kernel-decomp/decomp_ipmi/ipmicmd_809f0d00.c` | 3089 | `b8fc756c7f41e85a16f56d651b860204b5c60ccb93db2c063c8c13136b9b8a6b` | - |
| 292 | `details/kernel-decomp/decomp_ipmi/ipmicmd_809f0fe0.c` | 2496 | `2632f3928f347971be5cb6f2469f228cc1718434864dd772ccad0fffcb6b44af` | - |
| 293 | `details/kernel-decomp/decomp_ipmi/ipmicmd_809f1240.c` | 2854 | `a6f782067eab3d9f68fc6bf82c438d581d942cf9129f2104a042b7c5c2f08235` | - |
| 294 | `details/kernel-decomp/decomp_ipmi/ipmicmd_80c7f950.c` | 353 | `3ac77e51cbb7afb5cd74c12014a4b2d67678d9a44d0f54934e47bba56b4259f9` | - |
| 295 | `details/kernel-decomp/decomp_ipmi/ipmicmd_80c7f990.c` | 353 | `b76b4c40ff8a5b546fe4b7033fc3c772b4ba47ccf71bd8049dda74842b322484` | - |
| 296 | `details/kernel-decomp/decomp_ipmi/ipmicmd_80caf7e0.c` | 5831 | `ac6af5fde67047443f91a27635b62d27d3b169a6f15defd95d3d017c10b0fd3c` | - |
| 297 | `details/kernel-decomp/decomp_ipmi/ipmicmd_80cb1740.c` | 13649 | `612dbf05edf8fdc29f9b5db8372b8f04c8430ec80e5f996f4e95669536fed9b0` | - |
| 298 | `details/kernel-decomp/decomp_ipmi/ipmicmd_80d6d0e0.c` | 1481 | `dca58dfb13ea09003f101f52957cb390bdd950e6c0b9dbb8d8c4135b14f0f27c` | - |
| 299 | `details/kernel-decomp/decomp_ipmi/ipmicmd_80d6db20.c` | 707 | `cd0645cd2cb371b069ecbb33e44c6caf5c756edbdd375c1280d647c05089dbf2` | - |
| 300 | `details/kernel-decomp/decomp_ipmi/ipmicmd_80d6db90.c` | 1369 | `4297c3c0d04cdc28dd951668dd055a0644abcc002df5addf1d63ee7828270bab` | - |
| 301 | `details/kernel-decomp/decomp_ipmi/ipmicmd_80d6e260.c` | 678 | `fde6375f2612535c699264096c2537c5887b61263ff95891f0ffba796818cd25` | - |
| 302 | `details/kernel-decomp/decomp_ipmi/ipmicmd_80d6e2c0.c` | 145 | `27710bf765464e1974a2c7637a8c001e301aaaa402eaed9acbf6ee3c2996ae8d` | - |
| 303 | `details/kernel-decomp/decomp_ipmi/ipmicmd_80d6e2d0.c` | 1402 | `d46a5e8ad374237e0a48604eff240a004ea96c05b8f396dd103ad030e6d1b9c0` | - |
| 304 | `details/kernel-decomp/decomp_ipmi/ipmicmd_80d6eb50.c` | 707 | `a5e8941580f576504d80aedece5357c1191d61abc37cd578bc7d321fda6e553d` | - |
| 305 | `details/kernel-decomp/decomp_ipmi/ipmicmd_80d92560.c` | 2630 | `178beeef93b3546d5a99fc66c13b644e050c129fc41649db8c5f0d9ebb127b8d` | - |
| 306 | `details/kernel-decomp/decomp_ipmi/ipmicmd_80e2b850.c` | 2588 | `a60c067994a7c2b88cc70f3d3676662b173478e7a31f725c7d1be00b8ef8bb0c` | - |
| 307 | `details/kernel-decomp/decomp_ipmi/ipmicmd_80e2cd70.c` | 2973 | `6e0bbd093f18fc6e9042a71e1194ac68d22210b1e8f3bc9c6a1c261896f3b4d5` | - |
| 308 | `details/kernel-decomp/decomp_ipmi/ipmicmd_80e2d010.c` | 2383 | `e5a4ffb2f5bb48a3ef3483fed4379f7e6b1b81018628cdcca89dc657c33ee3b5` | - |
| 309 | `details/kernel-decomp/decomp_ipmi/ipmicmd_80e2d520.c` | 927 | `d79ef46b27e83694c668af78bca6949d7a6f3aeae17ef37958f5491a307c63fa` | - |
| 310 | `details/kernel-decomp/decomp_ipmi/ipmicmd_80e2e0c0.c` | 1398 | `613c72e62de6bf377bb37b7b738fe04416e6912a452d5656d4c62b00846478a8` | - |
| 311 | `details/kernel-decomp/decomp_ipmi/ipmicmd_80e2e210.c` | 644 | `819338b758a4237683208bf4c0084404d9858c1ee1b9d94460ef14ba927a3b89` | - |
| 312 | `details/kernel-decomp/decomp_ipmi/ipmicmd_80e2e310.c` | 2666 | `fdfc8da73ab864e900f0826ffa4849a1b4687af4caff79073a2bbc82bd1f2da0` | - |
| 313 | `details/kernel-decomp/decomp_ipmi/ipmicmd_80e2ea70.c` | 1867 | `39e2b8a52f0142392237cb5fe07039da6b7516a5f77ee8a865ef674128cd4f30` | - |
| 314 | `details/kernel-decomp/decomp_ipmi/ipmicmd_80e2ee70.c` | 10772 | `bc5d2e5d6bf940e51a23b9abac74d0041e737d2f549d3a41fff4a9b7b6c819eb` | - |
| 315 | `details/kernel-decomp/decomp_ipmi/malloc.c` | 3545 | `a309925335bd6852ac6b4cb9ba00a844a53bda06d2264a2b0038b253602e1b1f` | - |
| 316 | `details/kernel-decomp/decomp_ipmi/mtx_lock_flags.c` | 7861 | `9054af93b03d6434917cc57c61c5d6dc129597e51dd0b578558be32b32907cab` | - |
| 317 | `details/kernel-decomp/decomp_ipmi/mtx_unlock_flags.c` | 2657 | `a1ccb423e443e72eff84697d318b36ed7089a99ecd1cea3488c2f19f667275d1` | - |
| 318 | `details/kernel-decomp/decomp_ipmi/printf.c` | 1094 | `4c3642fd2e9a78890ce84e5692b57a760b15311331f3d589495a707b13c12cdb` | - |
| 319 | `details/kernel-decomp/decomp_ipmi/sx_slock.c` | 7326 | `db71865a760c5d5731ca3b5070a12e018612bfb6ec869a8f31db18961b8a741c` | - |
| 320 | `details/kernel-decomp/decomp_ipmi/sx_sunlock.c` | 2785 | `38abb44f5e1b1d624fa3c368134ec3e691b8f319c2a8ae9f3c58a33a70deab27` | - |
| 321 | `details/kernel-decomp/decomp_ipmi/sx_xlock.c` | 8873 | `0f3d927172e21c0165f022dc98a8e348bd385461123cc4123e70b8f5ca3e48cd` | - |
| 322 | `details/kernel-decomp/decomp_ipmi/sx_xunlock.c` | 2542 | `8c1f3c42257746378f7f365c08f2c07227273c0292ad1978fa60dd6036030d0f` | - |
| 323 | `details/kernel-decomp/decomp_ipmi/uma_zalloc.c` | 12952 | `b0ac4b1472fe308e30f6f2ee35afa09f278e48a888f71576a657903ccf1f9f83` | - |
| 324 | `details/kernel-decomp/decomp_ipmi/uma_zfree.c` | 19358 | `aab929fc273f142ee6a68ce01a47b69ebeda60af8f791cb1905ee2929b190bab` | - |
| 325 | `details/kernel-decomp/decomp_reach/amd64_syscall.c` | 8890 | `994d9492ec2d90579e712b0fcb2e68998161c6b2e991d039723350b835454bad` | - |
| 326 | `details/kernel-decomp/decomp_reach/chk_7adee0.c` | 691 | `d764ef14004bebbe3149c1df86400938b49afe5c839a800db93217e8b9486740` | - |
| 327 | `details/kernel-decomp/decomp_reach/chk_812030.c` | 186 | `46b72ca18ffbd8a8981a37b591a7f425fdb434d7a1ac03a3da727d8a91d1bb19` | - |
| 328 | `details/kernel-decomp/decomp_reach/cpu_fetch_syscall_args.c` | 1514 | `a43872d786b88d168e59f903a44e056cc12fbadafa8c1f4b312a0f774547ddac` | - |
| 329 | `details/kernel-decomp/decomp_reach/hook_23e4c0.c` | 189 | `efdefcc78bfc27b50b21f4f83f46e869d87ca40f0f0b3ebd1ab0e271d0041175` | - |
| 330 | `details/kernel-decomp/decomp_reach/hook_2b79b0.c` | 189 | `d21c6c72b4e25ada79f2c1eb3bd4d500783235075465208d237cc8b30f76958c` | - |
| 331 | `details/kernel-decomp/decomp_reach/hook_d2f940.c` | 179 | `6556a82139ece62b121010671c112fc8f00fc68f81f2cb30f230b7b72d529e30` | - |
| 332 | `details/kernel-decomp/decomp_reach/hook_d2f990.c` | 150 | `cb5b2766addb731d67770b9cbde3442db6acf72bb00f67d9efc726387ac77bce` | - |
| 333 | `details/kernel-decomp/decomp_reach/ipmi_destroyClient_c7eae0.c` | 18458 | `001e75c23cd40f1b7063320f6fee3158fcae513ed18888ca5e28e275a369e1f5` | - |
| 334 | `details/kernel-decomp/decomp_reach/mdbg_ec9fe0.c` | 296 | `ef5115a04f83cf8ba789f8a3917cdac7decf66ba486b83fe45476ff69c8dffc4` | read |
| 335 | `details/kernel-decomp/decomp_reach/mdbg_eccd70.c` | 3130 | `a33f8b8a343b555f0eae984a7697d92952089d22e92e06ead4d33b6e5b33e169` | read |
| 336 | `details/kernel-decomp/decomp_reach/mdbg_eccfe0.c` | 928 | `198c49c982b2e89193da6e185c0f76327193f06165803ebc0237cbb11b225e3c` | read |
| 337 | `details/kernel-decomp/decomp_reach/proc_sdkver_d4f3c0.c` | 185 | `5c8fa7079600c6d3cd351a3f097b5a230810eb7ce77cbbcb317a1ba455f450f6` | - |
| 338 | `details/kernel-decomp/decomp_reach/regget_d0f0a0.c` | 205 | `1b48c452c5fc4cc45279e326c0c88aeaef8a8b1bb5e28d2f741c92f7a8745d1b` | - |
| 339 | `details/kernel-decomp/decomp_reach/syscall_thread_enter.c` | 619 | `11f8b78ea243e94d322d99d326dd89a41a9eb6d530c562f675a7c56b96ca2ff8` | - |
| 340 | `details/kernel-decomp/decomp_reach/sysctl_libkernel_text_segment.c` | 5601 | `a45aad28e072bff3005c8396d43c04cf7c0efe4d8e953462a6dd0e2ae0902b62` | - |
| 341 | `details/kernel-decomp/decomp_reach/thread_cred_update.c` | 907 | `917948c6aefce0e1620aa37728c6233739c093ddf9fe19e1a6b106827339d7e7` | - |
| 342 | `details/kernel-decomp/decomp_reach/ucred_authid_is_06.c` | 194 | `592c1b44e5495b018630823c0e9a0e367698ee06ae8695429d3417aedb5d3765` | - |
| 343 | `details/kernel-decomp/decomp_reach/ucred_authid_is_07.c` | 194 | `6c919a5db8f8b64bef285510f9c82b41a8ec265a8cba4b28c129fda760697dc0` | - |
| 344 | `details/kernel-decomp/decomp_reach/ucred_caps0_bit62.c` | 316 | `36dd3e97c3573a7d7e39befa4b5db8ad84a7379f2fede743ea8185bc4cdc93ef` | - |
| 345 | `details/kernel-decomp/decomp_reach/ucred_chk_8117c0.c` | 381 | `354a40c869b323898225731d1bb35401770982f806a42a12b308a3afec3be25a` | - |
| 346 | `details/kernel-decomp/decomp_reach/ucred_chk_811840.c` | 190 | `f3add9c087c96a82382dbe94d63875db168db87d7ef6d6e60af020d0f8ff908e` | - |
| 347 | `details/kernel-decomp/decomp_reach/ucred_chk_8119c0.c` | 378 | `a45fbea9f1aa07e5934f803792c1584542a0410275a5af5a9f60ec389380fa86` | - |
| 348 | `details/kernel-decomp/decomp_syscalls_new/aio_copyout_5bc830.c` | 305 | `c81c27335071fff79d35addb0526fb625da1fd1c7b0e8807601184d074bf1f9d` | - |
| 349 | `details/kernel-decomp/decomp_syscalls_new/aio_queue_5bc880.c` | 4777 | `4d436db5cfdff956a1def38a82a2e61cc7086cbedfa6557bc0408b30f132cdfa` | - |
| 350 | `details/kernel-decomp/decomp_syscalls_new/budget_check_7b11a0.c` | 870 | `fd0ab309c656e58d2d5ccb7bfbd5d8c249cdae76bc5f8d8f4215af17e3759191` | - |
| 351 | `details/kernel-decomp/decomp_syscalls_new/cred_475510.c` | 180 | `f29e057bcfcc9aecc0be86e2c60eca80ec63f0519b61298261c2453e8dd91d9a` | - |
| 352 | `details/kernel-decomp/decomp_syscalls_new/cred_475518.c` | 180 | `d070dcaad523a1a56c24ac306159216d09a1a53b768fbc0bf6225799a729fd22` | - |
| 353 | `details/kernel-decomp/decomp_syscalls_new/cred_811f80.c` | 534 | `b13ed90ed4a44b45b659ab282389b12f876c77f3bf0d37b2cc1b9dc9f2a78c62` | - |
| 354 | `details/kernel-decomp/decomp_syscalls_new/fmem_count_helper_ce47a0.c` | 4123 | `01d66f703fc1764ca1ca6b787e388d447ddb49fd573b14c38a10aaf8763955fd` | read |
| 355 | `details/kernel-decomp/decomp_syscalls_new/mode_cf4b80.c` | 412 | `ad5e9a8559d3bdab4e8d58859fabb20bc962ae619c13e410e96a84fdcb1073e4` | - |
| 356 | `details/kernel-decomp/decomp_syscalls_new/mode_cf4bc0.c` | 404 | `b4844a74e5bda3342b5e632a4fa07c80e5aab7482bc786dccf53596ddc81238a` | - |
| 357 | `details/kernel-decomp/decomp_syscalls_new/opmc_hw_d130.c` | 1194 | `d21f5f3f45651559c712981a11e10de9dad746ee19d9c75d1ae60756e68ac7f2` | - |
| 358 | `details/kernel-decomp/decomp_syscalls_new/opmc_hw_d390.c` | 1017 | `a3474ea817dc24ce30732027188441078dcdacfb36529df2b3cedb61c439ba71` | - |
| 359 | `details/kernel-decomp/decomp_syscalls_new/pget_like_745120.c` | 2908 | `292dce6975d7b13dc86784ca48108d6bb93a2fcd80801ebf1e1238b2dbc73387` | - |
| 360 | `details/kernel-decomp/decomp_syscalls_new/vq_copyout_ce26e0.c` | 303 | `947afb884909b6d806c8b1b4bcc3b7eb8ec25ec22c0286052e150de8830d5e76` | - |
| 361 | `details/kernel-decomp/decomp_syscalls_new/vq_fill_ce2e90.c` | 2945 | `03b262b1a83853a7fc0d3dc61ac8b0ffc29020708504a18e44fb96a7ae08d81a` | - |
| 362 | `details/kernel-decomp/decomp_syscalls_p10a/app_c082f0.c` | 428 | `5b20fa67f37bbd1c320131fd822853946db32c6ac21c9a1273bb14226180b17f` | read |
| 363 | `details/kernel-decomp/decomp_syscalls_p10a/app_c08340.c` | 429 | `f650626ba8d4cd4a53b1279c883e6ad60ef6d8d70b4785b27a4971a45e1ac5c0` | read |
| 364 | `details/kernel-decomp/decomp_syscalls_p10a/app_c083d0.c` | 514 | `ecc41d72501996b923b4ee23a837b4f1660b141076657149f1662803ee76dc3e` | read |
| 365 | `details/kernel-decomp/decomp_syscalls_p10a/app_c0d800.c` | 389 | `074d624d0377f6fe4ad48ebd67dba584b32a9fd635578c884ad9cfb7f25d2797` | - |
| 366 | `details/kernel-decomp/decomp_syscalls_p10a/cred_8117c0.c` | 371 | `c4b69f2918fb058ddbec041a54ccabeeac448a1f8d0efcc6b92bb5efd26ed287` | - |
| 367 | `details/kernel-decomp/decomp_syscalls_p10a/cred_8119c0.c` | 368 | `d5c823220b18765eb085abfb22dec015a3440376fe5df72bfeb88671740ed0d9` | - |
| 368 | `details/kernel-decomp/decomp_syscalls_p10a/cred_811f80.c` | 534 | `b13ed90ed4a44b45b659ab282389b12f876c77f3bf0d37b2cc1b9dc9f2a78c62` | - |
| 369 | `details/kernel-decomp/decomp_syscalls_p10a/dl_hold_6ff630.c` | 895 | `2710c4c25e48efc8f6c44a95abf8a3619fbd263fe60372a98210583be6d32c88` | - |
| 370 | `details/kernel-decomp/decomp_syscalls_p10a/dl_info_6ffaa0.c` | 7807 | `01f7c00f4a502304b350cc05fb46e3f9485c2ef7dbc871b4dcc1a8680f8435a1` | - |
| 371 | `details/kernel-decomp/decomp_syscalls_p10a/dl_list_6ff6f0.c` | 2470 | `d9caa0868b6df435e43da77a3980d97744fb4d5cd2bee08315dbb37f7ce0b5cb` | - |
| 372 | `details/kernel-decomp/decomp_syscalls_p10a/dl_rele_6ff930.c` | 419 | `e7e21f9ba644cb37349c0857d03c586cece78a5789b31e84f159e4be466377f4` | - |
| 373 | `details/kernel-decomp/decomp_syscalls_p10a/dyn_5558e0.c` | 1685 | `b7ea8c303697e07cf090e05a90ee610000226f1d933db1cec81561ad90314638` | - |
| 374 | `details/kernel-decomp/decomp_syscalls_p10a/dyn_copyrel_d53600.c` | 956 | `e7dfb5390f275b7e61f058d43f78159579eb5b079acb127dbe30d3eabbccdf39` | - |
| 375 | `details/kernel-decomp/decomp_syscalls_p10a/evf_cancel_ddab70.c` | 2188 | `c9102a2e31bc81cdf643f19e5e494985a52d40b3b8ea535fe4d67d6f4894928c` | - |
| 376 | `details/kernel-decomp/decomp_syscalls_p10a/evf_destroy_ddacb0.c` | 2300 | `e946be7696e95c777ff0ebf36a00b883a899f7fa78941a278841efa9885e95a0` | - |
| 377 | `details/kernel-decomp/decomp_syscalls_p10a/evf_set_dda940.c` | 4475 | `81899a8bcbe0228a9c645987897dc48c5aa048c5f2242f5c509637d2f2179eb9` | - |
| 378 | `details/kernel-decomp/decomp_syscalls_p10a/evf_trywait_dda870.c` | 1093 | `93b34c51486ae324bb321c89c5d589ec6cda694a2780ec3033f04d06032f8a4d` | - |
| 379 | `details/kernel-decomp/decomp_syscalls_p10a/gpo_8743d0.c` | 829 | `8604dc1bc8d50c1a9f8706e8cf8976e982f2e728dda24d18855a5edd783f9684` | - |
| 380 | `details/kernel-decomp/decomp_syscalls_p10a/load_prx_5530d0.c` | 8325 | `26b03de876d6b154c399fdf5662d34d72616f09deb9c8beb7c3f4b57ac4666fe` | - |
| 381 | `details/kernel-decomp/decomp_syscalls_p10a/mode_cf4720.c` | 561 | `605bdbbdd2d262463cb96765c9d1cd2080195aa643f96f122a8ea0e6b25cf42a` | - |
| 382 | `details/kernel-decomp/decomp_syscalls_p10a/named_add_ba4310.c` | 2022 | `49b07303ab9bd72ad35647031086df034acb09bc154a627decb4f4f5e5374f58` | read |
| 383 | `details/kernel-decomp/decomp_syscalls_p10a/named_del_ba44b0.c` | 2573 | `8b6e92bb4600d79276db2e8d330440bd311fa0886a30cd4c0d43660f1c8dd176` | read |
| 384 | `details/kernel-decomp/decomp_syscalls_p10a/named_find_ba4820.c` | 1166 | `2ce31e5461ef402b36fa04da92fd6fbee4f5623c89122050d43aa6afe9419d22` | - |
| 385 | `details/kernel-decomp/decomp_syscalls_p10a/osem_cancel_e41c40.c` | 2880 | `7045208f9172cd5b6882aee5dcb3f6e11b58d39ff9817a0791e2f020d2418f2c` | - |
| 386 | `details/kernel-decomp/decomp_syscalls_p10a/osem_destroy_e41df0.c` | 2552 | `c2753299f076fb148ac468ed9af3f9583dc4e2607331a8bee0b1801e7d2d30b0` | - |
| 387 | `details/kernel-decomp/decomp_syscalls_p10a/osem_init_e415c0.c` | 593 | `899b2ec860993f9658dbbe207afdcc0b1e8b6b52824b17448e7ef09f6db86ba1` | - |
| 388 | `details/kernel-decomp/decomp_syscalls_p10a/osem_post_e41ac0.c` | 2615 | `5a69b278fd92ecc73d4749e60d9e7c62a418fa2d3700e73dea2a6137f3f8dc84` | - |
| 389 | `details/kernel-decomp/decomp_syscalls_p10a/osem_wait_e41620.c` | 6258 | `7772938f1ad514d114a87ab563e99a0150c2d5895d9a75e124272eab6d79430a` | - |
| 390 | `details/kernel-decomp/decomp_syscalls_p10a/pcan_4b2a70.c` | 3178 | `26f37463d6ad13d58d77269a72ea2c32f57fff579552cac97e8d73951cad6001` | - |
| 391 | `details/kernel-decomp/decomp_syscalls_p10a/physhm_unlink_b2c900.c` | 8946 | `19a66e3ab5af618b40cd704db5ef3335a49aca90dad5a31578c369bf8b7cefd1` | - |
| 392 | `details/kernel-decomp/decomp_syscalls_p10a/susp_4c4a70.c` | 2726 | `6b0b1bdef4da6e335f3d793ec3ed564dc4f5d90187be52cffa64cbdf063b8bfd` | - |
| 393 | `details/kernel-decomp/decomp_syscalls_p10a/susp_4c4fe0.c` | 2976 | `c37b0ea3fa54a5037f6361edd6f6238fc45e02dafce5b213e97813a771031410` | - |
| 394 | `details/kernel-decomp/decomp_syscalls_p10a/susp_4c5240.c` | 4370 | `04e997270a365942e5e292a3da5bf0ce658794daea5076e05164b7fa6bb80f56` | - |
| 395 | `details/kernel-decomp/decomp_syscalls_p10a/susp_4c55f0.c` | 5599 | `af3769b791138d2cc704f42f0753c51178eb1b1ddfe0bc31c31205aff712f1e1` | - |
| 396 | `details/kernel-decomp/decomp_syscalls_p10a/susp_4c64c0.c` | 3551 | `6487995bbffa5b02c601fd9081c19909b111d8e9f9fe78c80571f3ed04ef79de` | - |
| 397 | `details/kernel-decomp/decomp_syscalls_p10a/susp_4c67c0.c` | 1506 | `384c198e70c0e89fa513c23bfbb7a236b377d06f231b6057ef73ab2a6978a94f` | - |
| 398 | `details/kernel-decomp/decomp_syscalls_p10a/susp_4c6b80.c` | 1649 | `97326b2790c688fabf418b614f6feebf2e2eb0e98243e8bcdfa621c748fc8cd8` | - |
| 399 | `details/kernel-decomp/decomp_syscalls_p10a/unload_d51700.c` | 17859 | `744416f0e71692953b91cf41df2b497679e4ca428068db6251ef5d7361fbe1d4` | - |
| 400 | `details/kernel-decomp/decomp_syscalls_p10a/zpfind_746310.c` | 686 | `2f715cd3f98a711ef1bea96f11281c82f09e1df72fecfab20e56eb9fdb537e7d` | - |
| 401 | `details/kernel-decomp/decomp_syscalls_p10b/apprestore_ecb480.c` | 466 | `e8f622d7728f4e63e2db19fd4149cbb95d75d7b83bcab02b497331d604835464` | - |
| 402 | `details/kernel-decomp/decomp_syscalls_p10b/appstate_c0d800.c` | 399 | `9daf296d8674ae571f4b218e6cf4c71a993c0f92c2c89364ea40f96faba626d4` | - |
| 403 | `details/kernel-decomp/decomp_syscalls_p10b/cpumode_904dc0.c` | 9995 | `92d34507d4a946cee04acd30828b67e7772a7ccdde7ca273d7d2dc0edb9784f1` | - |
| 404 | `details/kernel-decomp/decomp_syscalls_p10b/cpuset_which_a4b820.c` | 2812 | `0f4dd35882543f825215fc77f908607c7a87a8dcbbe525300141d13319b9ed0f` | - |
| 405 | `details/kernel-decomp/decomp_syscalls_p10b/dl_get_info2_body_6ffaa0.c` | 7828 | `369bb634ab93aa4ad879d0634db7758c146379e473af799795f9821feee9aa4d` | - |
| 406 | `details/kernel-decomp/decomp_syscalls_p10b/domain_get_ccadc0.c` | 541 | `1e04a95d06f8ecdd942ecc4c2db4edb321f5c4c51d0c7331e2a9d1aa812ace20` | - |
| 407 | `details/kernel-decomp/decomp_syscalls_p10b/domain_set_ccae00.c` | 624 | `6e1e21911f75df1b55dc038a3c3f9b0bf2d75c322d79b39c8e6873532023997d` | - |
| 408 | `details/kernel-decomp/decomp_syscalls_p10b/domain_validate_ccae50.c` | 377 | `28de07902ea6cf7cca1d2c009cbebe023aed14201d718070c8e11c1e3aecf7d8` | - |
| 409 | `details/kernel-decomp/decomp_syscalls_p10b/getutimens_b0acb0.c` | 2348 | `671edd3b8fc8f7d2a46d464ad871a6fa0bcf97f526aa50c57f59a252df71e8e7` | - |
| 410 | `details/kernel-decomp/decomp_syscalls_p10b/kern_bindat_7395d0.c` | 1658 | `ac1e768696665e4bff5d759e5c13bbf1cc42f752db7dce6376c23da2146b0f5f` | - |
| 411 | `details/kernel-decomp/decomp_syscalls_p10b/kern_openat_b06e80.c` | 5732 | `66796002583fc3460b85b7effab155c2a7de3df4235907fa7fbae8ba85ace5ec` | - |
| 412 | `details/kernel-decomp/decomp_syscalls_p10b/kern_poll_6f7600.c` | 9230 | `0c021acd8594e0ad15675f5638ffe80c8666c8cd22a4de45fe302d2a20c3d939` | - |
| 413 | `details/kernel-decomp/decomp_syscalls_p10b/kern_procctl_d0b7e0.c` | 2838 | `fd89a00604cdef90ebdbee250b8a4da1fac9e58d416d8b8b9f47ef8ed9a172e1` | - |
| 414 | `details/kernel-decomp/decomp_syscalls_p10b/kern_wait6_e14440.c` | 7166 | `9a0a28223153d53a9198daa372da2162e118fbb29a21935a758f903dba583627` | - |
| 415 | `details/kernel-decomp/decomp_syscalls_p10b/mmap_core_ce1a40.c` | 6484 | `a6fcdcf021f44a996b5f37b8eca1a8634479a5bf608f21020116d39f608d92a6` | - |
| 416 | `details/kernel-decomp/decomp_syscalls_p10b/mmap_fd_ce6500.c` | 946 | `ee4ad052654dba1dda5a9d4eb8d55a7c2cfb4b19d85a29e71a129c001ce4aec3` | - |
| 417 | `details/kernel-decomp/decomp_syscalls_p10b/procctl_dispatch_d0ba80.c` | 9563 | `9fc21bd29197899094e39bf98917df9b011c3efb9981160b6174089b6ef790d8` | - |
## Inventory: kernel_handlers/decompiled (145 files, path/size/sha256/status)

| # | Path | Bytes | SHA-256 | Status |
|---|---|---:|---|---|
| 1 | `details/kernel_handlers/decompiled/sys_532_deep.c` | 77347 | `8945ed8858b1eb731c1d0744d22e6921e5fe4ea5ca052c5081de9b352309d82f` | - |
| 2 | `details/kernel_handlers/decompiled/sys_533.c` | 34555 | `dcef8832a35e173919784e4cee1554f8452e94f217399c9a9cb800ee7acf5225` | - |
| 3 | `details/kernel_handlers/decompiled/sys_534.c` | 31093 | `6146390704584944060699f6b72e49547813d964921ec2ff386406b01349937d` | - |
| 4 | `details/kernel_handlers/decompiled/sys_535.c` | 37214 | `b5d8b7434651438008e1db8c2758fb373f27da1c3f9d4ced53b0dc68caa1baa6` | - |
| 5 | `details/kernel_handlers/decompiled/sys_536.c` | 45466 | `c14262f21dd74b19da4d744467248154a654ed2c6ba94c7a1dabbe5d09a05539` | - |
| 6 | `details/kernel_handlers/decompiled/sys_537.c` | 24674 | `32024db0d097b4918543abc8d6920b922b1e48ab5acc03302be46ae7efb50df1` | - |
| 7 | `details/kernel_handlers/decompiled/sys_538.c` | 30131 | `2761fe5dcbd751e110b5be1d3ab0208bf20f054e789235d5c031f7d8aaef3571` | - |
| 8 | `details/kernel_handlers/decompiled/sys_539.c` | 27140 | `591d9002afe06218a40f97972e149d375bf2527377d0a37798bedfed8ac89ac9` | - |
| 9 | `details/kernel_handlers/decompiled/sys_540.c` | 28729 | `373dc87889f7bab2a4a6f79ca90cd58b1c0f35b3f74e8591b366cb4468d0ed2f` | - |
| 10 | `details/kernel_handlers/decompiled/sys_541.c` | 26501 | `11eac75ccde51168e914a2fda31e9e1bdc1e4ee0414029c15d8e8f0320f2a982` | - |
| 11 | `details/kernel_handlers/decompiled/sys_542.c` | 39604 | `a42083d306791e5562f165da73e8ba2f008090f05279017e70d536a78995d334` | - |
| 12 | `details/kernel_handlers/decompiled/sys_543.c` | 29494 | `46d31fc7eae566280f6272200b4f3c1f12223a3a67b7ae50dd2503eea1cf2071` | - |
| 13 | `details/kernel_handlers/decompiled/sys_544.c` | 28087 | `30e8396f15b128cb3a334c2ecde3bcbed06304913cd16de4dabb39d28d333796` | - |
| 14 | `details/kernel_handlers/decompiled/sys_545.c` | 23859 | `b8d9ca1e3c808009c8c66c9d75b5fa8223b546728c37e9f4d9419bc326461f9e` | - |
| 15 | `details/kernel_handlers/decompiled/sys_546.c` | 29879 | `d137ef58ec15919e6fab6ee3f3bedc113718fa91f5f95349d0eb4e940ae0bca0` | - |
| 16 | `details/kernel_handlers/decompiled/sys_547.c` | 36476 | `30339c2d44571559b1d4a9f0799980012eaf99afb46aeafe0fd04459847b28ee` | - |
| 17 | `details/kernel_handlers/decompiled/sys_548.c` | 68355 | `11112dad7a7f16e7f8c86777fcfbfbd6dfe57f5d54fc6084877c082af29cd2b3` | - |
| 18 | `details/kernel_handlers/decompiled/sys_549.c` | 30746 | `b6d74459789712f99eb71d553d9feffe3d628c1eac2bcfcf74cf8ec780cfebc2` | - |
| 19 | `details/kernel_handlers/decompiled/sys_550.c` | 27233 | `41c29495d895a656742668c1c75b41e0ce4cbbd89abfdaf2c5727defde468728` | - |
| 20 | `details/kernel_handlers/decompiled/sys_551.c` | 28821 | `e6fff7f3e99245a63a416fed61bb9ddd7c722991176bd781d17a839ff9d48f17` | - |
| 21 | `details/kernel_handlers/decompiled/sys_552.c` | 26594 | `2c8affd32d45e8084840e054f668b7f6b37c87e5c062efbfbc898dbddbdecb0e` | - |
| 22 | `details/kernel_handlers/decompiled/sys_553.c` | 37738 | `8121e642af863c88f9824e0e14183d7139354c3b2cfef9e48c20d035aee7e150` | - |
| 23 | `details/kernel_handlers/decompiled/sys_554.c` | 24472 | `467bd0f2f806667b446bfea7b79d5c5007f328255d8432d33c112920f4c8ebe6` | - |
| 24 | `details/kernel_handlers/decompiled/sys_555.c` | 26412 | `a3eeab88dac3cbfd379d29bc0c288532fa85ec0900ab87872ffeb4a1492ce6c7` | - |
| 25 | `details/kernel_handlers/decompiled/sys_556.c` | 30393 | `e5d1849118181d00b7611bf3c251281de6a630f70da98825cff252967877fac1` | - |
| 26 | `details/kernel_handlers/decompiled/sys_557.c` | 28584 | `2af200afbd2b7d09526ca0ef08a6a22fdcebf2df82b0725d64c5b3d898081809` | - |
| 27 | `details/kernel_handlers/decompiled/sys_558_deep.c` | 90463 | `eafed3a924abbe2611fc14e4184b35814bb7a43b6197f2b7e67236878da8b802` | - |
| 28 | `details/kernel_handlers/decompiled/sys_559.c` | 23605 | `af275ab12db4f15cb0b7179534939cc059787e0851f8d7645b1bc63c1096d4bb` | - |
| 29 | `details/kernel_handlers/decompiled/sys_560.c` | 22835 | `fa4a8cbce8d9a20be83864f71be9e76854c36ddfa13b17cc77f925285b742b14` | - |
| 30 | `details/kernel_handlers/decompiled/sys_561.c` | 91124 | `acf619705c0a11e0cdc36d7f4f9e9fc077e3eba2cca59f52373c5ebfd8c7baf1` | - |
| 31 | `details/kernel_handlers/decompiled/sys_562.c` | 91124 | `c67f5e1565cc5fe94acdf4a65757f9cf5cdb6b651e2944c139efa41ceb6e7fc1` | - |
| 32 | `details/kernel_handlers/decompiled/sys_563.c` | 100331 | `ec54ea0af5441acdac606508c6f241759d91eb1f5f06d135460403ca3cb7cfac` | - |
| 33 | `details/kernel_handlers/decompiled/sys_564.c` | 100309 | `c03c711e31e84ef1950ae29400c5afaf50180a471a076d09f9f0af5da36c991f` | - |
| 34 | `details/kernel_handlers/decompiled/sys_565.c` | 100169 | `a69ea6dc94c203745c77590b1fa063814efa95a3c118021de2c93cd3444cb9e9` | - |
| 35 | `details/kernel_handlers/decompiled/sys_566.c` | 100704 | `2f34912d645c4c1fac9fab8af905dcd7c96aa955dde5aad07d6c3508f64bda12` | - |
| 36 | `details/kernel_handlers/decompiled/sys_567.c` | 100286 | `29d11f9404e71791625bff023f6a51bdb2587bc2ad1472b90c2aa8d781490288` | - |
| 37 | `details/kernel_handlers/decompiled/sys_568.c` | 91124 | `20298c782e7a760c9d38455e23eaecd8b7ff49c989fab64fedad956347063765` | - |
| 38 | `details/kernel_handlers/decompiled/sys_569.c` | 91124 | `3d84f77d0468ea71e17678c96b4d59cbc7ac0e9d9cfbbf4b97d938f572c5c542` | - |
| 39 | `details/kernel_handlers/decompiled/sys_570.c` | 91124 | `abcaaa3ee278f4367d8630aab621742a0d8c519db5be4684ace2d2e61ac4479a` | - |
| 40 | `details/kernel_handlers/decompiled/sys_571.c` | 91124 | `997c0294aab1c7594427c91e1a1f33725fd103cf8e7cafe4e778448f1fd8e560` | - |
| 41 | `details/kernel_handlers/decompiled/sys_572.c` | 108612 | `e75f6c562615dd4461676516815b507a47ead3128f0806be37c7e8554c5ee3ce` | - |
| 42 | `details/kernel_handlers/decompiled/sys_573.c` | 91124 | `9d23b09bab7a2a464255fbc785435ab8e17e464f8342abcddb8c3d805212c0f5` | - |
| 43 | `details/kernel_handlers/decompiled/sys_574.c` | 91124 | `f3a75d0d94ea0db2839ea8f553a90c9613498223f851bbe035011626e268cc82` | - |
| 44 | `details/kernel_handlers/decompiled/sys_575.c` | 91124 | `6db1d5cc693ff17c0ef075bd0eaed1a43c1f82e8e50ce7656330ed4943679d89` | - |
| 45 | `details/kernel_handlers/decompiled/sys_576.c` | 91124 | `f485662540a8ae0941e8dea519912c32d899dc76c32cd6434851c4715290a96d` | - |
| 46 | `details/kernel_handlers/decompiled/sys_577.c` | 91124 | `6f1206942d2aaa8c2f73e6bbbe81e1c105a2442a479c38125c0bb1b183e3d2e8` | - |
| 47 | `details/kernel_handlers/decompiled/sys_578.c` | 91124 | `69d5a27c71b3a948cb15af1f89df431af645d454166499b86985a0aa6d81cc33` | - |
| 48 | `details/kernel_handlers/decompiled/sys_579.c` | 91124 | `7d505593e4837902c579a5e74bc915fbf11465ab5c8470a9483ac67fc0bf8ad7` | - |
| 49 | `details/kernel_handlers/decompiled/sys_580.c` | 91124 | `a764865ea728c947a314115c806fc1477ab2b71457f34c91bfa39aa24d7e3c14` | - |
| 50 | `details/kernel_handlers/decompiled/sys_581.c` | 91124 | `4d617639bc8ac2e436f3249053e154b4bd1632cf58db9ef13a9c78f2192b006b` | - |
| 51 | `details/kernel_handlers/decompiled/sys_582.c` | 91124 | `8cf86d75c508fd1d8c09922fca970f6de51d54d0722affc0c5ee487f0e35b671` | - |
| 52 | `details/kernel_handlers/decompiled/sys_583.c` | 91124 | `42933e7d628408f95037b2b6d89a1e2cadb52a2d79ef9a8e8988e870c2b2d976` | - |
| 53 | `details/kernel_handlers/decompiled/sys_584.c` | 91124 | `3adccb4233193486706baf460ef693046d81fe7d1e0441506c04581eda0e6178` | - |
| 54 | `details/kernel_handlers/decompiled/sys_585.c` | 90595 | `4521c0a50dac21bd7c6ec2a315859d880c35da289c3675df25c181585a4c29c8` | - |
| 55 | `details/kernel_handlers/decompiled/sys_586.c` | 93582 | `0715283902795d0cb3db8c7ff84146efc32535acfb27da88155cf161f857a7a1` | - |
| 56 | `details/kernel_handlers/decompiled/sys_587.c` | 95518 | `f61ff76ba2cb387ec14a908a95fcaa43ff1fb257310995a9201e4ac40b4777f8` | - |
| 57 | `details/kernel_handlers/decompiled/sys_588.c` | 423 | `ff89b584eeff570d208d944aab216a70e937dfee7ef1bed968a624c158c061b7` | - |
| 58 | `details/kernel_handlers/decompiled/sys_589.c` | 423 | `27bf16a29ef18428c5fa9a69f8d89c62096f9d47a44791f23cee4cb266639d2e` | - |
| 59 | `details/kernel_handlers/decompiled/sys_590.c` | 423 | `eeeeea44bbf31a3632384b8d775840dd6c5310133d3b2768042a360e09068d94` | - |
| 60 | `details/kernel_handlers/decompiled/sys_591.c` | 423 | `778594a3fa82c99ecfcb7afa0bb181fe8facf511d80a7ca3636dfb780dbaa634` | - |
| 61 | `details/kernel_handlers/decompiled/sys_592.c` | 423 | `43ce96b678f75e82a2b6bf9bd2e315ebd84997d207d1c1f489147d83ef896bca` | - |
| 62 | `details/kernel_handlers/decompiled/sys_593.c` | 423 | `322a55c8a906798ede9cfd9d1eaafa1aa135a0f666b13691c6d1c12d498d6f98` | - |
| 63 | `details/kernel_handlers/decompiled/sys_594.c` | 423 | `ece7d9b1927d28b0d955ab9fbd537dd45c84c7b20a708351754a737682a94e83` | - |
| 64 | `details/kernel_handlers/decompiled/sys_595.c` | 423 | `234c19950429c1f40570993608563133ebc0db5c5bfa4d50972004fa939d3f34` | - |
| 65 | `details/kernel_handlers/decompiled/sys_596.c` | 423 | `70bd155bf0cd8415d3f9657c90b48e657e35752eeeec33d8f7869a55066c21e3` | - |
| 66 | `details/kernel_handlers/decompiled/sys_597.c` | 423 | `1c66aaa942c41c4cf9ee9a8ebc4f678501cdd6b9938d973e7ca944ee4b80cc0c` | - |
| 67 | `details/kernel_handlers/decompiled/sys_598.c` | 423 | `f1f3c95614663bf7889374f7e8ae0f7a298573b8ff753a28a01a4f170c0070aa` | - |
| 68 | `details/kernel_handlers/decompiled/sys_599.c` | 423 | `6a188e7e868fd6b374ac76c6da9346b9232a12a7f679a50259f806c18a0feea6` | - |
| 69 | `details/kernel_handlers/decompiled/sys_600.c` | 423 | `e96552ac9390dcb9abe09d68d327d2d4388eb988e8a111767ce40c6f84aa7b1f` | - |
| 70 | `details/kernel_handlers/decompiled/sys_601_deep.c` | 46750 | `9eaf73ffe08e9febc80e03e7ae602014cc10d04b305e4dae24979d6641ecdf33` | read |
| 71 | `details/kernel_handlers/decompiled/sys_602.c` | 423 | `538652070a8929a2c95f7ab6df058255dd925bacd774ea4907a8a17981ae0c85` | - |
| 72 | `details/kernel_handlers/decompiled/sys_603.c` | 423 | `df2241744dd1d6e5e4eaf53df85b0539b37936b4ebf16c2d1dd9a37b44cc887f` | - |
| 73 | `details/kernel_handlers/decompiled/sys_604.c` | 423 | `cb4e85d6597e75df2b2a40ee7f19083d85c33cbdb8d417aa2f977bd06a53ec37` | - |
| 74 | `details/kernel_handlers/decompiled/sys_605.c` | 423 | `642429ef87e399c8e504f26ba09486bc803d79db553f2d06fcb089716afe6a7b` | - |
| 75 | `details/kernel_handlers/decompiled/sys_606.c` | 423 | `e492e4300136386f32bcf3457d98416ec9843af65bb6a802da53bf4a2ff1a4b3` | - |
| 76 | `details/kernel_handlers/decompiled/sys_607.c` | 423 | `9170728e8b48e37df92b03befc644de78384c65d4f336ae08acb5e5636aba7b3` | - |
| 77 | `details/kernel_handlers/decompiled/sys_608.c` | 423 | `e52182c8ea573721a85e2396a09991afdeb895ea02ff144b7d89030cf6c5a8a6` | - |
| 78 | `details/kernel_handlers/decompiled/sys_609.c` | 423 | `5e06f9ae665c6844de55deea8aa2e4694f69f6be225bd1beecb481102feb1498` | - |
| 79 | `details/kernel_handlers/decompiled/sys_610.c` | 423 | `277cf3f375f0b047ff90d548855e0615def1bf78221f7fcef65a0360b7eede7d` | - |
| 80 | `details/kernel_handlers/decompiled/sys_611.c` | 423 | `db99111de2d063dc662f5be2afe70aadc703d0e221b56dffd56eccefb95ed558` | - |
| 81 | `details/kernel_handlers/decompiled/sys_612.c` | 423 | `676ebe08a5d1f585c331c5f3b4354b724a25d3a62f650945213528f54f4d12a2` | - |
| 82 | `details/kernel_handlers/decompiled/sys_613.c` | 423 | `6d4fde2c5255c34a23c8a3f79c7d4da05a95d70087da93d2a7210f37b77d5105` | - |
| 83 | `details/kernel_handlers/decompiled/sys_614.c` | 423 | `6d2cf0376ab12036b5fb91ef74d0f8b3aa957075ce468377e46c90cdf46ab929` | - |
| 84 | `details/kernel_handlers/decompiled/sys_615.c` | 423 | `c20f76356209ba332a692fdeb6213a3aafa36bf49f26370621ec16b4303d4a98` | - |
| 85 | `details/kernel_handlers/decompiled/sys_616.c` | 300311 | `6b8910549562b85f533bbf6599d03443a3af9edd5ec771aaa6aa0aaa90595419` | - |
| 86 | `details/kernel_handlers/decompiled/sys_617.c` | 294587 | `f75d79583303a412506c1a412c8257aaf09317fc033fabced05652bb6bc8013d` | - |
| 87 | `details/kernel_handlers/decompiled/sys_618.c` | 301652 | `4af0736fd66daea3441f420481cf4ad1b9181ab6cb42095589d8b583ed1e032e` | - |
| 88 | `details/kernel_handlers/decompiled/sys_619.c` | 291489 | `718a6cbb32be0cfe8bb6930c54e0840508635749f45ad757102c19f5726a4867` | - |
| 89 | `details/kernel_handlers/decompiled/sys_620.c` | 293713 | `28180f87d60902c5b77f3b15d3b622262608b18883f3f927cdfe5471e153fa03` | - |
| 90 | `details/kernel_handlers/decompiled/sys_621.c` | 315700 | `f4197cb85fe258247c00eb668b185c145866d632cd34ced28912aaf29d65c4d5` | - |
| 91 | `details/kernel_handlers/decompiled/sys_622_deep.c` | 101928 | `8c42379ad07a8f54c1d4d4b58c21266c65ef96ecfafa88cf9c3f3bc6d324d820` | - |
| 92 | `details/kernel_handlers/decompiled/sys_623.c` | 292479 | `d349cef1be59483b0748d0b91fc563298d1001e6960aba9e72d0ed28f7be580c` | - |
| 93 | `details/kernel_handlers/decompiled/sys_624.c` | 290783 | `5c1fa3ab654aced4b3ca23810631014eec164364aca18030a82e179be541be76` | - |
| 94 | `details/kernel_handlers/decompiled/sys_625.c` | 296005 | `c4669fb89ebfa2404fbd0732cde0ab7ea3eb87a52c0e59548c3dd7873b13804d` | - |
| 95 | `details/kernel_handlers/decompiled/sys_626.c` | 293210 | `cdeb7970dda58363a82d52fa4fc4f44c752f92a3855f79d5becaa1d70a85ed75` | - |
| 96 | `details/kernel_handlers/decompiled/sys_627.c` | 301737 | `3bd4918d51326876d2642881d5c8a7207d385969d5d70ccf022d4387f6a6d6be` | - |
| 97 | `details/kernel_handlers/decompiled/sys_628.c` | 293116 | `14891065ee507f6bd4707eb506f06a28be9d63c09dfbf25bfbc77dd61570cf99` | - |
| 98 | `details/kernel_handlers/decompiled/sys_629.c` | 283181 | `15e9a95ce43e31e1216c03661fc4d9564b36e5f44604767f74dcaff1eac51d86` | - |
| 99 | `details/kernel_handlers/decompiled/sys_630_deep.c` | 93320 | `d66ffae32832c2defe9d74c2cfb3a03ff8af455f9b34e5e4caa79165d6524ff4` | - |
| 100 | `details/kernel_handlers/decompiled/sys_631.c` | 316380 | `7e164e30480df40fdd59f156a2c1598c24d159162eeb09f96c8de000edc2aff7` | - |
| 101 | `details/kernel_handlers/decompiled/sys_632.c` | 283261 | `df695b2ff5cd4c318a14c043f85cbeb5f478b23c6242957f10b144eda3f7eacd` | - |
| 102 | `details/kernel_handlers/decompiled/sys_633.c` | 278906 | `40e032af2b628d929b3b35bc1d88c3a7a25d93968f03e55ac16bd8f1b6d27c00` | - |
| 103 | `details/kernel_handlers/decompiled/sys_634.c` | 280977 | `348c1adabfafbfa50ae28d2fb8a9ddf5609e2006996d18d7ce2d0a3d2c0e84c2` | - |
| 104 | `details/kernel_handlers/decompiled/sys_635.c` | 273794 | `75d6221bb9b34e2fad983924b7d02e882fc1283f7bd35b54a0abad1916516a97` | - |
| 105 | `details/kernel_handlers/decompiled/sys_636.c` | 276459 | `9011a964b7dbf8328a0696223579c9e21493c714cfa5729683f16a3f2a55e45e` | - |
| 106 | `details/kernel_handlers/decompiled/sys_637.c` | 276604 | `ceeb1791cb89ea40e2e675ab4cea385967e318d433d86ae98dd176027582ecc5` | - |
| 107 | `details/kernel_handlers/decompiled/sys_638.c` | 276832 | `8a9c3c248dee10b90c470f890372c726aaaf2318ed6a6c0896ff1512e1739fa1` | - |
| 108 | `details/kernel_handlers/decompiled/sys_639.c` | 275292 | `1676507127695a005dbb96f0569ec93caddcb021e7c6d06d51640490e4d5e0b6` | - |
| 109 | `details/kernel_handlers/decompiled/sys_640.c` | 263561 | `6a787b961a42911044bdd40d64667b9908ef5427798c3920cf81c8b1678b3795` | - |
| 110 | `details/kernel_handlers/decompiled/sys_641.c` | 272127 | `42740117a0eba1218ffe0937a7df9f654342af38fa992612030c3ac0abeed2da` | - |
| 111 | `details/kernel_handlers/decompiled/sys_642.c` | 276585 | `e97035f8f82d3bdd48a70d22ab7b82b3cd8f5ddfeb4d7bbfb98681f4306ec7e4` | - |
| 112 | `details/kernel_handlers/decompiled/sys_643_deep.c` | 64424 | `8555414b68681ccfe1c6a5e64ef6878b4021182ef3bb9232f7b2f096338e23a7` | - |
| 113 | `details/kernel_handlers/decompiled/sys_644.c` | 315606 | `3b34ab1076c97adca0c7dd9aeae123755cb473180b32fe36311f9965f7c134a6` | - |
| 114 | `details/kernel_handlers/decompiled/sys_645.c` | 315606 | `d457812dd33bca1998ec8247d9f00bc72e5bd4560943a29e71612f4cb1427650` | - |
| 115 | `details/kernel_handlers/decompiled/sys_646.c` | 121063 | `ac0208396d2d02c6a1332747d549a86262919d0b2526f9619eb0f738cae41c78` | read |
| 116 | `details/kernel_handlers/decompiled/sys_647.c` | 119551 | `2abcabbc2ad81bb525f72a62bbe13d4a2d7d0d92d8d0bd094ad1194adbf17df5` | - |
| 117 | `details/kernel_handlers/decompiled/sys_648_deep.c` | 60473 | `8fb0a8c39faf4f3ece69e49e40f630cbdfab8965b22caaa847699e0c525948e4` | - |
| 118 | `details/kernel_handlers/decompiled/sys_649.c` | 121556 | `e8ea3a5cbe774cf8b431317805e6071f871ebccac20e89cff9a031d2e67b8421` | - |
| 119 | `details/kernel_handlers/decompiled/sys_650.c` | 440498 | `1ed08218ad0e05174c3cf47004feea9bd4fe0827b6e94d8bb55cd58b17468740` | - |
| 120 | `details/kernel_handlers/decompiled/sys_651.c` | 440507 | `165be9f394131a20ee80badd3db32a04d0defd96e5e39d9acf177351b8154b66` | - |
| 121 | `details/kernel_handlers/decompiled/sys_652.c` | 443015 | `63c3dd529d009e63ac2d8609016043373ba6fe46b6169264512a52ccdfb2bd8d` | - |
| 122 | `details/kernel_handlers/decompiled/sys_653_deep.c` | 44273 | `012ccbc7e40e035de57d77b9f7f70eb0771bc4ab844b499b278f24f7292233cf` | - |
| 123 | `details/kernel_handlers/decompiled/sys_654.c` | 439372 | `54487b412bd02006b25b283b62b08572506412e27b301da53ebccf4ea58e1463` | - |
| 124 | `details/kernel_handlers/decompiled/sys_655.c` | 439230 | `540366cfb92bb67a43b178094fa9c7fbda38caddefb5a6a4a1494424b6a5c6a7` | - |
| 125 | `details/kernel_handlers/decompiled/sys_656.c` | 124350 | `eb7f59e7def70512a8232e312fd5eb519fe20044013ab767ecde5348e83f15ec` | - |
| 126 | `details/kernel_handlers/decompiled/sys_657.c` | 112704 | `163b7222a8d0609365804cd928b24ca33dee9c4b1c96bad35a8a24fa86161a63` | - |
| 127 | `details/kernel_handlers/decompiled/sys_658.c` | 249937 | `1c712be6f3e54cdd9e633c0b30c82a6edfdf2d906b7ac02a3b48ea554f945890` | - |
| 128 | `details/kernel_handlers/decompiled/sys_659.c` | 131788 | `df6c5110de8ef62df7d51b37d6393d1015348dc37b73aa55f9c5e10af6b100b3` | - |
| 129 | `details/kernel_handlers/decompiled/sys_660.c` | 129300 | `04d783f23005f19fd11aa51129374c527830d5e6e404fabb7125945d05845764` | - |
| 130 | `details/kernel_handlers/decompiled/sys_661.c` | 263607 | `c1e2273e4af23cdbc61ab246ed3dce3c34f12c3c54c6c9d68ae599bcc1215177` | - |
| 131 | `details/kernel_handlers/decompiled/sys_662.c` | 262335 | `f5fcc777834b60fabe7b0d31224832afe8263c368d23aa31da62acf6fcd9ecc5` | - |
| 132 | `details/kernel_handlers/decompiled/sys_663.c` | 262390 | `b7792c6f22b3038cd1be322afd0add18fd3c02708683e68ee185d1d6edb53f62` | - |
| 133 | `details/kernel_handlers/decompiled/sys_664.c` | 262227 | `81a069b4e2fdabf64f74ceea62ef62b0fcb428efda3aae6c421fa8a0cc6e94d4` | - |
| 134 | `details/kernel_handlers/decompiled/sys_665.c` | 263607 | `7de97c106201e0c18746fda21621577f72f8b2a69ea5961fb449d44e7bc1ac09` | - |
| 135 | `details/kernel_handlers/decompiled/sys_666.c` | 122295 | `30fdbcfc4dfb61a3d1b0ae7da9704a01edb0dc13db9940c6290d5a4b4e49c25d` | - |
| 136 | `details/kernel_handlers/decompiled/sys_667.c` | 62254 | `c49354120434afb3af9f0863e8e729c89c2e6629af94fe9560167585e1d2f690` | - |
| 137 | `details/kernel_handlers/decompiled/sys_668.c` | 18304 | `4b51117a69b3aaa2aa50a7854fb16f69029f892406a586029f36cadcb1fe5da5` | - |
| 138 | `details/kernel_handlers/decompiled/sys_669_deep.c` | 96815 | `365c2c1f4f3968a15eb3e906e18e980694318718635dcb4abaf907935ee631dd` | - |
| 139 | `details/kernel_handlers/decompiled/sys_670_deep.c` | 71383 | `f48606b11f79e25f5811cde7951d572cb245640465f2211dd4e65f3535ccc998` | - |
| 140 | `details/kernel_handlers/decompiled/sys_671.c` | 168454 | `63a15dfdd7cd32335947a013f9e0af32fabcdb62e2296d2be22f0cd4dccb6066` | - |
| 141 | `details/kernel_handlers/decompiled/sys_672.c` | 174140 | `9891ac8a0b387587d300fcc0b76fa538a98c443ac6cac9404f1db423f064d6b8` | - |
| 142 | `details/kernel_handlers/decompiled/sys_673.c` | 535998 | `9ce4c25d031232a2ff0fdd22897e93906c8e589f8ab2fcef3d05959678a8d857` | - |
| 143 | `details/kernel_handlers/decompiled/sys_674.c` | 136932 | `3e274578c60cd4b150607a80423ccab5218f25e9fbfbf938d73661d7a9500642` | - |
| 144 | `details/kernel_handlers/decompiled/sys_675.c` | 136124 | `48dfaffae3bb791512602178624a28aad9b2444077b68adea9e4e0ba606bd4d8` | - |
| 145 | `details/kernel_handlers/decompiled/sys_676.c` | 16499 | `268e5e5c7d63595e9f8f358a445dcc383bf90100a2112cab20785e2472f8133a` | - |
