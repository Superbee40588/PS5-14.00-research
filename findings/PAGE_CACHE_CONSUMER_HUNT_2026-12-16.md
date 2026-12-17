# Page-cache escalation hunt - 2026-12-16

Offline consumer search for CVE-2026-127748 (1-byte page-cache shift via
sendfile + TCP urgent data). Primitive is confirmed on 14.00; the question
is whether any readable non-SELF file is consumed by a more privileged
process.

Structural bound: the WebContent jail sees the system asset tree
(`<random>/common` = font2 lib cert font, `<random>/common_ex` = font2 lib).
Every code/IL container there is SELF (`54 14 f5 ee`), and there is no
JSON/config/startup script in the tree. The only non-SELF regular files are
fonts and certs (plus media outside the tree).

## Ranked targets

1. `<app>/common/font/SST-Roman.otf` and the other SST/SCE/SIE fonts.
   Plaintext OTF, readable, sendfile-able (size 0x154e8, confirmed shift at
   0x54e8). Consumers: WebKit family processes and VSH ShellUI via
   libSceVshFreeType/HarfBuzz. Effect: scrambled table directory/CFF stream;
   reference FreeType fails closed. Only a parser bug in the privileged
   consumer turns this into code execution.
2. `<app>/common/cert/CA_LIST.cer` - system CA list, plainness unverified.
   Consumed by WebKit network process (libcurl/LibreSSL) and system SSL
   clients. A shifted DER length could give a malformed CA list; LibreSSL
   is strict and fail-closed. Best config-shaped target, worst evidence.
3. `<app>/common/font2/SIE-EmojiStyle-PS5.ttf`, `DFHEI5-SONY2022.ttf` -
   plain by extension/analogy, same font-parser ceiling, better lazy
   re-open timing for attacker-influenced text.
4. `/av_contents/{photo,extra,sdr,video}/**` captures - plaintext, and
   `/av_contents` is a nullfs view of `user/av_contents`, so page cache is
   genuinely shared with Media Gallery. But the shift lands in compressed
   payload/CRC, not headers; at best an image/clip DoS.
5-7. Files under `/user/system/webkit/{webbrowser,shell}` and
   `common_ex/font2` - no inventory, no plaintext/readability evidence.

## Dead ends

- Managed .NET assemblies (`Sce.Vsh.*.dll.sprx`): SELF, compressed.
- All `libSce*.sprx` / `libkernel*.sprx`, `NKWebProcess.self`,
  `NKNetworkProcess.self`, `NKUIProcess.self`, `citroncore.elf`: SELF;
  the loader decrypts into anonymous memory, so page-cache bytes are not
  the executed image.
- `/user/home/<id>/savedata_prospero/**`: PFS images, XTS + per-block ICV.
- `/system_tmp/*.sock`: not regular files; WebContent connect is denied.
- `/dev/*` and `/dev/fd`: not page-cache targets.
- `/av_contents/content_tmp` and `/user/system/webkit/webbrowser`:
  writable, so the shift adds nothing over writing malformed bytes.

## Bottom line

Nothing in the corpus currently turns the shift into controlled code
execution. The decisive missing data are: the `CA_LIST.cer` bytes, whether
`/system/common` shares vnodes with the jail alias, and whether VSH
re-reads a font after WebContent runs.
