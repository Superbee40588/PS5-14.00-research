# PS5 update PUP inspection - 2026-12-14

File: `C:\Users\benso\Downloads\PS5SYS_CRC[44830366]_PS5UPDATE.PUP`
SHA-256 `1eb4b18451e0f064fc23b5bd4c95cae7f6489f9ad1148b5dfb0d66452a108ebc`
(verified locally, matches the supplied hash), 1,260,600,832 bytes.

## Structure measured (tools/pup_inspect.py)

| Field | Value |
|---|---|
| Outer | `SLB2` v3, flags 0x10000, entries 1, blocks 0x25919f (= size/512) |
| Entry 0 | offset 0x400, size 0x4b2339d5, name `PS5UPDATE1.PUP` |
| Inner magic | `0xEEF51454` (PS5 PUP) |
| Inner header | +0x04 `0x32010110`, +0x08 `4`, header_size `0x5B0`, hash_table `0xDE0` |
| Payload entropy | 7.997 bits/byte at +0x1000 -> AES ciphertext |

## Why there is no offline decrypter

From the project's own PUP worklog (`ps5-kernel-qemu-main/worklog_full_history.md`):

- L0 (PBKDF2-HMAC-SHA256, 16 bytes) is public; the **L1 PUP container key is
  not public** - it is held by the console's security processor (Titania) and
  is requested through the `encsrv_decrypt_header` ioctl (`0xC0184402`,
  type 1).
- The only working route used by this project is a jailbroken console
  (`/dev/pup_update0`) decrypting the entries; the pup14 tooling in the corpus
  did that on a **13.60** console for a 14.10 recovery PUP.
- Even after outer decryption the extracted `kernel.bin` was opaque: inner
  kernel/userland SELF layers use per-firmware keys that are not public.

The 14.00 bench has only sandboxed WebContent code execution (uid 1), so
`/dev/pup_update0` is not reachable from it, and no key material exists in the
workspace.

## Deliverable

`ps5-1400-bench/tools/pup_inspect.py` - read-only structural inspector:
parses the SLB2 header/entry table, the plaintext inner PUP header, entropy,
and can extract the (still encrypted) inner PUP blob for a future console-side
decrypt run. It deliberately contains no key handling and cannot decrypt.

## Plaintext search (the "at least try" pass)

Scanned the inner PUP region: entropy per 0x200 block is 7.5-7.66 from the
first block onward (AES-ciphertext range for 512-byte samples), no zero runs
>= 8, and every printable run is a random-looking 6-9 byte coincidence - no
segment table, no hashes, no strings. The only plaintext in the whole inner
PUP is the 16-byte header. There is nothing to decrypt without the key.

