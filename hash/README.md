jz-hash
=======

Kernel driver for the Ingenic T-series hash engine (MD5 / SHA-1 /
SHA-224 / SHA-256 / SHA-384 / SHA-512), with a matching mbedTLS
`SHA256_ALT` implementation (planned).

Status
------

**Imported baseline** — the `.c` and `.h` here are the T33 vendor sample
driver copied verbatim. It is **not yet** a unified T10–T41 driver.

What the T33 driver already has:
- `CONFIG_SOC_PRJ007` / `CONFIG_SOC_PRJ008` register-layout switch,
  covers T32/T33 (PRJ008) and the older block used by T10–T31/T40/T41
  (PRJ007).
- PDMA chunked mode with `final_flag` / `init_flag` — the exact shape
  needed for TLS-HMAC streaming. Most other vendor drivers only support
  one-shot.
- miscdevice ioctl interface (`/dev/jz-hash`), per-fd session state.

Porting work TODO (same pattern as jz-aes):
- [ ] Kernel-version compat: merge T31 (3.10), T40 (4.4.94), add 5.15
- [ ] IRQ/DMA binding macros across kernel versions
- [ ] Expose incremental digest ioctl (`init`, `update`, `final`) cleanly
- [ ] Buildroot/thingino integration
- [ ] `sha256_alt.c` for mbedTLS (+ optionally sha1_alt)
- [ ] Test program (roundtrip vs software, concurrent sessions, throughput)
- [ ] Benchmark on T20, T23, T31, T32, T40, T41

Hardware register layout (from T33 vendor header)
-------------------------------------------------

PRJ007 (T10–T31, T40, T41):

| Offset | Register | Purpose |
|--------|----------|---------|
| 0x00   | HSCR     | control |
| 0x04   | HSSR     | status |
| 0x08   | HSINTM   | interrupt mask |
| 0x0C   | HSSA     | DMA source address |
| 0x10   | HSTC     | transfer count |
| 0x14   | HSDI     | data input |
| 0x18   | HSDO     | data output |
| 0x1C   | HSCG     | clock gate |

PRJ008 (T32, T33): shifts HSDI/HSDO/HSCG by one word, adds HSBNUM at
0x14 (block number).

Digest output round count (words written to HSDO):

| Algorithm | Words |
|-----------|-------|
| MD5       | 4     |
| SHA-1     | 5     |
| SHA-224   | 7     |
| SHA-256   | 8     |
| SHA-384   | 12    |
| SHA-512   | 16    |

Input must be padded to 512 bits (MD5/SHA-1/SHA-224/SHA-256) or 1024
bits (SHA-384/SHA-512). Vendor driver rejects unpadded.
