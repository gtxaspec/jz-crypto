jz-hash
=======

Kernel driver for the Ingenic T-series hash engine (MD5 / SHA-1 /
SHA-224 / SHA-256 / SHA-384 / SHA-512), with a matching mbedTLS
`SHA256_ALT` implementation (planned).

Status
------

**Driver rewritten from T33 vendor baseline.** Builds cleanly on T23
and T31 kernel 3.10. Covers the full T-series range with `CONFIG_SOC_*`
branching for register layout and kernel-version compat for the
completion + DMA APIs.

Hardware coverage:
- **T10/T20**: no hash engine — driver refuses to build with `#error`
- **T21, T23, T30, T31, T40, T41**: PRJ007 register layout
- **T32, T33**: PRJ008 register layout (HSDI/HSDO shifted, HSBNUM added)

Features:
- `/dev/hash` miscdevice, per-fd sessions (multiple opens OK)
- Algorithms: MD5, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512
- **IOCTL_HASH_DO** — one-shot atomic `init+update+final` in a single
  syscall. The main API; safe for concurrent users.
- **IOCTL_HASH_INIT/UPDATE/FINAL** — incremental digest for streaming
  (TLS HMAC style). Lock held across the sequence; released on FINAL
  or when the owning fd is closed (crash-safe).
- Noncoherent DMA with explicit sync (2-3× faster than coherent on MIPS)
- Write-1-to-clear IRQ handling, returns `IRQ_HANDLED`/`IRQ_NONE` properly
- `wait_for_completion_killable_timeout` — responsive to SIGKILL, not a
  1000-iteration retry loop like the vendor driver

Build
-----

```sh
# against a built thingino-firmware kernel tree
make KDIR=/path/to/output/master/<board>/build/linux-<sha> \
     CROSS=/path/to/output/master/<board>/host/bin/mipsel-linux-
```

Against the T23 test device:

```sh
BOARD=jooan_w8u_t23n_sc2336_atbm6132u-3.10.14-uclibc
OUT=~/projects/thingino/thingino-firmware/output/master/$BOARD
make KDIR=$OUT/build/linux-* CROSS=$OUT/host/bin/mipsel-linux-
```

TODO
----

- [ ] `sha256_alt.c` — mbedTLS `SHA256_ALT` that backs
      `mbedtls_sha256_{starts,update,finish}` via IOCTL_HASH_DO
- [ ] `sha1_alt.c` — same pattern for SHA-1
- [ ] `test_hash.c` — NIST vector roundtrip vs mbedTLS software,
      concurrent sessions, throughput bench
- [ ] Deploy-to-device integration in Makefile (like jz-aes has)
- [ ] Benchmark on T21/T23/T31/T32/T40/T41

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
