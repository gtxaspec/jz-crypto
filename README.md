jz-crypto
=========

Out-of-tree kernel modules for Ingenic T-series hardware crypto engines,
with matching mbedTLS `*_ALT` implementations.

Two separate kernel modules:

| Module   | Hardware      | Algorithms                       | Status |
|----------|---------------|----------------------------------|--------|
| jz-aes   | AES engine    | AES-128/192/256 ECB/CBC          | Tested on T31 (from earlier jz-aes work) |
| jz-hash  | Hash engine   | MD5, SHA-1, SHA-224/256/384/512  | Baseline from T33 vendor driver — needs porting to cover T10–T41 |

The engines are physically separate hardware blocks (separate base
addresses, IRQs, clocks), so they are intentionally separate kernel
modules. Load one without the other.

Layout
------

```
aes/      AES kernel module + AES_ALT
hash/     Hash kernel module + SHA_ALT (SHA_ALT not yet written)
common/   Shared kernel-version compat (not yet populated)
```

Build
-----

```sh
make            # builds both modules
make aes        # just AES
make hash       # just hash
make clean
```

Each subdir Makefile takes standard overrides:

```sh
make KDIR=/path/to/kernel CROSS=mipsel-linux- ARCH=mips
```

Status
------

- **aes/**: imported unchanged from the standalone `jz-aes` repo. Tested &
  working on T31 at 14.5 MB/s CBC encrypt, 21.1 MB/s CBC decrypt. Hardware
  AES was slower than mbedTLS software AES on T31 due to per-record
  syscall + byte-swap + DMA-sync overhead — but on T20 (430 MHz) the
  calculus flips: software AES is the bottleneck there. See `aes/README`.

- **hash/**: vendor T33 driver imported as-is as the starting point. Not
  yet ported across the SoC range. TODO:
  1. Merge kernel-version compat from T31 (3.10), T40 (4.4.94), add 5.15
  2. Keep PRJ007/PRJ008 register branches (already in vendor header)
  3. Expose incremental digest ioctl (`{init,update,final}`) — vendor
     only supports one-shot, but TLS HMAC needs streaming
  4. Write `sha256_alt.c` that backs mbedTLS `mbedtls_sha256_{starts,update,finish}`
  5. Benchmark — biggest expected win is T20–T31 where software SHA is slow

Motivation
----------

T-series SoCs without hardware AES/SHA extensions (all of them, really —
Ingenic XBurst has no ARMv8 Crypto ext equivalent) rely on mbedTLS
software crypto for TLS. On a 430 MHz MIPS (T20) this caps RTSPS
throughput around 440 KB/s — far below what the CPU would otherwise
sustain for video streaming. Dedicated hardware blocks exist on the SoC
for both AES and hash; combined, they should restore practical RTSPS at
30 fps.
