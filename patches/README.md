patches/
========

Out-of-tree integration pieces that wire jz-crypto into other
projects. These live here until the integration stabilizes — then
some may be submitted as PRs to their home repos.

```
patches/
  mbedtls/
    install-alt.sh         # drop AES_ALT + CCM_ALT + GCM_ALT into an
                           # mbedtls source tree, flip the config flags,
                           # update CMakeLists. idempotent; run once per
                           # fresh mbedtls checkout.
```

Typical integration for a standalone raptor build
--------------------------------------------------

```sh
# 1. mbedtls: install the ALT hooks into the raptor .deps mbedtls source
sh jz-crypto/patches/mbedtls/install-alt.sh \
    $HOME/projects/thingino/raptor/.deps/mbedtls

# 2. Force a rebuild of affected components
rm -rf $HOME/projects/thingino/raptor/.deps/mbedtls/build-cross
rm -f  $HOME/projects/thingino/raptor/.deps/sysroot/usr/lib/libmbed*

# 3. Standard raptor build
cd $HOME/projects/thingino/raptor
./build-standalone.sh t20
```

On-device
---------

Load the jz-aes kernel module (built by `aes/Makefile`):

```sh
scp -O jz-aes.ko root@CAMERA:/tmp/
ssh root@CAMERA 'insmod /tmp/jz-aes.ko && ls /dev/aes'
```

Then run `rsd -d -f`. Look for:

- `compy_tls: TLSv1.3 / TLS1-3-AES-128-GCM-SHA256` — negotiated suite
  (or `CHACHA20-POLY1305-SHA256` if compy is configured to prefer
  ChaCha20 via its `Compy_TlsContext_set_cipher_preference` API).
- `gcm_alt: using hardware AES engine (/dev/aes fd=N)` (or `ccm_alt:`,
  `aes_alt:` depending on which cipher the client picked).
- Periodic `X HW ops, Y.YY MB through engine, Z SW small-record bypasses`
  — confirms the engine is doing work and shows the record-size split.

All three AEAD paths (CBC, CCM, GCM) are HW-accelerated. GCM uses
software GHASH (4-bit table) plus HW AES-CTR.
