patches/
========

Out-of-tree integration pieces that wire jz-crypto into other
projects. These live here (not upstream) until the integration
stabilizes — then some will be submitted as PRs to their home repos.

```
patches/
  mbedtls/
    install-alt.sh         # drop AES_ALT + CCM_ALT + GCM_ALT into an
                           # mbedtls source tree, flip the config flags,
                           # update CMakeLists. idempotent; run once per
                           # fresh mbedtls checkout.
  compy/
    0001-*.patch           # TLS ciphersuite preference (HW-accelerated
                           # ciphers listed first), explicit server-
                           # preference order, + per-handshake cipher
                           # log. apply with `git apply`.
```

Typical integration for a standalone raptor build
--------------------------------------------------

```sh
# 1. mbedtls: install the ALT hooks into the raptor .deps mbedtls source
sh jz-crypto/patches/mbedtls/install-alt.sh \
    $HOME/projects/thingino/raptor/.deps/mbedtls

# 2. compy: apply the TLS ciphersuite patch
cd $HOME/projects/thingino/compy
git apply $HOME/projects/thingino/jz-crypto/patches/compy/0001-*.patch

# 3. Force a rebuild of affected components
rm -rf $HOME/projects/thingino/raptor/.deps/mbedtls/build-cross
rm -rf $HOME/projects/thingino/raptor/.deps/compy/build-cross
rm -f  $HOME/projects/thingino/raptor/.deps/sysroot/usr/lib/libmbed* \
       $HOME/projects/thingino/raptor/.deps/sysroot/usr/lib/libcompy.*

# 4. Standard raptor build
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
- `gcm_alt: using hardware AES engine (/dev/aes fd=N)` (or `ccm_alt:`,
  `aes_alt:` depending on which cipher the client picked)
- Periodic `X HW ops, Y.YY MB through engine, Z SW small-record bypasses`
  — confirms the engine is doing work and shows the record-size split

All three AEAD paths (CBC, CCM, GCM) are now HW-accelerated. GCM uses
software GHASH (4-bit table) plus HW AES-CTR — typical CPU split
~15% rsd + 23% rvd on T20 @ 1080p3Mbps RTSPS.
