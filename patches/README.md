patches/
========

Out-of-tree integration pieces that wire jz-crypto into other
projects. These live here (not upstream) until the integration
stabilizes — then some will be submitted as PRs to their home repos.

```
patches/
  mbedtls/
    install-alt.sh         # drop AES_ALT + CCM_ALT into an mbedtls source tree,
                           # flip the config flags, update CMakeLists.
                           # idempotent; run once per fresh mbedtls checkout.
  compy/
    0001-*.patch           # TLS ciphersuite preference (HW-accelerated
                           # ciphers first) + per-handshake cipher log.
                           # apply with `git apply`.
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

- `ccm_alt: using hardware AES engine (/dev/aes fd=N)` — first HW op
- `compy_tls: TLSv1.3 / TLS1-3-AES-128-CCM-SHA256` — negotiated suite
- `ccm_alt: N HW ops, X.XX MB through engine, M SW small-record bypasses`
  — every 500 HW ops, confirms the engine is doing work and shows the
  record-size split

If the negotiated cipher is GCM instead of CCM, the client's TLS stack
doesn't prefer CCM. Currently GCM is software-only (GCM_ALT is TODO).
