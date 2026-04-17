compy patches
=============

`0001-tls-ciphersuite-preference-and-handshake-log.patch`

Adds to `compy/src/crypto/mbedtls.c`:

1. Server-side ciphersuite preference list via `mbedtls_ssl_conf_ciphersuites`.
   CBC-SHA256, CCM and GCM suites all hardware-accelerated via
   aes_alt / ccm_alt / gcm_alt. Covers TLS 1.2 and TLS 1.3.

2. Explicit `mbedtls_ssl_conf_preference_order(SERVER)` call so the
   TLS 1.2 server picks from its own preference order rather than the
   client's. (TLS 1.3 cipher selection in mbedtls 3.x uses a separate
   code path that may not honor this; empirically TLS 1.3 clients like
   GnuTLS still end up on GCM — which is fine since GCM is HW-accel.)

3. Single-line `compy_tls: TLSv1.x / SUITE` log on stderr after each
   handshake. Matches the `aes_alt:`, `ccm_alt:`, `gcm_alt:` log format
   so all TLS-path observability is consistent in one terminal.

Apply:

```sh
cd path/to/compy
git apply /path/to/jz-crypto/patches/compy/0001-*.patch
```

The patch applies cleanly against compy @ `10d87b1` (current main).
