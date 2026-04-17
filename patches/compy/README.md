compy patches
=============

`0001-tls-ciphersuite-preference-and-handshake-log.patch`

Adds to `compy/src/crypto/mbedtls.c`:

1. Server-side ciphersuite preference list via `mbedtls_ssl_conf_ciphersuites`.
   CBC-SHA256 and CCM suites first (both hardware-accelerated via
   aes_alt / ccm_alt), then GCM as software fallback. Covers TLS 1.2
   and TLS 1.3. Server still honors client preference per RFC 5246 —
   this is an allow-list with a hint.

2. Single-line `compy_tls: TLSv1.x / SUITE` log on stderr after each
   handshake. Matches the `aes_alt:` and `ccm_alt:` log format so all
   TLS-path observability is consistent in one terminal.

Apply:

```sh
cd path/to/compy
git apply /path/to/jz-crypto/patches/compy/0001-*.patch
```

The patch applies cleanly against compy @ `10d87b1` (current main).
