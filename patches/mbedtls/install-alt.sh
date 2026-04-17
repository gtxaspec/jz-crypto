#!/bin/sh
#
# install-alt.sh — drop jz-crypto's AES_ALT and CCM_ALT files into an
# mbedtls source tree and flip the MBEDTLS_*_ALT flags in config.h.
#
# Tested against mbedtls 3.6.x.
#
# Usage:  install-alt.sh <path/to/mbedtls/source>
#   or:   MBEDTLS_DIR=/path/to/mbedtls install-alt.sh
#
# Designed to be idempotent — safe to re-run.

set -eu

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
JZ_AES_DIR="$SCRIPT_DIR/../../aes"

MBEDTLS_DIR="${1:-${MBEDTLS_DIR:-}}"
if [ -z "$MBEDTLS_DIR" ]; then
	echo "usage: $0 <mbedtls-source-dir>" >&2
	exit 1
fi

if [ ! -f "$MBEDTLS_DIR/include/mbedtls/mbedtls_config.h" ]; then
	echo "error: $MBEDTLS_DIR does not look like an mbedtls tree" >&2
	exit 1
fi

CFGH="$MBEDTLS_DIR/include/mbedtls/mbedtls_config.h"
INCDIR="$MBEDTLS_DIR/include/mbedtls"
LIBDIR="$MBEDTLS_DIR/library"
CMAKE="$LIBDIR/CMakeLists.txt"

# 1. Enable the ALT flags. Leave alone if already enabled.
sed -i 's|^//#define MBEDTLS_AES_ALT\b|#define MBEDTLS_AES_ALT|' "$CFGH"
sed -i 's|^//#define MBEDTLS_CCM_ALT\b|#define MBEDTLS_CCM_ALT|' "$CFGH"
sed -i 's|^//#define MBEDTLS_GCM_ALT\b|#define MBEDTLS_GCM_ALT|' "$CFGH"

# 2. Drop in the ALT files.
install -m 0644 "$JZ_AES_DIR/aes_alt.h" "$INCDIR/aes_alt.h"
install -m 0644 "$JZ_AES_DIR/aes_alt.c" "$LIBDIR/aes_alt.c"
install -m 0644 "$JZ_AES_DIR/ccm_alt.h" "$INCDIR/ccm_alt.h"
install -m 0644 "$JZ_AES_DIR/ccm_alt.c" "$LIBDIR/ccm_alt.c"
install -m 0644 "$JZ_AES_DIR/gcm_alt.h" "$INCDIR/gcm_alt.h"
install -m 0644 "$JZ_AES_DIR/gcm_alt.c" "$LIBDIR/gcm_alt.c"

# 3. Add the ALT source files to the crypto build list. Idempotent:
#    skip if they're already there.
grep -q '    aes_alt\.c$' "$CMAKE" || \
	sed -i '/^set(src_crypto$/,/^)/{/    aes\.c$/a\    aes_alt.c
}' "$CMAKE"
grep -q '    ccm_alt\.c$' "$CMAKE" || \
	sed -i '/^set(src_crypto$/,/^)/{/    aes_alt\.c$/a\    ccm_alt.c
}' "$CMAKE"
grep -q '    gcm_alt\.c$' "$CMAKE" || \
	sed -i '/^set(src_crypto$/,/^)/{/    ccm_alt\.c$/a\    gcm_alt.c
}' "$CMAKE"

echo "Installed jz-crypto ALT hooks into $MBEDTLS_DIR"
echo "  MBEDTLS_AES_ALT : $(grep -c '^#define MBEDTLS_AES_ALT' "$CFGH")"
echo "  MBEDTLS_CCM_ALT : $(grep -c '^#define MBEDTLS_CCM_ALT' "$CFGH")"
echo "  MBEDTLS_GCM_ALT : $(grep -c '^#define MBEDTLS_GCM_ALT' "$CFGH")"
echo "  aes_alt.c in build : $(grep -c '^    aes_alt\.c' "$CMAKE")"
echo "  ccm_alt.c in build : $(grep -c '^    ccm_alt\.c' "$CMAKE")"
echo "  gcm_alt.c in build : $(grep -c '^    gcm_alt\.c' "$CMAKE")"
echo
echo "Now remove mbedtls build artifacts and rebuild:"
echo "  rm -rf $MBEDTLS_DIR/build-cross"
