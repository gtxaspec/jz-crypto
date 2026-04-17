/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later */
/*
 * mbedTLS CCM ALT — Ingenic JZ hardware acceleration.
 *
 * Replaces mbedtls_ccm_context when MBEDTLS_CCM_ALT is defined.
 * The hardware-accelerated path lives in ccm_alt.c; the context
 * just holds the round-trip state needed by AES-128/192/256-CCM.
 */
#ifndef MBEDTLS_CCM_ALT_H
#define MBEDTLS_CCM_ALT_H

#include <stdint.h>
#include "mbedtls/aes.h"

typedef struct mbedtls_ccm_context {
    /* Software AES context — used for small records where the ioctl
     * round-trip is more expensive than just computing the AES in CPU,
     * and for the single-block Ctr_0 encryption. */
    mbedtls_aes_context aes_sw;

    /* Raw AES key packed as big-endian 32-bit words, the layout the
     * jz-aes driver writes into AES_ASKY. 8 words covers AES-256. */
    uint32_t hw_key[8];
    int      keybits;      /* 128 / 192 / 256 */
    int      have_key;
} mbedtls_ccm_context;

#endif /* MBEDTLS_CCM_ALT_H */
