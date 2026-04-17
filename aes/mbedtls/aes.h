/* Minimal mbedTLS aes.h stub for standalone ALT testing */
#ifndef MBEDTLS_AES_H
#define MBEDTLS_AES_H

#include <stdint.h>
#include <stddef.h>

#define MBEDTLS_AES_ALT
#define MBEDTLS_CIPHER_MODE_CBC
#define MBEDTLS_CIPHER_MODE_CTR
#define MBEDTLS_CIPHER_MODE_CFB
#define MBEDTLS_CIPHER_MODE_OFB
#define MBEDTLS_ERR_AES_INVALID_KEY_LENGTH   -0x0020
#define MBEDTLS_ERR_AES_INVALID_INPUT_LENGTH -0x0022
#define MBEDTLS_AES_ENCRYPT 1
#define MBEDTLS_AES_DECRYPT 0

#include "aes_alt.h"

void mbedtls_aes_init(mbedtls_aes_context *ctx);
void mbedtls_aes_free(mbedtls_aes_context *ctx);
int mbedtls_aes_setkey_enc(mbedtls_aes_context *ctx,
                           const unsigned char *key, unsigned int keybits);
int mbedtls_aes_setkey_dec(mbedtls_aes_context *ctx,
                           const unsigned char *key, unsigned int keybits);
int mbedtls_aes_crypt_ecb(mbedtls_aes_context *ctx, int mode,
                          const unsigned char input[16],
                          unsigned char output[16]);
int mbedtls_aes_crypt_cbc(mbedtls_aes_context *ctx, int mode,
                          size_t length, unsigned char iv[16],
                          const unsigned char *input,
                          unsigned char *output);
int mbedtls_aes_crypt_ctr(mbedtls_aes_context *ctx, size_t length,
                          size_t *nc_off, unsigned char nonce_counter[16],
                          unsigned char stream_block[16],
                          const unsigned char *input,
                          unsigned char *output);
int mbedtls_aes_crypt_cfb128(mbedtls_aes_context *ctx, int mode,
                             size_t length, size_t *iv_off,
                             unsigned char iv[16],
                             const unsigned char *input,
                             unsigned char *output);
int mbedtls_aes_crypt_cfb8(mbedtls_aes_context *ctx, int mode,
                           size_t length, unsigned char iv[16],
                           const unsigned char *input,
                           unsigned char *output);
int mbedtls_aes_crypt_ofb(mbedtls_aes_context *ctx, size_t length,
                          size_t *iv_off, unsigned char iv[16],
                          const unsigned char *input,
                          unsigned char *output);
int mbedtls_internal_aes_encrypt(mbedtls_aes_context *ctx,
                                 const unsigned char input[16],
                                 unsigned char output[16]);
int mbedtls_internal_aes_decrypt(mbedtls_aes_context *ctx,
                                 const unsigned char input[16],
                                 unsigned char output[16]);

#endif /* MBEDTLS_AES_H */
