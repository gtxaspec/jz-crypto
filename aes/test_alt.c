/*
 * Test the mbedTLS AES ALT implementation against NIST vectors.
 * Verifies both software ECB and hardware-accelerated CBC paths.
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <sys/time.h>
#include "mbedtls/aes.h"

static void hexdump(const char *label, const unsigned char *buf, int len)
{
    printf("  %-8s", label);
    for (int i = 0; i < len; i++) printf("%02x", buf[i]);
    printf("\n");
}

static int failures = 0;

static void check(const char *name, const unsigned char *got,
                  const unsigned char *want, int len)
{
    if (memcmp(got, want, len) == 0) {
        printf("PASS: %s\n", name);
    } else {
        printf("FAIL: %s\n", name);
        hexdump("got:", got, len);
        hexdump("want:", want, len);
        failures++;
    }
}

/* NIST FIPS 197 Appendix B — AES-128-ECB */
static int test_ecb_nist(void)
{
    const unsigned char key[16] = {
        0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,
        0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c
    };
    const unsigned char plain[16] = {
        0x32,0x43,0xf6,0xa8,0x88,0x5a,0x30,0x8d,
        0x31,0x31,0x98,0xa2,0xe0,0x37,0x07,0x34
    };
    const unsigned char expect[16] = {
        0x39,0x25,0x84,0x1d,0x02,0xdc,0x09,0xfb,
        0xdc,0x11,0x85,0x97,0x19,0x6a,0x0b,0x32
    };
    unsigned char cipher[16], decrypted[16];
    mbedtls_aes_context ctx;

    mbedtls_aes_init(&ctx);
    mbedtls_aes_setkey_enc(&ctx, key, 128);
    mbedtls_aes_crypt_ecb(&ctx, MBEDTLS_AES_ENCRYPT, plain, cipher);
    check("ECB-128 encrypt (NIST FIPS 197 B)", cipher, expect, 16);

    mbedtls_aes_setkey_dec(&ctx, key, 128);
    mbedtls_aes_crypt_ecb(&ctx, MBEDTLS_AES_DECRYPT, cipher, decrypted);
    check("ECB-128 decrypt (NIST FIPS 197 B)", decrypted, plain, 16);

    mbedtls_aes_free(&ctx);
    return 0;
}

/* NIST SP 800-38A — AES-128-CBC test vectors */
static int test_cbc_nist(void)
{
    const unsigned char key[16] = {
        0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,
        0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c
    };
    const unsigned char iv_orig[16] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
        0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
    };
    /* 4 blocks = 64 bytes */
    const unsigned char plain[64] = {
        0x6b,0xc1,0xbe,0xe2,0x2e,0x40,0x9f,0x96,
        0xe9,0x3d,0x7e,0x11,0x73,0x93,0x17,0x2a,
        0xae,0x2d,0x8a,0x57,0x1e,0x03,0xac,0x9c,
        0x9e,0xb7,0x6f,0xac,0x45,0xaf,0x8e,0x51,
        0x30,0xc8,0x1c,0x46,0xa3,0x5c,0xe4,0x11,
        0xe5,0xfb,0xc1,0x19,0x1a,0x0a,0x52,0xef,
        0xf6,0x9f,0x24,0x45,0xdf,0x4f,0x9b,0x17,
        0xad,0x2b,0x41,0x7b,0xe6,0x6c,0x37,0x10,
    };
    const unsigned char expect[64] = {
        0x76,0x49,0xab,0xac,0x81,0x19,0xb2,0x46,
        0xce,0xe9,0x8e,0x9b,0x12,0xe9,0x19,0x7d,
        0x50,0x86,0xcb,0x9b,0x50,0x72,0x19,0xee,
        0x95,0xdb,0x11,0x3a,0x91,0x76,0x78,0xb2,
        0x73,0xbe,0xd6,0xb8,0xe3,0xc1,0x74,0x3b,
        0x71,0x16,0xe6,0x9e,0x22,0x22,0x95,0x16,
        0x3f,0xf1,0xca,0xa1,0x68,0x1f,0xac,0x09,
        0x12,0x0e,0xca,0x30,0x75,0x86,0xe1,0xa7,
    };
    unsigned char cipher[64], decrypted[64], iv[16];
    mbedtls_aes_context ctx;

    /* Encrypt */
    mbedtls_aes_init(&ctx);
    mbedtls_aes_setkey_enc(&ctx, key, 128);
    memcpy(iv, iv_orig, 16);
    mbedtls_aes_crypt_cbc(&ctx, MBEDTLS_AES_ENCRYPT, 64, iv, plain, cipher);
    check("CBC-128 encrypt (NIST SP 800-38A)", cipher, expect, 64);

    /* Decrypt */
    mbedtls_aes_setkey_dec(&ctx, key, 128);
    memcpy(iv, iv_orig, 16);
    mbedtls_aes_crypt_cbc(&ctx, MBEDTLS_AES_DECRYPT, 64, iv, cipher, decrypted);
    check("CBC-128 decrypt (NIST SP 800-38A)", decrypted, plain, 64);

    mbedtls_aes_free(&ctx);
    return 0;
}

/* Large CBC benchmark — measures hardware vs software throughput */
static void bench_cbc(int use_hw)
{
    const int len = 256 * 1024;  /* 256KB */
    unsigned char key[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
    unsigned char *plain, *cipher, *check_buf, iv[16];
    struct timeval t0, t1;
    long us;
    mbedtls_aes_context ctx;

    plain = malloc(len);
    cipher = malloc(len);
    check_buf = malloc(len);
    if (!plain || !cipher || !check_buf) return;

    srand(42);
    for (int i = 0; i < len; i++) plain[i] = rand() & 0xff;

    mbedtls_aes_init(&ctx);
    mbedtls_aes_setkey_enc(&ctx, key, 128);

    if (!use_hw)
        ctx.has_hw = 0;  /* force software path */

    /* Encrypt */
    memset(iv, 0, 16);
    gettimeofday(&t0, NULL);
    mbedtls_aes_crypt_cbc(&ctx, MBEDTLS_AES_ENCRYPT, len, iv, plain, cipher);
    gettimeofday(&t1, NULL);
    us = (t1.tv_sec - t0.tv_sec) * 1000000L + t1.tv_usec - t0.tv_usec;
    printf("  CBC encrypt %dKB (%s): %ld us = %.1f MB/s\n",
           len/1024, use_hw ? "hardware" : "software",
           us, (double)len / us);

    /* Decrypt */
    memset(iv, 0, 16);
    gettimeofday(&t0, NULL);
    mbedtls_aes_crypt_cbc(&ctx, MBEDTLS_AES_DECRYPT, len, iv, cipher, check_buf);
    gettimeofday(&t1, NULL);
    us = (t1.tv_sec - t0.tv_sec) * 1000000L + t1.tv_usec - t0.tv_usec;
    printf("  CBC decrypt %dKB (%s): %ld us = %.1f MB/s\n",
           len/1024, use_hw ? "hardware" : "software",
           us, (double)len / us);

    if (memcmp(check_buf, plain, len) != 0) {
        printf("  FAIL: roundtrip mismatch!\n");
        failures++;
    } else {
        printf("  PASS: roundtrip OK\n");
    }

    mbedtls_aes_free(&ctx);
    free(plain);
    free(cipher);
    free(check_buf);
}

int main(void)
{
    printf("=== NIST vector tests (software AES) ===\n");
    test_ecb_nist();

    printf("\n=== NIST CBC vector test (hardware path) ===\n");
    test_cbc_nist();

    printf("\n=== Throughput comparison ===\n");
    printf("Software:\n");
    bench_cbc(0);
    printf("Hardware:\n");
    bench_cbc(1);

    printf("\n%s\n", failures ? "SOME TESTS FAILED" : "ALL TESTS PASSED");
    return failures ? 1 : 0;
}
