/* Minimal stub */
#ifndef MBEDTLS_PLATFORM_UTIL_H
#define MBEDTLS_PLATFORM_UTIL_H
#include <string.h>
#define mbedtls_platform_zeroize(p, n) memset(p, 0, n)
#endif
