#pragma once
// Linux shim: CommonCrypto digests over OpenSSL
#include <stdint.h>
#include <stddef.h>
#include <openssl/sha.h>
typedef uint32_t CC_LONG;
#define CC_SHA1_DIGEST_LENGTH 20
#define CC_SHA256_DIGEST_LENGTH 32
#define CC_SHA384_DIGEST_LENGTH 48
static inline unsigned char *CC_SHA1(const void *d, CC_LONG n, unsigned char *md) { return SHA1(d, n, md); }
static inline unsigned char *CC_SHA256(const void *d, CC_LONG n, unsigned char *md) { return SHA256(d, n, md); }
static inline unsigned char *CC_SHA384(const void *d, CC_LONG n, unsigned char *md) { return SHA384(d, n, md); }
