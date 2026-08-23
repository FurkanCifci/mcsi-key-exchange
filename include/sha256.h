/* SHA-256 and HMAC-SHA-256. */
#ifndef MCSI_SHA256_H
#define MCSI_SHA256_H

#include <stddef.h>
#include <stdint.h>

#define SHA256_DIGEST_LEN 32
#define SHA256_BLOCK_LEN  64

typedef struct {
    uint32_t h[8];
    uint8_t  buf[SHA256_BLOCK_LEN];
    size_t   buflen;
    uint64_t total;
} sha256_ctx;

void mcsi_sha256_init(sha256_ctx *c);
void mcsi_sha256_update(sha256_ctx *c, const uint8_t *in, size_t len);
void mcsi_sha256_final(uint8_t out[SHA256_DIGEST_LEN], sha256_ctx *c);
void mcsi_sha256(uint8_t out[SHA256_DIGEST_LEN], const uint8_t *in, size_t len);

void mcsi_hmac_sha256(uint8_t out[SHA256_DIGEST_LEN],
                      const uint8_t *key, size_t keylen,
                      const uint8_t *msg, size_t msglen);

#endif
