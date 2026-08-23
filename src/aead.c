#include <string.h>

#include "aead.h"
#include "ct.h"
#include "sha256.h"

static void subkeys(uint8_t ke[16], uint8_t km[16], const uint8_t key[MCSI_KEY_LEN])
{
    uint8_t d[SHA256_DIGEST_LEN];
    mcsi_sha256(d, key, MCSI_KEY_LEN);
    memcpy(ke, d, 16);
    memcpy(km, d + 16, 16);
}

static void keystream(uint8_t *out, size_t len,
                      const uint8_t ke[16], const uint8_t nonce[MCSI_NONCE_LEN])
{
    uint32_t i = 0;
    while (len) {
        uint8_t in[16 + MCSI_NONCE_LEN + 4], blk[SHA256_DIGEST_LEN];
        memcpy(in, ke, 16);
        memcpy(in + 16, nonce, MCSI_NONCE_LEN);
        in[16 + MCSI_NONCE_LEN + 0] = (uint8_t)(i >> 24);
        in[16 + MCSI_NONCE_LEN + 1] = (uint8_t)(i >> 16);
        in[16 + MCSI_NONCE_LEN + 2] = (uint8_t)(i >> 8);
        in[16 + MCSI_NONCE_LEN + 3] = (uint8_t)(i);
        mcsi_sha256(blk, in, sizeof in);
        size_t n = len < SHA256_DIGEST_LEN ? len : SHA256_DIGEST_LEN;
        memcpy(out, blk, n);
        out += n; len -= n; i++;
    }
}

static void tag_of(uint8_t tag[MCSI_TAG_LEN], const uint8_t km[16],
                   const uint8_t nonce[MCSI_NONCE_LEN],
                   const uint8_t *ad, size_t adlen,
                   const uint8_t *c0, size_t c0len)
{
    /* HMAC over nonce || ad || c0 */
    size_t n = MCSI_NONCE_LEN + adlen + c0len;
    uint8_t stackbuf[1024];
    uint8_t *buf = stackbuf;
    if (n > sizeof stackbuf) return;      /* our messages are far smaller */
    memcpy(buf, nonce, MCSI_NONCE_LEN);
    memcpy(buf + MCSI_NONCE_LEN, ad, adlen);
    memcpy(buf + MCSI_NONCE_LEN + adlen, c0, c0len);
    uint8_t full[SHA256_DIGEST_LEN];
    mcsi_hmac_sha256(full, km, 16, buf, n);
    memcpy(tag, full, MCSI_TAG_LEN);
}

void mcsi_aead_encrypt(uint8_t *out, const uint8_t key[MCSI_KEY_LEN],
                       const uint8_t nonce[MCSI_NONCE_LEN],
                       const uint8_t *ad, size_t adlen,
                       const uint8_t *msg, size_t msglen)
{
    uint8_t ke[16], km[16];
    subkeys(ke, km, key);
    uint8_t ks[256];
    keystream(ks, msglen, ke, nonce);
    for (size_t i = 0; i < msglen; i++)
        out[i] = msg[i] ^ ks[i];
    tag_of(out + msglen, km, nonce, ad, adlen, out, msglen);
}

int mcsi_aead_decrypt(uint8_t *out, const uint8_t key[MCSI_KEY_LEN],
                      const uint8_t nonce[MCSI_NONCE_LEN],
                      const uint8_t *ad, size_t adlen,
                      const uint8_t *ct, size_t ctlen)
{
    if (ctlen < MCSI_TAG_LEN) return 0;
    size_t msglen = ctlen - MCSI_TAG_LEN;
    uint8_t ke[16], km[16];
    subkeys(ke, km, key);
    uint8_t expect[MCSI_TAG_LEN];
    tag_of(expect, km, nonce, ad, adlen, ct, msglen);
    uint8_t diff = 0;
    for (size_t i = 0; i < MCSI_TAG_LEN; i++)
        diff |= expect[i] ^ ct[msglen + i];
    /* whether the tag matched is public: the peer learns it either way */
    MCSI_DECLASSIFY(&diff, sizeof diff);
    if (diff) return 0;
    uint8_t ks[256];
    keystream(ks, msglen, ke, nonce);
    for (size_t i = 0; i < msglen; i++)
        out[i] = ct[i] ^ ks[i];
    return 1;
}
