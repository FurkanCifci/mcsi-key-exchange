/* The hash based authenticated encryption of Section 3.4 of the paper:
 * a SHA-256 counter mode keystream, exclusive-ored with the message, and an
 * HMAC-SHA-256 tag over the nonce, the associated data and the ciphertext.
 * Encrypt-then-MAC, so the composition theorem of Bellare and Namprempre
 * applies. */
#ifndef MCSI_AEAD_H
#define MCSI_AEAD_H

#include <stddef.h>
#include <stdint.h>

#define MCSI_KEY_LEN   16
#define MCSI_NONCE_LEN 16
#define MCSI_TAG_LEN   16

/* out must hold msglen + MCSI_TAG_LEN bytes. */
void mcsi_aead_encrypt(uint8_t *out,
                       const uint8_t key[MCSI_KEY_LEN],
                       const uint8_t nonce[MCSI_NONCE_LEN],
                       const uint8_t *ad, size_t adlen,
                       const uint8_t *msg, size_t msglen);

/* Returns 1 and writes ctlen - MCSI_TAG_LEN bytes on success, 0 on rejection. */
int mcsi_aead_decrypt(uint8_t *out,
                      const uint8_t key[MCSI_KEY_LEN],
                      const uint8_t nonce[MCSI_NONCE_LEN],
                      const uint8_t *ad, size_t adlen,
                      const uint8_t *ct, size_t ctlen);

#endif
