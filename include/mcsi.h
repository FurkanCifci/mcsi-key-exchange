/* MCSI: a masked commutative supersingular isogeny key exchange.
 *
 * This header is the whole public interface.  The three per-session steps
 * follow Algorithm 3 of the paper; the cached per-peer context follows
 * Algorithm 2.
 *
 *   Alice                                 Bob
 *   mcsi_peer_ctx(...)                    mcsi_peer_ctx(...)     (once per peer)
 *   mcsi_init(ctx, &st, m1)  --- m1 -->
 *                                         mcsi_resp(ctx, m1, key, m2)
 *                            <-- m2 ---
 *   mcsi_fin(ctx, &st, m2, key)
 */
#ifndef MCSI_MCSI_H
#define MCSI_MCSI_H

#include <stdint.h>
#include <stddef.h>

#include "csidh.h"
#include "aead.h"

#define MCSI_PUBLIC_BYTES  FP_BYTES                                   /* 64  */
#define MCSI_MSG_BYTES     (MCSI_NONCE_LEN + FP_BYTES + MCSI_TAG_LEN) /* 96  */
#define MCSI_SESSION_KEY_BYTES 32

typedef struct {
    csidh_private sk;
    csidh_public  pk;
} mcsi_keypair;

typedef struct {
    csidh_private sk_self;
    csidh_public  pk_self;
    csidh_public  pk_peer;
    csidh_public  z_ss;
    uint8_t k_out[MCSI_KEY_LEN];
    uint8_t k_in[MCSI_KEY_LEN];
} mcsi_ctx;

typedef struct {
    csidh_private u;
    uint8_t m1[MCSI_MSG_BYTES];
} mcsi_state;

void mcsi_keygen(mcsi_keypair *kp);

/* Returns 1 on success, 0 if the peer's public key fails validation. */
int mcsi_peer_ctx(mcsi_ctx *ctx, const mcsi_keypair *self,
                  const csidh_public *pk_peer);

void mcsi_init(const mcsi_ctx *ctx, mcsi_state *st,
               uint8_t m1[MCSI_MSG_BYTES]);

int  mcsi_resp(const mcsi_ctx *ctx, const uint8_t m1[MCSI_MSG_BYTES],
               uint8_t key[MCSI_SESSION_KEY_BYTES],
               uint8_t m2[MCSI_MSG_BYTES]);

/* The same two steps with the ephemeral secret and the nonce supplied by the
 * caller.  These exist so that known-answer vectors can be reproduced; a
 * deployment should call mcsi_init and mcsi_resp, which sample both. */
void mcsi_init_with(const mcsi_ctx *ctx, mcsi_state *st,
                    uint8_t m1[MCSI_MSG_BYTES],
                    const csidh_private *u, const uint8_t r_a[MCSI_NONCE_LEN]);

int  mcsi_resp_with(const mcsi_ctx *ctx, const uint8_t m1[MCSI_MSG_BYTES],
                    uint8_t key[MCSI_SESSION_KEY_BYTES],
                    uint8_t m2[MCSI_MSG_BYTES],
                    const csidh_private *w, const uint8_t r_b[MCSI_NONCE_LEN]);

int  mcsi_fin(const mcsi_ctx *ctx, const mcsi_state *st,
              const uint8_t m2[MCSI_MSG_BYTES],
              uint8_t key[MCSI_SESSION_KEY_BYTES]);

#endif
