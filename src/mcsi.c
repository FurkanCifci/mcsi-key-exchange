#include <string.h>

#include "mcsi.h"
#include "sha256.h"
#include "rng.h"

static const uint8_t LBL[] = { 'M', 'C', 'S', 'I', '-', 'v', '1' };
#define LBL_LEN (sizeof LBL)

/* --------------------------------------------------------------------- */

void mcsi_keygen(mcsi_keypair *kp)
{
    csidh_private_gen(&kp->sk);
    csidh_action(&kp->pk, &csidh_base, &kp->sk);
}

int mcsi_peer_ctx(mcsi_ctx *ctx, const mcsi_keypair *self,
                  const csidh_public *pk_peer)
{
    if (!csidh_validate(pk_peer))
        return 0;

    ctx->sk_self = self->sk;
    ctx->pk_self = self->pk;
    ctx->pk_peer = *pk_peer;
    csidh_action(&ctx->z_ss, pk_peer, &self->sk);

    uint8_t a[FP_BYTES], b[FP_BYTES], zs[FP_BYTES];
    csidh_public_enc(a, &ctx->pk_self);
    csidh_public_enc(b, &ctx->pk_peer);
    csidh_public_enc(zs, &ctx->z_ss);

    /* canonical ordering of the two static public keys */
    const uint8_t *p1 = a, *p2 = b;
    int self_is_first = 1;
    if (memcmp(a, b, FP_BYTES) > 0) { p1 = b; p2 = a; self_is_first = 0; }

    sha256_ctx h;
    uint8_t both[SHA256_DIGEST_LEN];
    mcsi_sha256_init(&h);
    mcsi_sha256_update(&h, LBL, LBL_LEN);
    mcsi_sha256_update(&h, (const uint8_t *)"mask", 4);
    mcsi_sha256_update(&h, zs, FP_BYTES);
    mcsi_sha256_update(&h, p1, FP_BYTES);
    mcsi_sha256_update(&h, p2, FP_BYTES);
    mcsi_sha256_final(both, &h);

    if (self_is_first) {
        memcpy(ctx->k_out, both, 16);
        memcpy(ctx->k_in, both + 16, 16);
    } else {
        memcpy(ctx->k_out, both + 16, 16);
        memcpy(ctx->k_in, both, 16);
    }
    return 1;
}

/* ad = LBL || enc(first) || enc(second) || nonce [|| m1] */
static size_t build_ad(uint8_t *out,
                       const csidh_public *first, const csidh_public *second,
                       const uint8_t *nonce,
                       const uint8_t *extra, size_t extralen)
{
    size_t n = 0;
    memcpy(out + n, LBL, LBL_LEN);            n += LBL_LEN;
    csidh_public_enc(out + n, first);         n += FP_BYTES;
    csidh_public_enc(out + n, second);        n += FP_BYTES;
    memcpy(out + n, nonce, MCSI_NONCE_LEN);   n += MCSI_NONCE_LEN;
    if (extralen) { memcpy(out + n, extra, extralen); n += extralen; }
    return n;
}

static void derive(uint8_t key[MCSI_SESSION_KEY_BYTES],
                   const mcsi_ctx *ctx,
                   const csidh_public *z_ee, const csidh_public *z_es,
                   const csidh_public *z_se,
                   const csidh_public *pk_a, const csidh_public *pk_b,
                   const uint8_t *m1, const uint8_t *m2)
{
    uint8_t buf[FP_BYTES];
    sha256_ctx h;
    mcsi_sha256_init(&h);
    mcsi_sha256_update(&h, LBL, LBL_LEN);
    mcsi_sha256_update(&h, (const uint8_t *)"key", 3);
    csidh_public_enc(buf, z_ee);        mcsi_sha256_update(&h, buf, FP_BYTES);
    csidh_public_enc(buf, z_es);        mcsi_sha256_update(&h, buf, FP_BYTES);
    csidh_public_enc(buf, z_se);        mcsi_sha256_update(&h, buf, FP_BYTES);
    csidh_public_enc(buf, &ctx->z_ss);  mcsi_sha256_update(&h, buf, FP_BYTES);
    /* transcript */
    mcsi_sha256_update(&h, LBL, LBL_LEN);
    csidh_public_enc(buf, pk_a);        mcsi_sha256_update(&h, buf, FP_BYTES);
    csidh_public_enc(buf, pk_b);        mcsi_sha256_update(&h, buf, FP_BYTES);
    mcsi_sha256_update(&h, m1, MCSI_MSG_BYTES);
    mcsi_sha256_update(&h, m2, MCSI_MSG_BYTES);
    mcsi_sha256_final(key, &h);
}

void mcsi_init_with(const mcsi_ctx *ctx, mcsi_state *st,
                    uint8_t m1[MCSI_MSG_BYTES],
                    const csidh_private *u, const uint8_t r_a[MCSI_NONCE_LEN])
{
    csidh_public t_a;
    st->u = *u;
    csidh_action(&t_a, &csidh_base, &st->u);

    uint8_t ad[LBL_LEN + 2 * FP_BYTES + MCSI_NONCE_LEN];
    size_t adlen = build_ad(ad, &ctx->pk_self, &ctx->pk_peer, r_a, NULL, 0);

    uint8_t pt[FP_BYTES];
    csidh_public_enc(pt, &t_a);

    memcpy(m1, r_a, MCSI_NONCE_LEN);
    mcsi_aead_encrypt(m1 + MCSI_NONCE_LEN, ctx->k_out, r_a, ad, adlen,
                      pt, FP_BYTES);
    memcpy(st->m1, m1, MCSI_MSG_BYTES);
}

void mcsi_init(const mcsi_ctx *ctx, mcsi_state *st, uint8_t m1[MCSI_MSG_BYTES])
{
    csidh_private u;
    uint8_t r_a[MCSI_NONCE_LEN];
    csidh_private_gen(&u);
    mcsi_randombytes(r_a, sizeof r_a);
    mcsi_init_with(ctx, st, m1, &u, r_a);
}

int mcsi_resp_with(const mcsi_ctx *ctx, const uint8_t m1[MCSI_MSG_BYTES],
                   uint8_t key[MCSI_SESSION_KEY_BYTES],
                   uint8_t m2[MCSI_MSG_BYTES],
                   const csidh_private *w_in, const uint8_t r_b_in[MCSI_NONCE_LEN])
{
    /* the initiator is the peer */
    const csidh_public *pk_a = &ctx->pk_peer;
    const csidh_public *pk_b = &ctx->pk_self;

    const uint8_t *r_a = m1;
    uint8_t ad1[LBL_LEN + 2 * FP_BYTES + MCSI_NONCE_LEN];
    size_t ad1len = build_ad(ad1, pk_a, pk_b, r_a, NULL, 0);

    uint8_t pt[FP_BYTES];
    if (!mcsi_aead_decrypt(pt, ctx->k_in, r_a, ad1, ad1len,
                           m1 + MCSI_NONCE_LEN, FP_BYTES + MCSI_TAG_LEN))
        return 0;

    csidh_public t_a;
    if (!csidh_public_dec(&t_a, pt))
        return 0;
    if (!csidh_validate(&t_a))
        return 0;

    csidh_private w = *w_in;
    csidh_public t_b;
    csidh_action(&t_b, &csidh_base, &w);

    uint8_t r_b[MCSI_NONCE_LEN];
    memcpy(r_b, r_b_in, MCSI_NONCE_LEN);

    uint8_t ad2[LBL_LEN + 2 * FP_BYTES + MCSI_NONCE_LEN + MCSI_MSG_BYTES];
    size_t ad2len = build_ad(ad2, pk_b, pk_a, r_b, m1, MCSI_MSG_BYTES);

    uint8_t pt2[FP_BYTES];
    csidh_public_enc(pt2, &t_b);
    memcpy(m2, r_b, MCSI_NONCE_LEN);
    mcsi_aead_encrypt(m2 + MCSI_NONCE_LEN, ctx->k_out, r_b, ad2, ad2len,
                      pt2, FP_BYTES);

    csidh_public z_ee, z_es, z_se;
    csidh_action(&z_ee, &t_a, &w);
    csidh_action(&z_es, &t_a, &ctx->sk_self);
    csidh_action(&z_se, pk_a, &w);

    derive(key, ctx, &z_ee, &z_es, &z_se, pk_a, pk_b, m1, m2);
    return 1;
}

int mcsi_resp(const mcsi_ctx *ctx, const uint8_t m1[MCSI_MSG_BYTES],
              uint8_t key[MCSI_SESSION_KEY_BYTES], uint8_t m2[MCSI_MSG_BYTES])
{
    csidh_private w;
    uint8_t r_b[MCSI_NONCE_LEN];
    csidh_private_gen(&w);
    mcsi_randombytes(r_b, sizeof r_b);
    return mcsi_resp_with(ctx, m1, key, m2, &w, r_b);
}

int mcsi_fin(const mcsi_ctx *ctx, const mcsi_state *st,
             const uint8_t m2[MCSI_MSG_BYTES],
             uint8_t key[MCSI_SESSION_KEY_BYTES])
{
    /* we are the initiator */
    const csidh_public *pk_a = &ctx->pk_self;
    const csidh_public *pk_b = &ctx->pk_peer;

    const uint8_t *r_b = m2;
    uint8_t ad2[LBL_LEN + 2 * FP_BYTES + MCSI_NONCE_LEN + MCSI_MSG_BYTES];
    size_t ad2len = build_ad(ad2, pk_b, pk_a, r_b, st->m1, MCSI_MSG_BYTES);

    uint8_t pt[FP_BYTES];
    if (!mcsi_aead_decrypt(pt, ctx->k_in, r_b, ad2, ad2len,
                           m2 + MCSI_NONCE_LEN, FP_BYTES + MCSI_TAG_LEN))
        return 0;

    csidh_public t_b;
    if (!csidh_public_dec(&t_b, pt))
        return 0;
    if (!csidh_validate(&t_b))
        return 0;

    csidh_public z_ee, z_es, z_se;
    csidh_action(&z_ee, &t_b, &st->u);
    csidh_action(&z_es, &ctx->pk_peer, &st->u);
    csidh_action(&z_se, &t_b, &ctx->sk_self);

    derive(key, ctx, &z_ee, &z_es, &z_se, pk_a, pk_b, st->m1, m2);
    return 1;
}
