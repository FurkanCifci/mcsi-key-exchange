/* Emit known-answer vectors for the MCSI protocol.
 * Every input is fixed, so ref/kat.py must reproduce this output exactly. */
#include <stdio.h>
#include <string.h>

#include "mcsi.h"
#include "rng.h"

static void hx(const char *tag, const uint8_t *b, size_t n)
{
    printf("%s ", tag);
    for (size_t i = 0; i < n; i++) printf("%02x", b[i]);
    printf("\n");
}

static void pub(const char *tag, const csidh_public *pk)
{
    uint8_t b[FP_BYTES];
    csidh_public_enc(b, pk);
    hx(tag, b, FP_BYTES);
}

int main(void)
{
    uint8_t seed[32] = {0};
    mcsi_rng_seed_for_tests(seed);

    mcsi_keypair A, B;
    csidh_private u, w;
    for (int i = 0; i < CSIDH_N; i++) {
        A.sk.e[i] = (int8_t)((i % 11) - 5);
        B.sk.e[i] = (int8_t)(((i * 7 + 3) % 11) - 5);
        u.e[i]    = (int8_t)(((i * 3 + 1) % 11) - 5);
        w.e[i]    = (int8_t)(((i * 5 + 2) % 11) - 5);
    }
    csidh_action(&A.pk, &csidh_base, &A.sk);
    csidh_action(&B.pk, &csidh_base, &B.sk);
    pub("pk_a", &A.pk);
    pub("pk_b", &B.pk);

    mcsi_ctx ca, cb;
    if (!mcsi_peer_ctx(&ca, &A, &B.pk)) { printf("ctx_a_fail\n"); return 1; }
    if (!mcsi_peer_ctx(&cb, &B, &A.pk)) { printf("ctx_b_fail\n"); return 1; }
    pub("z_ss", &ca.z_ss);
    hx("k_out_a", ca.k_out, MCSI_KEY_LEN);
    hx("k_in_a", ca.k_in, MCSI_KEY_LEN);

    uint8_t r_a[MCSI_NONCE_LEN], r_b[MCSI_NONCE_LEN];
    for (int i = 0; i < MCSI_NONCE_LEN; i++) { r_a[i] = (uint8_t)i; r_b[i] = (uint8_t)(0x10 + i); }

    mcsi_state st;
    uint8_t m1[MCSI_MSG_BYTES], m2[MCSI_MSG_BYTES];
    uint8_t ka[MCSI_SESSION_KEY_BYTES], kb[MCSI_SESSION_KEY_BYTES];

    mcsi_init_with(&ca, &st, m1, &u, r_a);
    hx("m1", m1, MCSI_MSG_BYTES);
    if (!mcsi_resp_with(&cb, m1, kb, m2, &w, r_b)) { printf("resp_fail\n"); return 1; }
    hx("m2", m2, MCSI_MSG_BYTES);
    if (!mcsi_fin(&ca, &st, m2, ka)) { printf("fin_fail\n"); return 1; }
    hx("key_a", ka, MCSI_SESSION_KEY_BYTES);
    hx("key_b", kb, MCSI_SESSION_KEY_BYTES);
    printf("agree %d\n", memcmp(ka, kb, sizeof ka) == 0);
    return 0;
}
