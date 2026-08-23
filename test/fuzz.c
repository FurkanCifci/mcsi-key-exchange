/* A fuzzer for everything in MCSI that touches attacker supplied bytes.
 *
 * The protocol has four places where data from the wire reaches the code: the
 * decoding of a public key, the validation routine, the authenticated
 * decryption, and the two protocol steps that call all three.  This program
 * feeds each of them random and mutated input and checks two things: that
 * nothing crashes, and that nothing forged is ever accepted.
 *
 * Build it under the address and undefined behaviour sanitizers, which is
 * what "make fuzz" does; without them a memory error may pass unnoticed.
 *
 *     ./fuzz [fast iterations] [slow iterations] [seed]
 *
 * The generator is deterministic, so a failure can be reproduced from the
 * seed printed in the header.
 */
#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mcsi.h"
#include "rng.h"

static uint64_t rs;
static uint64_t nxt(void)
{
    uint64_t z = (rs += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}
static void fill(uint8_t *b, size_t n)
{
    for (size_t i = 0; i < n; i++) b[i] = (uint8_t)nxt();
}

/* Corrupt a buffer the way a network does: a bit flip, a byte, a run, a
 * truncation of the value, or a wholesale replacement. */
static void mutate(uint8_t *b, size_t n)
{
    switch (nxt() % 5) {
    case 0: b[nxt() % n] ^= (uint8_t)(1u << (nxt() % 8)); break;
    case 1: b[nxt() % n] = (uint8_t)nxt(); break;
    case 2: {
        size_t off = nxt() % n, len = 1 + nxt() % (n - off);
        fill(b + off, len);
        break;
    }
    case 3: {
        size_t off = nxt() % n, len = 1 + nxt() % 8;
        if (off + len > n) len = n - off;
        memset(b + off, 0, len);
        break;
    }
    default: fill(b, n); break;
    }
}

static long accepted_forgeries = 0;
static long decoded = 0, rejected_decode = 0;
static long validated = 0, rejected_validate = 0;

int main(int argc, char **argv)
{
    long fast = argc > 1 ? atol(argv[1]) : 200000;
    long slow = argc > 2 ? atol(argv[2]) : 2000;
    uint64_t seed = argc > 3 ? strtoull(argv[3], NULL, 0)
                             : 0x5eed1234abcd0001ULL;
    rs = seed;

    printf("MCSI fuzzer\n");
    printf("  seed  : 0x%016llx\n", (unsigned long long)seed);
    printf("  fast  : %ld iterations of the wire facing paths\n", fast);
    printf("  slow  : %ld iterations of validation and the group action\n\n",
           slow);

    /* ---- a real pair, so that we can also fuzz around valid messages ---- */
    mcsi_keypair A, B;
    mcsi_keygen(&A);
    mcsi_keygen(&B);
    mcsi_ctx ca, cb;
    if (!mcsi_peer_ctx(&ca, &A, &B.pk) || !mcsi_peer_ctx(&cb, &B, &A.pk)) {
        printf("setup failed\n");
        return 1;
    }
    mcsi_state st;
    uint8_t m1[MCSI_MSG_BYTES], m2[MCSI_MSG_BYTES];
    uint8_t ka[MCSI_SESSION_KEY_BYTES], kb[MCSI_SESSION_KEY_BYTES];
    mcsi_init(&ca, &st, m1);
    if (!mcsi_resp(&cb, m1, kb, m2)) { printf("setup resp failed\n"); return 1; }
    if (!mcsi_fin(&ca, &st, m2, ka)) { printf("setup fin failed\n"); return 1; }

    /* ---- public key decoding ---- */
    for (long i = 0; i < fast; i++) {
        uint8_t buf[FP_BYTES];
        csidh_public pk;
        fill(buf, sizeof buf);
        if (i % 3 == 0) buf[0] &= 0x7f;         /* often in range */
        if (csidh_public_dec(&pk, buf)) {
            decoded++;
            /* whatever came back must re-encode to the same bytes */
            uint8_t back[FP_BYTES];
            csidh_public_enc(back, &pk);
            if (memcmp(back, buf, FP_BYTES) != 0) {
                printf("FAIL: decode then encode changed the bytes at %ld\n", i);
                return 1;
            }
        } else {
            rejected_decode++;
        }
    }

    /* ---- authenticated decryption ---- */
    for (long i = 0; i < fast; i++) {
        uint8_t key[MCSI_KEY_LEN], nonce[MCSI_NONCE_LEN];
        uint8_t ad[64], ct[FP_BYTES + MCSI_TAG_LEN], pt[FP_BYTES];
        size_t adlen = nxt() % sizeof ad;
        size_t ctlen = nxt() % (sizeof ct + 1);
        fill(key, sizeof key);
        fill(nonce, sizeof nonce);
        fill(ad, sizeof ad);
        fill(ct, sizeof ct);
        if (mcsi_aead_decrypt(pt, key, nonce, ad, adlen, ct, ctlen)) {
            accepted_forgeries++;
            printf("FAIL: random ciphertext accepted at %ld\n", i);
            return 1;
        }
    }

    /* ---- the two protocol steps, random and mutated input ---- */
    for (long i = 0; i < fast; i++) {
        uint8_t bad[MCSI_MSG_BYTES], out[MCSI_MSG_BYTES];
        uint8_t k[MCSI_SESSION_KEY_BYTES];

        if (i % 2 == 0) fill(bad, sizeof bad);
        else { memcpy(bad, m1, sizeof bad); mutate(bad, sizeof bad); }
        if (mcsi_resp(&cb, bad, k, out)) {
            /* an unmodified copy is the one case that may legitimately pass */
            if (memcmp(bad, m1, sizeof bad) != 0) {
                accepted_forgeries++;
                printf("FAIL: Resp accepted a forged first message at %ld\n", i);
                return 1;
            }
        }

        if (i % 2 == 0) fill(bad, sizeof bad);
        else { memcpy(bad, m2, sizeof bad); mutate(bad, sizeof bad); }
        if (mcsi_fin(&ca, &st, bad, k)) {
            if (memcmp(bad, m2, sizeof bad) != 0) {
                accepted_forgeries++;
                printf("FAIL: Fin accepted a forged reply at %ld\n", i);
                return 1;
            }
        }
    }

    /* ---- validation, which is the slow one ---- */
    for (long i = 0; i < slow; i++) {
        csidh_public pk;
        uint8_t buf[FP_BYTES];
        do {
            fill(buf, sizeof buf);
            buf[0] &= 0x3f;
        } while (!csidh_public_dec(&pk, buf));
        if (csidh_validate(&pk)) {
            validated++;
            printf("note: a random coefficient validated at iteration %ld, "
                   "which should happen about once in 2^255 draws\n", i);
        } else {
            rejected_validate++;
        }
    }

    /* ---- a peer context built from a fuzzed static key ---- */
    for (long i = 0; i < slow / 10 + 1; i++) {
        csidh_public pk;
        uint8_t buf[FP_BYTES];
        do {
            fill(buf, sizeof buf);
            buf[0] &= 0x3f;
        } while (!csidh_public_dec(&pk, buf));
        mcsi_ctx c;
        if (mcsi_peer_ctx(&c, &A, &pk)) {
            printf("FAIL: PeerCtx accepted a random static key at %ld\n", i);
            return 1;
        }
    }

    printf("public key decoding : %ld accepted, %ld rejected as out of range\n",
           decoded, rejected_decode);
    printf("authenticated decryption : %ld random ciphertexts, none accepted\n",
           fast);
    printf("Resp and Fin : %ld forged messages each, none accepted\n", fast);
    printf("Validate : %ld random coefficients, %ld rejected, %ld accepted\n",
           slow, rejected_validate, validated);
    printf("PeerCtx : %ld random static keys, none accepted\n", slow / 10 + 1);
    printf("\nno crashes, no accepted forgeries\n");
    return accepted_forgeries != 0;
}
