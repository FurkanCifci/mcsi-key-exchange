/* The test suite for the MCSI reference implementation.
 *
 * Everything here is self contained: published test vectors for the hash
 * primitives, algebraic identities for the field and the curve arithmetic,
 * a known answer vector for the protocol, and the negative cases that a key
 * exchange has to reject.  Run it with
 *
 *     make test
 *
 * A failing check prints the file and line and the run continues, so one run
 * reports every problem rather than only the first.
 */
#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mcsi.h"
#include "sha256.h"
#include "rng.h"

static int checks = 0, failures = 0;

static void ok_at(int cond, const char *what, const char *file, int line)
{
    checks++;
    if (!cond) {
        failures++;
        printf("  FAIL  %s   (%s:%d)\n", what, file, line);
    }
}
#define ok(cond) ok_at((cond), #cond, __FILE__, __LINE__)
#define ok_msg(cond, msg) ok_at((cond), (msg), __FILE__, __LINE__)

static void section(const char *name) { printf("%s\n", name); }

static int hex_eq(const uint8_t *got, size_t n, const char *want)
{
    char buf[3];
    for (size_t i = 0; i < n; i++) {
        snprintf(buf, sizeof buf, "%02x", got[i]);
        if (buf[0] != want[2 * i] || buf[1] != want[2 * i + 1])
            return 0;
    }
    return want[2 * n] == '\0';
}


/* a deterministic stream so that failures are reproducible */
static uint64_t rs = 0x243f6a8885a308d3ULL;
static uint64_t nxt(void)
{
    uint64_t z = (rs += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}
static void rand_fp(fp *r)
{
    uint8_t b[FP_BYTES];
    do {
        for (size_t i = 0; i < FP_BYTES; i += 8) {
            uint64_t v = nxt();
            for (size_t j = 0; j < 8; j++) b[i + j] = (uint8_t)(v >> (8 * j));
        }
        b[0] &= 0x3f;
    } while (!fp_dec(r, b) || fp_iszero(r));
}

/* --------------------------------------------------------------------- */

static void test_u512(void)
{
    section("512-bit integers");

    u512 a, b, c;
    u512_set(&a, 0);
    ok(u512_iszero(&a));
    ok(u512_bitlen(&a) == 0);

    u512_set(&a, 1);
    ok(u512_bitlen(&a) == 1);
    ok(u512_bit(&a, 0) == 1 && u512_bit(&a, 1) == 0);
    ok_msg(u512_bit(&a, 512) == 0, "a bit index past the top reads as zero");
    ok_msg(u512_bit(&a, 100000) == 0, "so does a wildly out of range one");

    /* the largest single limb, doubled, must carry into limb one */
    u512_set(&a, 0xffffffffffffffffULL);
    ok(u512_add3(&c, &a, &a) == 0);
    ok(c.c[0] == 0xfffffffffffffffeULL && c.c[1] == 1);
    ok(u512_bitlen(&c) == 65);

    /* subtraction is the inverse of addition */
    ok(u512_sub3(&b, &c, &a) == 0);
    ok(u512_cmp(&b, &a) == 0);

    /* borrowing out of zero wraps and reports the borrow */
    u512_set(&a, 0);
    u512_set(&b, 1);
    ok(u512_sub3(&c, &a, &b) == 1);
    for (size_t i = 0; i < FP_LIMBS; i++) ok(c.c[i] == 0xffffffffffffffffULL);

    /* multiply then divide by the same small factor */
    u512_from_limbs(&a, FP_P_PLUS_1);
    for (size_t i = 0; i < CSIDH_N; i++) {
        u512_div_small(&b, &a, CSIDH_ELLS[i]);
        u512_mul_small(&c, &b, CSIDH_ELLS[i]);
        ok_msg(u512_cmp(&c, &a) == 0, "p+1 is divisible by every ell");
    }

    /* p+1 = 4 * prod ells */
    u512_from_limbs(&a, FP_P_PLUS_1);
    for (size_t i = 0; i < CSIDH_N; i++)
        u512_div_small(&a, &a, CSIDH_ELLS[i]);
    u512_set(&b, 4);
    ok_msg(u512_cmp(&a, &b) == 0, "p + 1 = 4 * prod ell_i");

    /* the tabulated cofactors are (p+1)/ell */
    for (size_t i = 0; i < CSIDH_N; i++) {
        u512 cof, back;
        u512_from_limbs(&cof, CSIDH_COFACTOR[i]);
        u512_mul_small(&back, &cof, CSIDH_ELLS[i]);
        u512_from_limbs(&a, FP_P_PLUS_1);
        ok_msg(u512_cmp(&back, &a) == 0, "cofactor table entry");
    }
}

static void test_fp(void)
{
    section("field arithmetic");

    fp a, b, c, d;
    fp_set(&a, 0);
    ok(fp_iszero(&a));
    ok(fp_eq(&a, &fp_zero));
    fp_set(&b, 1);
    ok(fp_eq(&b, &fp_one));

    for (int i = 0; i < 20; i++) {
        rand_fp(&a);
        rand_fp(&b);

        /* commutativity and associativity */
        fp_mul3(&c, &a, &b);
        fp_mul3(&d, &b, &a);
        ok_msg(fp_eq(&c, &d), "multiplication commutes");
        fp_add3(&c, &a, &b);
        fp_add3(&d, &b, &a);
        ok_msg(fp_eq(&c, &d), "addition commutes");

        /* subtraction undoes addition */
        fp_add3(&c, &a, &b);
        fp_sub3(&d, &c, &b);
        ok_msg(fp_eq(&d, &a), "a + b - b = a");

        /* negation */
        fp_neg(&c, &a);
        fp_add3(&d, &a, &c);
        ok_msg(fp_iszero(&d), "a + (-a) = 0");

        /* one is neutral, zero absorbs */
        fp_mul3(&c, &a, &fp_one);
        ok_msg(fp_eq(&c, &a), "a * 1 = a");
        fp_mul3(&c, &a, &fp_zero);
        ok_msg(fp_iszero(&c), "a * 0 = 0");

        /* squaring agrees with multiplication */
        fp_sq2(&c, &a);
        fp_mul3(&d, &a, &a);
        ok_msg(fp_eq(&c, &d), "a^2 = a * a");

        /* inversion */
        fp_inv(&c, &a);
        fp_mul3(&d, &a, &c);
        ok_msg(fp_eq(&d, &fp_one), "a * a^-1 = 1");

        /* distributivity */
        fp_add3(&c, &a, &b);
        fp_mul3(&c, &c, &a);
        fp_mul3(&d, &a, &a);
        fp t;
        fp_mul3(&t, &a, &b);
        fp_add3(&d, &d, &t);
        ok_msg(fp_eq(&c, &d), "(a + b) a = a^2 + ab");

        /* a square is a square, and -1 is not, because p = 3 mod 4 */
        fp_sq2(&c, &a);
        ok_msg(fp_issquare(&c), "a^2 is a square");
        fp_neg(&c, &fp_one);
        ok_msg(!fp_issquare(&c), "-1 is not a square when p = 3 mod 4");

        /* encoding round trip */
        uint8_t buf[FP_BYTES];
        fp_enc(buf, &a);
        ok_msg(fp_dec(&c, buf) && fp_eq(&c, &a), "encode then decode");

        /* conditional swap */
        fp_copy(&c, &a);
        fp_copy(&d, &b);
        fp_cswap(&c, &d, 0);
        ok_msg(fp_eq(&c, &a) && fp_eq(&d, &b), "cswap with 0 does nothing");
        fp_cswap(&c, &d, 1);
        ok_msg(fp_eq(&c, &b) && fp_eq(&d, &a), "cswap with 1 swaps");
    }

    /* the encoding must refuse anything at or above p */
    uint8_t buf[FP_BYTES];
    for (size_t i = 0; i < FP_LIMBS; i++)
        for (size_t j = 0; j < 8; j++)
            buf[FP_BYTES - 1 - (8 * i + j)] = (uint8_t)(FP_P[i] >> (8 * j));
    ok_msg(!fp_dec(&a, buf), "p itself is rejected");
    memset(buf, 0xff, sizeof buf);
    ok_msg(!fp_dec(&a, buf), "2^512 - 1 is rejected");
    memset(buf, 0, sizeof buf);
    ok_msg(fp_dec(&a, buf) && fp_iszero(&a), "zero decodes");
}

static void test_hash(void)
{
    section("SHA-256 and HMAC, published vectors");

    uint8_t d[SHA256_DIGEST_LEN];

    mcsi_sha256(d, (const uint8_t *)"", 0);
    ok_msg(hex_eq(d, 32, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934c"
                         "a495991b7852b855"), "SHA-256 of the empty string");

    mcsi_sha256(d, (const uint8_t *)"abc", 3);
    ok_msg(hex_eq(d, 32, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9c"
                         "b410ff61f20015ad"), "SHA-256 of abc");

    const char *m448 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    mcsi_sha256(d, (const uint8_t *)m448, strlen(m448));
    ok_msg(hex_eq(d, 32, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167"
                         "f6ecedd419db06c1"), "SHA-256 of the 448-bit message");

    {   /* one million a, which exercises the length encoding */
        sha256_ctx c;
        uint8_t chunk[1000];
        memset(chunk, 'a', sizeof chunk);
        mcsi_sha256_init(&c);
        for (int i = 0; i < 1000; i++)
            mcsi_sha256_update(&c, chunk, sizeof chunk);
        mcsi_sha256_final(d, &c);
        ok_msg(hex_eq(d, 32, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a4972"
                             "00e046d39ccc7112cd0"), "SHA-256 of a million a");
    }

    {   /* streaming in odd sized pieces must equal the one shot call */
        uint8_t msg[1000], one[32], many[32];
        for (size_t i = 0; i < sizeof msg; i++) msg[i] = (uint8_t)(i * 7 + 1);
        mcsi_sha256(one, msg, sizeof msg);
        sha256_ctx c;
        mcsi_sha256_init(&c);
        size_t off = 0, step = 1;
        while (off < sizeof msg) {
            size_t k = step;
            if (off + k > sizeof msg) k = sizeof msg - off;
            mcsi_sha256_update(&c, msg + off, k);
            off += k;
            step = step * 2 + 1;
        }
        mcsi_sha256_final(many, &c);
        ok_msg(memcmp(one, many, 32) == 0, "streaming equals one shot");
    }

    {   /* RFC 4231 */
        uint8_t key[131], msg[64];
        memset(key, 0x0b, 20);
        mcsi_hmac_sha256(d, key, 20, (const uint8_t *)"Hi There", 8);
        ok_msg(hex_eq(d, 32, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833"
                             "da726e9376c2e32cff7"), "RFC 4231 case 1");

        mcsi_hmac_sha256(d, (const uint8_t *)"Jefe", 4,
                         (const uint8_t *)"what do ya want for nothing?", 28);
        ok_msg(hex_eq(d, 32, "5bdcc146bf60754e6a042426089575c75a003f089d273"
                             "9839dec58b964ec3843"), "RFC 4231 case 2");

        memset(key, 0xaa, 20);
        memset(msg, 0xdd, 50);
        mcsi_hmac_sha256(d, key, 20, msg, 50);
        ok_msg(hex_eq(d, 32, "773ea91e36800e46854db8ebd09181a72959098b3ef8c"
                             "122d9635514ced565fe"), "RFC 4231 case 3");

        memset(key, 0xaa, 131);
        const char *m = "Test Using Larger Than Block-Size Key - Hash Key First";
        mcsi_hmac_sha256(d, key, 131, (const uint8_t *)m, strlen(m));
        ok_msg(hex_eq(d, 32, "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c"
                             "5140546040f0ee37f54"), "RFC 4231 case 6");
    }
}

static void test_aead(void)
{
    section("authenticated encryption");

    uint8_t key[MCSI_KEY_LEN], nonce[MCSI_NONCE_LEN];
    uint8_t msg[64], ad[40], ct[64 + MCSI_TAG_LEN], pt[64];
    for (size_t i = 0; i < sizeof key; i++) key[i] = (uint8_t)i;
    for (size_t i = 0; i < sizeof nonce; i++) nonce[i] = (uint8_t)(0x40 + i);
    for (size_t i = 0; i < sizeof msg; i++) msg[i] = (uint8_t)(i * 3);
    for (size_t i = 0; i < sizeof ad; i++) ad[i] = (uint8_t)(0x80 + i);

    mcsi_aead_encrypt(ct, key, nonce, ad, sizeof ad, msg, sizeof msg);
    ok_msg(mcsi_aead_decrypt(pt, key, nonce, ad, sizeof ad, ct, sizeof ct),
           "decryption of an untouched ciphertext succeeds");
    ok_msg(memcmp(pt, msg, sizeof msg) == 0, "the plaintext comes back");
    ok_msg(memcmp(ct, msg, sizeof msg) != 0, "the ciphertext is not the plaintext");

    /* every single bit flip in the ciphertext or the tag must be caught */
    int caught = 1;
    for (size_t i = 0; i < sizeof ct; i++) {
        for (int b = 0; b < 8; b++) {
            uint8_t bad[sizeof ct];
            memcpy(bad, ct, sizeof ct);
            bad[i] ^= (uint8_t)(1 << b);
            if (mcsi_aead_decrypt(pt, key, nonce, ad, sizeof ad, bad, sizeof bad))
                caught = 0;
        }
    }
    ok_msg(caught, "every one-bit change in the ciphertext is rejected");

    /* the nonce, the associated data and the key are all authenticated */
    uint8_t alt[MCSI_NONCE_LEN];
    memcpy(alt, nonce, sizeof alt);
    alt[0] ^= 1;
    ok_msg(!mcsi_aead_decrypt(pt, key, alt, ad, sizeof ad, ct, sizeof ct),
           "a changed nonce is rejected");
    uint8_t ad2[sizeof ad];
    memcpy(ad2, ad, sizeof ad);
    ad2[sizeof ad - 1] ^= 1;
    ok_msg(!mcsi_aead_decrypt(pt, key, nonce, ad2, sizeof ad2, ct, sizeof ct),
           "changed associated data is rejected");
    ok_msg(!mcsi_aead_decrypt(pt, key, nonce, ad, sizeof ad - 1, ct, sizeof ct),
           "truncated associated data is rejected");
    uint8_t key2[MCSI_KEY_LEN];
    memcpy(key2, key, sizeof key);
    key2[0] ^= 1;
    ok_msg(!mcsi_aead_decrypt(pt, key2, nonce, ad, sizeof ad, ct, sizeof ct),
           "a different key is rejected");

    /* the keystream depends on the nonce */
    uint8_t ct2[sizeof ct];
    mcsi_aead_encrypt(ct2, key, alt, ad, sizeof ad, msg, sizeof msg);
    ok_msg(memcmp(ct, ct2, sizeof msg) != 0, "a new nonce gives a new keystream");

    /* an empty message is handled */
    uint8_t small[MCSI_TAG_LEN];
    mcsi_aead_encrypt(small, key, nonce, ad, sizeof ad, NULL, 0);
    ok_msg(mcsi_aead_decrypt(pt, key, nonce, ad, sizeof ad, small, sizeof small),
           "an empty message authenticates");
}

static void test_curve(void)
{
    section("curve arithmetic");

    proj A, a24, P, Q, R, S;
    fp_copy(&A.x, &fp_zero);            /* the base curve, A = 0 */
    fp_copy(&A.z, &fp_one);
    mont_a24(&a24, &A);

    fp x;
    rand_fp(&x);
    fp_copy(&P.x, &x);
    fp_copy(&P.z, &fp_one);

    /* [1] P = P and [0] P = infinity */
    mont_xmul_small(&Q, &P, 1, &a24);
    fp inv, qx;
    fp_inv(&inv, &Q.z);
    fp_mul3(&qx, &Q.x, &inv);
    ok_msg(fp_eq(&qx, &x), "[1] P = P");
    mont_xmul_small(&Q, &P, 0, &a24);
    ok_msg(proj_is_infinity(&Q), "[0] P = infinity");

    /* doubling agrees with the ladder */
    mont_xdbl(&Q, &P, &a24);
    mont_xmul_small(&R, &P, 2, &a24);
    fp l, r;
    fp_mul3(&l, &Q.x, &R.z);
    fp_mul3(&r, &R.x, &Q.z);
    ok_msg(fp_eq(&l, &r), "xdbl agrees with the ladder");

    /* [3]P computed two ways */
    mont_xadd(&S, &Q, &P, &P);          /* [2]P + P with difference P */
    mont_xmul_small(&R, &P, 3, &a24);
    fp_mul3(&l, &S.x, &R.z);
    fp_mul3(&r, &R.x, &S.z);
    ok_msg(fp_eq(&l, &r), "xadd agrees with the ladder");

    /* [ab] P = [a] [b] P */
    u512 ka, kb, kab;
    u512_set(&ka, 1234567);
    u512_set(&kb, 7654321);
    u512_mul_small(&kab, &ka, 7654321);
    mont_xmul(&Q, &P, &ka, &a24);
    mont_xmul(&Q, &Q, &kb, &a24);
    mont_xmul(&R, &P, &kab, &a24);
    fp_mul3(&l, &Q.x, &R.z);
    fp_mul3(&r, &R.x, &Q.z);
    ok_msg(fp_eq(&l, &r), "[ab] P = [a] [b] P");

    /* the base curve is supersingular, so [p+1] P is the point at infinity
     * for every P, whether it is on the curve or on the twist */
    u512 pp1;
    u512_from_limbs(&pp1, FP_P_PLUS_1);
    for (int i = 0; i < 8; i++) {
        rand_fp(&x);
        fp_copy(&P.x, &x);
        fp_copy(&P.z, &fp_one);
        mont_xmul(&Q, &P, &pp1, &a24);
        ok_msg(proj_is_infinity(&Q), "[p+1] P = infinity on the base curve");
    }
}

static void test_action(void)
{
    section("class group action");

    csidh_private zero, a, b;
    memset(&zero, 0, sizeof zero);
    csidh_public E;

    csidh_action(&E, &csidh_base, &zero);
    ok_msg(fp_eq(&E.A, &csidh_base.A), "the identity acts trivially");
    ok_msg(csidh_validate(&csidh_base), "the base curve validates");

    csidh_private_gen(&a);
    csidh_private_gen(&b);
    int in_range = 1;
    for (int i = 0; i < CSIDH_N; i++)
        if (a.e[i] < -CSIDH_M || a.e[i] > CSIDH_M) in_range = 0;
    ok_msg(in_range, "private exponents stay in range");

    csidh_public Ea, Eb, Eab, Eba;
    csidh_action(&Ea, &csidh_base, &a);
    csidh_action(&Eb, &csidh_base, &b);
    ok_msg(!fp_eq(&Ea.A, &Eb.A), "two random keys give two curves");
    ok_msg(csidh_validate(&Ea), "an image curve validates");
    ok_msg(csidh_validate(&Eb), "the other image curve validates");

    csidh_action(&Eab, &Eb, &a);
    csidh_action(&Eba, &Ea, &b);
    ok_msg(fp_eq(&Eab.A, &Eba.A), "the action commutes");

    /* the action does not depend on its internal randomness */
    csidh_public again;
    csidh_action(&again, &csidh_base, &a);
    ok_msg(fp_eq(&again.A, &Ea.A), "the action is a function of the key alone");

    /* inverting the key inverts the action */
    csidh_private neg;
    for (int i = 0; i < CSIDH_N; i++) neg.e[i] = (int8_t)(-a.e[i]);
    csidh_public back;
    csidh_action(&back, &Ea, &neg);
    ok_msg(fp_eq(&back.A, &csidh_base.A), "the negated key undoes the action");

    /* validation must reject curves that are not supersingular.  A random
     * Montgomery coefficient is supersingular with probability about
     * sqrt(p)/p, so a handful of draws is a real test. */
    int rejected = 0, tried = 0;
    for (int i = 0; i < 12; i++) {
        csidh_public bad;
        rand_fp(&bad.A);
        tried++;
        if (!csidh_validate(&bad)) rejected++;
    }
    ok_msg(rejected == tried, "random curve coefficients are rejected");

    /* A = 2 and A = -2 are singular */
    csidh_public sing;
    fp_set(&sing.A, 2);
    ok_msg(!csidh_validate(&sing), "A = 2 is rejected");
    fp_set(&sing.A, 2);
    fp_neg(&sing.A, &sing.A);
    ok_msg(!csidh_validate(&sing), "A = -2 is rejected");

    /* encoding round trip for public keys */
    uint8_t buf[FP_BYTES];
    csidh_public dec;
    csidh_public_enc(buf, &Ea);
    ok_msg(csidh_public_dec(&dec, buf) && fp_eq(&dec.A, &Ea.A),
           "public key encoding round trips");
    memset(buf, 0xff, sizeof buf);
    ok_msg(!csidh_public_dec(&dec, buf), "an out of range public key is refused");
}

static void test_keygen_distribution(void)
{
    section("private key sampling");

    /* The rejection sampler in csidh_private_gen must produce a uniform
     * value in {-M,..,M}.  A biased sampler is a real risk here because the
     * obvious byte modulo 11 is not uniform, so the distribution is checked
     * rather than assumed. */
    enum { KEYS = 3000, RANGE = 2 * CSIDH_M + 1 };
    long tally[RANGE];
    memset(tally, 0, sizeof tally);
    for (int k = 0; k < KEYS; k++) {
        csidh_private sk;
        csidh_private_gen(&sk);
        for (int i = 0; i < CSIDH_N; i++) {
            int v = sk.e[i] + CSIDH_M;
            if (v < 0 || v >= RANGE) { ok_msg(0, "exponent out of range"); return; }
            tally[v]++;
        }
    }
    double total = (double)KEYS * CSIDH_N;
    double expect = total / RANGE;
    double chi2 = 0;
    for (int v = 0; v < RANGE; v++) {
        double d = (double)tally[v] - expect;
        chi2 += d * d / expect;
    }
    /* ten degrees of freedom.  The bound is far out in the tail, about one
     * chance in a million of a false alarm, so the test does not flap. */
    ok_msg(chi2 < 45.0, "the exponents look uniform on {-M,..,M}");
    if (chi2 >= 45.0)
        printf("        chi squared %.1f over %d samples\n", chi2, (int)total);

    /* the test generator is deterministic, the system one is not */
    uint8_t seed[32] = { 0 };
    uint8_t x[32], y[32];
    mcsi_rng_seed_for_tests(seed);
    mcsi_randombytes(x, sizeof x);
    mcsi_rng_seed_for_tests(seed);
    mcsi_randombytes(y, sizeof y);
    ok_msg(memcmp(x, y, sizeof x) == 0, "the test generator repeats");
    mcsi_rng_use_system();
    mcsi_randombytes(x, sizeof x);
    mcsi_randombytes(y, sizeof y);
    ok_msg(memcmp(x, y, sizeof x) != 0, "the system generator does not repeat");
}

static void test_protocol(void)
{
    section("protocol");

    mcsi_keypair A, B, C;
    mcsi_keygen(&A);
    mcsi_keygen(&B);
    mcsi_keygen(&C);

    mcsi_ctx ca, cb;
    ok_msg(mcsi_peer_ctx(&ca, &A, &B.pk), "A builds a context for B");
    ok_msg(mcsi_peer_ctx(&cb, &B, &A.pk), "B builds a context for A");

    /* the shared static curve is the same on both sides, and the two masking
     * keys are crossed */
    ok_msg(fp_eq(&ca.z_ss.A, &cb.z_ss.A), "the static curve agrees");
    ok_msg(memcmp(ca.k_out, cb.k_in, MCSI_KEY_LEN) == 0, "A out equals B in");
    ok_msg(memcmp(ca.k_in, cb.k_out, MCSI_KEY_LEN) == 0, "B out equals A in");
    ok_msg(memcmp(ca.k_out, ca.k_in, MCSI_KEY_LEN) != 0,
           "the two directions use different masks");

    mcsi_state st;
    uint8_t m1[MCSI_MSG_BYTES], m2[MCSI_MSG_BYTES];
    uint8_t ka[MCSI_SESSION_KEY_BYTES], kb[MCSI_SESSION_KEY_BYTES];

    mcsi_init(&ca, &st, m1);
    ok_msg(mcsi_resp(&cb, m1, kb, m2), "B answers");
    ok_msg(mcsi_fin(&ca, &st, m2, ka), "A finishes");
    ok_msg(memcmp(ka, kb, sizeof ka) == 0, "both sides reach the same key");

    /* two runs of the same pair give independent keys */
    uint8_t ka2[MCSI_SESSION_KEY_BYTES], kb2[MCSI_SESSION_KEY_BYTES];
    uint8_t n1[MCSI_MSG_BYTES], n2[MCSI_MSG_BYTES];
    mcsi_state st2;
    mcsi_init(&ca, &st2, n1);
    ok_msg(mcsi_resp(&cb, n1, kb2, n2), "a second session runs");
    ok_msg(mcsi_fin(&ca, &st2, n2, ka2), "a second session finishes");
    ok_msg(memcmp(ka2, kb2, sizeof ka2) == 0, "the second session agrees");
    ok_msg(memcmp(ka, ka2, sizeof ka) != 0, "two sessions give different keys");
    ok_msg(memcmp(m1, n1, sizeof m1) != 0, "two first messages differ");

    /* the roles can be exchanged */
    uint8_t p1[MCSI_MSG_BYTES], p2[MCSI_MSG_BYTES];
    uint8_t kb3[MCSI_SESSION_KEY_BYTES], ka3[MCSI_SESSION_KEY_BYTES];
    mcsi_state st3;
    mcsi_init(&cb, &st3, p1);
    ok_msg(mcsi_resp(&ca, p1, ka3, p2), "A answers when B starts");
    ok_msg(mcsi_fin(&cb, &st3, p2, kb3), "B finishes when B starts");
    ok_msg(memcmp(ka3, kb3, sizeof ka3) == 0, "the swapped roles agree");
    ok_msg(memcmp(ka3, ka, sizeof ka) != 0, "the swapped run has its own key");

    /* a stranger cannot answer: C holds a valid static key but not B's */
    mcsi_ctx cc;
    ok_msg(mcsi_peer_ctx(&cc, &C, &A.pk), "C builds a context for A");
    uint8_t kc[MCSI_SESSION_KEY_BYTES], q2[MCSI_MSG_BYTES];
    mcsi_init(&ca, &st, m1);
    ok_msg(!mcsi_resp(&cc, m1, kc, q2),
           "a peer with the wrong static key cannot read the first message");

    /* every one-bit change to either message must be refused.  Checking all
     * 768 positions costs nothing because the rejection happens in the tag
     * check, before any isogeny work. */
    mcsi_init(&ca, &st, m1);
    int all = 1;
    for (size_t i = 0; i < MCSI_MSG_BYTES; i++) {
        for (int b = 0; b < 8; b++) {
            uint8_t bad[MCSI_MSG_BYTES], out[MCSI_MSG_BYTES];
            uint8_t k[MCSI_SESSION_KEY_BYTES];
            memcpy(bad, m1, sizeof bad);
            bad[i] ^= (uint8_t)(1 << b);
            if (mcsi_resp(&cb, bad, k, out)) all = 0;
        }
    }
    ok_msg(all, "every one-bit change to the first message is refused");

    ok_msg(mcsi_resp(&cb, m1, kb, m2), "the untouched first message still works");
    all = 1;
    for (size_t i = 0; i < MCSI_MSG_BYTES; i++) {
        for (int b = 0; b < 8; b++) {
            uint8_t bad[MCSI_MSG_BYTES], k[MCSI_SESSION_KEY_BYTES];
            memcpy(bad, m2, sizeof bad);
            bad[i] ^= (uint8_t)(1 << b);
            if (mcsi_fin(&ca, &st, bad, k)) all = 0;
        }
    }
    ok_msg(all, "every one-bit change to the reply is refused");

    /* a reply bound to a different first message is refused, which is what
     * ties the two flows together */
    mcsi_state stx;
    uint8_t x1[MCSI_MSG_BYTES], x2[MCSI_MSG_BYTES], kx[MCSI_SESSION_KEY_BYTES];
    mcsi_init(&ca, &stx, x1);
    ok_msg(mcsi_resp(&cb, x1, kx, x2), "a fresh session runs");
    ok_msg(!mcsi_fin(&ca, &st, x2, ka),
           "a reply from another session is refused");

    /* the first message carries no static public key in the clear */
    uint8_t enc_a[FP_BYTES], enc_b[FP_BYTES];
    csidh_public_enc(enc_a, &A.pk);
    csidh_public_enc(enc_b, &B.pk);
    int leaks = 0;
    for (size_t i = 0; i + FP_BYTES <= MCSI_MSG_BYTES; i++) {
        if (memcmp(x1 + i, enc_a, FP_BYTES) == 0) leaks = 1;
        if (memcmp(x1 + i, enc_b, FP_BYTES) == 0) leaks = 1;
    }
    ok_msg(!leaks, "the first message does not contain a static public key");
}

/* A peer that holds a valid static key can still put whatever it likes inside
 * the encrypted first message, because it knows the masking key.  The defence
 * against that is the validation of the decrypted element, and this is the
 * test of it.  The messages here are built the way the library builds them,
 * so they carry a correct tag and get past the authentication. */
static void test_malicious_peer(void)
{
    section("a peer with a valid static key that cheats");

    static const uint8_t LBL[] = { 'M', 'C', 'S', 'I', '-', 'v', '1' };
    const size_t LBL_LEN = sizeof LBL;

    mcsi_keypair A, B;
    mcsi_keygen(&A);
    mcsi_keygen(&B);
    mcsi_ctx ca, cb;
    ok(mcsi_peer_ctx(&ca, &A, &B.pk));
    ok(mcsi_peer_ctx(&cb, &B, &A.pk));

    uint8_t r[MCSI_NONCE_LEN];
    for (size_t i = 0; i < sizeof r; i++) r[i] = (uint8_t)(0xa0 + i);

    uint8_t ad[64 + 2 * FP_BYTES + MCSI_MSG_BYTES];
    uint8_t m1[MCSI_MSG_BYTES], m2[MCSI_MSG_BYTES];
    uint8_t key[MCSI_SESSION_KEY_BYTES];

    /* --- first flow: A sends a curve that is not supersingular --- */
    {
        size_t n = 0;
        memcpy(ad + n, LBL, LBL_LEN);                     n += LBL_LEN;
        csidh_public_enc(ad + n, &A.pk);                  n += FP_BYTES;
        csidh_public_enc(ad + n, &B.pk);                  n += FP_BYTES;
        memcpy(ad + n, r, MCSI_NONCE_LEN);                n += MCSI_NONCE_LEN;

        uint8_t pt[FP_BYTES];
        fp bad;
        rand_fp(&bad);
        fp_enc(pt, &bad);
        memcpy(m1, r, MCSI_NONCE_LEN);
        mcsi_aead_encrypt(m1 + MCSI_NONCE_LEN, ca.k_out, r, ad, n, pt, FP_BYTES);
        ok_msg(!mcsi_resp(&cb, m1, key, m2),
               "Resp refuses an authenticated but invalid curve");
    }

    /* --- first flow: A sends 64 bytes that are not a field element --- */
    {
        size_t n = 0;
        memcpy(ad + n, LBL, LBL_LEN);                     n += LBL_LEN;
        csidh_public_enc(ad + n, &A.pk);                  n += FP_BYTES;
        csidh_public_enc(ad + n, &B.pk);                  n += FP_BYTES;
        memcpy(ad + n, r, MCSI_NONCE_LEN);                n += MCSI_NONCE_LEN;

        uint8_t pt[FP_BYTES];
        memset(pt, 0xff, sizeof pt);                      /* larger than p */
        memcpy(m1, r, MCSI_NONCE_LEN);
        mcsi_aead_encrypt(m1 + MCSI_NONCE_LEN, ca.k_out, r, ad, n, pt, FP_BYTES);
        ok_msg(!mcsi_resp(&cb, m1, key, m2),
               "Resp refuses a value that is not below p");
    }

    /* --- second flow: B answers with a curve that is not supersingular --- */
    mcsi_state st;
    mcsi_init(&ca, &st, m1);
    {
        size_t n = 0;
        memcpy(ad + n, LBL, LBL_LEN);                     n += LBL_LEN;
        csidh_public_enc(ad + n, &B.pk);                  n += FP_BYTES;
        csidh_public_enc(ad + n, &A.pk);                  n += FP_BYTES;
        memcpy(ad + n, r, MCSI_NONCE_LEN);                n += MCSI_NONCE_LEN;
        memcpy(ad + n, m1, MCSI_MSG_BYTES);               n += MCSI_MSG_BYTES;

        uint8_t pt[FP_BYTES];
        fp bad;
        rand_fp(&bad);
        fp_enc(pt, &bad);
        memcpy(m2, r, MCSI_NONCE_LEN);
        mcsi_aead_encrypt(m2 + MCSI_NONCE_LEN, cb.k_out, r, ad, n, pt, FP_BYTES);
        ok_msg(!mcsi_fin(&ca, &st, m2, key),
               "Fin refuses an authenticated but invalid curve");
    }

    /* --- second flow: B answers with a value at or above p --- */
    {
        size_t n = 0;
        memcpy(ad + n, LBL, LBL_LEN);                     n += LBL_LEN;
        csidh_public_enc(ad + n, &B.pk);                  n += FP_BYTES;
        csidh_public_enc(ad + n, &A.pk);                  n += FP_BYTES;
        memcpy(ad + n, r, MCSI_NONCE_LEN);                n += MCSI_NONCE_LEN;
        memcpy(ad + n, m1, MCSI_MSG_BYTES);               n += MCSI_MSG_BYTES;

        uint8_t pt[FP_BYTES];
        for (size_t i = 0; i < FP_LIMBS; i++)
            for (size_t j = 0; j < 8; j++)
                pt[FP_BYTES - 1 - (8 * i + j)] = (uint8_t)(FP_P[i] >> (8 * j));
        memcpy(m2, r, MCSI_NONCE_LEN);
        mcsi_aead_encrypt(m2 + MCSI_NONCE_LEN, cb.k_out, r, ad, n, pt, FP_BYTES);
        ok_msg(!mcsi_fin(&ca, &st, m2, key),
               "Fin refuses the encoding of p itself");
    }

    /* --- and an honest run still works after all that --- */
    {
        uint8_t ka[MCSI_SESSION_KEY_BYTES], kb[MCSI_SESSION_KEY_BYTES];
        mcsi_state s2;
        uint8_t x1[MCSI_MSG_BYTES], x2[MCSI_MSG_BYTES];
        mcsi_init(&ca, &s2, x1);
        ok(mcsi_resp(&cb, x1, kb, x2));
        ok(mcsi_fin(&ca, &s2, x2, ka));
        ok_msg(memcmp(ka, kb, sizeof ka) == 0, "the honest run still agrees");
    }
}

static void test_kat(void)
{
    section("known answer vector");

    uint8_t seed[32] = { 0 };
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

    uint8_t buf[FP_BYTES];
    csidh_public_enc(buf, &A.pk);
    ok_msg(hex_eq(buf, FP_BYTES,
        "0042e73e37b16d684e99cc1b1acc7717823ccaa3a54d5e2489aa9dbfc824c67b"
        "075725841b09f00ebc71dc43ae5e75bb14a91b7ae25a52dbee9db4bfe4dd9d63"),
        "KAT public key of A");
    csidh_public_enc(buf, &B.pk);
    ok_msg(hex_eq(buf, FP_BYTES,
        "1fc20c9b25072865c4f08a0cb12cbefd2abb22e8b53a553c9c3fd2e0c55681b8"
        "c9fa2e05cb78a5886dbda0d667feae39b0cf90ae9377c60a3f761473115f679f"),
        "KAT public key of B");

    mcsi_ctx ca, cb;
    ok(mcsi_peer_ctx(&ca, &A, &B.pk));
    ok(mcsi_peer_ctx(&cb, &B, &A.pk));
    csidh_public_enc(buf, &ca.z_ss);
    ok_msg(hex_eq(buf, FP_BYTES,
        "2a815468c2b4d0be95d6930b86fe1ae85dcd38ef4616731f09a5c975355ff827"
        "826f2682e6f3b7b45b734a9711f28552ec58e47441f73e74a76b8f071ff1eeab"),
        "KAT static shared curve");
    ok_msg(hex_eq(ca.k_out, MCSI_KEY_LEN, "0d05061fe8d8a42da1ab7c8153ea4c71"),
           "KAT masking key, A to B");
    ok_msg(hex_eq(ca.k_in, MCSI_KEY_LEN, "1ccdd5cc343da2da85bf85342c724f6c"),
           "KAT masking key, B to A");

    uint8_t r_a[MCSI_NONCE_LEN], r_b[MCSI_NONCE_LEN];
    for (int i = 0; i < MCSI_NONCE_LEN; i++) {
        r_a[i] = (uint8_t)i;
        r_b[i] = (uint8_t)(0x10 + i);
    }

    mcsi_state st;
    uint8_t m1[MCSI_MSG_BYTES], m2[MCSI_MSG_BYTES];
    uint8_t ka[MCSI_SESSION_KEY_BYTES], kb[MCSI_SESSION_KEY_BYTES];

    mcsi_init_with(&ca, &st, m1, &u, r_a);
    ok_msg(hex_eq(m1, MCSI_MSG_BYTES,
        "000102030405060708090a0b0c0d0e0f83e4760801abad8273b7048c1fc9f238"
        "04123836a115f66d52c53ef7ab272347963f3b3916b5d94ecd3f3f5056394b43"
        "50e190a7baa61062d797ebc3180bc23e0c743e46737e659d4e02633c3fd1bb33"),
        "KAT first message");
    ok(mcsi_resp_with(&cb, m1, kb, m2, &w, r_b));
    ok_msg(hex_eq(m2, MCSI_MSG_BYTES,
        "101112131415161718191a1b1c1d1e1fa069f43a93dad16c1546cf615ad47a4a"
        "aa1ef15fe53197a7155485860d4fb2229dfec2056f481e286bc3e151ea0ea6ea"
        "ea5cec8834d5f47a4e189f1a059f7bd9f3dc6d8426da26335dc1688da8604bfa"),
        "KAT reply");
    ok(mcsi_fin(&ca, &st, m2, ka));
    ok_msg(hex_eq(ka, MCSI_SESSION_KEY_BYTES,
        "97f23dfd5950805a17a60e9724ea44260d45d8a557bc5845f5a385026aff8cca"),
        "KAT session key");
    ok_msg(memcmp(ka, kb, sizeof ka) == 0, "KAT both sides agree");

    mcsi_rng_use_system();
}

int main(void)
{
    printf("MCSI reference implementation, test suite\n\n");
    test_u512();
    test_fp();
    test_hash();
    test_aead();
    test_curve();
    test_action();
    test_keygen_distribution();
    test_protocol();
    test_malicious_peer();
    test_kat();
    printf("\n%d checks, %d failures\n", checks, failures);
    return failures != 0;
}
