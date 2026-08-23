/* A constant time audit in the style of Langley's ctgrind.
 *
 * Secret data is handed to valgrind's memcheck as uninitialised memory.
 * Memcheck then reports every branch, every memory index and every division
 * whose outcome depends on it.  A report is therefore a real secret dependent
 * control flow or memory access, not a guess.
 *
 *     valgrind --error-limit=no ./build/ct_check action
 *
 * The point of this program is to document honestly where the reference
 * implementation is not constant time.  It is not a fix.
 */
#include <stdio.h>
#include <string.h>

#include <valgrind/memcheck.h>

#include "mcsi.h"
#include "rng.h"

#define SECRET(p, n)   VALGRIND_MAKE_MEM_UNDEFINED((p), (n))
#define PUBLIC(p, n)   VALGRIND_MAKE_MEM_DEFINED((p), (n))

static void audit_action(void)
{
    csidh_private sk;
    csidh_public out;
    csidh_private_gen(&sk);
    SECRET(&sk, sizeof sk);
    csidh_action(&out, &csidh_base, &sk);
    PUBLIC(&out, sizeof out);
    printf("action done, A[0] = %016llx\n", (unsigned long long)out.A.c[0]);
}

static void audit_field(void)
{
    fp a, b, r;
    uint8_t buf[FP_BYTES];
    mcsi_randombytes(buf, sizeof buf);
    buf[0] &= 0x3f;
    fp_dec(&a, buf);
    mcsi_randombytes(buf, sizeof buf);
    buf[0] &= 0x3f;
    fp_dec(&b, buf);

    SECRET(&a, sizeof a);
    fp_mul3(&r, &a, &b);
    fp_sq2(&r, &r);
    fp_add3(&r, &r, &b);
    fp_sub3(&r, &r, &b);
    fp_cswap(&r, &b, 1);
    PUBLIC(&r, sizeof r);
    printf("field done, r[0] = %016llx\n", (unsigned long long)r.c[0]);

    /* the exponentiations are separate: their exponent is public but their
     * base is secret */
    SECRET(&a, sizeof a);
    fp_inv(&r, &a);
    PUBLIC(&r, sizeof r);
    printf("inv done, r[0] = %016llx\n", (unsigned long long)r.c[0]);

    SECRET(&a, sizeof a);
    int s = fp_issquare(&a);
    PUBLIC(&s, sizeof s);
    printf("legendre done, s = %d\n", s);
}

static void audit_ladder(void)
{
    proj A, a24, P, Q;
    fp_copy(&A.x, &fp_zero);
    fp_copy(&A.z, &fp_one);
    mont_a24(&a24, &A);

    uint8_t buf[FP_BYTES];
    mcsi_randombytes(buf, sizeof buf);
    buf[0] &= 0x3f;
    fp_dec(&P.x, buf);
    fp_copy(&P.z, &fp_one);

    u512 k;
    u512_from_limbs(&k, FP_P_PLUS_1);
    SECRET(&k, sizeof k);
    mont_xmul(&Q, &P, &k, &a24);
    PUBLIC(&Q, sizeof Q);
    printf("ladder done, X[0] = %016llx\n", (unsigned long long)Q.x.c[0]);
}

static void audit_symmetric(void)
{
    uint8_t key[MCSI_KEY_LEN], nonce[MCSI_NONCE_LEN];
    uint8_t msg[FP_BYTES], ct[FP_BYTES + MCSI_TAG_LEN], pt[FP_BYTES];
    mcsi_randombytes(key, sizeof key);
    mcsi_randombytes(nonce, sizeof nonce);
    mcsi_randombytes(msg, sizeof msg);

    SECRET(key, sizeof key);
    SECRET(msg, sizeof msg);
    mcsi_aead_encrypt(ct, key, nonce, nonce, sizeof nonce, msg, sizeof msg);
    PUBLIC(ct, sizeof ct);
    int good = mcsi_aead_decrypt(pt, key, nonce, nonce, sizeof nonce,
                                 ct, sizeof ct);
    PUBLIC(&good, sizeof good);
    PUBLIC(pt, sizeof pt);
    printf("symmetric done, ok = %d, ct[0] = %02x\n", good, ct[0]);
}

int main(int argc, char **argv)
{
    const char *what = argc > 1 ? argv[1] : "all";
    if (!RUNNING_ON_VALGRIND)
        printf("note: not running under valgrind, this reports nothing\n");

    if (!strcmp(what, "field") || !strcmp(what, "all")) audit_field();
    if (!strcmp(what, "ladder") || !strcmp(what, "all")) audit_ladder();
    if (!strcmp(what, "symmetric") || !strcmp(what, "all")) audit_symmetric();
    if (!strcmp(what, "action") || !strcmp(what, "all")) audit_action();
    return 0;
}
