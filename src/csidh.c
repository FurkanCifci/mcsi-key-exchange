#include <string.h>

#include "csidh.h"
#include "rng.h"

const csidh_public csidh_base = { { { 0, 0, 0, 0, 0, 0, 0, 0 } } };

/* --------------------------------------------------------------------- */

static void fp_random(fp *r)
{
    uint8_t buf[FP_BYTES];
    for (;;) {
        mcsi_randombytes(buf, sizeof buf);
        buf[0] &= 0x7f;                 /* p has 511 bits */
        if (fp_dec(r, buf) && !fp_iszero(r))
            return;
    }
}

void csidh_private_gen(csidh_private *sk)
{
    uint8_t buf[CSIDH_N];
    for (size_t i = 0; i < CSIDH_N; i++) {
        for (;;) {
            mcsi_randombytes(&buf[i], 1);
            /* rejection sample a uniform value in [-M, M] */
            uint8_t v = buf[i] % 256;
            const uint8_t range = 2 * CSIDH_M + 1;          /* 11 */
            const uint8_t limit = (uint8_t)(256 / range) * range;  /* 253 */
            if (v >= limit)
                continue;
            sk->e[i] = (int8_t)(v % range) - CSIDH_M;
            break;
        }
    }
}

/* Is x the x-coordinate of a point on E_{A/C} (rather than on its twist)?
 * rhs = x^3 + (A/C) x^2 + x; multiply through by C^2 to avoid an inversion:
 *   C^2 rhs = C x (C x^2 + A x + C) * ... we simply test C * x * (C x^2 + A x + C).
 */
static int on_curve(const fp *x, const proj *A)
{
    fp t, u;
    fp_mul3(&t, x, x);            /* x^2 */
    fp_mul3(&t, &t, &A->z);       /* C x^2 */
    fp_mul3(&u, &A->x, x);        /* A x */
    fp_add3(&t, &t, &u);
    fp_add3(&t, &t, &A->z);       /* C x^2 + A x + C */
    fp_mul3(&t, &t, x);           /* x (C x^2 + A x + C) */
    fp_mul3(&t, &t, &A->z);       /* multiply by C so the quotient by C is a square iff this is */
    return fp_issquare(&t);
}

int csidh_action(csidh_public *out, const csidh_public *in,
                 const csidh_private *sk)
{
    proj A;
    fp_copy(&A.x, &in->A);
    fp_copy(&A.z, &fp_one);

    int8_t e[CSIDH_N];
    memcpy(e, sk->e, sizeof e);

    for (;;) {
        int todo = 0;
        for (size_t i = 0; i < CSIDH_N; i++)
            if (e[i]) { todo = 1; break; }
        if (!todo)
            break;

        fp x;
        fp_random(&x);
        int positive = on_curve(&x, &A);

        /* the small primes we can act with using this point */
        size_t idx[CSIDH_N];
        size_t cnt = 0;
        for (size_t i = 0; i < CSIDH_N; i++) {
            if (e[i] == 0) continue;
            if ((e[i] > 0) == (positive != 0))
                idx[cnt++] = i;
        }
        if (cnt == 0)
            continue;

        u512 k, cof;
        u512_set(&k, 1);
        u512_from_limbs(&cof, FP_P_PLUS_1);
        for (size_t j = 0; j < cnt; j++) {
            u512_mul_small(&k, &k, CSIDH_ELLS[idx[j]]);
            u512_div_small(&cof, &cof, CSIDH_ELLS[idx[j]]);
        }

        proj a24, P;
        mont_a24(&a24, &A);
        fp_copy(&P.x, &x);
        fp_copy(&P.z, &fp_one);
        mont_xmul(&P, &P, &cof, &a24);

        for (size_t j = 0; j < cnt; j++) {
            const uint64_t ell = CSIDH_ELLS[idx[j]];
            u512 rest;
            u512_div_small(&rest, &k, ell);

            proj K;
            mont_xmul(&K, &P, &rest, &a24);
            if (!proj_is_infinity(&K)) {
                proj Anew;
                mont_isogeny(&Anew, &A, &K, ell, &P, 1);
                A = Anew;
                mont_a24(&a24, &A);
                e[idx[j]] = (int8_t)(e[idx[j]] - (positive ? 1 : -1));
            }
            k = rest;
        }
    }

    /* normalise (A : C) to affine A/C */
    fp inv_c;
    fp_inv(&inv_c, &A.z);
    fp_mul3(&out->A, &A.x, &inv_c);
    return 1;
}

int csidh_validate(const csidh_public *pk)
{
    proj A;
    fp_copy(&A.x, &pk->A);
    fp_copy(&A.z, &fp_one);

    /* A^2 = 4 is excluded: the curve would be singular */
    fp four, sq;
    fp_set(&four, 4);
    fp_sq2(&sq, &A.x);
    if (fp_eq(&sq, &four))
        return 0;

    proj a24;
    mont_a24(&a24, &A);
    u512 bound;
    u512_from_limbs(&bound, FP_4SQRTP);

    for (int attempt = 0; attempt < 32; attempt++) {
        fp x;
        fp_random(&x);
        proj P;
        fp_copy(&P.x, &x);
        fp_copy(&P.z, &fp_one);

        u512 d;
        u512_set(&d, 1);
        for (size_t i = 0; i < CSIDH_N; i++) {
            const uint64_t ell = CSIDH_ELLS[i];
            u512 cof;
            u512_from_limbs(&cof, CSIDH_COFACTOR[i]);
            proj Q, R;
            mont_xmul(&Q, &P, &cof, &a24);
            mont_xmul_small(&R, &Q, ell, &a24);
            if (!proj_is_infinity(&R))
                return 0;               /* order does not divide p+1 */
            if (!proj_is_infinity(&Q)) {
                u512_mul_small(&d, &d, ell);
                if (u512_cmp(&d, &bound) > 0)
                    return 1;
            }
        }
    }
    return 0;
}

void csidh_public_enc(uint8_t out[FP_BYTES], const csidh_public *pk)
{
    fp_enc(out, &pk->A);
}

int csidh_public_dec(csidh_public *pk, const uint8_t in[FP_BYTES])
{
    return fp_dec(&pk->A, in);
}
