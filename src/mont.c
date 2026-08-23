#include <string.h>

#include "mont.h"

int proj_is_infinity(const proj *P) { return fp_iszero(&P->z); }

void mont_a24(proj *a24, const proj *A)
{
    fp two_c;
    fp_add3(&two_c, &A->z, &A->z);        /* 2C */
    fp_add3(&a24->x, &A->x, &two_c);      /* A + 2C */
    fp_add3(&a24->z, &two_c, &two_c);     /* 4C */
}

void mont_xdbl(proj *Q, const proj *P, const proj *a24)
{
    fp t0, t1, t2;
    fp_sub3(&t0, &P->x, &P->z);
    fp_add3(&t1, &P->x, &P->z);
    fp_sq2(&t0, &t0);                     /* (X-Z)^2 */
    fp_sq2(&t1, &t1);                     /* (X+Z)^2 */
    fp_mul3(&t2, &a24->z, &t0);           /* 4C (X-Z)^2 */
    fp_mul3(&Q->x, &t2, &t1);
    fp_sub3(&t1, &t1, &t0);               /* 4XZ */
    fp_mul3(&t0, &a24->x, &t1);           /* (A+2C) 4XZ */
    fp_add3(&t2, &t2, &t0);
    fp_mul3(&Q->z, &t2, &t1);
}

void mont_xadd(proj *R, const proj *P, const proj *Q, const proj *D)
{
    fp t0, t1, t2, t3;
    fp_add3(&t0, &P->x, &P->z);
    fp_sub3(&t1, &P->x, &P->z);
    fp_add3(&t2, &Q->x, &Q->z);
    fp_sub3(&t3, &Q->x, &Q->z);
    fp_mul3(&t0, &t0, &t3);
    fp_mul3(&t1, &t1, &t2);
    fp_add3(&t2, &t0, &t1);
    fp_sub3(&t3, &t0, &t1);
    fp_sq2(&t2, &t2);
    fp_sq2(&t3, &t3);
    fp_mul3(&R->x, &D->z, &t2);
    fp_mul3(&R->z, &D->x, &t3);
}

static void ladder(proj *Q, const proj *P, const u512 *k, const proj *a24)
{
    proj R0, R1;
    size_t bits = u512_bitlen(k);
    if (bits == 0) {                       /* [0] P = infinity */
        fp_copy(&Q->x, &fp_one);
        fp_copy(&Q->z, &fp_zero);
        return;
    }
    fp_copy(&R0.x, &fp_one);
    fp_copy(&R0.z, &fp_zero);
    R1 = *P;

    uint64_t prev = 0;
    for (size_t i = bits; i-- > 0;) {
        uint64_t bit = (uint64_t)u512_bit(k, i);
        uint64_t sw = bit ^ prev;
        prev = bit;
        fp_cswap(&R0.x, &R1.x, sw);
        fp_cswap(&R0.z, &R1.z, sw);

        proj add, dbl;
        mont_xadd(&add, &R0, &R1, P);
        mont_xdbl(&dbl, &R0, a24);
        R1 = add;
        R0 = dbl;
    }
    fp_cswap(&R0.x, &R1.x, prev);
    fp_cswap(&R0.z, &R1.z, prev);
    *Q = R0;
}

void mont_xmul(proj *Q, const proj *P, const u512 *k, const proj *a24)
{
    ladder(Q, P, k, a24);
}

void mont_xmul_small(proj *Q, const proj *P, uint64_t k, const proj *a24)
{
    u512 s;
    u512_set(&s, k);
    ladder(Q, P, &s, a24);
}

void mont_isogeny(proj *Aout, const proj *A, const proj *K, uint64_t ell,
                  proj *push, size_t npush)
{
    const size_t s = (size_t)((ell - 1) / 2);
    proj a24;
    mont_a24(&a24, A);

    static _Thread_local proj mult[MONT_MAX_S];
    static _Thread_local fp pre[MONT_MAX_S + 1], suf[MONT_MAX_S + 1];

    /* kernel multiples [1]K .. [s]K */
    mult[0] = *K;
    if (s >= 2)
        mont_xdbl(&mult[1], K, &a24);
    for (size_t i = 2; i < s; i++)
        mont_xadd(&mult[i], &mult[i - 1], K, &mult[i - 2]);

    /* PX = prod X_i, PZ = prod Z_i, prods[i] = X_i Z_i */
    fp PX, PZ;
    fp_copy(&PX, &fp_one);
    fp_copy(&PZ, &fp_one);
    fp_copy(&pre[0], &fp_one);
    for (size_t i = 0; i < s; i++) {
        fp_mul3(&PX, &PX, &mult[i].x);
        fp_mul3(&PZ, &PZ, &mult[i].z);
        fp t;
        fp_mul3(&t, &mult[i].x, &mult[i].z);
        fp_mul3(&pre[i + 1], &pre[i], &t);
    }
    fp_copy(&suf[s], &fp_one);
    for (size_t i = s; i-- > 0;) {
        fp t;
        fp_mul3(&t, &mult[i].x, &mult[i].z);
        fp_mul3(&suf[i], &suf[i + 1], &t);
    }

    /* T = sum_i (X_i^2 - Z_i^2) * prod_{j != i} (X_j Z_j) */
    fp T;
    fp_copy(&T, &fp_zero);
    for (size_t i = 0; i < s; i++) {
        fp xx, zz, d, t;
        fp_sq2(&xx, &mult[i].x);
        fp_sq2(&zz, &mult[i].z);
        fp_sub3(&d, &xx, &zz);
        fp_mul3(&t, &d, &pre[i]);
        fp_mul3(&t, &t, &suf[i + 1]);
        fp_add3(&T, &T, &t);
    }

    /* A' : C' = PX (A PX PZ - 6 C T) : C PZ^3 */
    fp six, t0, t1;
    fp_set(&six, 6);
    fp_mul3(&t0, &A->x, &PX);
    fp_mul3(&t0, &t0, &PZ);               /* A PX PZ */
    fp_mul3(&t1, &A->z, &T);
    fp_mul3(&t1, &t1, &six);              /* 6 C T */
    fp_sub3(&t0, &t0, &t1);
    fp num, den;
    fp_mul3(&num, &PX, &t0);
    fp_sq2(&t1, &PZ);
    fp_mul3(&t1, &t1, &PZ);               /* PZ^3 */
    fp_mul3(&den, &A->z, &t1);
    Aout->x = num;
    Aout->z = den;

    /* push the requested points through */
    for (size_t n = 0; n < npush; n++) {
        if (proj_is_infinity(&push[n]))
            continue;
        fp an, ad;
        fp_copy(&an, &fp_one);
        fp_copy(&ad, &fp_one);
        for (size_t i = 0; i < s; i++) {
            fp u, v, w;
            fp_mul3(&u, &push[n].x, &mult[i].x);
            fp_mul3(&v, &push[n].z, &mult[i].z);
            fp_sub3(&w, &u, &v);
            fp_mul3(&an, &an, &w);          /* X X_i - Z Z_i */
            fp_mul3(&u, &push[n].x, &mult[i].z);
            fp_mul3(&v, &push[n].z, &mult[i].x);
            fp_sub3(&w, &u, &v);
            fp_mul3(&ad, &ad, &w);          /* X Z_i - Z X_i */
        }
        fp_sq2(&an, &an);
        fp_sq2(&ad, &ad);
        fp_mul3(&push[n].x, &push[n].x, &an);
        fp_mul3(&push[n].z, &push[n].z, &ad);
    }
}
