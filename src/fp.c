#include <string.h>

#include "fp.h"

const fp fp_zero = { { 0, 0, 0, 0, 0, 0, 0, 0 } };
const fp fp_one  = { { 0xc8fc8df598726f0aULL, 0x7b1bc81750a6af95ULL,
                       0x5d319e67c1e961b4ULL, 0xb0aa7275301955f1ULL,
                       0x4a080672d9ba6c64ULL, 0x97a5ef8a246ee77bULL,
                       0x06ea9e5d4383676aULL, 0x3496e2e117e0ec80ULL } };

/* --------------------------------------------------------------------- */

#ifdef MCSI_FP_COUNT
unsigned long long fp_ctr_mul, fp_ctr_sq, fp_ctr_addsub, fp_ctr_inv, fp_ctr_sqrt;
void fp_ctr_reset(void)
{
    fp_ctr_mul = fp_ctr_sq = fp_ctr_addsub = fp_ctr_inv = fp_ctr_sqrt = 0;
}
#define CTR(x) ((void)(x++))
#else
#define CTR(x) ((void)0)
#endif

/* Subtract p from r when r >= p and enable is all ones.  No branch depends on
 * r, so the routine is safe to run on secret values. */
static void cond_sub_p(uint64_t r[FP_LIMBS], uint64_t enable)
{
    uint64_t t[FP_LIMBS];
    mcsi_u128 borrow = 0;
    for (size_t i = 0; i < FP_LIMBS; i++) {
        mcsi_u128 d = (mcsi_u128)r[i] - FP_P[i] - borrow;
        t[i] = (uint64_t)d;
        borrow = (d >> 64) & 1;
    }
    /* no borrow means r >= p, so the difference is the one to keep */
    uint64_t mask = ((uint64_t)borrow - 1) & enable;
    for (size_t i = 0; i < FP_LIMBS; i++)
        r[i] = (r[i] & ~mask) | (t[i] & mask);
}

static void reduce_once(uint64_t r[FP_LIMBS])
{
    cond_sub_p(r, ~(uint64_t)0);
}

void fp_copy(fp *r, const fp *a) { memcpy(r, a, sizeof *r); }

int fp_iszero(const fp *a)
{
    uint64_t acc = 0;
    for (size_t i = 0; i < FP_LIMBS; i++) acc |= a->c[i];
    return acc == 0;
}

int fp_eq(const fp *a, const fp *b)
{
    uint64_t acc = 0;
    for (size_t i = 0; i < FP_LIMBS; i++) acc |= a->c[i] ^ b->c[i];
    return acc == 0;
}

void fp_add3(fp *r, const fp *a, const fp *b)
{
    CTR(fp_ctr_addsub);
    mcsi_u128 carry = 0;
    for (size_t i = 0; i < FP_LIMBS; i++) {
        carry += (mcsi_u128)a->c[i] + b->c[i];
        r->c[i] = (uint64_t)carry;
        carry >>= 64;
    }
    reduce_once(r->c);
}

void fp_sub3(fp *r, const fp *a, const fp *b)
{
    CTR(fp_ctr_addsub);
    mcsi_u128 borrow = 0;
    for (size_t i = 0; i < FP_LIMBS; i++) {
        mcsi_u128 d = (mcsi_u128)a->c[i] - b->c[i] - borrow;
        r->c[i] = (uint64_t)d;
        borrow = (d >> 64) & 1;
    }
    /* if we borrowed, add p back */
    uint64_t mask = (uint64_t)(0 - borrow);
    mcsi_u128 carry = 0;
    for (size_t i = 0; i < FP_LIMBS; i++) {
        carry += (mcsi_u128)r->c[i] + (FP_P[i] & mask);
        r->c[i] = (uint64_t)carry;
        carry >>= 64;
    }
}

void fp_neg(fp *r, const fp *a)
{
    if (fp_iszero(a)) { fp_copy(r, a); return; }
    mcsi_u128 borrow = 0;
    for (size_t i = 0; i < FP_LIMBS; i++) {
        mcsi_u128 d = (mcsi_u128)FP_P[i] - a->c[i] - borrow;
        r->c[i] = (uint64_t)d;
        borrow = (d >> 64) & 1;
    }
}

/* Coarsely integrated operand scanning Montgomery multiplication.
 * Since p < 2^511 the intermediate value never needs more than one extra
 * limb and a single conditional subtraction finishes the job. */
/* Montgomery multiplication, coarsely integrated operand scanning.
 *
 * Reducing a product of two residues below p leaves a value below 2p.  Our
 * prime has 511 bits, so 2p is below 2^512 and the accumulator can never
 * carry out of its top word: the single conditional subtraction at the end
 * is enough, and no branch on the operands is needed.  The assertion is what
 * makes that argument checkable if the prime is ever changed. */
_Static_assert(FP_BITS <= 511,
               "the final reduction assumes 2p < 2^512");

void fp_mul3(fp *r, const fp *a, const fp *b)
{
    CTR(fp_ctr_mul);
    uint64_t t[FP_LIMBS + 2];
    memset(t, 0, sizeof t);

    for (size_t i = 0; i < FP_LIMBS; i++) {
        mcsi_u128 c = 0;
        for (size_t j = 0; j < FP_LIMBS; j++) {
            c += (mcsi_u128)a->c[j] * b->c[i] + t[j];
            t[j] = (uint64_t)c;
            c >>= 64;
        }
        c += t[FP_LIMBS];
        t[FP_LIMBS] = (uint64_t)c;
        t[FP_LIMBS + 1] = (uint64_t)(c >> 64);

        uint64_t m = t[0] * FP_INV_MIN_P_MOD_R;
        c = (mcsi_u128)m * FP_P[0] + t[0];
        c >>= 64;
        for (size_t j = 1; j < FP_LIMBS; j++) {
            c += (mcsi_u128)m * FP_P[j] + t[j];
            t[j - 1] = (uint64_t)c;
            c >>= 64;
        }
        c += t[FP_LIMBS];
        t[FP_LIMBS - 1] = (uint64_t)c;
        t[FP_LIMBS] = t[FP_LIMBS + 1] + (uint64_t)(c >> 64);
        t[FP_LIMBS + 1] = 0;
    }

    for (size_t i = 0; i < FP_LIMBS; i++)
        r->c[i] = t[i];
    reduce_once(r->c);
}

void fp_sq2(fp *r, const fp *a) { CTR(fp_ctr_sq); fp_mul3(r, a, a); }

void fp_set(fp *r, uint64_t v)
{
    fp t;
    t.c[0] = v;
    for (size_t i = 1; i < FP_LIMBS; i++) t.c[i] = 0;
    fp r2;
    for (size_t i = 0; i < FP_LIMBS; i++) r2.c[i] = FP_R2[i];
    fp_mul3(r, &t, &r2);
}

void fp_pow(fp *r, const fp *a, const u512 *e)
{
    fp acc, base;
    fp_copy(&acc, &fp_one);
    fp_copy(&base, a);
    size_t bits = u512_bitlen(e);
    for (size_t i = 0; i < bits; i++) {
        if (u512_bit(e, i))
            fp_mul3(&acc, &acc, &base);
        fp_sq2(&base, &base);
    }
    fp_copy(r, &acc);
}

void fp_inv(fp *r, const fp *a)
{
    CTR(fp_ctr_inv);
    u512 e;
    u512_from_limbs(&e, FP_P_MINUS_2);
    fp_pow(r, a, &e);
}

int fp_issquare(const fp *a)
{
    CTR(fp_ctr_sqrt);
    u512 e;
    u512_from_limbs(&e, FP_P_MINUS_1_HALF);
    fp t;
    fp_pow(&t, a, &e);
    /* zero counts as a square, and for a nonzero a the Legendre symbol is 1
     * exactly when the power is 1.  Written without a branch on a. */
    return fp_eq(&t, &fp_one) | fp_iszero(a);
}

void fp_enc(uint8_t out[FP_BYTES], const fp *a)
{
    /* leave Montgomery form: multiply by 1 */
    fp t, one;
    one.c[0] = 1;
    for (size_t i = 1; i < FP_LIMBS; i++) one.c[i] = 0;
    fp_mul3(&t, a, &one);
    for (size_t i = 0; i < FP_LIMBS; i++) {
        uint64_t v = t.c[i];
        for (size_t j = 0; j < 8; j++)
            out[FP_BYTES - 1 - (8 * i + j)] = (uint8_t)(v >> (8 * j));
    }
}

int fp_dec(fp *r, const uint8_t in[FP_BYTES])
{
    fp t;
    for (size_t i = 0; i < FP_LIMBS; i++) {
        uint64_t v = 0;
        for (size_t j = 0; j < 8; j++)
            v |= (uint64_t)in[FP_BYTES - 1 - (8 * i + j)] << (8 * j);
        t.c[i] = v;
    }
    /* reject values that are not the canonical representative */
    for (size_t i = FP_LIMBS; i-- > 0;) {
        if (t.c[i] < FP_P[i]) break;
        if (t.c[i] > FP_P[i]) return 0;
        if (i == 0) return 0;      /* equal to p */
    }
    fp r2;
    for (size_t i = 0; i < FP_LIMBS; i++) r2.c[i] = FP_R2[i];
    fp_mul3(r, &t, &r2);
    return 1;
}

void fp_cswap(fp *a, fp *b, uint64_t bit)
{
    uint64_t mask = (uint64_t)0 - (bit & 1);
    for (size_t i = 0; i < FP_LIMBS; i++) {
        uint64_t t = mask & (a->c[i] ^ b->c[i]);
        a->c[i] ^= t;
        b->c[i] ^= t;
    }
}
