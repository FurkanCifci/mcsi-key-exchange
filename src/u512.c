#include "u512.h"

void u512_set(u512 *x, uint64_t v)
{
    x->c[0] = v;
    for (size_t i = 1; i < FP_LIMBS; i++)
        x->c[i] = 0;
}

void u512_from_limbs(u512 *x, const uint64_t limbs[FP_LIMBS])
{
    for (size_t i = 0; i < FP_LIMBS; i++)
        x->c[i] = limbs[i];
}

int u512_bit(const u512 *x, size_t i)
{
    if (i >= 64 * FP_LIMBS)
        return 0;
    return (int)((x->c[i / 64] >> (i % 64)) & 1);
}

int u512_iszero(const u512 *x)
{
    uint64_t acc = 0;
    for (size_t i = 0; i < FP_LIMBS; i++)
        acc |= x->c[i];
    return acc == 0;
}

int u512_cmp(const u512 *a, const u512 *b)
{
    for (size_t i = FP_LIMBS; i-- > 0;) {
        if (a->c[i] < b->c[i]) return -1;
        if (a->c[i] > b->c[i]) return 1;
    }
    return 0;
}

size_t u512_bitlen(const u512 *x)
{
    for (size_t i = FP_LIMBS; i-- > 0;) {
        if (x->c[i]) {
            size_t n = 0;
            uint64_t v = x->c[i];
            while (v) { v >>= 1; n++; }
            return 64 * i + n;
        }
    }
    return 0;
}

uint64_t u512_add3(u512 *r, const u512 *a, const u512 *b)
{
    mcsi_u128 carry = 0;
    for (size_t i = 0; i < FP_LIMBS; i++) {
        carry += (mcsi_u128)a->c[i] + b->c[i];
        r->c[i] = (uint64_t)carry;
        carry >>= 64;
    }
    return (uint64_t)carry;
}

uint64_t u512_sub3(u512 *r, const u512 *a, const u512 *b)
{
    mcsi_u128 borrow = 0;
    for (size_t i = 0; i < FP_LIMBS; i++) {
        mcsi_u128 t = (mcsi_u128)a->c[i] - b->c[i] - borrow;
        r->c[i] = (uint64_t)t;
        borrow = (t >> 64) & 1;
    }
    return (uint64_t)borrow;
}

uint64_t u512_mul_small(u512 *r, const u512 *a, uint64_t b)
{
    mcsi_u128 carry = 0;
    for (size_t i = 0; i < FP_LIMBS; i++) {
        carry += (mcsi_u128)a->c[i] * b;
        r->c[i] = (uint64_t)carry;
        carry >>= 64;
    }
    return (uint64_t)carry;
}

void u512_div_small(u512 *r, const u512 *a, uint64_t b)
{
    mcsi_u128 rem = 0;
    for (size_t i = FP_LIMBS; i-- > 0;) {
        mcsi_u128 cur = (rem << 64) | a->c[i];
        r->c[i] = (uint64_t)(cur / b);
        rem = cur % b;
    }
}
