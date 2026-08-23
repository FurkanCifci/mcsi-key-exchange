/* Dumps field arithmetic results for cross-checking against Python.
 * Usage: ./test_fp  > out.txt   then  python3 test/check_fp.py out.txt
 */
#include <stdio.h>
#include <string.h>

#include "fp.h"

static uint64_t rng_state = 0x0123456789abcdefULL;

static uint64_t next(void)
{
    /* splitmix64, deterministic so the Python side can reproduce it */
    uint64_t z = (rng_state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static void rand_bytes(uint8_t b[FP_BYTES])
{
    for (size_t i = 0; i < FP_BYTES; i += 8) {
        uint64_t v = next();
        for (size_t j = 0; j < 8; j++) b[i + j] = (uint8_t)(v >> (8 * j));
    }
    b[0] &= 0x3f;               /* keep the value below p */
}

static void show(const char *tag, const fp *a)
{
    uint8_t b[FP_BYTES];
    fp_enc(b, a);
    printf("%s ", tag);
    for (size_t i = 0; i < FP_BYTES; i++) printf("%02x", b[i]);
    printf("\n");
}

int main(void)
{
    for (int iter = 0; iter < 40; iter++) {
        uint8_t ba[FP_BYTES], bb[FP_BYTES];
        fp a, b, r;
        rand_bytes(ba);
        rand_bytes(bb);
        if (!fp_dec(&a, ba) || !fp_dec(&b, bb)) { printf("DECFAIL\n"); continue; }

        show("a", &a);
        show("b", &b);
        fp_add3(&r, &a, &b); show("add", &r);
        fp_sub3(&r, &a, &b); show("sub", &r);
        fp_mul3(&r, &a, &b); show("mul", &r);
        fp_sq2(&r, &a);      show("sq", &r);
        fp_neg(&r, &a);      show("neg", &r);
        fp_inv(&r, &a);      show("inv", &r);
        printf("sq? %d\n", fp_issquare(&a));
    }

    /* a couple of structural checks that do not need Python */
    fp one, t;
    fp_set(&one, 1);
    printf("one_is_fp_one %d\n", fp_eq(&one, &fp_one));
    fp_set(&t, 0);
    printf("zero_is_zero %d\n", fp_iszero(&t));
    fp a, ia, prod;
    fp_set(&a, 123456789);
    fp_inv(&ia, &a);
    fp_mul3(&prod, &a, &ia);
    printf("inv_roundtrip %d\n", fp_eq(&prod, &fp_one));
    return 0;
}
