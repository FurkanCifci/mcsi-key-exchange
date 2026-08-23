/* Arithmetic in F_p for the CSIDH-512 prime.
 *
 * Elements are held in Montgomery form: the struct stores a * R mod p with
 * R = 2^512.  Conversion happens in fp_set / fp_dec / fp_enc, so callers
 * never see the representation.
 *
 * This code is straightforward and portable.  It is not constant time: the
 * exponentiation used for inversion and for the Legendre symbol branches on
 * exponent bits, which are public here, but the reader should not mistake
 * this for a side-channel hardened implementation.  See the README.
 */
#ifndef MCSI_FP_H
#define MCSI_FP_H

#include <stdint.h>
#include <stddef.h>

#include "params512.h"
#include "u512.h"

typedef struct {
    uint64_t c[FP_LIMBS];
} fp;

extern const fp fp_zero;
extern const fp fp_one;

void fp_set(fp *r, uint64_t v);                 /* r = v */
void fp_copy(fp *r, const fp *a);
int  fp_iszero(const fp *a);
int  fp_eq(const fp *a, const fp *b);

void fp_add3(fp *r, const fp *a, const fp *b);
void fp_sub3(fp *r, const fp *a, const fp *b);
void fp_neg(fp *r, const fp *a);
void fp_mul3(fp *r, const fp *a, const fp *b);
void fp_sq2(fp *r, const fp *a);

void fp_pow(fp *r, const fp *a, const u512 *e);
void fp_inv(fp *r, const fp *a);                /* r = a^{-1}; 0 maps to 0 */
int  fp_issquare(const fp *a);                  /* 1 if a is a square or 0 */

/* Canonical encoding: 64 bytes, big-endian, of the integer in [0, p). */
void fp_enc(uint8_t out[FP_BYTES], const fp *a);
int  fp_dec(fp *r, const uint8_t in[FP_BYTES]); /* 0 if the value is >= p */

void fp_cswap(fp *a, fp *b, uint64_t mask);     /* swap when mask == 1 */

/* Optional operation counters.  Compiling the library with -DMCSI_FP_COUNT
 * makes every field operation bump a counter, which gives a machine
 * independent cost measure.  The counters are not thread safe and the build
 * is slower, so they are off by default. */
#ifdef MCSI_FP_COUNT
extern unsigned long long fp_ctr_mul;   /* all fp_mul3 calls, squarings too */
extern unsigned long long fp_ctr_sq;    /* the fp_sq2 subset of the above   */
extern unsigned long long fp_ctr_addsub;
extern unsigned long long fp_ctr_inv;
extern unsigned long long fp_ctr_sqrt;  /* Legendre symbol evaluations      */
void fp_ctr_reset(void);
#endif

#endif /* MCSI_FP_H */
