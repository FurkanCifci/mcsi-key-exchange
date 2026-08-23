/* Plain 512-bit unsigned integers.
 *
 * Used for scalars, exponents and the order accumulator in validation.  No
 * modular reduction happens here; see fp.h for arithmetic in F_p.
 */
#ifndef MCSI_U512_H
#define MCSI_U512_H

#include <stdint.h>
#include <stddef.h>

#include "params512.h"

/* The arithmetic needs a 128-bit product of two 64-bit limbs.  Every
 * compiler we target offers one as an extension; standard C does not, so the
 * declaration is marked as an extension to keep -Wpedantic quiet. */
#if defined(__SIZEOF_INT128__)
__extension__ typedef unsigned __int128 mcsi_u128;
#else
# error "MCSI needs a 128-bit unsigned integer type"
#endif

typedef struct {
    uint64_t c[FP_LIMBS];      /* little-endian limbs */
} u512;

void u512_set(u512 *x, uint64_t v);
void u512_from_limbs(u512 *x, const uint64_t limbs[FP_LIMBS]);
int  u512_bit(const u512 *x, size_t i);
int  u512_iszero(const u512 *x);
int  u512_cmp(const u512 *a, const u512 *b);          /* -1, 0, 1 */
size_t u512_bitlen(const u512 *x);

uint64_t u512_add3(u512 *r, const u512 *a, const u512 *b);   /* returns carry */
uint64_t u512_sub3(u512 *r, const u512 *a, const u512 *b);   /* returns borrow */

/* r = a * b with b a single limb.  Returns the overflow beyond 512 bits. */
uint64_t u512_mul_small(u512 *r, const u512 *a, uint64_t b);

/* r = a / b with b a single limb; b must divide a exactly for our uses. */
void u512_div_small(u512 *r, const u512 *a, uint64_t b);

#endif /* MCSI_U512_H */
