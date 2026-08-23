/* The CSIDH class group action and public key validation. */
#ifndef MCSI_CSIDH_H
#define MCSI_CSIDH_H

#include <stdint.h>
#include <stddef.h>

#include "mont.h"

/* A private key is an exponent vector in {-CSIDH_M,..,CSIDH_M}^CSIDH_N. */
typedef struct {
    int8_t e[CSIDH_N];
} csidh_private;

/* A public key is the Montgomery coefficient of a curve in X, encoded as
 * FP_BYTES big-endian bytes. */
typedef struct {
    fp A;
} csidh_public;

extern const csidh_public csidh_base;      /* E_0 : y^2 = x^3 + x, i.e. A = 0 */

void csidh_private_gen(csidh_private *sk);

/* out = [sk] * in.  Returns 1 on success.  The result does not depend on the
 * internal randomness, only the running time does. */
int  csidh_action(csidh_public *out, const csidh_public *in,
                  const csidh_private *sk);

/* Is this the Montgomery coefficient of a supersingular curve over F_p with
 * F_p-rational endomorphism ring Z[pi]?  This is the Validate of the paper. */
int  csidh_validate(const csidh_public *pk);

void csidh_public_enc(uint8_t out[FP_BYTES], const csidh_public *pk);
int  csidh_public_dec(csidh_public *pk, const uint8_t in[FP_BYTES]);

#endif /* MCSI_CSIDH_H */
