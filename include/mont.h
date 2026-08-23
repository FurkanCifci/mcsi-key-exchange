/* x-only arithmetic on Montgomery curves E_{A/C} : y^2 = x^3 + (A/C) x^2 + x.
 *
 * Points are projective pairs (X : Z) and the point at infinity is Z = 0.
 * Curves are carried projectively as (A : C) so that the class group action
 * needs no field inversion until the very end.
 */
#ifndef MCSI_MONT_H
#define MCSI_MONT_H

#include "fp.h"

typedef struct {
    fp x, z;
} proj;

int  proj_is_infinity(const proj *P);

/* A24 = (A + 2C : 4C), the constant the doubling formula wants. */
void mont_a24(proj *a24, const proj *A);

void mont_xdbl(proj *Q, const proj *P, const proj *a24);
void mont_xadd(proj *R, const proj *P, const proj *Q, const proj *D);

/* Q = [k] P using a Montgomery ladder. */
void mont_xmul(proj *Q, const proj *P, const u512 *k, const proj *a24);

/* Q = [k] P for a small scalar. */
void mont_xmul_small(proj *Q, const proj *P, uint64_t k, const proj *a24);

/* Image of the ell-isogeny with kernel <K>.
 *
 *   Aout receives the projective coefficient of the image curve;
 *   push[0..npush-1] are mapped through the isogeny in place.
 *
 * K must have exact order ell, and ell must be odd and at most MONT_MAX_ELL.
 */
#define MONT_MAX_ELL 587
#define MONT_MAX_S   ((MONT_MAX_ELL - 1) / 2)

void mont_isogeny(proj *Aout, const proj *A, const proj *K, uint64_t ell,
                  proj *push, size_t npush);

#endif /* MCSI_MONT_H */
