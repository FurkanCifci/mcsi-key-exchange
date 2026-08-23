/* Random bytes.  Uses getrandom(2) where available and /dev/urandom
 * otherwise.  A deterministic override exists for reproducible tests. */
#ifndef MCSI_RNG_H
#define MCSI_RNG_H

#include <stddef.h>
#include <stdint.h>

void mcsi_randombytes(uint8_t *out, size_t len);

/* Replace the generator with a deterministic stream derived from seed.
 * Only for tests and known-answer vectors; never use in deployment. */
void mcsi_rng_seed_for_tests(const uint8_t seed[32]);
void mcsi_rng_use_system(void);

#endif
