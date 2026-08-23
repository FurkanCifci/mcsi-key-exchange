#include <stdio.h>
#include <string.h>

#include "rng.h"
#include "sha256.h"

#if defined(__linux__)
#include <sys/random.h>
#endif

static int deterministic = 0;
static uint8_t det_key[32];
static uint64_t det_ctr = 0;

void mcsi_rng_seed_for_tests(const uint8_t seed[32])
{
    memcpy(det_key, seed, 32);
    det_ctr = 0;
    deterministic = 1;
}

void mcsi_rng_use_system(void) { deterministic = 0; }

void mcsi_randombytes(uint8_t *out, size_t len)
{
    if (deterministic) {
        while (len) {
            uint8_t blk[32], in[40];
            memcpy(in, det_key, 32);
            for (size_t i = 0; i < 8; i++)
                in[32 + i] = (uint8_t)(det_ctr >> (8 * i));
            det_ctr++;
            mcsi_sha256(blk, in, sizeof in);
            size_t n = len < 32 ? len : 32;
            memcpy(out, blk, n);
            out += n;
            len -= n;
        }
        return;
    }
#if defined(__linux__)
    while (len) {
        ssize_t n = getrandom(out, len, 0);
        if (n <= 0) continue;
        out += n;
        len -= (size_t)n;
    }
#else
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f) abort();
    if (fread(out, 1, len, f) != len) abort();
    fclose(f);
#endif
}
