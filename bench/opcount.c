/* Machine independent cost of MCSI, in field operations.
 *
 * Wall clock timings depend on the machine, the compiler and how busy the
 * host is.  Counting multiplications in F_p does not, so these numbers are
 * the ones to compare against another implementation.  Build with
 * -DMCSI_FP_COUNT so that the counters in fp.c are compiled in.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mcsi.h"
#include "rng.h"

#ifndef MCSI_FP_COUNT
int main(void)
{
    printf("rebuild with -DMCSI_FP_COUNT\n");
    return 1;
}
#else

typedef struct { double mul, sq, addsub, inv, sqrt; } counts;

static counts snapshot(void)
{
    counts c;
    c.mul = (double)fp_ctr_mul;
    c.sq = (double)fp_ctr_sq;
    c.addsub = (double)fp_ctr_addsub;
    c.inv = (double)fp_ctr_inv;
    c.sqrt = (double)fp_ctr_sqrt;
    return c;
}

static counts diff(counts a, counts b)
{
    counts c = { b.mul - a.mul, b.sq - a.sq, b.addsub - a.addsub,
                 b.inv - a.inv, b.sqrt - a.sqrt };
    return c;
}

static int cmp_double(const void *a, const void *b)
{
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

static void report(const char *name, double *mul, double *addsub,
                   double *inv, double *sqrt_, int n)
{
    qsort(mul, (size_t)n, sizeof *mul, cmp_double);
    qsort(addsub, (size_t)n, sizeof *addsub, cmp_double);
    double m_inv = 0, m_sqrt = 0, m_add = addsub[n / 2];
    for (int i = 0; i < n; i++) { m_inv += inv[i]; m_sqrt += sqrt_[i]; }
    printf("%-28s  M median %9.0f  (min %8.0f  max %8.0f)   A median %9.0f"
           "   I %5.2f   L %5.2f\n",
           name, mul[n / 2], mul[0], mul[n - 1], m_add, m_inv / n, m_sqrt / n);
}

#define MEASURE(label, body)                                    \
    do {                                                        \
        for (int i = 0; i < n; i++) {                           \
            counts before = snapshot();                         \
            { body; }                                           \
            counts d = diff(before, snapshot());                \
            mul[i] = d.mul; add[i] = d.addsub;                  \
            inv[i] = d.inv; leg[i] = d.sqrt;                    \
        }                                                       \
        report(label, mul, add, inv, leg, n);                   \
    } while (0)

int main(int argc, char **argv)
{
    int n = argc > 1 ? atoi(argv[1]) : 25;
    if (n < 4) n = 4;

    printf("MCSI-512, field operation counts over %d random runs\n", n);
    printf("M = multiplications in F_p including squarings, "
           "A = additions and subtractions,\n"
           "I = inversions, L = Legendre symbol evaluations "
           "(each I and L is one exponentiation).\n\n");

    double *mul = malloc(sizeof(double) * (size_t)n);
    double *add = malloc(sizeof(double) * (size_t)n);
    double *inv = malloc(sizeof(double) * (size_t)n);
    double *leg = malloc(sizeof(double) * (size_t)n);

    mcsi_keypair A, B;
    mcsi_keygen(&A);
    mcsi_keygen(&B);

    MEASURE("group action", { mcsi_keypair t; mcsi_keygen(&t); });
    MEASURE("validate", { (void)csidh_validate(&B.pk); });

    mcsi_ctx ca, cb;
    MEASURE("peer_ctx", { mcsi_peer_ctx(&ca, &A, &B.pk); });
    mcsi_peer_ctx(&cb, &B, &A.pk);

    mcsi_state st;
    uint8_t m1[MCSI_MSG_BYTES], m2[MCSI_MSG_BYTES];
    uint8_t ka[MCSI_SESSION_KEY_BYTES], kb[MCSI_SESSION_KEY_BYTES];

    MEASURE("Init", { mcsi_init(&ca, &st, m1); });
    MEASURE("Resp", {
        mcsi_init(&ca, &st, m1);
        counts b2 = snapshot(); before = b2;
        if (!mcsi_resp(&cb, m1, kb, m2)) return 1;
    });
    MEASURE("Fin", {
        mcsi_init(&ca, &st, m1);
        if (!mcsi_resp(&cb, m1, kb, m2)) return 1;
        counts b2 = snapshot(); before = b2;
        if (!mcsi_fin(&ca, &st, m2, ka)) return 1;
    });
    MEASURE("session, both parties", {
        mcsi_init(&ca, &st, m1);
        if (!mcsi_resp(&cb, m1, kb, m2)) return 1;
        if (!mcsi_fin(&ca, &st, m2, ka)) return 1;
        if (memcmp(ka, kb, sizeof ka)) return 1;
    });

    free(mul); free(add); free(inv); free(leg);
    return 0;
}
#endif
