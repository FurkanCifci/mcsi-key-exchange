/* Timing harness for MCSI.
 *
 * Reports the median and the first and third quartiles of the wall clock time
 * of each operation, together with enough information about the machine and
 * the build to make the numbers reproducible.  Nothing here is a
 * micro-optimised benchmark; the point is an honest figure for a plain
 * portable implementation.  Machine independent operation counts are produced
 * by bench/opcount.c instead.
 */
#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "mcsi.h"
#include "rng.h"

static double now_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec / 1e3;
}

static int cmp_double(const void *a, const void *b)
{
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

/* Quartiles by the "median of each half, halves excluding the median"
 * convention, which is what the boxes in the paper's figures use. */
static double quantile(const double *v, int n, double q)
{
    double pos = q * (n - 1);
    int lo = (int)pos;
    int hi = lo + 1 < n ? lo + 1 : n - 1;
    double frac = pos - lo;
    return v[lo] + frac * (v[hi] - v[lo]);
}

static void report(const char *name, double *v, int n)
{
    qsort(v, (size_t)n, sizeof *v, cmp_double);
    double med = quantile(v, n, 0.5);
    double q1  = quantile(v, n, 0.25);
    double q3  = quantile(v, n, 0.75);
    if (med >= 1000.0)
        printf("%-30s n=%-4d  median %9.2f ms  q1 %9.2f  q3 %9.2f  min %9.2f  max %9.2f\n",
               name, n, med / 1e3, q1 / 1e3, q3 / 1e3, v[0] / 1e3, v[n - 1] / 1e3);
    else
        printf("%-30s n=%-4d  median %9.2f us  q1 %9.2f  q3 %9.2f  min %9.2f  max %9.2f\n",
               name, n, med, q1, q3, v[0], v[n - 1]);
}

/* --------------------------------------------------------------------- */

static void bench_field(int n)
{
    double *t = malloc(sizeof(double) * (size_t)n);
    const int reps = 200000;
    fp a, b, r;
    uint8_t seed[FP_BYTES];
    mcsi_randombytes(seed, sizeof seed);
    seed[0] &= 0x3f;
    fp_dec(&a, seed);
    mcsi_randombytes(seed, sizeof seed);
    seed[0] &= 0x3f;
    fp_dec(&b, seed);

    for (int i = 0; i < n; i++) {
        double s = now_us();
        for (int j = 0; j < reps; j++) fp_mul3(&r, &a, &b);
        t[i] = (now_us() - s) / reps;
    }
    report("fp_mul", t, n);

    for (int i = 0; i < n; i++) {
        double s = now_us();
        for (int j = 0; j < reps; j++) fp_sq2(&r, &a);
        t[i] = (now_us() - s) / reps;
    }
    report("fp_sq", t, n);

    const int reps2 = 200;
    for (int i = 0; i < n; i++) {
        double s = now_us();
        for (int j = 0; j < reps2; j++) fp_inv(&r, &a);
        t[i] = (now_us() - s) / reps2;
    }
    report("fp_inv (p-2 power)", t, n);

    for (int i = 0; i < n; i++) {
        double s = now_us();
        for (int j = 0; j < reps2; j++) (void)fp_issquare(&a);
        t[i] = (now_us() - s) / reps2;
    }
    report("fp_issquare (Legendre)", t, n);
    (void)r;
    free(t);
}

static void bench_curve(int n)
{
    double *t = malloc(sizeof(double) * (size_t)n);
    proj A = { { { 0 } }, { { 0 } } }, a24, P, Q, Aout;
    fp_copy(&A.x, &fp_zero);
    fp_copy(&A.z, &fp_one);
    mont_a24(&a24, &A);

    /* a point on E_0 : y^2 = x^3 + x */
    fp x;
    uint8_t seed[FP_BYTES];
    for (;;) {
        mcsi_randombytes(seed, sizeof seed);
        seed[0] &= 0x3f;
        if (!fp_dec(&x, seed)) continue;
        break;
    }
    fp_copy(&P.x, &x);
    fp_copy(&P.z, &fp_one);

    u512 k;
    u512_from_limbs(&k, FP_P_PLUS_1);
    const int reps = 200;
    for (int i = 0; i < n; i++) {
        double s = now_us();
        for (int j = 0; j < reps; j++) mont_xmul(&Q, &P, &k, &a24);
        t[i] = (now_us() - s) / reps;
    }
    report("mont_xmul (512-bit ladder)", t, n);

    /* an isogeny of each of the two extreme degrees, with a kernel point that
     * is not necessarily of the right order: only the cost is measured here,
     * never the output. */
    const uint64_t degs[2] = { 3, 587 };
    for (int d = 0; d < 2; d++) {
        char label[64];
        snprintf(label, sizeof label, "mont_isogeny ell=%llu",
                 (unsigned long long)degs[d]);
        int r2 = degs[d] == 3 ? 20000 : 200;
        for (int i = 0; i < n; i++) {
            proj push = P;
            double s = now_us();
            for (int j = 0; j < r2; j++)
                mont_isogeny(&Aout, &A, &P, degs[d], &push, 1);
            t[i] = (now_us() - s) / r2;
        }
        report(label, t, n);
    }
    free(t);
}

/* --------------------------------------------------------------------- */

int main(int argc, char **argv)
{
    int n = argc > 1 ? atoi(argv[1]) : 25;
    if (n < 4) n = 4;

    printf("MCSI-512 reference implementation, wall clock timing\n");
    printf("  compiler : %s\n",
#if defined(__clang__)
           "clang " __clang_version__
#elif defined(__GNUC__)
           "gcc " __VERSION__
#else
           "unknown"
#endif
    );
    printf("  flags    : %s\n", BENCH_CFLAGS);
    printf("  samples  : %d per operation\n\n", n);

    printf("field and curve primitives\n");
    bench_field(n);
    bench_curve(n);

    printf("\nprotocol\n");

    double *t = malloc(sizeof(double) * (size_t)n);

    mcsi_keypair A, B;
    for (int i = 0; i < n; i++) {
        double s = now_us();
        mcsi_keygen(&A);
        t[i] = now_us() - s;
    }
    report("keygen (1 group action)", t, n);

    mcsi_keygen(&B);

    for (int i = 0; i < n; i++) {
        double s = now_us();
        (void)csidh_validate(&B.pk);
        t[i] = now_us() - s;
    }
    report("validate", t, n);

    mcsi_ctx ca, cb;
    for (int i = 0; i < n; i++) {
        double s = now_us();
        mcsi_peer_ctx(&ca, &A, &B.pk);
        t[i] = now_us() - s;
    }
    report("peer_ctx (once per peer)", t, n);
    mcsi_peer_ctx(&cb, &B, &A.pk);

    mcsi_state st;
    uint8_t m1[MCSI_MSG_BYTES], m2[MCSI_MSG_BYTES];
    uint8_t ka[MCSI_SESSION_KEY_BYTES], kb[MCSI_SESSION_KEY_BYTES];

    for (int i = 0; i < n; i++) {
        double s = now_us();
        mcsi_init(&ca, &st, m1);
        t[i] = now_us() - s;
    }
    report("Init", t, n);

    for (int i = 0; i < n; i++) {
        mcsi_init(&ca, &st, m1);
        double s = now_us();
        if (!mcsi_resp(&cb, m1, kb, m2)) { printf("resp failed\n"); return 1; }
        t[i] = now_us() - s;
    }
    report("Resp", t, n);

    for (int i = 0; i < n; i++) {
        mcsi_init(&ca, &st, m1);
        if (!mcsi_resp(&cb, m1, kb, m2)) { printf("resp failed\n"); return 1; }
        double s = now_us();
        if (!mcsi_fin(&ca, &st, m2, ka)) { printf("fin failed\n"); return 1; }
        t[i] = now_us() - s;
    }
    report("Fin", t, n);

    for (int i = 0; i < n; i++) {
        double s = now_us();
        mcsi_init(&ca, &st, m1);
        if (!mcsi_resp(&cb, m1, kb, m2)) return 1;
        if (!mcsi_fin(&ca, &st, m2, ka)) return 1;
        t[i] = now_us() - s;
        if (memcmp(ka, kb, sizeof ka) != 0) { printf("keys disagree\n"); return 1; }
    }
    report("session, both parties", t, n);

    /* the symmetric layer on its own, for the claim that it is negligible */
    {
        uint8_t key[MCSI_KEY_LEN] = { 0 }, nonce[MCSI_NONCE_LEN] = { 0 };
        uint8_t msg[FP_BYTES] = { 0 }, ct[FP_BYTES + MCSI_TAG_LEN];
        const int reps = 20000;
        for (int i = 0; i < n; i++) {
            double s = now_us();
            for (int j = 0; j < reps; j++)
                mcsi_aead_encrypt(ct, key, nonce, msg, sizeof msg, msg, sizeof msg);
            t[i] = (now_us() - s) / reps;
        }
        report("AEAD encrypt, 64-byte body", t, n);
    }

    printf("\nsizes: public key %d bytes, protocol message %d bytes, "
           "two messages %d bytes\n",
           MCSI_PUBLIC_BYTES, MCSI_MSG_BYTES, 2 * MCSI_MSG_BYTES);
    free(t);
    return 0;
}
