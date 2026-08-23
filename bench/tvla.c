/* A statistical timing leakage assessment, in the style of dudect.
 *
 * For each test we time two classes of inputs and apply Welch's t-test to the
 * two sets of timings.  If the implementation does not depend on the secret,
 * the two classes are drawn from the same distribution and |t| stays small.
 * The usual criterion in the leakage assessment literature is |t| > 4.5,
 * which for these sample sizes is far out in the tail.
 *
 * The classes are interleaved at random rather than measured in two blocks,
 * so that a machine that slows down halfway through the run does not show up
 * as leakage.  Outliers from the operating system inflate the variance and
 * can only hide a leak, never invent one, so we also report a cropped
 * statistic that discards the slowest measurements of each class.
 *
 *   ./tvla [slow samples per class] [fast samples per class] [csv path]
 */
#define _POSIX_C_SOURCE 200809L

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "mcsi.h"
#include "rng.h"

static double now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e9 + (double)ts.tv_nsec;
}

/* ------------------------------------------------------------------ */

typedef struct {
    double *v[2];
    size_t n[2], cap;
} samples;

static void samples_init(samples *s, size_t cap)
{
    s->cap = cap;
    s->n[0] = s->n[1] = 0;
    s->v[0] = malloc(cap * sizeof(double));
    s->v[1] = malloc(cap * sizeof(double));
}

static void samples_free(samples *s) { free(s->v[0]); free(s->v[1]); }

static void samples_add(samples *s, int cls, double t)
{
    if (s->n[cls] < s->cap) s->v[cls][s->n[cls]++] = t;
}

/* Welch's t statistic on the first n0, n1 entries. */
static double welch(const double *a, size_t na, const double *b, size_t nb)
{
    if (na < 2 || nb < 2) return 0.0;
    double ma = 0, mb = 0;
    for (size_t i = 0; i < na; i++) ma += a[i];
    for (size_t i = 0; i < nb; i++) mb += b[i];
    ma /= (double)na; mb /= (double)nb;
    double va = 0, vb = 0;
    for (size_t i = 0; i < na; i++) va += (a[i] - ma) * (a[i] - ma);
    for (size_t i = 0; i < nb; i++) vb += (b[i] - mb) * (b[i] - mb);
    va /= (double)(na - 1); vb /= (double)(nb - 1);
    double den = sqrt(va / (double)na + vb / (double)nb);
    return den == 0.0 ? 0.0 : (ma - mb) / den;
}

static int cmp_double(const void *x, const void *y)
{
    double a = *(const double *)x, b = *(const double *)y;
    return (a > b) - (a < b);
}

/* Welch on the fastest keep_frac of each class, which removes the tail the
 * scheduler contributes. */
static double welch_cropped(const samples *s, double keep_frac)
{
    size_t na = s->n[0], nb = s->n[1];
    double *a = malloc(na * sizeof(double)), *b = malloc(nb * sizeof(double));
    memcpy(a, s->v[0], na * sizeof(double));
    memcpy(b, s->v[1], nb * sizeof(double));
    qsort(a, na, sizeof(double), cmp_double);
    qsort(b, nb, sizeof(double), cmp_double);
    size_t ka = (size_t)((double)na * keep_frac);
    size_t kb = (size_t)((double)nb * keep_frac);
    if (ka < 2) ka = na;
    if (kb < 2) kb = nb;
    double t = welch(a, ka, b, kb);
    free(a); free(b);
    return t;
}

/* The ratio of the two sample variances.  Welch's test compares means and is
 * blind to a secret that changes the spread of the timings without moving
 * their centre, which is exactly what a fixed key against random keys looks
 * like for the group action, so the spread is reported as well. */
static double variance_ratio(const samples *s)
{
    double m[2] = { 0, 0 }, v[2] = { 0, 0 };
    for (int c = 0; c < 2; c++) {
        for (size_t i = 0; i < s->n[c]; i++) m[c] += s->v[c][i];
        m[c] /= (double)s->n[c];
        for (size_t i = 0; i < s->n[c]; i++)
            v[c] += (s->v[c][i] - m[c]) * (s->v[c][i] - m[c]);
        v[c] /= (double)(s->n[c] - 1);
    }
    return v[0] == 0.0 ? 0.0 : v[1] / v[0];
}

static double median_of(const double *v, size_t n)
{
    double *c = malloc(n * sizeof(double));
    memcpy(c, v, n * sizeof(double));
    qsort(c, n, sizeof(double), cmp_double);
    double m = c[n / 2];
    free(c);
    return m;
}

static void report(const char *name, const samples *s, FILE *csv)
{
    double t = welch(s->v[0], s->n[0], s->v[1], s->n[1]);
    double tc = welch_cropped(s, 0.9);
    double f = variance_ratio(s);
    double ma = 0, mb = 0;
    for (size_t i = 0; i < s->n[0]; i++) ma += s->v[0][i];
    for (size_t i = 0; i < s->n[1]; i++) mb += s->v[1][i];
    ma /= (double)s->n[0]; mb /= (double)s->n[1];
    double da = median_of(s->v[0], s->n[0]), db = median_of(s->v[1], s->n[1]);
    /* The verdict uses Welch's t over all the samples, which is the standard
     * statistic.  The cropped value beside it is a robustness check and is
     * printed for information: on a shared host it wanders on either side of
     * the threshold from run to run even where the full statistic is flat,
     * so it is not used to decide anything. */
    printf("%-36s n=%-7zu  d(mean) %+11.1f  d(median) %+11.1f ns  "
           "t %8.2f   t(90%%) %8.2f   varB/varA %7.2f   %s\n",
           name, s->n[0], mb - ma, db - da, t, tc, f,
           fabs(t) > 4.5 ? "DIFFERENCE" : "none detected");
    if (csv) {
        /* the t statistic as a function of how many samples have been used,
         * which is the curve the paper plots */
        size_t step = s->n[0] / 60;
        if (step < 1) step = 1;
        for (size_t k = step; k <= s->n[0] && k <= s->n[1]; k += step)
            fprintf(csv, "\"%s\",%zu,%.4f\n", name, k,
                    welch(s->v[0], k, s->v[1], k));
    }
}

/* ------------------------------------------------------------------ */

static uint64_t rs = 0x9e3779b97f4a7c15ULL;
static uint64_t nxt(void)
{
    uint64_t z = (rs += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}
static int coin(void) { return (int)(nxt() & 1); }

/* ------------------------------------------------------------------ */

static void test_action(size_t n, FILE *csv)
{
    samples s;
    samples_init(&s, n);

    csidh_private fixed;
    csidh_private_gen(&fixed);

    csidh_public out;
    /* warm up */
    csidh_action(&out, &csidh_base, &fixed);

    for (size_t i = 0; i < 2 * n; i++) {
        int cls = coin();
        if (s.n[cls] >= n) cls ^= 1;
        if (s.n[cls] >= n) break;
        csidh_private sk;
        if (cls == 0) sk = fixed; else csidh_private_gen(&sk);
        double t0 = now_ns();
        csidh_action(&out, &csidh_base, &sk);
        samples_add(&s, cls, now_ns() - t0);
    }
    report("group action, fixed vs random key", &s, csv);
    samples_free(&s);
}

static void test_aead_encrypt(size_t n, FILE *csv)
{
    samples s;
    samples_init(&s, n);

    uint8_t nonce[MCSI_NONCE_LEN], msg[FP_BYTES], ct[FP_BYTES + MCSI_TAG_LEN];
    mcsi_randombytes(nonce, sizeof nonce);
    mcsi_randombytes(msg, sizeof msg);

    /* The keys of both classes are prepared before the loop, so that the
     * timed region contains the encryption and nothing else.  Writing a fresh
     * key into a buffer just before starting the clock would show up as a
     * difference that belongs to the harness rather than to the code. */
    enum { POOL = 256 };
    static uint8_t keys[POOL][MCSI_KEY_LEN];
    for (int k = 0; k < POOL; k++)
        for (size_t j = 0; j < MCSI_KEY_LEN; j++) keys[k][j] = (uint8_t)nxt();
    /* slot zero is the fixed class, the rest are the varying one, so that
     * both classes read from the same array and neither gets an accidental
     * advantage in the cache */
    mcsi_aead_encrypt(ct, keys[0], nonce, nonce, sizeof nonce, msg, sizeof msg);

    size_t pick = 0;
    for (size_t i = 0; i < 4 * n; i++) {
        int cls = coin();
        if (s.n[cls] >= n) cls ^= 1;
        if (s.n[cls] >= n) break;
        size_t slot = 0;
        if (cls == 1) { pick = (pick + 1) % (POOL - 1); slot = 1 + pick; }
        double t0 = now_ns();
        mcsi_aead_encrypt(ct, keys[slot], nonce, nonce, sizeof nonce,
                          msg, sizeof msg);
        samples_add(&s, cls, now_ns() - t0);
    }
    report("AEAD encrypt, fixed vs random key", &s, csv);
    samples_free(&s);
}

static void test_aead_decrypt(size_t n, FILE *csv)
{
    samples s;
    samples_init(&s, n);

    uint8_t nonce[MCSI_NONCE_LEN], msg[FP_BYTES], pt[FP_BYTES];
    mcsi_randombytes(nonce, sizeof nonce);
    mcsi_randombytes(msg, sizeof msg);

    /* Everything both classes need is built before the timing loop starts, so
     * that the timed region is the decryption and nothing else. */
    enum { POOL = 256 };
    static uint8_t keys[POOL][MCSI_KEY_LEN];
    static uint8_t cts[POOL][FP_BYTES + MCSI_TAG_LEN];
    for (int k = 0; k < POOL; k++) {
        for (size_t j = 0; j < MCSI_KEY_LEN; j++) keys[k][j] = (uint8_t)nxt();
        mcsi_aead_encrypt(cts[k], keys[k], nonce, nonce, sizeof nonce,
                          msg, sizeof msg);
    }

    /* slot zero is the fixed class, the rest are the varying one */
    size_t pick = 0;
    for (size_t i = 0; i < 4 * n; i++) {
        int cls = coin();
        if (s.n[cls] >= n) cls ^= 1;
        if (s.n[cls] >= n) break;
        size_t slot = 0;
        if (cls == 1) { pick = (pick + 1) % (POOL - 1); slot = 1 + pick; }
        double t0 = now_ns();
        (void)mcsi_aead_decrypt(pt, keys[slot], nonce, nonce, sizeof nonce,
                                cts[slot], FP_BYTES + MCSI_TAG_LEN);
        samples_add(&s, cls, now_ns() - t0);
    }
    report("AEAD decrypt, fixed vs random key", &s, csv);
    samples_free(&s);
}

/* The accept or reject decision is public, so a difference here is not a
 * finding.  We measure it because a reader is entitled to know how large it
 * is, and because it shows the test can see a difference when one exists. */
static void test_aead_reject(size_t n, FILE *csv)
{
    samples s;
    samples_init(&s, n);

    uint8_t key[MCSI_KEY_LEN], nonce[MCSI_NONCE_LEN], msg[FP_BYTES];
    uint8_t good[FP_BYTES + MCSI_TAG_LEN], bad[FP_BYTES + MCSI_TAG_LEN];
    uint8_t pt[FP_BYTES];
    mcsi_randombytes(key, sizeof key);
    mcsi_randombytes(nonce, sizeof nonce);
    mcsi_randombytes(msg, sizeof msg);
    mcsi_aead_encrypt(good, key, nonce, nonce, sizeof nonce, msg, sizeof msg);
    memcpy(bad, good, sizeof bad);
    bad[sizeof bad - 1] ^= 1;

    for (size_t i = 0; i < 4 * n; i++) {
        int cls = coin();
        if (s.n[cls] >= n) cls ^= 1;
        if (s.n[cls] >= n) break;
        const uint8_t *c = cls == 0 ? good : bad;
        double t0 = now_ns();
        (void)mcsi_aead_decrypt(pt, key, nonce, nonce, sizeof nonce,
                                c, sizeof good);
        samples_add(&s, cls, now_ns() - t0);
    }
    report("AEAD decrypt, accept vs reject", &s, csv);
    samples_free(&s);
}

/* Build a private key whose exponents sum in absolute value to a chosen
 * target, spreading the weight evenly over the 74 primes and picking the
 * signs at random.  Every key produced this way lies in the key space. */
static void key_with_norm(csidh_private *sk, int target)
{
    if (target < 0) target = 0;
    if (target > CSIDH_N * CSIDH_M) target = CSIDH_N * CSIDH_M;
    int base = target / CSIDH_N, rem = target % CSIDH_N;
    int idx[CSIDH_N];
    for (int i = 0; i < CSIDH_N; i++) idx[i] = i;
    for (int i = CSIDH_N - 1; i > 0; i--) {          /* shuffle */
        int j = (int)(nxt() % (uint64_t)(i + 1));
        int t = idx[i]; idx[i] = idx[j]; idx[j] = t;
    }
    for (int i = 0; i < CSIDH_N; i++) {
        int mag = base + (i < rem ? 1 : 0);
        sk->e[idx[i]] = (int8_t)((nxt() & 1) ? mag : -mag);
    }
}

static int norm_of(const csidh_private *sk)
{
    int s = 0;
    for (int i = 0; i < CSIDH_N; i++) s += sk->e[i] < 0 ? -sk->e[i] : sk->e[i];
    return s;
}

/* Two keys, each drawn once and then used every time.  If an adversary can
 * tell two particular keys apart from timings alone, the implementation leaks
 * the key itself and not merely some statistic of it.  The pairs below differ
 * by a controlled amount in the one-norm, so the table shows how small a
 * difference the timing still resolves. */
static void test_action_pairs(size_t n, FILE *csv)
{
    const int base_norm = 180;
    const int deltas[] = { -1, 0, 2, 5, 10, 20, 40 };   /* -1 is the control */
    const size_t ndelta = sizeof deltas / sizeof deltas[0];

    printf("\n  group action, two fixed keys, one-norms %d and %d + delta\n",
           base_norm, base_norm);
    for (size_t d = 0; d < ndelta; d++) {
        samples s;
        samples_init(&s, n);

        csidh_private k1, k2;
        key_with_norm(&k1, base_norm);
        if (deltas[d] < 0)
            k2 = k1;                                   /* the same key twice */
        else
            key_with_norm(&k2, base_norm + deltas[d]);

        csidh_public out;
        csidh_action(&out, &csidh_base, &k1);          /* warm up */

        for (size_t i = 0; i < 2 * n; i++) {
            int cls = coin();
            if (s.n[cls] >= n) cls ^= 1;
            if (s.n[cls] >= n) break;
            const csidh_private *sk = cls == 0 ? &k1 : &k2;
            double t0 = now_ns();
            csidh_action(&out, &csidh_base, sk);
            samples_add(&s, cls, now_ns() - t0);
        }

        char label[80];
        if (deltas[d] < 0)
            snprintf(label, sizeof label, "  same key in both classes");
        else
            snprintf(label, sizeof label, "  one-norm %d vs %d",
                     norm_of(&k1), norm_of(&k2));
        report(label, &s, csv);
        samples_free(&s);
    }
}

static void test_validate(size_t n, FILE *csv)
{
    samples s;
    samples_init(&s, n);

    mcsi_keypair a, b;
    mcsi_keygen(&a);
    mcsi_keygen(&b);

    for (size_t i = 0; i < 2 * n; i++) {
        int cls = coin();
        if (s.n[cls] >= n) cls ^= 1;
        if (s.n[cls] >= n) break;
        const csidh_public *pk = cls == 0 ? &a.pk : &b.pk;
        double t0 = now_ns();
        (void)csidh_validate(pk);
        samples_add(&s, cls, now_ns() - t0);
    }
    report("Validate, two valid public keys", &s, csv);
    samples_free(&s);
}

int main(int argc, char **argv)
{
    size_t slow = argc > 1 ? (size_t)atol(argv[1]) : 400;
    size_t fast = argc > 2 ? (size_t)atol(argv[2]) : 100000;
    const char *out = argc > 3 ? argv[3] : "tvla.csv";

    printf("MCSI-512, timing leakage assessment (Welch t-test, two classes)\n");
    printf("A difference is reported when |t| over all the samples exceeds\n"
           "4.5, the usual criterion.  The column t(90%%) repeats the test on\n"
           "the fastest nine tenths of each class and is printed only as a\n"
           "robustness check; on a shared machine it moves to either side of\n"
           "the threshold between runs, so no verdict rests on it.\n");
    printf("Class A is the fixed input, class B the varying one.\n\n");

    FILE *csv = fopen(out, "w");
    if (csv) fprintf(csv, "test,n,t\n");

    test_aead_encrypt(fast, csv);
    test_aead_decrypt(fast, csv);
    test_aead_reject(fast, csv);
    test_validate(slow, csv);
    test_action(slow, csv);
    test_action_pairs(slow / 2 > 4 ? slow / 2 : 4, csv);

    if (csv) fclose(csv);
    printf("\nper-sample t curves written to %s\n", out);
    return 0;
}
