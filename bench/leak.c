/* How much does the running time of the group action reveal about the key?
 *
 * The reference implementation is not constant time, and this program
 * measures the consequence rather than asserting it.  It prints comma
 * separated rows so that the numbers in the paper can be recomputed:
 *
 *   sweep,l1,trial,ms     keys whose exponents all have the same magnitude
 *   random,l1,trial,ms    keys drawn the way keygen draws them
 *
 * l1 is the sum of the absolute values of the exponents, which is the number
 * of isogeny steps the action has to take.  Each row is the fastest of a few
 * runs of the same key, which removes most of the noise the host machine
 * contributes and leaves the part of the variation that comes from the key.
 */
#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "mcsi.h"
#include "rng.h"

static double now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e3 + (double)ts.tv_nsec / 1e6;
}

static int l1(const csidh_private *sk)
{
    int s = 0;
    for (int i = 0; i < CSIDH_N; i++)
        s += sk->e[i] < 0 ? -sk->e[i] : sk->e[i];
    return s;
}

int main(int argc, char **argv)
{
    int trials = argc > 1 ? atoi(argv[1]) : 12;
    int randoms = argc > 2 ? atoi(argv[2]) : 150;
    int best_of = argc > 3 ? atoi(argv[3]) : 1;
    if (best_of < 1) best_of = 1;

    printf("kind,l1,trial,ms\n");

    /* every exponent of the same magnitude, from 0 up to the bound */
    for (int mag = 0; mag <= CSIDH_M; mag++) {
        csidh_private sk;
        for (int i = 0; i < CSIDH_N; i++)
            sk.e[i] = (int8_t)((i % 2) ? mag : -mag);
        for (int t = 0; t < trials; t++) {
            csidh_public out;
            double d = 1e18;
            for (int r = 0; r < best_of; r++) {
                double s = now_ms();
                csidh_action(&out, &csidh_base, &sk);
                double e = now_ms() - s;
                if (e < d) d = e;
            }
            printf("sweep,%d,%d,%.3f\n", l1(&sk), t, d);
        }
    }

    /* keys as keygen produces them */
    for (int t = 0; t < randoms; t++) {
        csidh_private sk;
        csidh_public out;
        csidh_private_gen(&sk);
        double d = 1e18;
        for (int r = 0; r < best_of; r++) {
            double s = now_ms();
            csidh_action(&out, &csidh_base, &sk);
            double e = now_ms() - s;
            if (e < d) d = e;
        }
        printf("random,%d,%d,%.3f\n", l1(&sk), t, d);
    }
    return 0;
}
