/* What MCSI costs in memory.
 *
 * Three different things are worth separating.  The first is the size of the
 * objects a party has to keep: its key pair, one cached context per peer, and
 * one state per session in flight.  Those are exact and follow from the
 * parameter set.  The second is the working memory the group action needs
 * while it runs, which is dominated by the scratch space of the isogeny
 * routine.  The third is what the operating system reports for the whole
 * process, which includes the C library and is the least interesting of the
 * three, but a reader will ask for it.
 */
#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <string.h>
#include <sys/resource.h>

#include "mcsi.h"
#include "rng.h"

static long peak_rss_kb(void)
{
    struct rusage ru;
    getrusage(RUSAGE_SELF, &ru);
    return ru.ru_maxrss;               /* kilobytes on Linux */
}

int main(void)
{
    printf("MCSI-512, memory\n\n");

    printf("objects a party keeps, in bytes\n");
    printf("  %-42s %6zu\n", "private key (74 exponents)",
           sizeof(csidh_private));
    printf("  %-42s %6zu\n", "public key (one field element)",
           sizeof(csidh_public));
    printf("  %-42s %6zu\n", "key pair", sizeof(mcsi_keypair));
    printf("  %-42s %6zu\n", "cached context, one per peer", sizeof(mcsi_ctx));
    printf("  %-42s %6zu\n", "session state, one per session in flight",
           sizeof(mcsi_state));
    printf("  %-42s %6d\n", "protocol message on the wire", MCSI_MSG_BYTES);
    printf("  %-42s %6d\n", "session key", MCSI_SESSION_KEY_BYTES);

    printf("\nworking memory of one evaluation of the action, in bytes\n");
    size_t mult = (size_t)MONT_MAX_S * sizeof(proj);
    size_t pre  = ((size_t)MONT_MAX_S + 1) * sizeof(fp);
    printf("  %-42s %6zu\n", "kernel multiples, MONT_MAX_S points", mult);
    printf("  %-42s %6zu\n", "prefix products", pre);
    printf("  %-42s %6zu\n", "suffix products", pre);
    printf("  %-42s %6zu\n", "total scratch of the isogeny routine",
           mult + 2 * pre);
    printf("  (the largest degree is %d, so s = %d)\n",
           MONT_MAX_ELL, MONT_MAX_S);

    printf("\nprocess peak resident set, in kilobytes\n");
    long before = peak_rss_kb();
    printf("  %-42s %6ld\n", "after start up", before);

    mcsi_keypair A, B;
    mcsi_keygen(&A);
    mcsi_keygen(&B);
    printf("  %-42s %6ld\n", "after two key generations", peak_rss_kb());

    mcsi_ctx ca, cb;
    if (!mcsi_peer_ctx(&ca, &A, &B.pk) || !mcsi_peer_ctx(&cb, &B, &A.pk)) {
        printf("peer_ctx failed\n");
        return 1;
    }
    printf("  %-42s %6ld\n", "after both peer contexts", peak_rss_kb());

    mcsi_state st;
    uint8_t m1[MCSI_MSG_BYTES], m2[MCSI_MSG_BYTES];
    uint8_t ka[MCSI_SESSION_KEY_BYTES], kb[MCSI_SESSION_KEY_BYTES];
    for (int i = 0; i < 20; i++) {
        mcsi_init(&ca, &st, m1);
        if (!mcsi_resp(&cb, m1, kb, m2)) return 1;
        if (!mcsi_fin(&ca, &st, m2, ka)) return 1;
        if (memcmp(ka, kb, sizeof ka) != 0) return 1;
    }
    printf("  %-42s %6ld\n", "after twenty complete sessions", peak_rss_kb());
    printf("  (that figure includes the C library and the program itself)\n");

    printf("\nthe two numbers that matter are not printed by this program,\n"
           "because they come from the object files and from valgrind:\n"
           "  size build/*.o                     code and static data\n"
           "  valgrind --tool=massif --stacks=yes ./build/onesession\n"
           "                                     heap and stack of a session\n");
    return 0;
}
