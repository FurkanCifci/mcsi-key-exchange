/* One complete session and nothing else, so that a memory profiler has a
 * clean subject.  Built by "make memory". */
#include <string.h>

#include "mcsi.h"

int main(void)
{
    mcsi_keypair a, b;
    mcsi_keygen(&a);
    mcsi_keygen(&b);

    mcsi_ctx ca, cb;
    if (!mcsi_peer_ctx(&ca, &a, &b.pk) || !mcsi_peer_ctx(&cb, &b, &a.pk))
        return 1;

    mcsi_state st;
    uint8_t m1[MCSI_MSG_BYTES], m2[MCSI_MSG_BYTES];
    uint8_t ka[MCSI_SESSION_KEY_BYTES], kb[MCSI_SESSION_KEY_BYTES];

    mcsi_init(&ca, &st, m1);
    if (!mcsi_resp(&cb, m1, kb, m2)) return 1;
    if (!mcsi_fin(&ca, &st, m2, ka)) return 1;
    return memcmp(ka, kb, sizeof ka) != 0;
}
