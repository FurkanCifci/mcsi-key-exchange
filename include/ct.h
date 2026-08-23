/* Declassification points for the constant time audit.
 *
 * test/ct_check.c hands secret buffers to valgrind as uninitialised memory,
 * so that memcheck reports every branch that depends on them.  A few values
 * in this library are derived from secrets but are public by design: the
 * accept or reject decision of an authenticated decryption is the example.
 * Marking those values here keeps the audit output down to the reports that
 * matter.  With MCSI_CT_AUDIT undefined, which is the default, the macro
 * expands to nothing and the library has no dependency on valgrind.
 */
#ifndef MCSI_CT_H
#define MCSI_CT_H

#ifdef MCSI_CT_AUDIT
# include <valgrind/memcheck.h>
# define MCSI_DECLASSIFY(p, n) VALGRIND_MAKE_MEM_DEFINED((p), (n))
#else
# define MCSI_DECLASSIFY(p, n) ((void)(p), (void)(n))
#endif

#endif /* MCSI_CT_H */
