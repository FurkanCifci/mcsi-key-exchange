# MCSI reference implementation

This is the reference code for the key exchange described in

> F. Cifci, O. E. Donder, R. Cifci.
> *MCSI: A Masked Commutative Supersingular Isogeny Key Exchange with Blinded
> Ephemeral Keys.*

Every number in Section 7 of that paper is produced by a target in this
repository, and the raw output of each run is kept under `bench/results/`.

Two implementations live here. `ref/mcsi_ref.py` is a slow readable one in
Python that follows the paper line by line, and `src/` is a portable C one.
They are checked against each other: the same known answer vectors come out
of both, byte for byte. Neither is meant for deployment, and `SECURITY.md`
says exactly why.

## Building and running

Nothing outside a C11 compiler and Python 3 is needed. The 128-bit integer
type that gcc and clang provide is required; the build refuses otherwise.

```
make            build the library and the programs
make test       the C test suite
make check      the C tests, the Python tests and the cross checks
make kat        print the known answer vectors
make bench      wall clock timings
make opcount    field operation counts, which do not depend on the machine
make leak       measure how far the running time follows the private key
make tvla       Welch t-test for timing differences between two classes
make fuzz       random and mutated bytes into everything on the wire
make memory     object sizes, scratch space, stack and heap
make coverage   line coverage of the library
make sanitize   rebuild under the address and undefined behaviour sanitizers
make ctcheck    look for secret dependent branches, needs valgrind
```

Which target produces which table or figure of the paper:

| paper | target |
| --- | --- |
| Table 3, operation counts | `make opcount` |
| Table 4 and Figure 4, wall clock | `make bench` |
| Section 7.4, memory | `make memory` |
| Table 5, constant time audit | `make ctcheck` |
| Table 6 and Figure 6, leakage assessment | `make tvla` |
| Figure 5, timing against the key | `make leak` |

`make check` is the one that matters. It runs the C test suite, compares the
C field arithmetic against Python value by value, runs the Python test suite
on both the toy parameters and CSIDH-512, and finally diffs the C and Python
known answer vectors.

```
== C test suite ==
552 checks, 0 failures
== C field arithmetic against Python ==
283 checks passed, 0 failed
== Python test suite ==
57 passed, 0 failed
== known answer vectors, C against Python ==
identical
```

## What has been checked

| check | result |
| --- | --- |
| C test suite | 552 checks, 0 failures |
| C field arithmetic against Python | 283 values, 0 differences |
| Python test suite, toy parameters and CSIDH-512 | 57 checks, 0 failures |
| known answer vectors, C against Python | byte identical |
| address and undefined behaviour sanitizers | clean |
| gcc 13.3 and clang 18.1 with the strict warning set | no warnings |
| fuzzing, 200 000 inputs per wire facing path | no crash, no forgery accepted |
| line coverage of the library | 99.7 percent of 662 lines |
| constant time audit of the field and symmetric layers | no secret dependent branch |
| constant time audit of the group action | leaks the key, by construction |

## Layout

```
include/        the public headers, one per layer
  params512.h   generated from tools/gen_params.py, do not edit
  u512.h        512-bit integers
  fp.h          arithmetic in F_p, Montgomery form
  mont.h        x-only Montgomery curve arithmetic and Velu isogenies
  csidh.h       the class group action and public key validation
  sha256.h      SHA-256 and HMAC
  aead.h        the encrypt-then-MAC layer of Section 3.4
  mcsi.h        the protocol, and the whole public interface
  rng.h         random bytes
  ct.h          declassification points for the constant time audit
src/            the implementations of the above
ref/            the Python reference and its known answer vectors
test/           the test suite, the cross checks and the constant time audit
bench/          timing, operation counts, and the timing leak measurement
bench/results/  what those programs printed on our machine
tools/          parameter generation and the leak analysis
```

## The protocol in code

```c
mcsi_keypair a, b;
mcsi_keygen(&a);
mcsi_keygen(&b);                       /* one group action each */

mcsi_ctx ca, cb;                       /* once per peer, then cached */
mcsi_peer_ctx(&ca, &a, &b.pk);         /* returns 0 if b.pk fails validation */
mcsi_peer_ctx(&cb, &b, &a.pk);

mcsi_state st;
uint8_t m1[MCSI_MSG_BYTES], m2[MCSI_MSG_BYTES];
uint8_t ka[MCSI_SESSION_KEY_BYTES], kb[MCSI_SESSION_KEY_BYTES];

mcsi_init(&ca, &st, m1);               /* A sends m1 */
mcsi_resp(&cb, m1, kb, m2);            /* B answers with m2 and has its key */
mcsi_fin(&ca, &st, m2, ka);            /* A has the same key */
```

A public key is 64 bytes, each protocol message is 96 bytes, and a session
sends 192 bytes in total. `mcsi_init_with` and `mcsi_resp_with` take the
ephemeral secret and the nonce from the caller; they exist so that the known
answer vectors can be reproduced and should not be used otherwise.

## What it costs

Field operation counts do not depend on the machine, so they are the right
thing to compare against another implementation. M counts multiplications in
F_p, squarings included; I counts inversions and L counts Legendre symbols,
each of which is one exponentiation, 767 multiplications for an inversion and 766 for a Legendre symbol. Medians over
25 random runs:

| step | M | I | L |
| --- | --- | --- | --- |
| one group action | 690 000 | 1 | 14.5 |
| validate a public key | 270 200 | 0 | 0 |
| `peer_ctx`, once per peer | 885 700 | 1 | 13.6 |
| `Init` | 698 000 | 1 | 15.2 |
| `Resp` | 2 958 200 | 4 | 57.3 |
| `Fin` | 2 227 100 | 3 | 43.6 |
| a whole session, both parties | 5 836 700 | 8 | 111.6 |

The counts follow the structure of the protocol: `Init` is one group action,
`Resp` is one validation and four actions, `Fin` is one validation and three.
The counts for a group action vary from run to run because the algorithm
samples random points and discards those it cannot use.

Wall clock timings were taken on the machine in `bench/results/env.txt`, an
Intel Xeon at a nominal 2.80 GHz in a shared virtual machine, with gcc 13.3
at `-O2`. Medians over 41 samples:

| step | median |
| --- | --- |
| one multiplication in F_p | 0.18 us |
| one inversion or Legendre symbol | 0.14 ms |
| a 512-bit ladder | 1.16 ms |
| a 587-isogeny | 0.85 ms |
| keygen, one group action | 130 ms |
| validate | 53 ms |
| `peer_ctx` | 196 ms |
| `Init` | 127 ms |
| `Resp` | 557 ms |
| `Fin` | 445 ms |
| a whole session, both parties | 1132 ms |
| the AEAD on a 64-byte body | 4.2 us |

The two tables agree with each other: 690 000 multiplications at 0.18 us
each is 124 ms, against 130 ms measured for a group action, and the rest of
the work is the additions and the two exponentiations.

The same source built with clang 18.1 at `-O2` runs about a quarter faster,
848 ms for a whole session; `bench/results/timing-clang-O2.txt` has the full
table. Building with gcc at `-O3 -march=native` gains about five percent,
1076 ms. These are the figures for plain portable C with no assembly and no
attempt at a fast implementation, on a shared machine, and they should be
read that way. The symmetric layer is four microseconds
against a whole second of isogeny work, which is the only thing that table is
really needed to establish.

## Reproducing the known answer vectors

`make kat` runs the C version and `python3 ref/kat.py` the Python one. Both
fix the two static keys, the two ephemeral keys and the two nonces, so the
output is a fixed string. The session key is

```
97f23dfd5950805a17a60e9724ea44260d45d8a557bc5845f5a385026aff8cca
```

## Do not deploy this

The class group action here is not constant time. One timing of one
evaluation gives away about a bit about the one-norm of the private key, and
two hundred timings separate two keys whose one-norms differ by five out of a
possible 370. Secrets are not erased from memory. `SECURITY.md` gives the
audit, the measurements behind it and the list of everything else a deployment
would have to deal with.

## Licence

MIT. See `LICENSE`.
