# What this implementation does and does not protect against

This file records the result of auditing the reference implementation, with
the measurements that back each statement. It is written so that a reader can
reproduce every claim from the repository. Where we found a weakness we say
so and we do not fix it silently.

**This code must not be deployed.** It exists so that the protocol in the
paper can be executed, cross checked and measured. The paragraphs below give
the specific reasons.

## Summary

| Layer | Secret dependent control flow | Verified how |
| --- | --- | --- |
| Field arithmetic in F_p | none found | `make ctcheck`, part `field` |
| Symmetric layer, SHA-256, HMAC, AEAD | none beyond the accept or reject decision, which is public | `make ctcheck`, part `symmetric` |
| Montgomery ladder | the bit length of the scalar | `make ctcheck`, part `ladder` |
| Class group action | the whole exponent vector | `make ctcheck`, part `action` |

A second, independent line of evidence comes from timing the code rather than
reading it. `make tvla` times two classes of inputs and applies Welch's
t-test; `make leak` measures how the running time of the group action follows
the key. Both agree with the audit: the symmetric layer shows nothing after
two hundred thousand measurements per class, and two keys of the group action
are told apart from two hundred.

## The audit method

`test/ct_check.c` follows the idea Adam Langley published as ctgrind. Secret
buffers are handed to valgrind's memcheck as uninitialised memory. Memcheck
then reports every conditional jump, every memory index and every division
whose outcome depends on them. A report is therefore an actual secret
dependent control flow, found by the tool, and not an opinion.

A few values are derived from secrets but are public by design. The clearest
case is whether an authenticated decryption succeeded: the peer observes the
answer either way. Those points are marked with `MCSI_DECLASSIFY` in
`include/ct.h`, which expands to nothing unless the library is compiled with
`-DMCSI_CT_AUDIT`, so the shipped library has no dependency on valgrind.

## What the audit found

The field layer is clean. Two changes were needed to get there. The
Montgomery multiplication used to end with an `if` on the top word of its
accumulator, a second reduction kept as a guard. That word is provably zero
for a prime below 2^512 / 2, so the guard was dead code and it is now gone,
replaced by a static assertion on the size of the prime that fails at compile
time if the parameter set is ever changed to something the argument does not
cover. The Legendre symbol used to return early when its argument was zero;
it now folds the zero case in with a mask. Neither change affects the output,
and the test suite and the known answer vectors are unchanged.

The symmetric layer is clean apart from the declassified accept or reject
decision. The tag comparison itself accumulates the difference of all sixteen
bytes before looking at it, so it does not stop early on the first mismatch.

The ladder leaks the bit length of its scalar, through the loop bound in
`ladder` in `src/mont.c` and through the bound check in `u512_bit`. The body
of the loop is a conditional swap and is not itself a branch on the scalar.

The class group action leaks the private key, at three specific places in
`csidh_action` in `src/csidh.c`: the test for remaining work, the test for a
zero exponent, and the sign comparison that decides whether the current point
can be used. Everything downstream of those tests inherits the dependency.
This is not an oversight in the coding. The straightforward CSIDH evaluation
algorithm performs a number of isogenies equal to the one-norm of the key and
chooses which isogeny to take from the sign of each exponent, so its running
time follows the key by construction. Making it constant time needs a
different evaluation strategy, with dummy isogenies and a fixed budget per
prime; see the works of Meyer, Campos and Reith, of Onuki, Aikawa, Yamazaki
and Takagi, and of Cervantes-Vazquez and coauthors. We did not implement any
of them.

## How large is the timing leak

`make leak` measures it instead of guessing. Each figure below is the
fastest of three runs of the same key, which removes most of the noise the
host contributes and leaves the variation that comes from the key. On the
machine described in `bench/results/env.txt`, with keys whose exponents all
have the same magnitude:

| one-norm of the key | isogeny steps | median time |
| --- | --- | --- |
| 0 | 0 | 0.13 ms |
| 74 | 74 | 52.2 ms |
| 148 | 148 | 102.8 ms |
| 222 | 222 | 155.1 ms |
| 296 | 296 | 204.6 ms |
| 370 | 370 | 255.6 ms |

The relation is close to a straight line, as it should be, and the all-zero
key finishes about two thousand times faster than the largest one. Over 200
keys drawn the way `csidh_private_gen` draws them, the one-norm and the
running time have a Pearson correlation of 0.90 and a Spearman correlation of
0.90, and a least squares fit gives 0.68 ms per isogeny step with a residual
standard deviation of 4.5 ms.

That last pair of numbers is the interesting one. The one-norm of a uniform
key in {-5,...,5}^74 has standard deviation 13.77, and our sample of 200 keys
gave 13.84. A single timing observation locates it to within a standard
deviation of 4.5 / 0.68, that is 6.6 steps. One timing of one group action
therefore recovers about one bit about the one-norm of the key. Repeated
observations of the same key narrow it further, and an attacker who can
separate the individual isogeny steps learns much more than the one-norm.
Because host noise can only weaken an observed correlation, the figures here
are a lower bound on what a quieter machine would reveal.

`python3 tools/analyse_leak.py bench/results/leak.csv` recomputes all of it.

This matters for MCSI specifically, because the static secret is not used
once. It is used in `peer_ctx` when the context for a peer is built, and then
again in every session: `Resp` evaluates the action with the static secret to
obtain z_es, and `Fin` does the same to obtain z_se. An attacker who can time
many sessions with the same peer is timing the same static key over and over.

## How many measurements does an attacker need

The correlation above says the timing carries information. It does not say
how much work recovering it takes. `make tvla` answers that with the leakage
assessment the side channel literature uses: time two classes of inputs,
apply Welch's t-test, and call a difference detected when |t| passes 4.5.
The classes are interleaved at random, so a machine that slows down halfway
through cannot masquerade as a leak.

| Quantity | Two classes | n per class | t | Verdict |
| --- | --- | --- | --- | --- |
| AEAD encrypt | fixed against random key | 200 000 | 0.77 | no difference |
| AEAD decrypt | fixed against random key | 200 000 | 0.06 | no difference |
| AEAD decrypt | accept against reject | 200 000 | 249 | difference |
| `csidh_validate` | two valid public keys | 400 | -0.12 | no difference |
| group action | fixed against random key | 400 | 11.3 | difference |
| group action | the same key twice | 200 | -1.4 | no difference |
| group action | two keys, one-norm 180 each | 200 | -0.8 | no difference |
| group action | one-norm 180 against 182 | 200 | -4.1 | no difference |
| group action | one-norm 180 against 185 | 200 | -12.5 | difference |
| group action | one-norm 180 against 190 | 200 | -17.5 | difference |
| group action | one-norm 180 against 200 | 200 | -18.5 | difference |
| group action | one-norm 180 against 220 | 200 | -46.4 | difference |

The last block is the one to read. Two keys, each fixed and used for every
measurement in its class, are separated from two hundred timings once their
one-norms differ by five out of a possible 370. A difference of two sits at
the threshold.

The accept against reject row is a control rather than a finding. The
rejection path is about 900 nanoseconds faster because it returns before
generating the keystream, and which of the two happened is what the protocol
tells the peer in its next message anyway. Its value here is that it shows
the test finding a difference that is really there, which is what makes the
two rows above it worth believing.

One methodological point. The standard fixed against random test, the fifth
row, is a weak instrument for a group action: it compares means, and a fixed
key drawn at random has a typical one-norm, so its mean sits near the mean of
the random class. What separates the two classes is the spread, which is why
the variance ratio is close to seven while t is only 11.3. Assess a group
action with pairs of fixed keys, not only with the usual fixed against random
pair.

## Other things a deployment would have to fix

Secrets are not erased. `mcsi_ctx` and `mcsi_state` hold the static secret,
the ephemeral secret and the two masking keys, and nothing zeroes them when
they go out of scope. There is no portable way to do that in standard C that
a compiler may not optimise away, so we did not pretend to.

There is no protection against faults. The public key validation in
`csidh_validate` rejects curves that are not supersingular, which is the
defence against the invalid curve attack that a static key exchange needs,
and the test suite checks that it rejects random coefficients and the two
singular values A = 2 and A = -2. It does not defend against an attacker who
can inject a fault during the computation.

The random number generator reads from `getrandom(2)`, falling back to
`/dev/urandom`. `mcsi_rng_seed_for_tests` replaces it with a deterministic
stream and exists only so that the known answer vectors can be reproduced. A
deployment must make sure that function is never reachable.

The parameter set is CSIDH-512. The security of CSIDH-512 against a quantum
adversary is disputed; the paper discusses this and cites both sides. Nothing
in this repository settles that question, and the code should not be read as
a claim about it.

## What was checked and passed

- 552 checks in the C test suite, `make test`, including messages that carry
  a correct tag but an invalid curve, which is what a peer holding a valid
  static key could send.
- 283 field arithmetic values matched against an independent Python
  implementation, `make check`.
- 57 checks in the Python test suite on both toy parameters and CSIDH-512.
- The C and Python known answer vectors are byte identical, `make check`.
- Clean under the address and undefined behaviour sanitizers, `make sanitize`.
- Clean build with `-Wall -Wextra -Wpedantic -Wshadow -Wconversion
  -Wsign-conversion -Wstrict-prototypes -Wmissing-prototypes -Wcast-qual`
  under gcc 13 and clang 18.
- Every one-bit change to either protocol message is rejected, all 768
  positions of each, and every one-bit change to an AEAD ciphertext or tag is
  rejected, all 640 positions.
- 200 000 random and mutated inputs through each wire facing path under the
  sanitizers, `make fuzz`: no crash, no forgery accepted, and no random
  Montgomery coefficient accepted by `csidh_validate` or `mcsi_peer_ctx`.
- 99.7 percent line coverage of the library over the test suite and the
  fuzzer, `make coverage`. The two lines never reached are the failure return
  after thirty-two unsuccessful validation attempts and the branch that skips
  a point already at infinity; no valid input can produce either.
- Zero heap allocation and a peak stack of 7 680 bytes for a complete
  session, `make memory`.
