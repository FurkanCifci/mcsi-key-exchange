#!/usr/bin/env python3
"""Reproduce the known-answer vectors of test/kat.c from the Python reference."""
import os
import random
import sys

sys.path.insert(0, os.path.dirname(__file__))
from mcsi_ref import (csidh512, action, enc, peer_ctx, initiate, respond,
                      finalise)

par = csidh512()
rng = random.Random(0)

sk_a = tuple((i % 11) - 5 for i in range(par.n))
sk_b = tuple(((i * 7 + 3) % 11) - 5 for i in range(par.n))
u    = tuple(((i * 3 + 1) % 11) - 5 for i in range(par.n))
w    = tuple(((i * 5 + 2) % 11) - 5 for i in range(par.n))
r_a  = bytes(range(16))
r_b  = bytes(range(0x10, 0x20))

pk_a = action(0, sk_a, par, rng=rng)
pk_b = action(0, sk_b, par, rng=rng)
print("pk_a", enc(pk_a, par).hex())
print("pk_b", enc(pk_b, par).hex())

ca = peer_ctx(par, sk_a, pk_a, pk_b, rng=rng)
cb = peer_ctx(par, sk_b, pk_b, pk_a, rng=rng)
print("z_ss", enc(ca.z_ss, par).hex())
print("k_out_a", ca.k_out.hex())
print("k_in_a", ca.k_in.hex())

st, m1 = initiate(ca, rng=rng, u=u, r_a=r_a)
print("m1", m1.hex())
out = respond(cb, m1, rng=rng, w=w, r_b=r_b)
assert out is not None, "responder rejected the honest message"
key_b, m2 = out
print("m2", m2.hex())
key_a = finalise(ca, st, m2, rng=rng)
print("key_a", key_a.hex())
print("key_b", key_b.hex())
print("agree", 1 if key_a == key_b else 0)
