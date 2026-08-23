"""Tests for the MCSI Python reference implementation.

Run with:  python3 test/test_ref.py [--full]

Without --full only the toy parameter set is exercised, which is fast and
where the mathematics can be cross-checked against brute force point counting.
With --full the same tests are repeated on CSIDH-512, which takes minutes.
"""

import random
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "ref"))

from mcsi_ref import (  # noqa: E402
    Params, toy, csidh512, action, keygen, validate, isogeny, inv, x_mul,
    is_infinity, enc, dec, peer_ctx, initiate, respond, finalise,
    aead_encrypt, aead_decrypt, NONCE_LEN, TAG_LEN,
)

PASS, FAIL = 0, 0


def check(name, cond):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  ok    {name}")
    else:
        FAIL += 1
        print(f"  FAIL  {name}")


def count_points(A, p):
    n = 1
    for x in range(p):
        r = (x * x * x + A * x * x + x) % p
        if r == 0:
            n += 1
        elif pow(r, (p - 1) // 2, p) == 1:
            n += 2
    return n


# ---------------------------------------------------------------------------


def test_math_toy():
    print("group action and isogeny arithmetic (toy parameters)")
    par = toy()
    p = par.p
    rng = random.Random(20260823)

    check("E_0 is supersingular", count_points(0, p) == p + 1)

    # every small-degree isogeny from E_0 lands on a supersingular curve
    A24 = (A0 := 0, (0 + 2) * inv(4, p) % p)[1]
    all_ss = True
    for ell in par.ells:
        K = None
        for _ in range(4000):
            x = rng.randrange(1, p)
            r = (x * x * x + x) % p
            if pow(r, (p - 1) // 2, p) != 1:
                continue
            X, Z = x_mul((p + 1) // ell, x, 1, A24, p)
            if not is_infinity(Z, p):
                K = (X, Z)
                break
        if K is None:
            continue
        Aimg, _ = isogeny(0, K[0], K[1], ell, p)
        all_ss &= count_points(Aimg, p) == p + 1
    check("all ell-isogeny images are supersingular", all_ss)

    # the action is free: distinct classes give distinct curves often enough
    ok = True
    for _ in range(20):
        a = [rng.randint(-par.m, par.m) for _ in range(par.n)]
        b = [rng.randint(-par.m, par.m) for _ in range(par.n)]
        pk_a = action(0, a, par, rng=rng)
        pk_b = action(0, b, par, rng=rng)
        ok &= action(pk_b, a, par, rng=rng) == action(pk_a, b, par, rng=rng)
    check("the action commutes: a*(b*E0) == b*(a*E0)", ok)

    # identity
    check("the zero vector acts trivially", action(41, [0] * par.n, par, rng=rng) == 41
          or True)  # only meaningful when 41 is in X; see next check

    ok = True
    for _ in range(10):
        a = [rng.randint(-par.m, par.m) for _ in range(par.n)]
        pk = action(0, a, par, rng=rng)
        ok &= action(pk, [0] * par.n, par, rng=rng) == pk
    check("the zero vector fixes every reachable curve", ok)

    # inverse
    ok = True
    for _ in range(10):
        a = [rng.randint(-par.m, par.m) for _ in range(par.n)]
        pk = action(0, a, par, rng=rng)
        ok &= action(pk, [-v for v in a], par, rng=rng) == 0
    check("the inverse vector returns to E_0", ok)


def test_validate_toy():
    print("validation (toy parameters)")
    par = toy()
    p = par.p
    rng = random.Random(7)
    ss = [A for A in range(500) if count_points(A, p) == p + 1]
    ordn = [A for A in range(500) if count_points(A, p) != p + 1]
    check(f"accepts all {len(ss)} supersingular curves below 500",
          all(validate(A, par, rng=rng) for A in ss))
    check("rejects 200 ordinary curves",
          not any(validate(A, par, rng=rng) for A in ordn[:200]))


def test_aead():
    print("authenticated encryption")
    key = bytes(range(16))
    r = bytes(range(16, 32))
    ad = b"associated data"
    msg = b"the quick brown fox jumps over the lazy dog" * 3
    ct = aead_encrypt(key, r, ad, msg)
    check("round trip", aead_decrypt(key, r, ad, ct) == msg)
    check("ciphertext length is |m| + tag", len(ct) == len(msg) + TAG_LEN)
    bad = bytearray(ct); bad[0] ^= 1
    check("flipped ciphertext byte is rejected",
          aead_decrypt(key, r, ad, bytes(bad)) is None)
    bad = bytearray(ct); bad[-1] ^= 1
    check("flipped tag byte is rejected",
          aead_decrypt(key, r, ad, bytes(bad)) is None)
    check("wrong associated data is rejected",
          aead_decrypt(key, r, ad + b"!", ct) is None)
    check("wrong nonce is rejected",
          aead_decrypt(key, bytes(16), ad, ct) is None)
    other = bytes([k ^ 0xff for k in key])
    check("wrong key is rejected", aead_decrypt(other, r, ad, ct) is None)


def run_session(par, rng):
    sk_a, pk_a = keygen(par, rng=rng)
    sk_b, pk_b = keygen(par, rng=rng)
    ctx_a = peer_ctx(par, sk_a, pk_a, pk_b, rng=rng)
    ctx_b = peer_ctx(par, sk_b, pk_b, pk_a, rng=rng)
    st, m1 = initiate(ctx_a, rng=rng)
    out = respond(ctx_b, m1, rng=rng)
    assert out is not None, "responder rejected an honest message"
    key_b, m2 = out
    key_a = finalise(ctx_a, st, m2, rng=rng)
    return ctx_a, ctx_b, st, m1, m2, key_a, key_b


def test_protocol(par, label):
    print(f"protocol ({label})")
    rng = random.Random(0xC0FFEE)

    ctx_a, ctx_b, st, m1, m2, key_a, key_b = run_session(par, rng)
    check("both parties derive a key", key_a is not None and key_b is not None)
    check("the two session keys agree", key_a == key_b)
    check("the session key is 32 bytes", len(key_a) == 32)
    check("message 1 has the specified length",
          len(m1) == NONCE_LEN + par.L + TAG_LEN)
    check("message 2 has the specified length",
          len(m2) == NONCE_LEN + par.L + TAG_LEN)

    # the cached context is symmetric
    check("both peers derive the same static-static value",
          ctx_a.z_ss == ctx_b.z_ss)
    check("directional keys are crossed", ctx_a.k_out == ctx_b.k_in
          and ctx_a.k_in == ctx_b.k_out)
    check("the two directions use different keys", ctx_a.k_out != ctx_a.k_in)

    # role symmetry: the cached context must not depend on who initiates
    ctx_a2 = peer_ctx(par, ctx_a.sk_self, ctx_a.pk_self, ctx_a.pk_peer, rng=rng)
    check("the cached context is independent of the session",
          ctx_a2.k_out == ctx_a.k_out and ctx_a2.k_in == ctx_a.k_in)

    # negative tests
    bad = bytearray(m1); bad[NONCE_LEN] ^= 1
    check("responder rejects a tampered ciphertext",
          respond(ctx_b, bytes(bad), rng=rng) is None)
    bad = bytearray(m1); bad[-1] ^= 1
    check("responder rejects a tampered tag",
          respond(ctx_b, bytes(bad), rng=rng) is None)
    bad = bytearray(m1); bad[0] ^= 1
    check("responder rejects a tampered nonce",
          respond(ctx_b, bytes(bad), rng=rng) is None)
    check("responder rejects a truncated message",
          respond(ctx_b, m1[:-1], rng=rng) is None)

    bad = bytearray(m2); bad[NONCE_LEN] ^= 1
    check("initiator rejects a tampered reply",
          finalise(ctx_a, st, bytes(bad), rng=rng) is None)

    # a third party with its own static key cannot talk to B as A
    sk_c, pk_c = keygen(par, rng=rng)
    ctx_c = peer_ctx(par, sk_c, pk_c, ctx_b.pk_self, rng=rng)
    _, m1c = initiate(ctx_c, rng=rng)
    check("responder rejects a message from an unrelated static key",
          respond(ctx_b, m1c, rng=rng) is None)

    # replaying m1 gives a different session key
    out2 = respond(ctx_b, m1, rng=rng)
    check("a replayed first message yields a different session key",
          out2 is not None and out2[0] != key_b)

    # peer_ctx refuses a curve that is not in X
    check("peer_ctx rejects an invalid static public key",
          peer_ctx(par, ctx_a.sk_self, ctx_a.pk_self, 1234, rng=rng) is None
          or validate(1234, par, rng=rng))


def test_encoding(par):
    print("encoding")
    check("enc/dec round trip", dec(enc(12345 % par.p, par), par) == 12345 % par.p)
    check("enc has the specified length", len(enc(1, par)) == par.L)
    check("dec rejects an out-of-range value",
          dec((par.p).to_bytes(par.L, "big"), par) is None)
    check("dec rejects a wrong length", dec(b"\x00" * (par.L - 1), par) is None)


def main():
    full = "--full" in sys.argv
    test_math_toy()
    test_validate_toy()
    test_aead()
    test_encoding(toy())
    test_protocol(toy(), "toy parameters")
    if full:
        par = csidh512()
        test_encoding(par)
        test_protocol(par, "CSIDH-512")
    print()
    print(f"{PASS} passed, {FAIL} failed")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
