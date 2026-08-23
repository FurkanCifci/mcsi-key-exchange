"""
MCSI reference implementation in Python.

This module is the readable, obviously-correct companion to the C
implementation in ../src.  It is not fast and it is not constant time.  Its
purpose is to (a) pin down the specification unambiguously, (b) generate
known-answer test vectors that the C code must reproduce bit for bit, and
(c) let the mathematics be checked on small parameters where everything can
be verified by brute force.

Layout
------
    Params          prime and small-prime list for a parameter set
    Fp helpers      modular arithmetic, batch inversion
    Montgomery      x-only projective arithmetic on y^2 = x^3 + A x^2 + x
    isogeny         odd-degree Velu on the Montgomery model
    action          the CSIDH class group action
    validate        supersingularity test
    aead            hash-based encrypt-then-MAC from Section 3.4 of the paper
    MCSI            PeerCtx / Init / Resp / Fin / Derive

Everything below follows the paper's notation.  Where the paper writes
enc(.) we use to_bytes(); where it writes H we use SHA-256.
"""

from __future__ import annotations

import hashlib
import hmac as _hmac
import secrets
from dataclasses import dataclass
from typing import List, Optional, Sequence, Tuple

# ---------------------------------------------------------------------------
# Parameter sets
# ---------------------------------------------------------------------------


def _small_odd_primes(count: int) -> List[int]:
    out, n = [], 3
    while len(out) < count:
        if all(n % q for q in range(3, int(n ** 0.5) + 1, 2)):
            out.append(n)
        n += 2
    return out


@dataclass(frozen=True)
class Params:
    """A CSIDH-style parameter set: p = 4 * prod(ells) - 1."""

    name: str
    ells: Tuple[int, ...]
    m: int  # exponent bound, keys are vectors in {-m,..,m}^n

    @property
    def p(self) -> int:
        acc = 4
        for q in self.ells:
            acc *= q
        return acc - 1

    @property
    def n(self) -> int:
        return len(self.ells)

    @property
    def L(self) -> int:
        """Byte length of an encoded element of X."""
        return (self.p.bit_length() + 7) // 8


def csidh512() -> Params:
    ells = tuple(_small_odd_primes(73) + [587])
    return Params("CSIDH-512", ells, m=5)


def toy() -> Params:
    """A tiny parameter set used only for tests: p = 4*3*5*7*43 - 1 = 18059."""
    return Params("toy", (3, 5, 7, 43), m=3)


# ---------------------------------------------------------------------------
# Field helpers
# ---------------------------------------------------------------------------


def inv(a: int, p: int) -> int:
    return pow(a, p - 2, p)


def is_square(a: int, p: int) -> bool:
    if a % p == 0:
        return True
    return pow(a, (p - 1) // 2, p) == 1


def batch_inv(vals: Sequence[int], p: int) -> List[int]:
    """Montgomery's trick: invert a whole list with one exponentiation.

    Zero entries are passed through as zero.
    """
    n = len(vals)
    if n == 0:
        return []
    prefix = [1] * (n + 1)
    for i, v in enumerate(vals):
        prefix[i + 1] = prefix[i] * (v if v % p else 1) % p
    acc = inv(prefix[n], p)
    out = [0] * n
    for i in range(n - 1, -1, -1):
        if vals[i] % p:
            out[i] = prefix[i] * acc % p
            acc = acc * vals[i] % p
        else:
            out[i] = 0
    return out


# ---------------------------------------------------------------------------
# x-only Montgomery arithmetic on E_A : y^2 = x^3 + A x^2 + x
# Points are projective pairs (X : Z); the point at infinity is Z == 0.
# ---------------------------------------------------------------------------


def x_dbl(X: int, Z: int, A24: int, p: int) -> Tuple[int, int]:
    """Doubling with A24 = (A + 2) / 4."""
    t0 = (X - Z) % p
    t1 = (X + Z) % p
    t0 = t0 * t0 % p           # (X-Z)^2
    t1 = t1 * t1 % p           # (X+Z)^2
    X2 = t0 * t1 % p
    t1 = (t1 - t0) % p         # 4XZ
    t2 = (A24 * t1 + t0) % p
    Z2 = t1 * t2 % p
    return X2, Z2


def x_add(XP: int, ZP: int, XQ: int, ZQ: int, XD: int, ZD: int, p: int) -> Tuple[int, int]:
    """Differential addition; (XD : ZD) is x(P - Q)."""
    t0 = (XP + ZP) * (XQ - ZQ) % p
    t1 = (XP - ZP) * (XQ + ZQ) % p
    s = (t0 + t1) % p
    d = (t0 - t1) % p
    X = ZD * s % p * s % p
    Z = XD * d % p * d % p
    return X, Z


def x_mul(k: int, X: int, Z: int, A24: int, p: int) -> Tuple[int, int]:
    """Montgomery ladder: returns x([k] P) as a projective pair."""
    if k == 0:
        return 1, 0
    x0, z0 = 1, 0          # infinity
    x1, z1 = X % p, Z % p
    for bit in bin(k)[2:]:
        if bit == "0":
            x1, z1 = x_add(x0, z0, x1, z1, X, Z, p)
            x0, z0 = x_dbl(x0, z0, A24, p)
        else:
            x0, z0 = x_add(x0, z0, x1, z1, X, Z, p)
            x1, z1 = x_dbl(x1, z1, A24, p)
    return x0, z0


def is_infinity(Z: int, p: int) -> bool:
    return Z % p == 0


# ---------------------------------------------------------------------------
# Odd-degree isogeny on the Montgomery model
#
# For a kernel of odd order l = 2s+1 generated by K, with x_i = x([i] K),
#
#     pi    = prod_i x_i
#     sigma = sum_i (x_i - 1/x_i)
#     A'    = (A - 6 sigma) * pi^2
#     phi(x) = x * prod_i ((x x_i - 1) / (x - x_i))^2
#
# We compute the x_i projectively and use one batched inversion, so the whole
# isogeny costs a single exponentiation.
# ---------------------------------------------------------------------------


def isogeny(A: int, KX: int, KZ: int, ell: int, p: int,
            push: Optional[Sequence[Tuple[int, int]]] = None):
    """Return (A_image, pushed_points).

    ``KX, KZ`` generate the kernel and must have exact order ``ell``.
    ``push`` is a list of projective points to map through the isogeny.
    """
    s = (ell - 1) // 2
    A24 = (A + 2) * inv(4, p) % p

    # kernel multiples [1]K .. [s]K
    mults = []
    X1, Z1 = KX % p, KZ % p
    X2, Z2 = x_dbl(X1, Z1, A24, p)
    mults.append((X1, Z1))
    if s >= 2:
        mults.append((X2, Z2))
    Xp, Zp = X1, Z1
    Xc, Zc = X2, Z2
    for _ in range(3, s + 1):
        Xn, Zn = x_add(Xc, Zc, X1, Z1, Xp, Zp, p)
        mults.append((Xn, Zn))
        Xp, Zp = Xc, Zc
        Xc, Zc = Xn, Zn

    # affine kernel x-coordinates, one batched inversion for the Z's and X's
    zs = [Z for (_, Z) in mults]
    xs_num = [X for (X, _) in mults]
    invs = batch_inv(zs + xs_num, p)
    zinv = invs[:s]
    xinv_num = invs[s:]
    xi = [xs_num[i] * zinv[i] % p for i in range(s)]          # x_i
    xi_inv = [zs[i] * xinv_num[i] % p for i in range(s)]      # 1 / x_i

    pi = 1
    sigma = 0
    for i in range(s):
        pi = pi * xi[i] % p
        sigma = (sigma + xi[i] - xi_inv[i]) % p
    A_img = (A - 6 * sigma) % p * pi % p * pi % p

    pushed = []
    if push:
        for (PX, PZ) in push:
            if PZ % p == 0:
                pushed.append((1, 0))
                continue
            num, den = PX % p, PZ % p
            # phi(X:Z) = (X * prod (X x_i - Z)^2 : Z * prod (X - Z x_i)^2)
            acc_n, acc_d = 1, 1
            for i in range(s):
                t = (PX * xi[i] - PZ) % p
                u = (PX - PZ * xi[i]) % p
                acc_n = acc_n * t % p
                acc_d = acc_d * u % p
            num = num * acc_n % p * acc_n % p
            den = den * acc_d % p * acc_d % p
            pushed.append((num, den))
    return A_img, pushed


# ---------------------------------------------------------------------------
# The class group action
# ---------------------------------------------------------------------------


def action(A: int, e: Sequence[int], par: Params, rng=None) -> int:
    """Evaluate the action of the ideal class given by exponent vector ``e``.

    ``A`` is the Montgomery coefficient of the input curve, the return value
    is the coefficient of ``[a] * E_A``.  This is Algorithm 2 of the CSIDH
    paper, written out plainly.
    """
    p = par.p
    ells = par.ells
    rnd = rng if rng is not None else secrets.SystemRandom()
    e = list(e)

    while any(e):
        x = rnd.randrange(1, p)
        rhs = (x * x % p * x + A * x % p * x + x) % p
        sign = 1 if is_square(rhs, p) else -1

        S = [i for i in range(par.n) if (e[i] > 0) == (sign > 0) and e[i] != 0]
        if not S:
            continue

        k = 1
        for i in S:
            k *= ells[i]

        A24 = (A + 2) * inv(4, p) % p
        PX, PZ = x_mul((p + 1) // k, x, 1, A24, p)

        for i in list(S):
            ell = ells[i]
            QX, QZ = x_mul(k // ell, PX, PZ, A24, p)
            if not is_infinity(QZ, p):
                A, pushed = isogeny(A, QX, QZ, ell, p, push=[(PX, PZ)])
                PX, PZ = pushed[0]
                A24 = (A + 2) * inv(4, p) % p
                e[i] -= sign
            k //= ell
    return A


def keygen(par: Params, rng=None) -> Tuple[Tuple[int, ...], int]:
    """Sample a private exponent vector and return (sk, pk)."""
    rnd = rng if rng is not None else secrets.SystemRandom()
    sk = tuple(rnd.randint(-par.m, par.m) for _ in range(par.n))
    return sk, action(0, sk, par, rng=rnd)


# ---------------------------------------------------------------------------
# Validation: is E_A supersingular with End_{F_p}(E_A) = Z[pi]?
# ---------------------------------------------------------------------------


def validate(A: int, par: Params, rng=None, tries: int = 32) -> bool:
    """Supersingularity test of CSIDH Section 5.

    Sample a random x, treat it as a point on E_A or on its quadratic twist
    (x-only arithmetic does not distinguish the two, and both have p+1 points
    exactly when E_A is supersingular).  For each small prime ell | p+1 test
    whether [(p+1)/ell] P has order dividing ell; if it does not, the order of
    P does not divide p+1 and the curve cannot be supersingular.  Accumulate
    the ells that do divide the order until their product exceeds 4 sqrt(p),
    at which point p+1 is the only multiple of that product in the Hasse
    interval, so the group order is p+1.
    """
    p = par.p
    rnd = rng if rng is not None else secrets.SystemRandom()
    if A % p in (2, p - 2):          # A^2 = 4 is not a Montgomery curve
        return False
    A24 = (A + 2) * inv(4, p) % p
    bound = 4 * isqrt(p)

    for _ in range(tries):
        x = rnd.randrange(1, p)
        d = 1
        for ell in par.ells:
            QX, QZ = x_mul((p + 1) // ell, x, 1, A24, p)
            RX, RZ = x_mul(ell, QX, QZ, A24, p)
            if not is_infinity(RZ, p):
                return False          # order of P does not divide p+1
            if not is_infinity(QZ, p):
                d *= ell
                if d > bound:
                    return True
        # order divides p+1 but this point did not certify enough of it
    return False


def isqrt(n: int) -> int:
    x = n
    y = (x + 1) // 2
    while y < x:
        x = y
        y = (x + n // x) // 2
    return x


# ---------------------------------------------------------------------------
# Encoding
# ---------------------------------------------------------------------------


def enc(A: int, par: Params) -> bytes:
    return (A % par.p).to_bytes(par.L, "big")


def dec(b: bytes, par: Params) -> Optional[int]:
    if len(b) != par.L:
        return None
    v = int.from_bytes(b, "big")
    if v >= par.p:
        return None
    return v


# ---------------------------------------------------------------------------
# Symmetric layer: hash based AEAD, encrypt-then-MAC (Section 3.4)
# ---------------------------------------------------------------------------

TAG_LEN = 16
NONCE_LEN = 16
KEY_LEN = 16
LBL = b"MCSI-v1"


def _sha256(*parts: bytes) -> bytes:
    h = hashlib.sha256()
    for part in parts:
        h.update(part)
    return h.digest()


def _keystream(k_e: bytes, r: bytes, length: int) -> bytes:
    out = b""
    i = 0
    while len(out) < length:
        out += _sha256(k_e, r, i.to_bytes(4, "big"))
        i += 1
    return out[:length]


def aead_encrypt(key: bytes, r: bytes, ad: bytes, msg: bytes) -> bytes:
    assert len(key) == KEY_LEN and len(r) == NONCE_LEN
    sub = _sha256(key)
    k_e, k_m = sub[:16], sub[16:]
    c0 = bytes(a ^ b for a, b in zip(msg, _keystream(k_e, r, len(msg))))
    tag = _hmac.new(k_m, r + ad + c0, hashlib.sha256).digest()[:TAG_LEN]
    return c0 + tag


def aead_decrypt(key: bytes, r: bytes, ad: bytes, ct: bytes) -> Optional[bytes]:
    if len(ct) < TAG_LEN:
        return None
    c0, tag = ct[:-TAG_LEN], ct[-TAG_LEN:]
    sub = _sha256(key)
    k_e, k_m = sub[:16], sub[16:]
    expect = _hmac.new(k_m, r + ad + c0, hashlib.sha256).digest()[:TAG_LEN]
    if not _hmac.compare_digest(tag, expect):
        return None
    return bytes(a ^ b for a, b in zip(c0, _keystream(k_e, r, len(c0))))


# ---------------------------------------------------------------------------
# The protocol
# ---------------------------------------------------------------------------


@dataclass
class PeerCtx:
    par: Params
    sk_self: Tuple[int, ...]
    pk_self: int
    pk_peer: int
    z_ss: int
    k_out: bytes
    k_in: bytes


def peer_ctx(par: Params, sk_self, pk_self: int, pk_peer: int,
             rng=None) -> Optional[PeerCtx]:
    """Algorithm 2 of the paper.  Computed once per peer and cached."""
    if not validate(pk_peer, par, rng=rng):
        return None
    z_ss = action(pk_peer, sk_self, par, rng=rng)
    a, b = enc(pk_self, par), enc(pk_peer, par)
    p1, p2 = (a, b) if a <= b else (b, a)
    both = _sha256(LBL, b"mask", enc(z_ss, par), p1, p2)
    k12, k21 = both[:16], both[16:]
    if a == p1:
        k_out, k_in = k12, k21
    else:
        k_out, k_in = k21, k12
    return PeerCtx(par, tuple(sk_self), pk_self, pk_peer, z_ss, k_out, k_in)


def _derive(ctx: PeerCtx, z_ee: int, z_es: int, z_se: int,
            pk_a: int, pk_b: int, m1: bytes, m2: bytes) -> bytes:
    par = ctx.par
    tr = LBL + enc(pk_a, par) + enc(pk_b, par) + m1 + m2
    return _sha256(LBL, b"key", enc(z_ee, par), enc(z_es, par),
                   enc(z_se, par), enc(ctx.z_ss, par), tr)


def initiate(ctx: PeerCtx, rng=None, u=None, r_a=None):
    """Algorithm 3, Init.  Returns (state, m1).

    ``u`` and ``r_a`` may be supplied to reproduce a known-answer vector;
    a deployment leaves them None so that both are sampled.
    """
    par = ctx.par
    rnd = rng if rng is not None else secrets.SystemRandom()
    if u is None:
        u = tuple(rnd.randint(-par.m, par.m) for _ in range(par.n))
    t_a = action(0, u, par, rng=rnd)
    if r_a is None:
        r_a = secrets.token_bytes(NONCE_LEN)
    ad1 = LBL + enc(ctx.pk_self, par) + enc(ctx.pk_peer, par) + r_a
    c_a = aead_encrypt(ctx.k_out, r_a, ad1, enc(t_a, par))
    m1 = r_a + c_a
    return (u, m1), m1


def respond(ctx: PeerCtx, m1: bytes, rng=None, w=None, r_b=None):
    """Algorithm 3, Resp.  Returns (session_key, m2) or None."""
    par = ctx.par
    rnd = rng if rng is not None else secrets.SystemRandom()
    if len(m1) != NONCE_LEN + par.L + TAG_LEN:
        return None
    r_a, c_a = m1[:NONCE_LEN], m1[NONCE_LEN:]
    pk_a, pk_b = ctx.pk_peer, ctx.pk_self          # initiator is the peer
    ad1 = LBL + enc(pk_a, par) + enc(pk_b, par) + r_a
    msg = aead_decrypt(ctx.k_in, r_a, ad1, c_a)
    if msg is None:
        return None
    t_a = dec(msg, par)
    if t_a is None or not validate(t_a, par, rng=rnd):
        return None

    if w is None:
        w = tuple(rnd.randint(-par.m, par.m) for _ in range(par.n))
    t_b = action(0, w, par, rng=rnd)
    if r_b is None:
        r_b = secrets.token_bytes(NONCE_LEN)
    ad2 = LBL + enc(pk_b, par) + enc(pk_a, par) + r_b + m1
    c_b = aead_encrypt(ctx.k_out, r_b, ad2, enc(t_b, par))
    m2 = r_b + c_b

    z_ee = action(t_a, w, par, rng=rnd)
    z_es = action(t_a, ctx.sk_self, par, rng=rnd)
    z_se = action(pk_a, w, par, rng=rnd)
    return _derive(ctx, z_ee, z_es, z_se, pk_a, pk_b, m1, m2), m2


def finalise(ctx: PeerCtx, state, m2: bytes, rng=None) -> Optional[bytes]:
    """Algorithm 3, Fin.  Returns the session key or None."""
    par = ctx.par
    rnd = rng if rng is not None else secrets.SystemRandom()
    u, m1 = state
    if len(m2) != NONCE_LEN + par.L + TAG_LEN:
        return None
    r_b, c_b = m2[:NONCE_LEN], m2[NONCE_LEN:]
    pk_a, pk_b = ctx.pk_self, ctx.pk_peer          # we are the initiator
    ad2 = LBL + enc(pk_b, par) + enc(pk_a, par) + r_b + m1
    msg = aead_decrypt(ctx.k_in, r_b, ad2, c_b)
    if msg is None:
        return None
    t_b = dec(msg, par)
    if t_b is None or not validate(t_b, par, rng=rnd):
        return None

    z_ee = action(t_b, u, par, rng=rnd)
    z_es = action(ctx.pk_peer, u, par, rng=rnd)
    z_se = action(t_b, ctx.sk_self, par, rng=rnd)
    return _derive(ctx, z_ee, z_es, z_se, pk_a, pk_b, m1, m2)
