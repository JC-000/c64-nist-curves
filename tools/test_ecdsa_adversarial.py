#!/usr/bin/env python3
"""test_ecdsa_adversarial.py -- adversarial ECDSA-verify sweep, both curves.

Ported from the 2026-08-28 hazmat audit
(.research/adversarial_audit_2026_08_28/report.md, section 4 items 1-8 and
15). Every case class there is a group here:

  1. Q gate, h=0 construction (issue #66 / audit F-2): pick k, R = k*Q0,
     r = x(R) mod n, s = r*k^-1, h = 0 -- (r, s) verifies under Q0 for ANY
     Q0 without a private key. Feed Q' = (Qx+p, y) and (Qx, Qy+p): the
     library must REJECT the non-canonical encoding. This is the one
     shape that goes RED when the Qx/Qy >= p gate is removed (the
     shipped issue-#66 group reuses an RFC signature that is invalid
     under the substituted key anyway, so it passes with the gate gone).
  2. Range-gate strictness: r, s in {n-1 (random sig), n, n+1, 2^bits-1,
     r+n (fits width; must NOT reduce), 0, 1}.
  3. h >= n end-to-end: sign with e = h mod n, feed raw h in {n, n+1,
     2^bits-1, p, random >= n}; expect VALID. Pins the fp_mod_mul_n
     precondition. Plus h and h+n (same residue) with the same signature.
  4. u1 = 0 / h = 0 constructed signature under random Q, G, -G, 2G:
     VALID; comb with a zero scalar + ec_point_add_jj with P2 = infinity.
  5. R = infinity: h = -r*d mod n -> INVALID.
  6. u1*G == u2*Q (J+J same-point -> ec_point_double tail): VALID.
  7. Cofactor fallback (@ev_cof_fallback): Q with x in [n, p), h = 0,
     (r, s) = (x-n, x-n) [u2 = 1] and the u2 = 2 lift Q' = (1/2)*Q:
     VALID; r = x-n+1: INVALID.
  8. Malleability: (r, n-s) must VERIFY (stated so nobody "fixes" it).
  15. NIST CAVP SigVer with the Result reason code ASSERTED: P -> C=0,
     F (k - ...) -> C=1, k parsed and cross-checked structurally; hazmat
     must agree with the Result column (a disagreement is a FAIL, not a
     warning). --full runs all 15/15; fast mode runs a balanced subset
     that includes one vector of every reason class present (so the
     P-384 subset always carries a "Message changed" vector).

  9. Comb table (issue #148): a slot planted in the REU with Y=0 / Y=p so
     that u1*G collapses, and the u1*G = O forgery that then verifies if
     either the comb post-condition or the verifier's carry branch is gone.
 10. REU register residue (issue #33-class): a valid signature verified
     with $DF04 / $DF0A left non-zero by the caller.
 11. Struct placement: valid signatures in a struct whose field offsets
     carry into the pointer's high byte (P-256, P-384, SHA-384 wrapper).

Plus: random signed positives with bit-flipped negatives, key
edge cases (d = 1, 2, n-1, n-2; Q = (0,0), (p,p), (W,W), off-curve, -Q,
wrong-curve b+1), short r/s (leading zero bytes), k = 1 / k = n-1.

Oracle: cryptography.hazmat (OpenSSL) plus an independent pure-int
FIPS 186-5 verifier (`py_verify`) that must agree with hazmat on every
case. The only place they are allowed to differ is the non-canonical Q
encoding, where OpenSSL reduces mod p and the library's documented
contract (FIPS 186-5 / issue #66) is REJECT; those cases carry an
explicit spec override. No expected value comes from a C64 run.

One VICE boot; all cases batched. Boot pattern = tools/test_points384.py.

Usage:
    python3 tools/test_ecdsa_adversarial.py [--seed N] [--full] [--verbose]
                                            [--strict] [--record out.jsonl]
                                            [--p256-only | --p384-only]
                                            [--only=SUBSTR[,SUBSTR]]

--seed reproduces every input (all keys and nonces come from it); FAIL rows
print their inputs untruncated.

Exit status is non-zero on unexpected failures only; RED(known) rows are
reported but do not fail the run unless --strict is given. (No ECDSA row
is expected red today; the tag machinery is shared with the prims suite.)
"""

import hashlib
import os
import random
import sys

from c64_test_harness import read_bytes, write_bytes, jsr

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from audit_common import (  # noqa: E402
    PROJECT_ROOT, Machine, be, build_be_struct, build_prg,
    flags_of, load_labels, parse_args, set_ptr, warn_if_vice_running,
)
from adv_helpers import (  # noqa: E402
    COMB_LABELS, REU_ADDR_CTRL, REU_REU_LO, CombSlot, ReplaySuite, call,
    cubic_root, only_from_args,
)

sys.path.insert(0, PROJECT_ROOT)
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.utils import (  # noqa: E402
    encode_dss_signature, Prehashed)
from cryptography.exceptions import InvalidSignature  # noqa: E402

from tools.vectors import (  # noqa: E402
    P256_P, P256_N, P256_B, P256_GX, P256_GY,
    P384_P, P384_N, P384_B, P384_GX, P384_GY)
from tools.vectors.loader import (  # noqa: E402
    scalar_mul_oracle, affine_add, INFINITY, self_check)
from tools.test_ecdsa_verify import (  # noqa: E402
    load_sigver_vectors, select_cavp_subset, parse_cavp_result)

CURVE = {
    "p256": dict(p=P256_P, n=P256_N, b=P256_B, gx=P256_GX, gy=P256_GY,
                 nbytes=32, obj=ec.SECP256R1(), hash=hashes.SHA256(),
                 hfn=hashlib.sha256, struct="ecdsa_inputs_256",
                 result="ecdsa_result_256", tramp="ecdsa_verify_256_tramp",
                 timeout=900.0, sigver="tools/vectors/nist_p256_sigver.rsp",
                 section="P-256,SHA-256"),
    "p384": dict(p=P384_P, n=P384_N, b=P384_B, gx=P384_GX, gy=P384_GY,
                 nbytes=48, obj=ec.SECP384R1(), hash=hashes.SHA384(),
                 hfn=hashlib.sha384, struct="ecdsa_inputs_384",
                 result="ecdsa_result_384", tramp="ecdsa_verify_384_tramp",
                 timeout=1800.0, sigver="tools/vectors/nist_p384_sigver.rsp",
                 section="P-384,SHA-384"),
}

USAGE = __doc__


# ---------------------------------------------------------------------------
# Oracles
# ---------------------------------------------------------------------------

def hazmat_verify(curve, r, s, h_bytes, qx, qy):
    """Raw hazmat verdict with NO Python-side pre-range check.
    True / False / 'ERR:<where>:<type>' (ERR == the encoding was refused,
    which a verifier reports as INVALID)."""
    c = CURVE[curve]
    try:
        pub = ec.EllipticCurvePublicNumbers(qx, qy, c["obj"]).public_key()
    except Exception as e:
        return f"ERR:pubkey:{type(e).__name__}"
    try:
        sig = encode_dss_signature(r, s)
    except Exception as e:
        return f"ERR:sigenc:{type(e).__name__}"
    try:
        pub.verify(sig, h_bytes, ec.ECDSA(Prehashed(c["hash"])))
        return True
    except InvalidSignature:
        return False
    except Exception as e:
        return f"ERR:verify:{type(e).__name__}"


def point_mul(curve, k, P):
    """k*P by affine double-and-add on the self-checked group law
    (hazmat only exposes k*G)."""
    n = CURVE[curve]["n"]
    k %= n
    T = INFINITY
    for i in range(k.bit_length() - 1, -1, -1):
        T = affine_add(T, T, curve)
        if (k >> i) & 1:
            T = affine_add(T, P, curve)
    return T


def py_verify(curve, r, s, e, qx, qy):
    """Independent pure-int ECDSA verify (FIPS 186-5 6.4.2). e = integer
    hash value as the verifier receives it (NOT pre-reduced)."""
    c = CURVE[curve]
    n, p = c["n"], c["p"]
    if not (1 <= r < n and 1 <= s < n):
        return False
    if not (0 <= qx < p and 0 <= qy < p):
        return False
    if (qy * qy - (qx ** 3 - 3 * qx + c["b"])) % p != 0:
        return False
    w = pow(s, -1, n)
    u1 = (e * w) % n
    u2 = (r * w) % n
    R = INFINITY if u1 == 0 else scalar_mul_oracle(u1, curve)
    R = affine_add(R, point_mul(curve, u2, (qx, qy)), curve)
    if R == INFINITY:
        return False
    return (R[0] % n) == r


# ---------------------------------------------------------------------------
# Signature construction (Python ints + hazmat k*G)
# ---------------------------------------------------------------------------

def sign_with_k(curve, d, e, k):
    n = CURVE[curve]["n"]
    x, _ = scalar_mul_oracle(k, curve)
    r = x % n
    s = (pow(k, -1, n) * (e + r * d)) % n
    return r, s


def keygen(curve, rng, d=None):
    n = CURVE[curve]["n"]
    if d is None:
        d = rng.randrange(1, n)
    qx, qy = scalar_mul_oracle(d, curve)
    return d, qx, qy


def h0_signature(curve, rng, Q):
    """u1 = 0 forgery shape: (r, s) that verifies under Q with h = 0."""
    n = CURVE[curve]["n"]
    k = rng.randrange(2, n)
    R = point_mul(curve, k, Q)
    r = R[0] % n
    s = (r * pow(k, -1, n)) % n
    return r, s


def sqrt_point(curve, x, bprime=None):
    c = CURVE[curve]
    p = c["p"]
    b = c["b"] if bprime is None else bprime
    rhs = (pow(x, 3, p) - 3 * x + b) % p
    y = pow(rhs, (p + 1) // 4, p)          # p % 4 == 3 on both curves
    return y if y * y % p == rhs else None


def find_point_with_x_in(curve, rng, lo, hi, bprime=None):
    while True:
        x = rng.randrange(lo, hi)
        y = sqrt_point(curve, x, bprime)
        if y is not None:
            return x, y


def find_small_x_point(curve):
    x = 0
    while True:
        y = sqrt_point(curve, x)
        if y is not None:
            return x, y
        x += 1


# ---------------------------------------------------------------------------
# C64 driver
# ---------------------------------------------------------------------------

def c64_verify(transport, labels, curve, r, s, h_bytes, qx, qy):
    c = CURVE[curve]
    nb = c["nbytes"]
    payload = build_be_struct(r, s, int.from_bytes(h_bytes, "big"), qx, qy, nb)
    write_bytes(transport, labels[c["struct"]], payload)
    write_bytes(transport, labels[c["result"]], b"\xFF")
    jsr(transport, labels[c["tramp"]], timeout=c["timeout"])
    res = read_bytes(transport, labels[c["result"]], 1)[0]
    if res not in (0, 1):
        raise RuntimeError(f"result byte {res:#x}: trampoline did not run")
    return res


# ---------------------------------------------------------------------------
# Case model
# ---------------------------------------------------------------------------

class Case:
    """One verify call. spec: None -> expected C from hazmat; 0/1 -> the
    library's documented contract overrides hazmat (non-canonical Q)."""
    __slots__ = ("group", "label", "r", "s", "h", "qx", "qy", "e", "spec",
                 "fast")

    def __init__(self, group, label, r, s, h, qx, qy, e, spec=None,
                 fast=True):
        self.group, self.label = group, label
        self.r, self.s, self.h, self.qx, self.qy, self.e = r, s, h, qx, qy, e
        self.spec = spec
        self.fast = fast


def run_case(suite, transport, labels, curve, case):
    if not suite.wanted(f"ecdsa-{curve}/{case.group}", case.label):
        return
    hz = hazmat_verify(curve, case.r, case.s, case.h, case.qx, case.qy)
    exp = 0 if hz is True else 1
    detail = {"hazmat": hz, "r": hex(case.r), "s": hex(case.s),
              "h": case.h.hex(), "qx": hex(case.qx), "qy": hex(case.qy)}
    if case.spec is not None:
        detail["spec"] = ("library contract (FIPS 186-5 / issue #66): "
                          f"C={case.spec}; hazmat said {hz!r}")
        exp = case.spec
    py = None
    if case.e is not None:
        py = py_verify(curve, case.r, case.s, case.e, case.qx, case.qy)
        detail["py_verify"] = py
        if (py is True) != (exp == 0):
            suite.case(f"ecdsa-{curve}/{case.group}",
                       case.label + " -- ORACLE DISAGREEMENT (test bug?)",
                       f"hazmat/spec C={exp}", f"py_verify={py}",
                       detail=detail)
            return
    suite.timed(f"ecdsa-{curve}/{case.group}", case.label,
                lambda: c64_verify(transport, labels, curve, case.r, case.s,
                                   case.h, case.qx, case.qy),
                exp, transport=transport, detail=detail)


# ---------------------------------------------------------------------------
# Case generators (report section 4 item numbers in the group names)
# ---------------------------------------------------------------------------

def cases_for(curve, rng, full):
    c = CURVE[curve]
    n, p, nb = c["n"], c["p"], c["nbytes"]
    nbits = nb * 8
    W = (1 << nbits) - 1
    hfn = c["hfn"]
    G = (c["gx"], c["gy"])

    def H(v):
        return be(v % (1 << nbits), nb)

    d, qx, qy = keygen(curve, rng)
    msg = rng.randbytes(40)
    h = hfn(msg).digest()
    e = int.from_bytes(h, "big")
    k = rng.randrange(1, n)
    r, s = sign_with_k(curve, d, e, k)
    out = []
    A = out.append

    # --- baseline + 8. malleability -----------------------------------
    A(Case("baseline", "valid (hazmat key, manual k)", r, s, h, qx, qy, e))
    A(Case("8-malleability", "(r, n-s) must VERIFY", r, n - s, h, qx, qy, e))

    # --- 2. range gate strictness ---------------------------------------
    for lab, r2, s2, fast in [
            ("r = n", n, s, True), ("s = n", r, n, True),
            ("r = n+1", n + 1, s, True), ("s = n+1", r, n + 1, True),
            ("r = 2^bits-1", W, s, True), ("s = 2^bits-1", r, W, True),
            ("r = 0", 0, s, True), ("s = 0", r, 0, True),
            ("r = n-1 (random sig)", n - 1, s, False),
            ("s = n-1 (random sig)", r, n - 1, False),
            ("r = 1 (random sig)", 1, s, False),
            ("s = 1 (random sig)", r, 1, False)]:
        A(Case("2-range-gate", lab, r2, s2, h, qx, qy, e, fast=fast))
    # s + n fits the width for a tiny s: pick s = 5 and solve for e.
    ks = rng.randrange(1, n)
    rs = scalar_mul_oracle(ks, curve)[0] % n
    es = (5 * ks - rs * d) % n
    A(Case("2-range-gate", "control: s = 5 VALID", rs, 5, H(es), qx, qy, es))
    A(Case("2-range-gate", "s = 5 + n (fits width; must NOT reduce)", rs,
           5 + n, H(es), qx, qy, es))
    # (The r + n twin needs a point with x in [n, p): see group 7 below.)

    # --- 3. h >= n end-to-end (signature built for e2 mod n) ------------
    for lab, e2, fast in [("h = n (== 0 mod n, unreduced)", n, True),
                          ("h = n+1", n + 1, False),
                          ("h = 2^bits-1 (>= n, unreduced)", W, True),
                          ("h = p (field prime as hash)", p, False),
                          ("h = random >= n", n + rng.randrange(W + 1 - n),
                           True),
                          ("h = n-1", n - 1, False),
                          ("h = 1", 1, False),
                          ("h = 2^(bits-1) (top bit only)", 1 << (nbits - 1),
                           False)]:
        k2 = rng.randrange(1, n)
        r2, s2 = sign_with_k(curve, d, e2 % n, k2)
        A(Case("3-h-ge-n", lab, r2, s2, H(e2), qx, qy, e2, fast=fast))
    A(Case("3-h-ge-n", "h = 2^bits-1 with baseline sig (must reject)", r, s,
           H(W), qx, qy, W))
    if e + n <= W:
        A(Case("3-h-ge-n", "h + n (same residue as valid h, baseline sig)",
               r, s, H(e + n), qx, qy, e + n))

    # --- 4. u1 = 0 / h = 0 -----------------------------------------------
    k2 = rng.randrange(1, n)
    r2, s2 = sign_with_k(curve, d, 0, k2)
    A(Case("4-u1-zero", "h = 0 via signing (u1 = 0 path)", r2, s2, H(0),
           qx, qy, 0))
    A(Case("4-u1-zero", "h = 0 with baseline sig (must reject)", r, s, H(0),
           qx, qy, 0))
    for qlabel, Q, fast in [("random Q", (qx, qy), True),
                            ("Q = G", G, False),
                            ("Q = -G", (G[0], (-G[1]) % p), True),
                            ("Q = 2G", affine_add(G, G, curve), False)]:
        rr, ss = h0_signature(curve, rng, Q)
        A(Case("4-u1-zero", f"h=0 constructed sig, {qlabel}", rr, ss, H(0),
               Q[0], Q[1], 0, fast=fast))
    if qx < n:
        A(Case("4-u1-zero", "h=0, (r,s)=(Qx,Qx): u2=1, R=Q, x(R)=r", qx, qx,
               H(0), qx, qy, 0, fast=False))

    # --- 1. Q gate under the h=0 construction (RED when gate removed) ---
    x0, y0 = find_small_x_point(curve)
    rr, ss = h0_signature(curve, rng, (x0, y0))
    A(Case("1-q-gate", f"h=0 sig under canonical Q0=(x={x0}, y0) VALID",
           rr, ss, H(0), x0, y0, 0))
    assert x0 + p <= W
    A(Case("1-q-gate", "same sig, Qx+p (non-canonical) must REJECT",
           rr, ss, H(0), x0 + p, y0, 0, spec=1))
    # Qy + p: solve for a point whose y is tiny. r = s = Qx with h = 0 gives
    # u1 = 0, u2 = 1, so y takes part in the gates and in nothing else.
    yt, xt = 0, None
    while xt is None or not 1 <= xt < n:
        yt += 1
        xt = cubic_root(p, c["b"], yt)
    assert yt + p <= W
    A(Case("1-q-gate", f"control: r=s=Qx, h=0, canonical tiny y={yt} VALID",
           xt, xt, H(0), xt, yt, 0))
    A(Case("1-q-gate", f"same sig, Qy+p (y={yt}, non-canonical) must REJECT",
           xt, xt, H(0), xt, yt + p, 0, spec=1))
    A(Case("1-q-gate", "Q0 = (x0, -y0) VALID under its own h=0 sig",
           *h0_signature(curve, rng, (x0, (-y0) % p)), H(0), x0, (-y0) % p,
           0, fast=False))
    if qy + p <= W:
        A(Case("1-q-gate", "baseline sig, Qy+p must REJECT", r, s, h, qx,
               qy + p, e, spec=1))

    # --- 7. cofactor fallback --------------------------------------------
    xr, yr = find_point_with_x_in(curve, rng, n, p)
    rr = xr - n
    assert 1 <= rr < n
    A(Case("7-cofactor", "Q.x in [n,p), r = Qx-n, s = r, h=0 (u2=1) VALID",
           rr, rr, H(0), xr, yr, 0))
    A(Case("7-cofactor", "negative: r = Qx-n+1 INVALID", rr + 1, rr, H(0),
           xr, yr, 0))
    A(Case("2-range-gate", "r = Qx (= r_valid + n >= n), s = Qx-n, h=0 must "
           "NOT reduce", xr, rr, H(0), xr, yr, 0))
    # The two bounds of the r + n fallback: r chosen so that r + n is
    # congruent to Qx mod p (compare bound) / mod 2^bits (carry bound).
    small = []
    x = 0
    while len(small) < 2:
        y = sqrt_point(curve, x)
        if y is not None:
            small.append((x, y))
        x += 1
    for xs, ys in small:
        for lab, rb in [(f"r+n >= p: r=s=Qx+p-n (Qx={xs}) INVALID",
                         xs + p - n),
                        (f"r+n carries: r=s=Qx+2^bits-n (Qx={xs}) INVALID",
                         xs + W + 1 - n)]:
            assert 1 <= rb < n
            A(Case("7-cofactor", lab, rb, rb, H(0), xs, ys, 0))
    half = pow(2, -1, n)
    Qh = point_mul(curve, half, (xr, yr))
    A(Case("7-cofactor", "u2=2 lift: Q=(1/2)R, r=Qx(R)-n, s=r/2, h=0 VALID",
           rr, (rr * half) % n, H(0), Qh[0], Qh[1], 0))

    # --- 5. R = infinity --------------------------------------------------
    r3 = rng.randrange(1, n)
    s3 = rng.randrange(1, n)
    e3 = (-r3 * d) % n
    A(Case("5-R-infinity", "u1*G + u2*Q = infinity (h = -r*d mod n) INVALID",
           r3, s3, H(e3), qx, qy, e3))

    # --- 6. u1*G == u2*Q --------------------------------------------------
    u1 = rng.randrange(2, n)
    R2 = scalar_mul_oracle((2 * u1) % n, curve)
    r4 = R2[0] % n
    s4 = (r4 * d * pow(u1, -1, n)) % n
    e4 = (r4 * d) % n
    A(Case("6-same-point", "u1*G == u2*Q (J+J doubling path) VALID",
           r4, s4, H(e4), qx, qy, e4))

    # --- public key edge cases (all gate rejects; 0 s each) ---------------
    for lab, Qx2, Qy2 in [("Q = (0,0)", 0, 0), ("Q = (p, p)", p, p),
                          ("Q = (2^bits-1, 2^bits-1)", W, W),
                          ("Q off-curve (qy+1)", qx, (qy + 1) % p),
                          ("Q = (qx, -qy) i.e. -Q with Q's sig", qx,
                           (-qy) % p)]:
        A(Case("q-edge", lab, r, s, h, Qx2, Qy2, e,
               fast=(lab != "Q = (qx, -qy) i.e. -Q with Q's sig")))
    xb, yb = find_point_with_x_in(curve, rng, 0, p, bprime=c["b"] + 1)
    A(Case("q-edge", "Q on wrong curve (b+1)", r, s, h, xb, yb, e))
    xo, yo = find_point_with_x_in(curve, rng, 1, n, bprime=c["b"] + 1)
    A(Case("q-edge", "off-curve Q' (b+1) with r=s=Q'x, h=0: only the on-curve "
           "gate can reject", xo, xo, H(0), xo, yo, 0))

    # --- key edge cases with real signatures ------------------------------
    for dd, dl, fast in [(1, "d=1 (Q=G)", False), (2, "d=2", False),
                         (n - 1, "d=n-1 (Q=-G)", True),
                         (n - 2, "d=n-2", False)]:
        qx2, qy2 = scalar_mul_oracle(dd, curve)
        k2 = rng.randrange(1, n)
        r2, s2 = sign_with_k(curve, dd, e, k2)
        A(Case("key-edge", f"valid sig, {dl}", r2, s2, h, qx2, qy2, e,
               fast=fast))

    # --- short r / s, k = 1, k = n-1 ---------------------------------------
    for want in ("r", "s"):
        for _ in range(4000):
            k2 = rng.randrange(1, n)
            r2, s2 = sign_with_k(curve, d, e, k2)
            v = r2 if want == "r" else s2
            if v < (1 << (nbits - 8)):
                A(Case("short-rs", f"valid sig with {want} top byte 0 "
                       f"({want}={v:#x})", r2, s2, h, qx, qy, e,
                       fast=(want == "r")))
                break
    r2, s2 = sign_with_k(curve, d, e, 1)
    A(Case("short-rs", "valid sig with k=1 (r = Gx mod n)", r2, s2, h, qx,
           qy, e))
    r2, s2 = sign_with_k(curve, d, e, n - 1)
    A(Case("short-rs", "valid sig with k=n-1", r2, s2, h, qx, qy, e,
           fast=False))

    # --- random hazmat-signed positives + tampered negatives --------------
    nrand = 4 if full else 1
    for i in range(nrand):
        # Key and nonce from the seeded rng (OpenSSL signing draws its
        # nonce from the OS, which --seed cannot replay).
        dr, px, py = keygen(curve, rng)
        m = rng.randbytes(rng.randrange(200))
        rr, ss = sign_with_k(curve, dr,
                             int.from_bytes(hfn(m).digest(), "big"),
                             rng.randrange(1, n))
        hh = hfn(m).digest()
        ee = int.from_bytes(hh, "big")
        A(Case("random", f"seeded random valid #{i}", rr, ss, hh, px, py,
               ee))
        bit = 1 << rng.randrange(nbits)
        which = i % 3
        if which == 0:
            A(Case("random", f"seeded random #{i}, r bit flipped", rr ^ bit,
                   ss, hh, px, py, ee))
        elif which == 1:
            A(Case("random", f"seeded random #{i}, h bit flipped", rr, ss,
                   be(ee ^ bit, nb), px, py, ee ^ bit))
        else:
            A(Case("random", f"seeded random #{i}, s bit flipped", rr,
                   ss ^ bit, hh, px, py, ee))

    # --- 7. cofactor compare loops must reach byte 0 -----------------------
    # h = 0 and r = s give u1 = 0, u2 = 1: R = Q with Z = 1, so r*Z^2 differs
    # from R.X exactly where r differs from x(Q). r = x ^ 1 differs in the
    # least significant byte only, the last one the first compare reads.
    # Kept at the end so the rng draws above are unchanged.
    xl, yl = find_point_with_x_in(curve, rng, 2, n - 1)
    assert 1 <= xl ^ 1 < n
    A(Case("7-cofactor", "control: r=s=Qx<n, h=0 VALID", xl, xl, H(0), xl, yl,
           0))
    A(Case("7-cofactor", "r=s=Qx^1 (byte 0 only), h=0: first compare INVALID",
           xl ^ 1, xl ^ 1, H(0), xl, yl, 0))
    # Same for the r + n compare: Qx in [n, p), r = (Qx ^ 1) - n.
    rl = (xr ^ 1) - n
    assert 1 <= rl < n and rl + n < p
    A(Case("7-cofactor", "r+n = Qx^1 (byte 0 only), h=0: second compare "
           "INVALID", rl, rl, H(0), xr, yr, 0))

    # --- 12. joint (Shamir) ladder degeneracies --------------------------
    # Kept at the end so the rng draws above are unchanged.
    out.extend(joint_cases(curve, rng))
    return out


def joint_trace(curve, u1, u2, d):
    """Scalar-only model of an MSB-first joint ladder over {G, Q=dG, G+Q}:
    the set of degenerate events that (u1, u2, d) drives it through. It
    checks the fixtures, never the expected verdict."""
    n = CURVE[curve]["n"]
    acc, seen, nonzero = 0, set(), False
    for i in range(CURVE[curve]["nbytes"] * 8 - 1, -1, -1):
        acc = 2 * acc % n
        g, q = (u1 >> i) & 1, (u2 >> i) & 1
        if not (g or q):
            continue
        who = {(1, 0): "G", (0, 1): "Q", (1, 1): "G+Q"}[(g, q)]
        add = (g + q * d) % n
        if add == 0:
            seen.add("skip-inf-entry")
            continue
        if acc == 0 and nonzero:
            seen.add("add-to-cancelled")
        elif acc == add:
            seen.add(f"equal-{who}")
        elif acc and acc == n - add:
            seen.add(f"neg-{who}")
        acc = (acc + add) % n
        nonzero = True
        if acc == 0 and i:
            seen.add("cancel-mid")
    return seen


P384_JOINT_FAST = frozenset((
    "Q = G, random u1/u2: VALID",
    "Q = -G, random u1/u2: VALID",
    "Q = -G, u1 = u2: R = infinity INVALID",
    "u1 = u2 = 1 (one add, at the last bit): VALID",
    "u1 = 0, u2 = 1: VALID",
    "u1 = 1, u2 = 2 (short scalars): VALID",
    "u1 = 2^(bits-2), u2 = 3: VALID",
    "u1 = 2^(bits-1), u2 = 3: VALID",
    "u1 = 3, u2 = 2^(bits-1): VALID",
    "last add is acc + -(G+Q): R = infinity INVALID",
))


def joint_cases(curve, rng):
    """(u1, u2, d) chosen freely: R = (u1 + u2*d)G, r = x(R) mod n,
    s = r/u2, h = u1*s makes a valid signature whose verify has exactly
    those scalars. The invalid twin keeps u1, u2 and moves r by one."""
    c = CURVE[curve]
    n, nb = c["n"], c["nbytes"]
    nbits = nb * 8
    out = []

    def fast(label):
        # P-384 verifies are slow in VICE: fast mode runs one row per
        # degeneracy; --full runs them all.
        return curve == "p256" or label in P384_JOINT_FAST

    def add(label, u1, u2, d, want=(), invalid=False):
        assert 0 <= u1 < n and 1 <= u2 < n and 1 <= d < n
        seen = joint_trace(curve, u1, u2, d)
        assert set(want) <= seen, (label, want, seen)
        Q = scalar_mul_oracle(d, curve)
        t = (u1 + u2 * d) % n
        assert t != 0, label
        r = scalar_mul_oracle(t, curve)[0] % n
        for name, rr in [("VALID", r)] + ([("r+1 INVALID", r % (n - 1) + 1)]
                                          if invalid else []):
            s = rr * pow(u2, -1, n) % n
            e = u1 * s % n
            out.append(Case("12-joint", f"{label}: {name}", rr, s,
                            be(e, nb), Q[0], Q[1], e,
                            fast=fast(f"{label}: {name}")))

    def top(bits):                # random `bits`-bit prefix, top bit set
        return (1 << (bits - 1)) | rng.getrandbits(bits - 1)

    # Q = G (G+Q is a doubling), Q = -G (G+Q is infinity, must be skipped).
    for lab, d, want in [("Q = G", 1, ()),
                         ("Q = -G", n - 1, ("skip-inf-entry",))]:
        add(f"{lab}, random u1/u2", rng.randrange(1, n),
            rng.randrange(1, n), d, want, invalid=True)
    add("Q = -G, only (1,1) pair is the last bit", (1 << 200) | 1,
        (1 << 100) | 1, n - 1, ("skip-inf-entry",))
    u = rng.randrange(1, n)
    d = n - 1
    label = "Q = -G, u1 = u2: R = infinity INVALID"
    out.append(Case("12-joint", label, 1, pow(u, -1, n), be(1, nb),
                    *scalar_mul_oracle(d, curve), 1, fast=fast(label)))

    # Leading zero pairs, single-bit scalars, u1 = 0.
    d = rng.randrange(2, n - 1)
    add("u1 = u2 = 1 (one add, at the last bit)", 1, 1, d)
    add("u1 = 0, u2 = 1", 0, 1, d)
    add("u1 = 0, u2 random", 0, rng.randrange(1, n), d, invalid=True)
    add("u1 = 1, u2 = 2 (short scalars)", 1, 2, d)
    add("u1 = 2^(bits-2), u2 = 3", 1 << (nbits - 2), 3, d)
    # The first ladder bit set for certain: a random scalar has it only half
    # the time.
    add("u1 = 2^(bits-1), u2 = 3", 1 << (nbits - 1), 3, d)
    add("u1 = 3, u2 = 2^(bits-1)", 3, 1 << (nbits - 1), d)

    # A proper prefix (a, b) of (u1, u2) with a + d*b = 0 (mod n).
    for plen, tlen in [(128, nbits - 128), (2, nbits - 2), (nbits - 9, 8)]:
        a, b = top(plen), top(plen)
        while a == b:             # a == b gives d = -1: G+Q infinite
            b = top(plen)
        d = -a * pow(b, -1, n) % n
        add(f"accumulator cancels after {plen} bits",
            (a << tlen) | rng.getrandbits(tlen),
            (b << tlen) | rng.getrandbits(tlen), d,
            ("cancel-mid", "add-to-cancelled"), invalid=(plen == 128))

    # After the doubling the accumulator 2(a + d*b) equals the table entry
    # about to be added, or its negation. d solves 2a + 2db = +-(g + q*d).
    for g, q, who in [(1, 0, "G"), (0, 1, "Q"), (1, 1, "G+Q")]:
        for sign, kind in [(1, "equal"), (-1, "neg")]:
            for tlen in (nbits - 101, 0):
                a, b = top(100), top(100)
                d = (sign * g - 2 * a) * pow(2 * b - sign * q, -1, n) % n
                u1 = (((a << 1) | g) << tlen) | rng.getrandbits(tlen)
                u2 = (((b << 1) | q) << tlen) | rng.getrandbits(tlen)
                if kind == "neg" and tlen == 0:
                    # R = infinity at the last step: (r, s) arbitrary with
                    # u1 = h/s, u2 = r/s; must reject.
                    r = rng.randrange(1, n)
                    s = r * pow(u2, -1, n) % n
                    e = u1 * s % n
                    assert f"{kind}-{who}" in joint_trace(curve, u1, u2, d)
                    label = f"last add is acc + -({who}): R = infinity INVALID"
                    out.append(Case(
                        "12-joint", label, r, s, be(e, nb),
                        *scalar_mul_oracle(d, curve), e, fast=fast(label)))
                    continue
                where = "last bit" if tlen == 0 else "mid-ladder"
                add(f"accumulator {kind} {who}, {where}", u1, u2, d,
                    (f"{kind}-{who}",), invalid=(who == "G+Q" and tlen > 0))
    return out


# ---------------------------------------------------------------------------
# 15. NIST CAVP SigVer with reason codes asserted
# ---------------------------------------------------------------------------

def run_cavp(suite, transport, labels, curve, full):
    c = CURVE[curve]
    p, n, hfn = c["p"], c["n"], c["hfn"]
    path = os.path.join(PROJECT_ROOT, c["sigver"])
    vectors = load_sigver_vectors(path, c["section"])
    if not vectors:
        suite.case(f"cavp-{curve}", f"parse {path}", ">0 vectors", 0)
        return
    subset = select_cavp_subset(vectors, None if full else 5)
    classes = sorted({parse_cavp_result(v["raw_result"])[0]
                      for v in vectors})
    have = sorted({parse_cavp_result(v["raw_result"])[0] for v in subset})
    suite.case(f"cavp-{curve}", "subset covers every Result class present",
               classes, have)
    for i, v in enumerate(subset):
        code, reason = parse_cavp_result(v["raw_result"])
        h = hfn(v["Msg"]).digest()
        exp_from_kat = 0 if code == 0 else 1
        hz = hazmat_verify(curve, v["R"], v["S"], h, v["Qx"], v["Qy"])
        exp_from_hz = 0 if hz is True else 1
        detail = {"result": v["raw_result"], "code": code, "hazmat": hz}
        if exp_from_kat != exp_from_hz:
            suite.case(f"cavp-{curve}", f"CAVP[{i}] {v['raw_result']}: "
                       "hazmat agrees with Result column",
                       exp_from_kat, exp_from_hz, detail=detail)
            continue
        # Structural cross-check of the modification code: every F vector
        # still carries a canonical on-curve Q and in-range r, s (the CAVP
        # modifications are value substitutions, not encoding faults), so
        # a C=1 here must come from the signature equation, not a gate.
        on_curve = (v["Qy"] ** 2 - (v["Qx"] ** 3 - 3 * v["Qx"] + c["b"])) \
            % p == 0 and v["Qx"] < p and v["Qy"] < p
        in_range = 1 <= v["R"] < n and 1 <= v["S"] < n
        suite.case(f"cavp-{curve}", f"CAVP[{i}] {v['raw_result']}: Q on-curve"
                   " and r,s in range (reason is the signature equation)",
                   (True, True), (on_curve, in_range), detail=detail)
        suite.timed(f"cavp-{curve}",
                    f"CAVP[{i}] Result={v['raw_result']} -> C={exp_from_kat}"
                    f" ({reason})",
                    lambda: c64_verify(transport, labels, curve, v["R"],
                                       v["S"], h, v["Qx"], v["Qy"]),
                    exp_from_kat, transport=transport, detail=detail)


# ---------------------------------------------------------------------------
# 9-11. Cases that need machine state, not just an input struct
# ---------------------------------------------------------------------------

def run_state_cases(suite, transport, labels, curve, rng):
    c = CURVE[curve]
    n, p, nb, hfn = c["n"], c["p"], c["nbytes"], c["hfn"]
    sec = f"ecdsa-{curve}"
    verify = labels["ecdsa_verify_256" if curve == "p256"
                    else "ecdsa_verify_384"]
    d, qx, qy = keygen(curve, rng)
    e = int.from_bytes(hfn(rng.randbytes(40)).digest(), "big")
    r, s = sign_with_k(curve, d, e, rng.randrange(1, n))
    good = build_be_struct(r, s, e, qx, qy, nb)

    def carry(regs):
        return flags_of(regs)[0]

    def verify_at(addr, payload, **kw):
        write_bytes(transport, addr, payload)
        return carry(call(transport, verify, a=addr & 0xFF, x=addr >> 8,
                          timeout=c["timeout"], **kw))

    # --- 9. planted comb slot + u1*G = O forgery -------------------------
    # u1 = 2 seeds from T[1] one column before the end; with T[1].y = 0 the
    # doubling collapses u1*G to infinity and R = u2*Q = t*Q.
    t = rng.randrange(2, n)
    rf = point_mul(curve, t, (qx, qy))[0] % n
    sf = rf * pow(t, -1, n) % n
    hf = 2 * sf % n
    detail = {"r": hex(rf), "s": hex(sf), "h": hex(hf), "qx": hex(qx),
              "qy": hex(qy)}
    suite.case(f"{sec}/9-comb-slot", "forgery is INVALID per both oracles",
               (False, False),
               (py_verify(curve, rf, sf, hf, qx, qy),
                hazmat_verify(curve, rf, sf, be(hf, nb), qx, qy)),
               detail=detail)
    forged = build_be_struct(rf, sf, hf, qx, qy, nb)
    addr = labels[c["struct"]]
    slot = CombSlot(transport, labels, curve)
    bad_ys = [("Y=0", 0), ("Y=p", p)]
    if os.environ.get("C64_NO_REU"):
        # No REU, so no comb table to plant in (REU-less no-comb onchip PRG).
        suite.note("  SKIP 9-comb-slot planting: C64_NO_REU is set")
        bad_ys = []
    for lab, bad_y in bad_ys:
        label = f"planted T[1] {lab}: u1*G = O forgery -> C=1"
        if not suite.wanted(f"{sec}/9-comb-slot", label):
            continue
        with slot.planted(1, c["gx"], bad_y):
            suite.timed(f"{sec}/9-comb-slot", label,
                        lambda: verify_at(addr, forged), 1,
                        transport=transport, detail=detail)
    suite.timed(f"{sec}/9-comb-slot", "after restore: valid signature C=0",
                lambda: verify_at(addr, good), 0, transport=transport)

    # --- 10. REU register residue ----------------------------------------
    good_detail = {"r": hex(r), "s": hex(s), "h": hex(e), "qx": hex(qx),
                   "qy": hex(qy)}
    for lab, reg, val in [("$DF04=1", REU_REU_LO, 1),
                          ("$DF0A=$80", REU_ADDR_CTRL, 0x80)]:
        suite.timed(f"{sec}/10-reu-residue",
                    f"valid signature with {lab} on entry -> C=0",
                    lambda: verify_at(addr, good, pokes=[(reg, val)]), 0,
                    transport=transport, detail=good_detail)
        call(transport, pokes=[(REU_REU_LO, 0), (REU_ADDR_CTRL, 0)])

    # --- 11. struct placement: field offsets that carry into the high byte
    # $C000-$CFFF is free RAM; a low byte of $F0 carries at every offset >= 16.
    hi = 0xC4F0 if curve == "p256" else 0xC0F0
    suite.timed(f"{sec}/11-struct-page",
                f"valid signature, struct at ${hi:04X} -> C=0",
                lambda: verify_at(hi, good), 0, transport=transport,
                detail=good_detail)
    if curve != "p384":
        return
    msg = rng.randbytes(40)
    em = int.from_bytes(hfn(msg).digest(), "big")
    rm, sm = sign_with_k(curve, d, em, rng.randrange(1, n))
    for base in (0xC2F0,):
        def wrapper(base=base):
            write_bytes(transport, labels["sha384_msg_buf"], msg)
            set_ptr(transport, labels["sha2_src"], labels["sha384_msg_buf"])
            set_ptr(transport, labels["sha2_len"], len(msg))
            write_bytes(transport, base,
                        build_be_struct(rm, sm, 0, qx, qy, nb))
            return carry(call(transport,
                              labels["ecdsa_verify_with_message_384"],
                              a=base & 0xFF, x=base >> 8,
                              timeout=c["timeout"]))
        suite.timed(f"{sec}/11-struct-page",
                    f"verify_with_message, struct at ${base:04X} -> C=0",
                    wrapper, 0, transport=transport,
                    detail={"r": hex(rm), "s": hex(sm), "msg": msg.hex(),
                            "qx": hex(qx), "qy": hex(qy)})


# ---------------------------------------------------------------------------
# 13. ecdsa_verify_256/384 leave the caller's affine result buffers alone
# ---------------------------------------------------------------------------

AFFINE_LABELS = {
    "p256": ("ec_affine_x", "ec_affine_y", "ec_base_x", "ec_base_y"),
    "p384": ("ec384_affine_x", "ec384_affine_y",
             "ec_base384_x", "ec_base384_y"),
}


def run_affine_cases(suite, transport, labels, curve, rng):
    """ec[384]_affine_x/y are the public result of ec_jacobian_to_affine[_384]
    and are not in the documented clobber set of ecdsa_verify_256/384: a
    result held there survives a verify, on every exit path."""
    c = CURVE[curve]
    n, nb = c["n"], c["nbytes"]
    sec = f"ecdsa-{curve}/13-affine"
    ax, ay, bx, by = AFFINE_LABELS[curve]
    name = f"{ax[:-2]}_x/y"
    pat_x = bytes((0x11 + 7 * i) & 0xFF for i in range(nb))
    pat_y = bytes((0xE3 - 5 * i) & 0xFF for i in range(nb))
    # Stale content for ec_base_x/y: a restore on a path that never saved
    # would copy it over the pattern.
    stale = bytes([0x5A]) * nb

    def sig(d, u1, u2):
        r = scalar_mul_oracle((u1 + u2 * d) % n, curve)[0] % n
        s = r * pow(u2, -1, n) % n
        return r, s, u1 * s % n

    d, qx, qy = keygen(curve, rng)
    e = int.from_bytes(c["hfn"](rng.randbytes(40)).digest(), "big")
    r, s = sign_with_k(curve, d, e, rng.randrange(1, n))
    gx, gy = scalar_mul_oracle(n - 1, curve)           # Q = -G
    nr, ns, ne = sig(n - 1, rng.randrange(1, n), rng.randrange(1, n))
    u = rng.randrange(1, n)
    rows = [
        ("valid signature (C=0)", r, s, e, qx, qy, 0),
        ("invalid signature, r+1 (C=1)", r % (n - 1) + 1, s, e, qx, qy, 1),
        ("Q = -G, valid signature (C=0)", nr, ns, ne, gx, gy, 0),
        ("Q = -G, R = infinity (C=1)", 1, pow(u, -1, n), 1, gx, gy, 1),
        ("early reject, s = 0 (C=1)", r, 0, e, qx, qy, 1),
        ("early reject, Q off-curve (C=1)", r, s, e, qx, (qy + 1) % c["p"], 1),
    ]
    # The cofactor exits, with the inputs of group 7.
    p = c["p"]
    xr, yr = find_point_with_x_in(curve, rng, n, p)
    xs = 0
    while sqrt_point(curve, xs) is None:
        xs += 1
    rb = xs + p - n
    rows += [
        ("r + n >= p (C=1)", rb, rb, 0, xs, sqrt_point(curve, xs), 1),
        ("second cofactor compare valid (C=0)", xr - n, xr - n, 0, xr, yr, 0),
        ("second cofactor compare failed (C=1)", xr - n + 1, xr - n, 0, xr, yr,
         1),
    ]

    for label, r_, s_, e_, qx_, qy_, want in rows:
        if not suite.wanted(sec, label):
            continue
        h = be(e_, nb)
        exp = 0 if hazmat_verify(curve, r_, s_, h, qx_, qy_) is True else 1
        assert exp == want, (label, exp)

        def fn(r_=r_, s_=s_, h=h, qx_=qx_, qy_=qy_):
            write_bytes(transport, labels[ax], pat_x)
            write_bytes(transport, labels[ay], pat_y)
            write_bytes(transport, labels[bx], stale)
            write_bytes(transport, labels[by], stale)
            res = c64_verify(transport, labels, curve, r_, s_, h, qx_, qy_)
            return (res,
                    read_bytes(transport, labels[ax], nb).hex(),
                    read_bytes(transport, labels[ay], nb).hex())

        suite.timed(sec, f"{label}: {name} unchanged", fn,
                    (exp, pat_x.hex(), pat_y.hex()), transport=transport)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    opts = parse_args(sys.argv[1:], USAGE)
    warn_if_vice_running()
    os.chdir(PROJECT_ROOT)
    curves = ["p256", "p384"]
    if "--p384-only" in opts["extra"]:
        curves = ["p384"]
    if "--p256-only" in opts["extra"]:
        curves = ["p256"]
    rng = random.Random(opts["seed"])
    mode = "full" if opts["full"] else "fast"
    print(f"Mode: {mode}")
    print(f"Random seed: {opts['seed']} (reproduce with --seed {opts['seed']})")

    for cv in curves:
        self_check(rng, cv, 2)
    print("  affine group law self-check OK (vs cryptography oracle)")

    build_prg()
    labels = load_labels([
        "ecdsa_verify_256_tramp", "ecdsa_verify_384_tramp",
        "ecdsa_inputs_256", "ecdsa_inputs_384",
        "ecdsa_result_256", "ecdsa_result_384",
        "ecdsa_verify_256", "ecdsa_verify_384",
        "ecdsa_verify_with_message_384", "sha384_msg_buf", "sha2_src",
        "sha2_len"]
        + [x for cv in curves for x in AFFINE_LABELS[cv]]
        + [x for cv in curves for x in COMB_LABELS[cv]])

    plan = {cv: [k for k in cases_for(cv, rng, opts["full"])
                 if opts["full"] or k.fast] for cv in curves}
    for cv in curves:
        print(f"  {cv}: {len(plan[cv])} constructed cases")

    suite = ReplaySuite("ecdsa-adversarial", opts["seed"],
                        only=only_from_args(opts["extra"]),
                        strict=opts["strict"], record=opts["record"],
                        verbose=opts["verbose"])
    try:
        with Machine() as m:
            transport = m.transport
            for cv in curves:
                suite.note(f"\n--- {cv}: constructed cases ---")
                for case in plan[cv]:
                    run_case(suite, transport, labels, cv, case)
                suite.note(f"\n--- {cv}: comb slot / REU residue / struct "
                           f"placement ---")
                run_state_cases(suite, transport, labels, cv,
                                random.Random(f"{opts['seed']}:{cv}"))
                suite.note(f"\n--- {cv}: caller's affine result survives "
                           "verify ---")
                tag = "affine" if cv == "p256" else "affine384"
                run_affine_cases(suite, transport, labels, cv,
                                 random.Random(f"{opts['seed']}:{tag}"))
                suite.note(f"\n--- {cv}: NIST CAVP SigVer (reason codes "
                           f"asserted) ---")
                run_cavp(suite, transport, labels, cv, opts["full"])
    except Exception as e:
        suite.case("harness", "run to completion", "completed",
                   f"aborted: {e!r}")
    ok = suite.summary(seed=opts["seed"], mode=mode)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
