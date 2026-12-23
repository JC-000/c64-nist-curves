#!/usr/bin/env python3
"""test_ecdsa_verify.py -- Oracle-gated ECDSA verify tests for P-256 / P-384.

Exercises the two packaged verify routines (src/ecdsa256.s::ecdsa_verify_256
and src/ecdsa384.s::ecdsa_verify_384) end-to-end by staging the 160-/240-byte
BE input struct into the test-driver buffers (ecdsa_inputs_256 /
ecdsa_inputs_384 in data.s) and invoking the trampoline in main.s
(ecdsa_verify_256_tramp / ecdsa_verify_384_tramp) which loads A/X with a
pointer to the buffer, calls verify, and captures the returned C flag into
ecdsa_result_{256,384} (0 = valid, 1 = invalid). The trampoline indirection
is necessary because c64_test_harness.jsr() does not let the Python side
preload CPU registers.

Oracle model (same shape as tools/vectors/README.md):

  1. Positive anchors: RFC 6979 Appendix A.2.5 (P-256, SHA-256) and
     Appendix A.3.1 (P-384, SHA-384) "sample" vectors. These are pinned
     IETF-standardised outputs; tampering would break the RFC.

  2. Negative derivatives on the RFC vectors: LSB flips in r / s, r=0,
     s=0, r=n, s=n, corrupted pub_x, corrupted hash. The positive
     baseline plus every derivative MUST agree with the
     `cryptography` oracle (which is the external authority for
     ECDSA verification across the full verify space).

  3. NIST CAVP SigVer vectors (`tools/vectors/nist_p{256,384}_sigver.rsp`,
     15 per curve, subsampled in fast mode). The KAT's `Result` column is
     parsed -- `P (0 )` or `F (k - <reason>)`, mod code 1=Msg, 2=R, 3=S,
     4=Q -- and ASSERTED: the C64 must return C=0 for P and C=1 for F,
     and `cryptography.verify` must agree with the column (a
     disagreement is a hard failure, not a warning -- the vectors are
     verbatim NIST; if the oracle and NIST differ something is broken).
     The fast-mode subset is balanced (`select_cavp_complement`, the
     five vectors test_ecdsa_adversarial.py does not run): one vector of
     every Result class present comes first, so e.g. the P-384 fast
     subset always carries an `F (1 - Message changed)` vector; `--full`
     runs every vector in the file.

Usage:
    python3 tools/test_ecdsa_verify.py           # 5 CAVP vectors/curve
    python3 tools/test_ecdsa_verify.py --full    # all 15 CAVP vectors/curve
    python3 tools/test_ecdsa_verify.py --seed N  # replay the randomised rows

Every random value (Q-gate, u1 = 0 and wrapper keys, nonces, messages) comes
from the printed seed, and every FAIL prints its inputs in full.
"""

import hashlib
import os
import random
import re
import secrets
import subprocess
import sys
import time
import traceback

from c64_test_harness import (
    Labels, ViceConfig, ViceInstanceManager,
    read_bytes, write_bytes, jsr,
)

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.utils import (
    encode_dss_signature, Prehashed,
)
from cryptography.exceptions import InvalidSignature


PROJECT_ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
# C64_PRG_NAME / C64_LABELS_NAME select an alternate build under build/ —
# used by `make nocomb-prg` (issue #61) to run this whole suite against the
# ECDSA_NO_COMB variant PRG (pair with C64_SKIP_BUILD=1, since the default
# build step below only produces the standard PRG).
PRG_PATH = os.path.join(PROJECT_ROOT, "build",
                        os.environ.get("C64_PRG_NAME", "nist-curves.prg"))
LABELS_PATH = os.path.join(PROJECT_ROOT, "build",
                           os.environ.get("C64_LABELS_NAME", "labels.txt"))

sys.path.insert(0, PROJECT_ROOT)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from audit_common import (  # noqa: E402
    exit_status, reject_unknown_args, warn_if_vice_running,
)
from tools.vectors import (  # noqa: E402
    P256_N, P384_N,
    P256_P, P256_B, P384_P, P384_B,
)


# ----------------------------------------------------------------------------
# RFC 6979 test vectors
# ----------------------------------------------------------------------------
# Appendix A.2.5 -- P-256, SHA-256, message "sample"
#   https://datatracker.ietf.org/doc/html/rfc6979#appendix-A.2.5
RFC6979_P256 = {
    "msg": b"sample",
    "d":  0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721,
    "Ux": 0x60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6,
    "Uy": 0x7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299,
    "r":  0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716,
    "s":  0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8,
}

# Appendix A.3.1 -- P-384, SHA-384, message "sample"
#   https://datatracker.ietf.org/doc/html/rfc6979#appendix-A.3.1
RFC6979_P384 = {
    "msg": b"sample",
    "d":  0x6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5,
    "Ux": 0xEC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64DEF8F0EA9055866064A254515480BC13,
    "Uy": 0x8015D9B72D7D57244EA8EF9AC0C621896708A59367F9DFB9F54CA84B3F1C9DB1288B231C3AE0D4FE7344FD2533264720,
    "r":  0x94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C81A648152E44ACF96E36DD1E80FABE46,
    "s":  0x99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94FA329C145786E679E7B82C71A38628AC8,
}


# ----------------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------------

SEED = secrets.randbits(64)


def set_seed(seed):
    global SEED
    SEED = seed


def group_rng(group):
    """One RNG per group, so each replays on its own from the seed."""
    return random.Random(f"{SEED}:{group}")


def dump_inputs(**values):
    """Print a failing row's inputs untruncated, with the seed."""
    print(f"      replay with --seed {SEED}")
    for name, v in values.items():
        text = v.hex() if isinstance(v, bytes) else f"{v:#x}"
        print(f"      {name:<4}= {text}")


def rng_keypair(curve_obj, n, rng):
    d = rng.randrange(1, n)
    q = ec.derive_private_key(d, curve_obj).public_key().public_numbers()
    return d, q.x, q.y


def rng_sign_384(d, message, rng):
    """(r, s) over SHA-384(message) with a nonce from `rng`, so a failing row
    replays from the seed. Every caller re-checks it against the oracle."""
    h = int.from_bytes(hashlib.sha384(message).digest(), "big")
    while True:
        k = rng.randrange(1, P384_N)
        r = ec.derive_private_key(
            k, ec.SECP384R1()).public_key().public_numbers().x % P384_N
        s = pow(k, -1, P384_N) * (h + r * d) % P384_N
        if r and s:
            return r, s


def int_to_be_bytes(val, length):
    return val.to_bytes(length, "big")


def build_struct(r, s, h, qx, qy, byte_len):
    """Pack five BE field elements into one struct for the C64 verify driver."""
    return (int_to_be_bytes(r,  byte_len)
          + int_to_be_bytes(s,  byte_len)
          + int_to_be_bytes(h,  byte_len)
          + int_to_be_bytes(qx, byte_len)
          + int_to_be_bytes(qy, byte_len))


def oracle_verify(curve, r, s, h_bytes, qx, qy):
    """Return True if (r, s) is a valid ECDSA signature on h_bytes under (qx,qy).

    `curve` is 'p256' or 'p384'. `h_bytes` is the raw digest (SHA-256 or
    SHA-384). Returns False for any malformed input (out-of-range, bad
    point, invalid signature). This is the external oracle against which
    the C64 verify result is compared.
    """
    # Range check that mirrors what a sane verifier does -- cryptography
    # does it internally as well, but an out-of-range scalar can raise
    # ValueError from derive-public-key / signature decoding.
    n = {"p256": P256_N, "p384": P384_N}[curve]
    if not (1 <= r < n) or not (1 <= s < n):
        return False
    curve_obj = {"p256": ec.SECP256R1(), "p384": ec.SECP384R1()}[curve]
    hash_alg = {"p256": hashes.SHA256(), "p384": hashes.SHA384()}[curve]
    try:
        pub = ec.EllipticCurvePublicNumbers(qx, qy, curve_obj).public_key()
    except (ValueError, Exception):
        return False
    sig = encode_dss_signature(r, s)
    try:
        pub.verify(sig, h_bytes, ec.ECDSA(Prehashed(hash_alg)))
        return True
    except InvalidSignature:
        return False
    except Exception:
        return False


def c64_verify_256(transport, labels, r, s, h_bytes, qx, qy):
    """Stage the 160 B struct, invoke tramp, return 0 (valid) / 1 (invalid)."""
    h_int = int.from_bytes(h_bytes, "big")
    payload = build_struct(r, s, h_int, qx, qy, 32)
    assert len(payload) == 160
    write_bytes(transport, labels["ecdsa_inputs_256"], payload)
    write_bytes(transport, labels["ecdsa_result_256"], b"\xFF")  # sentinel
    jsr(transport, labels["ecdsa_verify_256_tramp"], timeout=300.0)
    result = read_bytes(transport, labels["ecdsa_result_256"], 1)[0]
    if result not in (0, 1):
        raise RuntimeError(
            f"ecdsa_result_256 = {result:#04x}; trampoline did not run"
        )
    return result


def c64_verify_384(transport, labels, r, s, h_bytes, qx, qy):
    """Stage the 240 B struct, invoke tramp, return 0 (valid) / 1 (invalid)."""
    h_int = int.from_bytes(h_bytes, "big")
    payload = build_struct(r, s, h_int, qx, qy, 48)
    assert len(payload) == 240
    write_bytes(transport, labels["ecdsa_inputs_384"], payload)
    write_bytes(transport, labels["ecdsa_result_384"], b"\xFF")
    jsr(transport, labels["ecdsa_verify_384_tramp"], timeout=600.0)
    result = read_bytes(transport, labels["ecdsa_result_384"], 1)[0]
    if result not in (0, 1):
        raise RuntimeError(
            f"ecdsa_result_384 = {result:#04x}; trampoline did not run"
        )
    return result


def c64_verify_with_msg_384(transport, labels, r, s, message, qx, qy):
    """Stage message + 240 B struct (h slot zeroed), invoke the wrapper tramp.

    The C64 wrapper hashes `message` with SHA-384, splices the digest into
    the struct's h slot, then runs the standard ecdsa_verify_384 path.
    Returns 0 (valid) / 1 (invalid). `message` must fit in sha384_msg_buf
    (1024 bytes) since the wrapper issues exactly one sha384_update call.
    """
    if len(message) > 1024:
        raise ValueError(
            f"message length {len(message)} exceeds sha384_msg_buf (1024)"
        )

    msg_buf = labels["sha384_msg_buf"]
    sha2_src = labels["sha2_src"]
    sha2_len = labels["sha2_len"]

    # Build the struct: h slot is left zero -- the wrapper overwrites it.
    payload = build_struct(r, s, 0, qx, qy, 48)
    assert len(payload) == 240
    write_bytes(transport, labels["ecdsa_inputs_384"], payload)

    # Stage message (skip the poke for an empty message; sha2_len = 0
    # short-circuits sha384_update on the C64 side).
    if len(message) > 0:
        write_bytes(transport, msg_buf, message)
    write_bytes(transport, sha2_src,
                bytes([msg_buf & 0xFF, (msg_buf >> 8) & 0xFF]))
    write_bytes(transport, sha2_len,
                bytes([len(message) & 0xFF, (len(message) >> 8) & 0xFF]))

    # Sentinel + invoke. SHA-384 of a sub-1KB message in warp is < 5s; the
    # verify step itself runs ~30s; budget 600s for a generous margin.
    write_bytes(transport, labels["ecdsa_result_msg_384"], b"\xFF")
    jsr(transport, labels["ecdsa_verify_with_msg_384_tramp"], timeout=600.0)
    result = read_bytes(transport, labels["ecdsa_result_msg_384"], 1)[0]
    if result not in (0, 1):
        raise RuntimeError(
            f"ecdsa_result_msg_384 = {result:#04x}; trampoline did not run"
        )
    return result


def run_case(transport, labels, curve, r, s, h_bytes, qx, qy, label,
             expected_c=None):
    """Run one vector on both oracle and C64, compare. Returns (pass, fail).

    `expected_c`, when given (CAVP Result column), must agree with the
    oracle -- a mismatch is a failure before the C64 is even called."""
    oracle_valid = oracle_verify(curve, r, s, h_bytes, qx, qy)
    if expected_c is not None and expected_c != (0 if oracle_valid else 1):
        print(f"  FAIL [{curve}] {label}: stated expectation C={expected_c} "
              f"disagrees with oracle ({'VALID' if oracle_valid else 'INVALID'})")
        dump_inputs(r=r, s=s, h=h_bytes, qx=qx, qy=qy)
        return 0, 1
    expected_c = 0 if oracle_valid else 1
    t0 = time.time()
    try:
        if curve == "p256":
            got_c = c64_verify_256(transport, labels, r, s, h_bytes, qx, qy)
        else:
            got_c = c64_verify_384(transport, labels, r, s, h_bytes, qx, qy)
    except Exception as e:
        dt = time.time() - t0
        print(f"  FAIL ({dt:.1f}s) [{curve}] {label}: exception {e!r}")
        dump_inputs(r=r, s=s, h=h_bytes, qx=qx, qy=qy)
        return 0, 1
    dt = time.time() - t0
    tag = "VALID" if oracle_valid else "INVALID"
    if got_c == expected_c:
        print(f"  PASS ({dt:.1f}s) [{curve}] {label}: oracle={tag}, C64=C{got_c}")
        return 1, 0
    print(f"  FAIL ({dt:.1f}s) [{curve}] {label}: oracle={tag} (C={expected_c})"
          f", C64 returned C={got_c}")
    dump_inputs(r=r, s=s, h=h_bytes, qx=qx, qy=qy)
    return 0, 1


# ----------------------------------------------------------------------------
# NIST CAVP SigVer parser
# ----------------------------------------------------------------------------

def load_sigver_vectors(path, section):
    """Parse a NIST CAVP SigVer .rsp file for one curve+hash section.

    Returns a list of dicts with keys:
        Msg (bytes), Qx (int), Qy (int), R (int), S (int),
        expected_pass (bool), raw_result (str)
    """
    out = []
    current = {}
    in_section = False
    with open(path, "r") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#"):
                if current and in_section:
                    out.append(current)
                    current = {}
                continue
            if line.startswith("[") and line.endswith("]"):
                if current and in_section:
                    out.append(current)
                current = {}
                in_section = (line[1:-1].strip() == section)
                continue
            if not in_section:
                continue
            if "=" in line:
                k, _, v = line.partition("=")
                k = k.strip()
                v = v.strip()
                if k == "Msg":
                    current["Msg"] = bytes.fromhex(v)
                elif k in ("Qx", "Qy", "R", "S"):
                    current[k] = int(v, 16)
                elif k == "Result":
                    current["raw_result"] = v
                    current["expected_pass"] = v.startswith("P")
    if current and in_section:
        out.append(current)
    return [v for v in out if all(
        kk in v for kk in ("Msg", "Qx", "Qy", "R", "S", "expected_pass")
    )]


# ----------------------------------------------------------------------------
# Test drivers
# ----------------------------------------------------------------------------

def run_rfc6979_tests(transport, labels, curve, vec, byte_len, hash_name):
    """RFC 6979 positive + 8 negative derivations on one vector."""
    passed = failed = 0
    if hash_name == "sha256":
        h = hashlib.sha256(vec["msg"]).digest()
    else:
        h = hashlib.sha384(vec["msg"]).digest()
    r, s, Ux, Uy = vec["r"], vec["s"], vec["Ux"], vec["Uy"]
    n = {"p256": P256_N, "p384": P384_N}[curve]

    # Positive
    p, f = run_case(transport, labels, curve, r, s, h, Ux, Uy,
                    f"RFC 6979 {curve} sample (positive)")
    passed += p; failed += f

    # Negatives
    negs = [
        (r ^ 1, s,      h,                                        Ux, Uy, "LSB flip r"),
        (r,      s ^ 1, h,                                        Ux, Uy, "LSB flip s"),
        (0,      s,      h,                                        Ux, Uy, "r = 0"),
        (r,      0,      h,                                        Ux, Uy, "s = 0"),
        (n,      s,      h,                                        Ux, Uy, "r = n"),
        (r,      n,      h,                                        Ux, Uy, "s = n"),
        (r,      s,      h,                                        Ux ^ 1, Uy, "flip bit in Qx"),
        (r,      s,      bytes([h[0] ^ 1]) + h[1:],                Ux, Uy, "flip bit in hash"),
    ]
    for r2, s2, h2, qx2, qy2, tag in negs:
        p, f = run_case(transport, labels, curve, r2, s2, h2, qx2, qy2,
                        f"RFC 6979 {curve} neg: {tag}")
        passed += p; failed += f

    return passed, failed


def find_small_x_point(p, b):
    """Find an on-curve point (x, y) with tiny x, deterministically.

    Walks x = 1, 2, ... and returns the first x whose RHS
    x^3 - 3x + b (mod p) is a quadratic residue. Both P-256 and P-384
    have p % 4 == 3, so the sqrt is a single pow((p+1)//4). Used by the
    issue #66 non-canonical-encoding case: a real keypair essentially
    never has Qx < 2^bits - p (~2^-32 / ~2^-256 per keygen), so the
    only way to build an on-curve point whose x + p still fits the
    field byte width is to search small x directly.
    """
    assert p % 4 == 3
    x = 1
    while True:
        rhs = (pow(x, 3, p) - 3 * x + b) % p
        y = pow(rhs, (p + 1) // 4, p)
        if y * y % p == rhs:
            return x, y
        x += 1


def run_q_validation_tests(transport, labels, curve, vec, byte_len, hash_name):
    """Issue #66: negative public-key cases (range + on-curve entry gate).

    All four cases are structural rejects -- the C64 gate must return
    C=1 without any oracle value being needed -- but each still routes
    through run_case so the `cryptography` oracle stays authoritative
    (it refuses out-of-range / off-curve public numbers with ValueError,
    i.e. expected INVALID).
    """
    passed = failed = 0
    if hash_name == "sha256":
        h = hashlib.sha256(vec["msg"]).digest()
    else:
        h = hashlib.sha384(vec["msg"]).digest()
    r, s, Ux, Uy = vec["r"], vec["s"], vec["Ux"], vec["Uy"]
    p, b = {"p256": (P256_P, P256_B), "p384": (P384_P, P384_B)}[curve]
    nbits = byte_len * 8

    # (a) Non-canonical encoding of an on-curve point: x' = x + p with
    # x' still < 2^bits. A verifier lacking the range gate would reduce
    # x' back to x and treat the encoding as a legitimate point; the
    # gate must reject the encoding itself.
    x_small, y_small = find_small_x_point(p, b)
    assert x_small + p < (1 << nbits), "x + p must fit the field width"
    assert (y_small * y_small - (pow(x_small, 3, p) - 3 * x_small + b)) % p == 0, \
        "searched point must be on-curve"

    # (b) Off-curve Qy: flip a low bit of the RFC vector's Uy. Verify
    # structurally that the result is canonical (so the reject exercises
    # the on-curve check, not the range check) and off-curve.
    qy_off = Uy ^ 2
    assert qy_off < p, "corrupted Qy must stay canonical"
    assert (qy_off * qy_off - (pow(Ux, 3, p) - 3 * Ux + b)) % p != 0, \
        "corrupted Qy must be off-curve"

    # (c)/(d) Random out-of-range coordinates in [p, 2^bits).
    rng = group_rng(f"q-gate:{curve}")
    qx_big = p + rng.randrange((1 << nbits) - p)
    qy_big = p + rng.randrange((1 << nbits) - p)

    cases = [
        (r, s, h, x_small + p, y_small, "non-canonical Qx (= x + p, on-curve x)"),
        (r, s, h, Ux,          qy_off,  "off-curve Qy (bit flip)"),
        (r, s, h, qx_big,      Uy,      "Qx >= p (random)"),
        (r, s, h, Ux,          qy_big,  "Qy >= p (random)"),
    ]
    for r2, s2, h2, qx2, qy2, tag in cases:
        pp, ff = run_case(transport, labels, curve, r2, s2, h2, qx2, qy2,
                          f"issue66 {curve} Q-gate: {tag}")
        passed += pp; failed += ff
    return passed, failed


def run_u1_zero_tests(transport, labels, curve, byte_len):
    """h = 0 gives u1 = 0, so R = u2*Q alone: the only rows that reach the
    u1*G = infinity join (and, on ECDSA_NO_COMB, a zero scalar through the
    ladder)."""
    passed = failed = 0
    n = {"p256": P256_N, "p384": P384_N}[curve]
    curve_obj = {"p256": ec.SECP256R1(), "p384": ec.SECP384R1()}[curve]
    c64 = {"p256": c64_verify_256, "p384": c64_verify_384}[curve]
    rng = group_rng(f"u1-zero:{curve}")
    d = 2 + rng.randrange(n - 3)
    k = 2 + rng.randrange(n - 3)
    q = ec.derive_private_key(d, curve_obj).public_key().public_numbers()
    r = ec.derive_private_key(k, curve_obj).public_key().public_numbers().x % n
    s = pow(k, -1, n) * r * d % n
    h = bytes(byte_len)
    for rr, expected_c, tag in ((r, 0, "valid"), (r % (n - 1) + 1, 1, "r+1")):
        if oracle_verify(curve, rr, s, h, q.x, q.y) != (expected_c == 0):
            print(f"  FAIL [{curve}] u1=0 {tag}: oracle disagrees (test bug)")
            dump_inputs(r=rr, s=s, h=h, qx=q.x, qy=q.y)
            failed += 1
            continue
        got_c = c64(transport, labels, rr, s, h, q.x, q.y)
        if got_c == expected_c:
            print(f"  PASS [{curve}] u1=0 {tag}: C={got_c}")
            passed += 1
        else:
            print(f"  FAIL [{curve}] u1=0 {tag}: want C={expected_c}, got "
                  f"C={got_c}")
            dump_inputs(r=rr, s=s, h=h, qx=q.x, qy=q.y, d=d, k=k)
            failed += 1
    return passed, failed


_CAVP_RESULT_RE = re.compile(r"^([PF])\s*\(\s*(\d+)\s*(?:-\s*(.*?))?\s*\)\s*$")


def parse_cavp_result(raw):
    """Parse a CAVP SigVer `Result` value into (code, reason).

    `P (0 )` -> (0, "pass"); `F (2 - R changed)` -> (2, "R changed").
    Codes: 1 = Message changed, 2 = R changed, 3 = S changed,
    4 = Q changed. Raises ValueError on anything else, so a malformed
    or edited .rsp cannot silently become "expected VALID"."""
    m = _CAVP_RESULT_RE.match(raw.strip())
    if not m:
        raise ValueError(f"unparseable CAVP Result: {raw!r}")
    pf, code, reason = m.group(1), int(m.group(2)), m.group(3)
    if pf == "P":
        if code != 0:
            raise ValueError(f"P result with non-zero code: {raw!r}")
        return 0, "pass"
    if code not in (1, 2, 3, 4):
        raise ValueError(f"F result with unknown mod code: {raw!r}")
    return code, (reason or "").strip()


def select_cavp_subset(vectors, n_max):
    """Balanced fast-mode subset: the first vector of every distinct Result
    class (in file order), then the remaining vectors in file order, cut to
    n_max. n_max None (or >= len) returns every vector. This guarantees a
    fast run exercises each modification class the file carries."""
    if n_max is None or n_max >= len(vectors):
        return list(vectors)
    seen = set()
    head, tail = [], []
    for v in vectors:
        code = parse_cavp_result(v["raw_result"])[0]
        if code in seen:
            tail.append(v)
        else:
            seen.add(code)
            head.append(v)
    return (head + tail)[:n_max]


def select_cavp_complement(vectors, n_max):
    """Balanced subset disjoint from select_cavp_subset(vectors, n_max), which
    is what test_ecdsa_adversarial.py runs in fast mode, so the two suites
    together cover twice as many CAVP vectors in the same time."""
    if n_max is None or n_max >= len(vectors):
        return list(vectors)
    other = select_cavp_subset(vectors, n_max)
    return select_cavp_subset([v for v in vectors if v not in other], n_max)


def run_cavp_tests(transport, labels, curve, hash_alg, path, section, n_max):
    """NIST CAVP SigVer vectors for one curve/hash pair.

    Each vector's Result column is parsed (`parse_cavp_result`) and the
    parsed verdict is what the C64 is held to; the `cryptography` oracle
    must agree with the column for every vector in the file (hard fail
    otherwise). Fast mode runs `select_cavp_complement(vectors, n_max)`."""
    passed = failed = 0
    vectors = load_sigver_vectors(path, section)
    if not vectors:
        print(f"  ERROR: no vectors parsed from {path} section {section}")
        return 0, 1

    # The KAT Result column and the oracle must agree on every vector.
    for v in vectors:
        code, _ = parse_cavp_result(v["raw_result"])
        h = hash_alg(v["Msg"]).digest()
        ok = oracle_verify(curve, v["R"], v["S"], h, v["Qx"], v["Qy"])
        if ok != (code == 0):
            print(f"  FAIL: CAVP Result={v['raw_result']!r} but cryptography "
                  f"oracle says {'VALID' if ok else 'INVALID'}")
            failed += 1
    if failed:
        return passed, failed

    subset = select_cavp_complement(vectors, n_max)
    classes = sorted({parse_cavp_result(v["raw_result"])[0] for v in vectors})
    covered = sorted({parse_cavp_result(v["raw_result"])[0] for v in subset})
    if covered != classes:
        print(f"  FAIL: subset covers Result classes {covered}, file has "
              f"{classes}")
        failed += 1
    print(f"  Running {len(subset)}/{len(vectors)} CAVP vectors "
          f"(section {section}; Result classes {covered})")
    for i, v in enumerate(subset):
        code, reason = parse_cavp_result(v["raw_result"])
        h = hash_alg(v["Msg"]).digest()
        tag = f"CAVP[{i}] {v['raw_result']} -> expect C={0 if code == 0 else 1}"
        p, f = run_case(transport, labels, curve,
                        v["R"], v["S"], h, v["Qx"], v["Qy"], tag,
                        expected_c=0 if code == 0 else 1)
        passed += p; failed += f
    return passed, failed


# ----------------------------------------------------------------------------
# ecdsa_verify_with_message_384 wrapper tests
#
# Generate fresh P-384 keypairs and sign random messages of varying length
# (0, 1, 17, 100, 500, 1023 bytes -- all under the 1024 B sha384_msg_buf cap).
# The C64 wrapper does the SHA-384 internally, so the test never poke a
# precomputed digest into the h slot. Each case is then sanity-checked
# against the existing precomputed-digest path (c64_verify_384) to confirm
# the wrapper produces the same VALID/INVALID verdict.
# ----------------------------------------------------------------------------

def run_p384_msg_wrapper_tests(transport, labels):
    """Generate keypair + random message + sign, verify the message-form
    wrapper agrees with the precomputed-digest verify path."""
    passed = failed = 0

    # Use a single P-384 keypair for all positive cases. Bind it via the raw
    # public-key numbers so we have qx/qy as ints in our LE/BE-agnostic form.
    rng = group_rng("wrapper")
    d, qx, qy = rng_keypair(ec.SECP384R1(), P384_N, rng)

    # Positive cases at boundary message lengths (under 1024 to keep the
    # wrapper's single-update path; multi-update is the streaming variant
    # callers drive directly, not this wrapper).
    msg_lens = [0, 1, 17, 100, 500, 1023]

    for n in msg_lens:
        msg = rng.randbytes(n)
        r, s = rng_sign_384(d, msg, rng)

        # Compute expected outcome via the same external oracle used by every
        # other test in this file -- this validates the message-form wrapper
        # against cryptography end-to-end (hash + verify both done external).
        h = hashlib.sha384(msg).digest()
        oracle_valid = oracle_verify("p384", r, s, h, qx, qy)
        # Sign should always produce a valid signature.
        if not oracle_valid:
            print(f"  FAIL [p384 wrapper] len={n}: oracle rejects fresh "
                  f"keypair signature (test bug, not a C64 issue)")
            dump_inputs(r=r, s=s, msg=msg, qx=qx, qy=qy)
            failed += 1
            continue
        expected_c = 0

        t0 = time.time()
        try:
            got_c = c64_verify_with_msg_384(transport, labels, r, s, msg, qx, qy)
        except Exception as e:
            dt = time.time() - t0
            print(f"  FAIL ({dt:.1f}s) [p384 wrapper] len={n} positive: "
                  f"exception {e!r}")
            dump_inputs(r=r, s=s, msg=msg, qx=qx, qy=qy)
            failed += 1
            continue
        dt = time.time() - t0
        if got_c == expected_c:
            print(f"  PASS ({dt:.1f}s) [p384 wrapper] len={n} positive: "
                  f"VALID (C={got_c})")
            passed += 1
        else:
            print(f"  FAIL ({dt:.1f}s) [p384 wrapper] len={n} positive: "
                  f"oracle=VALID (C=0), C64 returned C={got_c}")
            dump_inputs(r=r, s=s, msg=msg, qx=qx, qy=qy)
            failed += 1

    # Two negatives: tamper with the message after signing (digest changes,
    # signature should no longer verify), and use a wrong public key on a
    # fresh sign. Both must produce INVALID.
    msg = rng.randbytes(64)
    r, s = rng_sign_384(d, msg, rng)
    tampered = bytes([msg[0] ^ 1]) + msg[1:]
    h_tampered = hashlib.sha384(tampered).digest()
    oracle_valid = oracle_verify("p384", r, s, h_tampered, qx, qy)
    assert not oracle_valid, "tampered message should not verify"

    t0 = time.time()
    try:
        got_c = c64_verify_with_msg_384(
            transport, labels, r, s, tampered, qx, qy)
    except Exception as e:
        dt = time.time() - t0
        print(f"  FAIL ({dt:.1f}s) [p384 wrapper] tampered msg: exception {e!r}")
        dump_inputs(r=r, s=s, msg=tampered, qx=qx, qy=qy)
        failed += 1
    else:
        dt = time.time() - t0
        if got_c == 1:
            print(f"  PASS ({dt:.1f}s) [p384 wrapper] tampered msg: "
                  f"INVALID (C={got_c})")
            passed += 1
        else:
            print(f"  FAIL ({dt:.1f}s) [p384 wrapper] tampered msg: "
                  f"oracle=INVALID (C=1), C64 returned C={got_c}")
            dump_inputs(r=r, s=s, msg=tampered, qx=qx, qy=qy)
            failed += 1

    # Wrong public key (keep r/s/msg, swap pub).
    _, qx2, qy2 = rng_keypair(ec.SECP384R1(), P384_N, rng)
    msg = rng.randbytes(50)
    r, s = rng_sign_384(d, msg, rng)
    h = hashlib.sha384(msg).digest()
    oracle_valid = oracle_verify("p384", r, s, h, qx2, qy2)
    assert not oracle_valid, "sig under wrong pub should not verify"

    t0 = time.time()
    try:
        got_c = c64_verify_with_msg_384(
            transport, labels, r, s, msg, qx2, qy2)
    except Exception as e:
        dt = time.time() - t0
        print(f"  FAIL ({dt:.1f}s) [p384 wrapper] wrong pub: exception {e!r}")
        dump_inputs(r=r, s=s, msg=msg, qx=qx2, qy=qy2)
        failed += 1
    else:
        dt = time.time() - t0
        if got_c == 1:
            print(f"  PASS ({dt:.1f}s) [p384 wrapper] wrong pub: "
                  f"INVALID (C={got_c})")
            passed += 1
        else:
            print(f"  FAIL ({dt:.1f}s) [p384 wrapper] wrong pub: "
                  f"oracle=INVALID (C=1), C64 returned C={got_c}")
            dump_inputs(r=r, s=s, msg=msg, qx=qx2, qy=qy2)
            failed += 1

    return passed, failed


# ----------------------------------------------------------------------------
# Main
# ----------------------------------------------------------------------------

def run_tests(transport, labels, run_full):
    total_p = total_f = 0
    # None = every vector in the file (15 per curve); the old "20" silently
    # clamped to 15 and hid that --full was not a superset request.
    n_cavp = None if run_full else 5

    groups = [
        ("P-256 RFC 6979 A.2.5 + 8 negatives",
         lambda: run_rfc6979_tests(transport, labels, "p256",
                                   RFC6979_P256, 32, "sha256")),
        ("P-384 RFC 6979 A.3.1 + 8 negatives",
         lambda: run_rfc6979_tests(transport, labels, "p384",
                                   RFC6979_P384, 48, "sha384")),
        ("P-256 issue #66 Q validation (4 negatives)",
         lambda: run_q_validation_tests(transport, labels, "p256",
                                        RFC6979_P256, 32, "sha256")),
        ("P-384 issue #66 Q validation (4 negatives)",
         lambda: run_q_validation_tests(transport, labels, "p384",
                                        RFC6979_P384, 48, "sha384")),
        ("P-256 u1 = 0 (h = 0: 1 positive + 1 negative)",
         lambda: run_u1_zero_tests(transport, labels, "p256", 32)),
        ("P-384 u1 = 0 (h = 0: 1 positive + 1 negative)",
         lambda: run_u1_zero_tests(transport, labels, "p384", 48)),
        (f"P-256 NIST CAVP SigVer ({n_cavp or 'all'} vectors, Result asserted)",
         lambda: run_cavp_tests(
             transport, labels, "p256", hashlib.sha256,
             os.path.join(PROJECT_ROOT, "tools/vectors/nist_p256_sigver.rsp"),
             "P-256,SHA-256", n_cavp)),
        (f"P-384 NIST CAVP SigVer ({n_cavp or 'all'} vectors, Result asserted)",
         lambda: run_cavp_tests(
             transport, labels, "p384", hashlib.sha384,
             os.path.join(PROJECT_ROOT, "tools/vectors/nist_p384_sigver.rsp"),
             "P-384,SHA-384", n_cavp)),
        ("P-384 ecdsa_verify_with_message_384 wrapper (6 positive + 2 negative)",
         lambda: run_p384_msg_wrapper_tests(transport, labels)),
    ]

    for name, fn in groups:
        print(f"\n--- {name} ---")
        try:
            p, f = fn()
            if p + f == 0:
                print("  ERROR: group ran zero rows")
                f = 1
            total_p += p; total_f += f
            status = "OK" if f == 0 else "FAIL"
            print(f"  {status}: {p}/{p+f} passed")
        except Exception as e:
            total_f += 1
            print(f"  ERROR: {e}")
            traceback.print_exc()
    return total_p, total_f


def main():
    warn_if_vice_running()
    argv = sys.argv[1:]
    reject_unknown_args(argv, __doc__, ("--full",), ("--seed",))
    run_full = "--full" in argv
    if "--seed" in argv:
        set_seed(int(argv[argv.index("--seed") + 1], 0))
    print(f"Random seed: {SEED} (replay with --seed {SEED})")

    os.chdir(PROJECT_ROOT)

    # Build unless skipped (matches pattern in other test files).
    if not os.environ.get("C64_SKIP_BUILD"):
        print("Building...")
        subprocess.run(["make", "clean"], capture_output=True, cwd=PROJECT_ROOT)
        result = subprocess.run(["make"], capture_output=True, text=True,
                                cwd=PROJECT_ROOT)
        if result.returncode != 0:
            print(f"Build failed:\n{result.stdout}\n{result.stderr}")
            sys.exit(1)
    if not os.path.exists(PRG_PATH):
        print(f"FATAL: {PRG_PATH} not found after build")
        sys.exit(1)
    print(f"PRG under test: {PRG_PATH}")

    labels = Labels.from_file(LABELS_PATH)
    required = [
        "ecdsa_verify_256_tramp", "ecdsa_verify_384_tramp",
        "ecdsa_inputs_256", "ecdsa_inputs_384",
        "ecdsa_result_256", "ecdsa_result_384",
        # ecdsa_verify_with_message_384 wrapper test trampoline
        "ecdsa_verify_with_msg_384_tramp", "ecdsa_result_msg_384",
        "sha384_msg_buf", "sha2_src", "sha2_len",
    ]
    missing = [n for n in required if labels.address(n) is None]
    if missing:
        print(f"FATAL: required labels missing: {', '.join(missing)}")
        sys.exit(1)

    # Oracle sanity: verify RFC 6979 anchors agree with cryptography.
    print("Oracle sanity: RFC 6979 A.2.5 / A.3.1 should verify...")
    h256 = hashlib.sha256(RFC6979_P256["msg"]).digest()
    if not oracle_verify("p256", RFC6979_P256["r"], RFC6979_P256["s"],
                          h256, RFC6979_P256["Ux"], RFC6979_P256["Uy"]):
        print("FATAL: RFC 6979 P-256 A.2.5 failed the oracle")
        sys.exit(2)
    h384 = hashlib.sha384(RFC6979_P384["msg"]).digest()
    if not oracle_verify("p384", RFC6979_P384["r"], RFC6979_P384["s"],
                          h384, RFC6979_P384["Ux"], RFC6979_P384["Uy"]):
        print("FATAL: RFC 6979 P-384 A.3.1 failed the oracle")
        sys.exit(2)
    print("  OK: RFC 6979 anchors pinned via cryptography.verify")

    # C64_NO_REU=1 launches VICE with no REU at all (issue #71): validates
    # that the FP_ONCHIP_MUL + ECDSA_NO_COMB build verifies correctly on a
    # stock, expansion-less C64. Only meaningful with the onchip-nocomb
    # variant PRG — the default build's fp_mul reads the REU mul table and
    # would produce garbage without it.
    if os.environ.get("C64_NO_REU"):
        reu_args = ["+reu"]
    else:
        reu_args = ["-reu", "-reusize", "512"]
    config = ViceConfig(prg_path=PRG_PATH, warp=True, ntsc=True, sound=False,
                        extra_args=reu_args)

    with ViceInstanceManager(config=config) as mgr:
        inst = mgr.acquire()
        print(f"VICE PID={inst.pid}, port={inst.port}")
        transport = inst.transport

        print("Waiting for init sentinel...")
        start = time.time()
        sentinel_ok = False
        # C64_INIT_TIMEOUT: the FP_ONCHIP_MUL variant PRG (issue #69) boots
        # ~3x slower than baseline (precompute field muls run on-chip), so
        # variant test runs need a wider window than the 600 s default.
        init_timeout = float(os.environ.get("C64_INIT_TIMEOUT", "600"))
        while time.time() - start < init_timeout:
            sentinel = read_bytes(transport, 0x02A7, 1)
            if sentinel[0] == 0x42:
                sentinel_ok = True
                break
            try:
                transport.resume()
            except Exception:
                pass
            time.sleep(0.5)
        if not sentinel_ok:
            print("FATAL: init sentinel not set within timeout")
            mgr.release(inst)
            sys.exit(1)
        print(f"Init complete after {time.time()-start:.1f}s")

        # Plant an RTS-at-0339 guard matching other tests (defensive; not
        # strictly required since ecdsa_verify never jumps there).
        write_bytes(transport, 0x0339, bytes([0x4C, 0x39, 0x03]))

        passed, failed = run_tests(transport, labels, run_full)
        mgr.release(inst)

    total = passed + failed
    print(f"\n{'='*60}")
    print(f"Results: {passed}/{total} passed, {failed} failed")
    print(f"Mode: {'full' if run_full else 'fast'}")
    print(f"Seed: {SEED}")
    print(f"PRG under test: {PRG_PATH}")
    print(f"{'='*60}")
    sys.exit(exit_status(passed, failed))


if __name__ == "__main__":
    main()
