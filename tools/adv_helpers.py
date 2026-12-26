"""adv_helpers.py -- shared pieces of the two adversarial suites that are not
part of the recorder/boot layer in audit_common.py.

  * ReplaySuite: audit_common.Suite that prints the seed under every FAIL
    row (Suite prints a FAIL's values untruncated), so an input-dependent
    failure can be replayed; plus an
    `--only=SUBSTR[,SUBSTR]` row filter (a filter that matches nothing
    fails the run).
  * call(): a small 6502 stub (poke I/O registers, load A/X, jsr) for the
    cases jsr() alone cannot express.
  * CombSlot: read / plant / restore a Lim-Lee comb table slot in the REU
    through the library's own stash/fetch routines.
  * cubic_root(): x with x^3 - 3x + b = y^2 (mod p), to build public keys
    with a tiny y (so that Qy + p still fits the field width).
"""

import contextlib
import random
import sys

from c64_test_harness import read_bytes, write_bytes, jsr

from audit_common import Suite, from_le, le

# Cassette buffer, past SCALAR_BUF's 48 B ($033C-$036B) and the $0334-$033B
# trampoline/guard. Shared with the prims suite's boot probe, which runs first.
STUB = 0x0370

REU_REU_LO = 0xDF04      # REU address bits 0-7
REU_ADDR_CTRL = 0xDF0A   # $80 fix C64 address, $40 fix REU address


def only_from_args(extra):
    out = []
    for a in extra:
        if a.startswith("--only="):
            out += [s for s in a[len("--only="):].split(",") if s]
    return out


class ReplaySuite(Suite):
    def __init__(self, name, seed, only=(), **kw):
        super().__init__(name, **kw)
        self.seed = seed
        self.only = list(only)
        self.matched = 0
        self.required = set()

    def require(self, section, label):
        """Run and record this row whatever --only says: a selected row
        depends on it."""
        self.required.add((section, label))

    def wanted(self, section, label):
        if (not self.only or section == "harness"
                or (section, label) in self.required):
            return True
        return any(s in f"{section} :: {label}" for s in self.only)

    def timed(self, section, label, fn, expected, **kw):
        if not self.wanted(section, label):
            return None
        return super().timed(section, label, fn, expected, **kw)

    def case(self, section, label, expected, got, **kw):
        if not self.wanted(section, label):
            return
        self.matched += 1
        before = self.n_fail
        super().case(section, label, expected, got, **kw)
        if self.n_fail != before:
            print(f"      REPLAY  --seed {self.seed} (argv: "
                  f"{' '.join(sys.argv[1:])})", flush=True)

    def summary(self, seed=None, mode=None):
        if self.only and not self.matched:
            self.only = []
            self.case("harness", "--only matched at least one row", ">0", 0)
        return super().summary(seed=seed, mode=mode)


# ---------------------------------------------------------------------------
# 6502 stub
# ---------------------------------------------------------------------------

def call(transport, routine=None, *, a=None, x=None, pokes=(), timeout=30.0):
    """lda #v/sta addr for each poke, then lda #a, ldx #x, jsr routine, rts.
    Loads and stores leave C alone, so the returned regs carry routine's C."""
    code = bytearray()
    for addr, val in pokes:
        code += bytes([0xA9, val, 0x8D, addr & 0xFF, addr >> 8])
    if a is not None:
        code += bytes([0xA9, a])
    if x is not None:
        code += bytes([0xA2, x])
    if routine is not None:
        code += bytes([0x20, routine & 0xFF, routine >> 8])
    code.append(0x60)
    write_bytes(transport, STUB, bytes(code))
    return jsr(transport, STUB, timeout=timeout)


# ---------------------------------------------------------------------------
# Comb table slots
# ---------------------------------------------------------------------------

COMB_LABELS = {
    "p256": ["sm256_reu_fetch_affine", "sm256_reu_stash_affine",
             "ec_affine_x", "ec_p2"],
    "p384": ["sm384w_fetch_to_p2", "sm384w_stash_p2", "ec384_precomp_i",
             "ec384_p2"],
}


class CombSlot:
    """T[idx] of the comb table of one curve, read and written by the
    library's own DMA routines (nothing here reads the REU another way)."""

    def __init__(self, transport, labels, curve):
        self.t, self.L, self.curve = transport, labels, curve
        self.nb = 32 if curve == "p256" else 48

    def read(self, idx):
        nb = self.nb
        if self.curve == "p256":
            call(self.t, self.L["sm256_reu_fetch_affine"], a=idx)
            d = read_bytes(self.t, self.L["ec_p2"], 2 * nb)
        else:
            call(self.t, self.L["sm384w_fetch_to_p2"], a=idx)
            d = read_bytes(self.t, self.L["ec384_p2"], 2 * nb)
        return from_le(d[:nb]), from_le(d[nb:])

    def write(self, idx, x, y):
        data = le(x, self.nb) + le(y, self.nb)
        if self.curve == "p256":
            write_bytes(self.t, self.L["ec_affine_x"], data)
            call(self.t, self.L["sm256_reu_stash_affine"], a=idx)
        else:
            write_bytes(self.t, self.L["ec384_p2"], data)
            write_bytes(self.t, self.L["ec384_precomp_i"], bytes([idx]))
            call(self.t, self.L["sm384w_stash_p2"])

    @contextlib.contextmanager
    def planted(self, idx, x, y):
        """Overwrite T[idx]; yields the original (x, y); restores on exit.
        Raises if either the plant or the restore does not read back."""
        orig = self.read(idx)
        self.write(idx, x, y)
        try:
            if self.read(idx) != (x, y):
                raise RuntimeError(f"comb plant of T[{idx}] did not read back")
            yield orig
        finally:
            self.write(idx, *orig)
            if self.read(idx) != orig:
                raise RuntimeError(f"comb restore of T[{idx}] failed")


# ---------------------------------------------------------------------------
# Cubic roots mod p (polynomials are coefficient lists, lowest first)
# ---------------------------------------------------------------------------

def _trim(a):
    while a and a[-1] == 0:
        a.pop()
    return a


def _divmod(a, m, p):
    a = a[:]
    q = [0] * max(len(a) - len(m) + 1, 0)
    inv = pow(m[-1], -1, p)
    for i in range(len(a) - len(m), -1, -1):
        c = a[i + len(m) - 1] * inv % p
        q[i] = c
        for j, mj in enumerate(m):
            a[i + j] = (a[i + j] - c * mj) % p
    return _trim(q), _trim(a)


def _powmod(base, e, m, p):
    def mul(x, y):
        if not x or not y:
            return []
        r = [0] * (len(x) + len(y) - 1)
        for i, xi in enumerate(x):
            for j, yj in enumerate(y):
                r[i + j] = (r[i + j] + xi * yj) % p
        return _divmod(r, m, p)[1]
    out = [1]
    while e:
        if e & 1:
            out = mul(out, base)
        base = mul(base, base)
        e >>= 1
    return out


def _gcd(a, b, p):
    a, b = _trim(a[:]), _trim(b[:])
    while b:
        a, b = b, _divmod(a, b, p)[1]
    return a


def _sub(a, b, p):
    n = max(len(a), len(b))
    return _trim([((a[i] if i < len(a) else 0) - (b[i] if i < len(b) else 0)) % p
                  for i in range(n)])


def cubic_root(p, b, y):
    """An x in [0, p) with x^3 - 3x + b = y^2 (mod p), or None."""
    f = [(b - y * y) % p, p - 3, 0, 1]
    g = _gcd(f, _sub(_powmod([0, 1], p, f, p), [0, 1], p), p)
    rnd = random.Random(y)
    while len(g) > 2:
        h = _sub(_powmod([rnd.randrange(p), 1], (p - 1) // 2, g, p), [1], p)
        d = _gcd(g, h, p)
        if 1 < len(d) < len(g):
            g = d
    if len(g) != 2:
        return None
    x = -g[0] * pow(g[1], -1, p) % p
    if (x ** 3 - 3 * x + b - y * y) % p:
        raise RuntimeError("cubic_root: wrong root")
    return x
