#!/usr/bin/env python3
"""test_prims_adversarial.py -- adversarial field / point / SHA-384 sweep.

Ported from the 2026-08-28 hazmat audit
(.research/adversarial_audit_2026_08_28/report.md, section 4 items 9-14).
Groups, both curves unless noted:

   9. fp_cmp / fp_is_zero: C (cmp) and Z (is_zero) ASSERTED from the
      register dict jsr() returns -- a==b, p vs p, n vs n, n+-1 vs n,
      W vs 0, high-byte-only differences. fp_cmp's "Z=1 if equal" is
      recorded as INFO only: the last flag-setting instruction is `dey`
      (audit F-5); C is the contract and every in-library caller uses C.
  10. fp_mod_inv on 0 and on the modulus itself (mod p AND mod n) and
      ec_jacobian_to_affine on Z=0 / Z=p (the library's own infinity
      encoding) under a per-case timeout. These HUNG before issue #132
      (audit F-1); the guard now returns C=1 with the output zeroed, and
      the rows assert exactly that encoding (plus C=0 on a normal
      inversion / conversion), so a regression of the guard FAILS the
      run. After a hang the transport is recovered (SP restored) so the
      remaining rows still run. They run LAST.
  11. ec_point_add degeneracies: P(Z=1)+P, lift(P,z)+P (H=0 with Z!=1),
      P+(-P), lift(P,z)+(-P), inf(Z=0, garbage X/Y)+P, inf(0,0,0)+P;
      ec_point_double on Z=0 / lifted inputs; ec_point_add_jj same-point,
      negation, infinity operands.
  12. ec_scalar_mul_var k edge set: n+1, n+2 (R==P mixed-add mid-ladder),
      2^bits-1, 2^(bits-1), (n-1)/2, (n+1)/2, n-2; base -G with k=n-1.
  13. Comb k edge set: 0, 1, n, n-1, n+1, 2^bits-1, 2^(bits-1), all
      sub-scalars K_i=1, all K_i top-bit, K0 all-ones, top limb all-ones,
      2, 2^a (anchor 2); a = the sub-scalar width, 32 (P-256) / 48
      (P-384), with the column/slot map each label names asserted;
      comb-vs-var-base agreement on a random k (and vs hazmat). Every comb
      row also asserts the carry (issue #148): C=1 only for a non-zero
      multiple of n. Comb slots are then planted in the REU (Y=0, Y=p,
      T[2] = -2G): C=1 and a zeroed output, table restored afterwards.
  15. REU register residue (issue #33-class): fp_mul / fp_sqr entered with
      $DF04 or $DF0A non-zero must still give the product.
  16. fp_sqr / fp_mod_sqr edge operands (0, 1, p-1, all-FF, a_0 odd and
      even, one non-zero byte in every position, sparse operands), with the
      multiply landing pages poisoned first.
  14. SHA-384: chained updates split at 0/1/64/100/111/112/127/128/255
      (+ repeated zero-length updates), update(len=0) alone, 1024+1,
      lengths 65/119/120/191/192/239/240/241/2047/2048 and the FIPS
      block boundaries, re-init discards partial data.

   0. Boot banking (runs FIRST, before any other row touches the machine):
      after the $02A7 sentinel, the BASIC stub must have entered at
      `start:` and banked BASIC ROM out (6510 port $01 bit 0, LORAM,
      clear; RAM at $A000-$BFFF). Read by a CPU-executed probe, not the
      monitor: the probe loads $01 and the byte at $A000, writes its
      complement back and re-reads it -- RAM returns the complement, ROM
      returns the original. The monitor's own view of $01 / $A000 is
      recorded alongside as INFO only. Before the fix the stub said
      `SYS 2064` while `start:` is $080D (2061), so RUN entered at $0810
      mid-instruction and skipped the bank-out store.

Also carried over (cheap, structured, found nothing but pin contracts):
Solinas worst cases into fp_mod_reduce{256,384}; fp_mod_mul / fp_mod_sqr
on full-width inputs (exact for ANY input -- asserted); fp_mod_mul_n
in-contract cases (one operand < n) asserted and both-operands->=n
recorded as INFO (documented precondition, audit F-8); fp_mod_add /
fp_mod_sub with inputs >= p recorded as INFO -- the routines do a single
conditional +-p and the contract is canonical inputs (audit F-6).

Expected values: Python int arithmetic (+ - * % pow), hashlib.sha384,
and hazmat k*G via tools.vectors.loader.scalar_mul_oracle (affine group
law self-checked against it at startup). Nothing from a C64 run.

One VICE boot; all cases batched. Boot pattern = tools/test_points384.py.

Usage:
    python3 tools/test_prims_adversarial.py [--seed N] [--full] [--verbose]
                                            [--strict] [--record out.jsonl]
                                            [--no-sha] [--no-p256] [--no-p384]
                                            [--no-hang] [--no-boot]
                                            [--only=SUBSTR[,SUBSTR]]

Exit status is non-zero on any FAIL (the former F-1 red-known rows are
real assertions since issue #132 closed); INFO rows never fail the run.
--seed reproduces every input; FAIL rows print them untruncated.
A row selected by --only also runs the rows it depends on (the value row
behind a guard row, the point row behind a "Z==0 encoding" or "fixture"
row). The dependent flag INFO rows of group 9 do not: they never fail.
"""

import hashlib
import os
import random
import sys

from c64_test_harness import read_bytes, write_bytes, jsr

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from audit_common import (  # noqa: E402
    PROJECT_ROOT, SCALAR_BUF, Machine, be, build_prg, flags_of,
    from_le, le, load_labels, parse_args, set_ptr, warn_if_vice_running,
)
from adv_helpers import (  # noqa: E402
    COMB_LABELS, REU_ADDR_CTRL, REU_REU_LO, CombSlot, ReplaySuite, call,
    only_from_args,
)

sys.path.insert(0, PROJECT_ROOT)
from tools.vectors import (  # noqa: E402
    P256_P, P256_N, P256_B, P256_GX, P256_GY,
    P384_P, P384_N, P384_B, P384_GX, P384_GY)
from tools.vectors.loader import (  # noqa: E402
    scalar_mul_oracle, affine_add, affine_neg, jacobian_to_affine,
    INFINITY, self_check)

USAGE = __doc__

C = {
    "p256": dict(p=P256_P, n=P256_N, b=P256_B, G=(P256_GX, P256_GY), nb=32,
                 tmp1="fp_tmp1", tmp2="fp_tmp2", tmp3="fp_tmp3", r0="fp_r0",
                 wide="fp_wide", modp="ec_p256", modn="ec_n256",
                 mod_add="fp_mod_add", mod_sub="fp_mod_sub",
                 mod_mul="fp_mod_mul", mod_sqr="fp_mod_sqr",
                 mod_reduce="fp_mod_reduce256", mod_mul_n="fp_mod_mul_n",
                 mod_inv="fp_mod_inv", is_zero="fp_is_zero", cmp="fp_cmp",
                 p1="ec_p1", p2="ec_p2", p3="ec_p3", bx="ec_base_x",
                 by="ec_base_y", dbl="ec_point_double", add="ec_point_add",
                 addjj="ec_point_add_jj", smul="ec_scalar_mul",
                 smulv="ec_scalar_mul_var", j2a="ec_jacobian_to_affine",
                 ax="ec_affine_x", ay="ec_affine_y"),
    "p384": dict(p=P384_P, n=P384_N, b=P384_B, G=(P384_GX, P384_GY), nb=48,
                 tmp1="fp384_tmp1", tmp2="fp384_tmp2", tmp3="fp384_tmp3",
                 r0="fp384_r0", wide="fp384_wide", modp="ec_p384",
                 modn="ec_n384", mod_add="fp_mod_add_384",
                 mod_sub="fp_mod_sub_384", mod_mul="fp_mod_mul_384",
                 mod_sqr="fp_mod_sqr_384", mod_reduce="fp_mod_reduce384",
                 mod_mul_n="fp_mod_mul_n_384", mod_inv="fp_mod_inv_384",
                 is_zero="fp_is_zero_384", cmp="fp_cmp_384",
                 p1="ec384_p1", p2="ec384_p2", p3="ec384_p3",
                 bx="ec_base384_x", by="ec_base384_y",
                 dbl="ec_point_double_384", add="ec_point_add_384",
                 addjj="ec_point_add_jj_384", smul="ec_scalar_mul_384",
                 smulv="ec_scalar_mul_var_384",
                 j2a="ec_jacobian_to_affine_384",
                 ax="ec384_affine_x", ay="ec384_affine_y"),
}

# Per-call jsr() timeouts (warp-mode wall seconds; generous, hang = row).
T_FIELD = 240.0
T_INV = 900.0
T_HANG = 90.0
T_DBL = 600.0
T_ADD = 1200.0
T_SMUL = 3600.0
T_SMULV = 7200.0

# Boot-banking probe (group 0). Cassette buffer, past SCALAR_BUF's 48 B
# ($033C-$036B) and the $0334-$033B trampoline/guard; 18 bytes.
BOOT_PROBE = 0x0370
BOOT_PROBE_CODE = bytes([
    0xA4, 0x01,              # ldy $01      Y = 6510 port as the CPU sees it
    0xAE, 0x00, 0xA0,        # ldx $A000    X = byte the CPU reads at $A000
    0x8A,                    # txa
    0x49, 0xFF,              # eor #$FF
    0x8D, 0x00, 0xA0,        # sta $A000    write the complement
    0xAD, 0x00, 0xA0,        # lda $A000    RAM -> X^$FF, ROM -> X
    0x8E, 0x00, 0xA0,        # stx $A000    put the read value back
    0x60,                    # rts
])
BASIC_ROM_A000 = 0x94        # BASIC cold-start vector $E394, low byte


# ---------------------------------------------------------------------------
# C64 driver
# ---------------------------------------------------------------------------

class Drv:
    def __init__(self, transport, labels, curve):
        self.t, self.L, self.c = transport, labels, C[curve]
        self.curve = curve
        self.nb = self.c["nb"]

    # -- field ------------------------------------------------------------
    def wfe(self, lab, v, n=None):
        write_bytes(self.t, self.L[lab], le(v, n or self.nb))

    def rfe(self, lab, n=None):
        return from_le(read_bytes(self.t, self.L[lab], n or self.nb))

    def ptrs(self, src1=None, src2=None, dst=None, misc=None):
        if src1:
            set_ptr(self.t, self.L["fp_src1"], self.L[src1])
        if src2:
            set_ptr(self.t, self.L["fp_src2"], self.L[src2])
        if dst:
            set_ptr(self.t, self.L["fp_dst"], self.L[dst])
        if misc:
            set_ptr(self.t, self.L["fp_misc"], self.L[misc])

    def modp(self):
        self.ptrs(misc=self.c["modp"])

    def modn(self):
        self.ptrs(misc=self.c["modn"])

    def binop(self, routine, a, b, dst_is_r0=False, timeout=T_FIELD):
        c = self.c
        self.wfe(c["tmp1"], a)
        self.wfe(c["tmp2"], b)
        self.wfe(c["tmp3"], 0xDEADBEEF)
        self.wfe(c["r0"], 0xDEADBEEF)
        self.ptrs(src1=c["tmp1"], src2=c["tmp2"], dst=c["tmp3"])
        jsr(self.t, self.L[c[routine]], timeout=timeout)
        return self.rfe(c["r0"] if dst_is_r0 else c["tmp3"])

    def unop_r0(self, routine, a, timeout=T_INV):
        c = self.c
        self.wfe(c["tmp1"], a)
        self.wfe(c["r0"], 0xDEADBEEF)
        self.ptrs(src1=c["tmp1"], dst=c["tmp3"])
        jsr(self.t, self.L[c[routine]], timeout=timeout)
        return self.rfe(c["r0"])

    def unop_r0_c(self, routine, a, timeout=T_INV):
        """Like unop_r0 but returns (C, r0) -- the issue #132 encoding."""
        c = self.c
        self.wfe(c["tmp1"], a)
        self.wfe(c["r0"], 0xDEADBEEF)
        self.ptrs(src1=c["tmp1"], dst=c["tmp3"])
        regs = jsr(self.t, self.L[c[routine]], timeout=timeout)
        return flags_of(regs)[0], self.rfe(c["r0"])

    def reduce(self, wide, timeout=60.0):
        c = self.c
        write_bytes(self.t, self.L[c["wide"]], le(wide, 2 * self.nb))
        self.wfe(c["r0"], 0xDEADBEEF)
        jsr(self.t, self.L[c["mod_reduce"]], timeout=timeout)
        return self.rfe(c["r0"])

    def is_zero(self, a):
        c = self.c
        self.wfe(c["tmp1"], a)
        self.ptrs(src1=c["tmp1"])
        regs = jsr(self.t, self.L[c["is_zero"]], timeout=10.0)
        return regs.get("A"), flags_of(regs)

    def cmp(self, a, b):
        c = self.c
        self.wfe(c["tmp1"], a)
        self.wfe(c["tmp2"], b)
        self.ptrs(src1=c["tmp1"], src2=c["tmp2"])
        regs = jsr(self.t, self.L[c["cmp"]], timeout=10.0)
        return flags_of(regs)

    # -- points -----------------------------------------------------------
    def wjac(self, lab, x, y, z):
        write_bytes(self.t, self.L[lab],
                    le(x, self.nb) + le(y, self.nb) + le(z, self.nb))

    def waff(self, lab, x, y):
        write_bytes(self.t, self.L[lab], le(x, self.nb) + le(y, self.nb))

    def rjac(self, lab):
        d = read_bytes(self.t, self.L[lab], 3 * self.nb)
        nb = self.nb
        return (from_le(d[:nb]), from_le(d[nb:2 * nb]), from_le(d[2 * nb:]))

    def _poison_p3(self):
        write_bytes(self.t, self.L[self.c["p3"]], b"\xA5" * (3 * self.nb))

    def dbl(self, x, y, z=1):
        self.wjac(self.c["p1"], x, y, z)
        self._poison_p3()
        jsr(self.t, self.L[self.c["dbl"]], timeout=T_DBL)
        return self.rjac(self.c["p3"])

    def add(self, p1, p2aff):
        self.wjac(self.c["p1"], *p1)
        self.waff(self.c["p2"], *p2aff)
        self._poison_p3()
        jsr(self.t, self.L[self.c["add"]], timeout=T_ADD)
        return self.rjac(self.c["p3"])

    def addjj(self, p1, p2):
        self.wjac(self.c["p1"], *p1)
        self.wjac(self.c["p2"], *p2)
        self._poison_p3()
        jsr(self.t, self.L[self.c["addjj"]], timeout=T_ADD)
        return self.rjac(self.c["p3"])

    def smul(self, k):
        """ec_scalar_mul[_384] -> (C, (X, Y, Z)). The carry is the issue
        #148 contract; never drop it."""
        write_bytes(self.t, SCALAR_BUF, be(k, self.nb))
        set_ptr(self.t, self.L["ec_scalar_ptr"], SCALAR_BUF)
        self._poison_p3()
        regs = jsr(self.t, self.L[self.c["smul"]], timeout=T_SMUL)
        return flags_of(regs)[0], self.rjac(self.c["p3"])

    def smulv(self, k, bx, by):
        write_bytes(self.t, SCALAR_BUF, be(k, self.nb))
        set_ptr(self.t, self.L["ec_scalar_ptr"], SCALAR_BUF)
        self.wfe(self.c["bx"], bx)
        self.wfe(self.c["by"], by)
        self._poison_p3()
        jsr(self.t, self.L[self.c["smulv"]], timeout=T_SMULV)
        return self.rjac(self.c["p3"])

    def j2a(self, x, y, z, timeout=T_HANG):
        """ec_jacobian_to_affine on (x,y,z) -> (C, affine_x, affine_y).
        Outputs are poisoned first so a zeroed result is a real write."""
        self.wjac(self.c["p3"], x, y, z)
        self.wfe(self.c["ax"], 0xDEADBEEF)
        self.wfe(self.c["ay"], 0xDEADBEEF)
        regs = jsr(self.t, self.L[self.c["j2a"]], timeout=timeout)
        return (flags_of(regs)[0], self.rfe(self.c["ax"]),
                self.rfe(self.c["ay"]))


# ---------------------------------------------------------------------------
# Oracle helpers
# ---------------------------------------------------------------------------

def lift(P, z, p):
    x, y = P
    return ((x * z * z) % p, (y * z * z * z) % p, z)


def kP(curve, k, P):
    k %= C[curve]["n"]
    T = INFINITY
    for i in range(k.bit_length() - 1, -1, -1):
        T = affine_add(T, T, curve)
        if (k >> i) & 1:
            T = affine_add(T, P, curve)
    return T


def kG(curve, k):
    k %= C[curve]["n"]
    return INFINITY if k == 0 else scalar_mul_oracle(k, curve)


def to_aff(curve):
    return lambda jac: jacobian_to_affine(*jac, curve)


def comb_columns(k, a):
    """{column: slot index} of the non-zero columns of the h=8 comb, sub-
    scalar width a. Column a-1 is processed first, column 0 last."""
    out = {}
    for col in range(a):
        idx = sum(((k >> (a * q + col)) & 1) << q for q in range(8))
        if idx:
            out[col] = idx
    return out


def comb_edge_set(nb, n):
    """(label, k, in fast mode, expected column map or None)."""
    a = 8 * nb // 8          # bits per sub-scalar: 32 / 48
    W = (1 << (8 * nb)) - 1
    ones = (1 << a) - 1
    return [
        ("k=0 -> inf", 0, True, None), ("k=n -> inf", n, True, None),
        ("k=n+1 -> G", n + 1, True, None), ("k=1 -> G", 1, False, None),
        ("k=n-1 -> -G", n - 1, False, None), ("k=2^bits-1", W, True, None),
        ("k=2^(bits-1)", 1 << (8 * nb - 1), False, {a - 1: 128}),
        ("k=all sub-scalars K_i=1 (idx 255 at col 0)",
         sum(1 << (a * q) for q in range(8)), True, {0: 255}),
        ("k=all sub-scalars top bit (idx 255 at col a-1)",
         sum(1 << (a * q + a - 1) for q in range(8)), False, {a - 1: 255}),
        ("k=K0 all ones", ones, False, {b: 1 for b in range(a)}),
        ("k=top sub-scalar all ones", ones << (7 * a), False,
         {b: 128 for b in range(a)}),
        ("k=2 -> 2G", 2, False, {1: 1}),
        ("k=2^a -> anchor 2", 1 << a, False, {0: 2}),
    ]


# ---------------------------------------------------------------------------
# Sections
# ---------------------------------------------------------------------------

# FIPS 186 D.2.3 terms of the P-256 fast reduction: multiplier, then the
# eight 32-bit words of the term, most significant first (None = zero word).
_ = None
P256_SOLINAS_TERMS = (
    (1, (7, 6, 5, 4, 3, 2, 1, 0)),
    (2, (15, 14, 13, 12, 11, _, _, _)),
    (2, (_, 15, 14, 13, 12, _, _, _)),
    (1, (15, 14, _, _, _, 10, 9, 8)),
    (1, (8, 13, 15, 14, 13, 11, 10, 9)),
    (-1, (10, 8, _, _, _, 13, 12, 11)),
    (-1, (11, 9, _, _, 15, 14, 13, 12)),
    (-1, (12, _, 10, 9, 8, 15, 14, 13)),
    (-1, (13, _, 11, 10, 9, _, 15, 14)),
)
del _


def p256_solinas_edges(rng, p):
    """512-bit inputs placed by their signed, uncorrected Solinas sum S.

    S = sum(value[i] * word_i(w)) is linear in the sixteen words of w, and
    S >> 256 is the signed correction count the reduce loop has to work off.
    The expected result of every row is still w % p (Python ints); S only
    chooses the input, and each value[i] is checked to be congruent to
    2^(32i) first so a transcription slip cannot aim a row elsewhere."""
    value = [0] * 16
    for mult, words in P256_SOLINAS_TERMS:
        for pos, i in enumerate(reversed(words)):
            if i is not None:
                value[i] += mult << (32 * pos)
    for i, v in enumerate(value):
        assert (v - (1 << (32 * i))) % p == 0, f"Solinas term table: word {i}"

    R, m32 = 1 << 256, (1 << 32) - 1

    def total(w):
        return sum(value[i] * ((w >> (32 * i)) & m32) for i in range(16))

    def words(idx):
        return sum(m32 << (32 * i) for i in idx)

    rows = []
    for lab, w in (("max", words(i for i in range(16) if value[i] > 0)),
                   ("min", words(i for i in range(16) if value[i] < 0))):
        rows.append((f"Solinas sum {lab} (correction count "
                     f"{total(w) >> 256:+d})", w))

    # Exact sums: pick a random high half, then solve for the low half
    # (which contributes to S with weight 1).
    for lab, t in (("p-1", p - 1), ("p", p), ("p+1", p + 1), ("0", 0),
                   ("-1", -1), ("2^256-1", R - 1), ("2^256", R),
                   ("-2^256", -R), ("2p", 2 * p), ("-p", -p)):
        for _attempt in range(10000):
            high = rng.getrandbits(256) << 256
            low = t - total(high)
            if 0 <= low < R:
                assert total(high + low) == t
                rows.append((f"Solinas sum == {lab}, high half non-zero",
                             high + low))
                break
        else:
            raise AssertionError(f"no input with Solinas sum {lab}")
    return rows


def field_section(S, D, curve, rng, full):
    c = D.c
    p, n, nb = c["p"], c["n"], c["nb"]
    W = (1 << (8 * nb)) - 1
    sec = f"field-{curve}"
    t = D.t
    D.modp()

    # --- 9. cmp / is_zero flag semantics ---------------------------------
    for lab, a in [("0", 0), ("1", 1), ("2^(bits-1)", 1 << (8 * nb - 1)),
                   ("1<<8", 1 << 8), ("W", W), ("p", p),
                   ("rand", rng.randrange(1, p))]:
        raw = S.timed(sec + "/9-flags", f"is_zero({lab}) -> Z",
                      lambda a=a: D.is_zero(a), 1 if a == 0 else 0,
                      transport=t, post=lambda r: r[1][1])
        if raw is not None:
            S.case(sec + "/9-flags", f"is_zero({lab}): A (info: first "
                   "non-zero OR-accumulator, not a contract)", "n/a", raw[0],
                   verdict="INFO")
    for lab, a, b in [("a<b", 5, 6), ("a==b", 7, 7), ("a>b", 8, 7),
                      ("p-1 vs p", p - 1, p), ("p vs p", p, p),
                      ("p+1 vs p", p + 1, p), ("W vs 0", W, 0),
                      ("0 vs W", 0, W), ("n vs n", n, n),
                      ("n-1 vs n", n - 1, n), ("n+1 vs n", n + 1, n),
                      ("hi-byte-only: 1<<(bits-8) vs 1", 1 << (8 * nb - 8), 1),
                      ("hi-byte-only: 1 vs 1<<(bits-8)", 1, 1 << (8 * nb - 8)),
                      ("mid-byte-only: 1<<64 vs 1<<65", 1 << 64, 1 << 65),
                      ("rand vs rand", rng.randrange(W), rng.randrange(W))]:
        raw = S.timed(sec + "/9-flags", f"cmp {lab} -> C (1 iff a>=b)",
                      lambda a=a, b=b: D.cmp(a, b), 1 if a >= b else 0,
                      transport=t, post=lambda r: r[0])
        if raw is not None and a == b:
            S.case(sec + "/9-flags", f"cmp {lab}: 'Z=1 if equal' comment "
                   "(audit F-5: not a contract, C is)", 1, raw[1],
                   verdict="PASS" if raw[1] == 1 else "INFO")

    # --- mod_add / mod_sub: canonical asserted, >=p inputs INFO (F-6) ----
    add_cases = [("(p-1)+(p-1)", p - 1, p - 1), ("(p-1)+1", p - 1, 1),
                 ("0+0", 0, 0), ("rand+rand", rng.randrange(p), rng.randrange(p)),
                 ("NONRED p+0", p, 0), ("NONRED p+1", p, 1),
                 ("NONRED (p+1)+(p-1)", p + 1, p - 1),
                 ("NONRED W+W", W, W), ("NONRED W+1", W, 1)]
    sub_cases = [("0-(p-1)", 0, p - 1), ("0-1", 0, 1), ("1-1", 1, 1),
                 ("(p-1)-(p-1)", p - 1, p - 1),
                 ("NONRED 1-W", 1, W), ("NONRED p-0", p, 0),
                 ("NONRED (p+1)-1", p + 1, 1), ("NONRED W-W", W, W),
                 ("NONRED 0-W", 0, W), ("NONRED 0-p", 0, p)]
    for routine, cases, op in (("mod_add", add_cases, lambda a, b: a + b),
                               ("mod_sub", sub_cases, lambda a, b: a - b)):
        for lab, a, b in cases:
            exp = op(a, b) % p
            if not lab.startswith("NONRED"):
                S.timed(sec + "/mod-addsub", f"{routine} {lab}",
                        lambda r=routine, a=a, b=b: D.binop(r, a, b),
                        exp, transport=t, detail={"a": hex(a), "b": hex(b)})
                continue
            try:
                got = D.binop(routine, a, b)
            except Exception as e:
                got = f"EXC: {e!r}"
            S.case(sec + "/mod-addsub", f"{routine} {lab} (inputs >= p: "
                   "outside the canonical-input contract, audit F-6; INFO)",
                   exp, got, verdict="PASS" if got == exp else "INFO",
                   detail={"a": hex(a), "b": hex(b)})

    # --- Solinas reduction worst cases -----------------------------------
    limb = (1 << 32) - 1
    lim = [("2^(2w)-1", (1 << (16 * nb)) - 1), ("(p-1)^2", (p - 1) ** 2),
           ("p*W", p * W), ("W*W", W * W), ("p*p", p * p),
           ("p<<bits", p << (8 * nb)), ("W<<bits", W << (8 * nb)),
           ("p", p), ("p+1", p + 1), ("2p", 2 * p), ("W", W), ("p-1", p - 1)]
    limb_idx = range(2 * nb // 4) if full else \
        [0, nb // 4 - 1, nb // 4, 2 * nb // 4 - 1]
    for i in limb_idx:
        lim.append((f"limb{i} all-ones", limb << (32 * i)))
    for i in (range(nb // 4, 2 * nb // 4) if full else [nb // 4, 2 * nb // 4 - 1]):
        lim.append((f"high limbs {i}.. all ones",
                    ((1 << (16 * nb)) - 1) ^ ((1 << (32 * i)) - 1)))
    for i in range(4 if full else 2):
        lim.append((f"rand wide #{i}", rng.getrandbits(16 * nb)))
    if curve == "p256":
        lim += p256_solinas_edges(rng, p)
    for lab, w in lim:
        S.timed(sec + "/mod-reduce", f"mod_reduce {lab}",
                lambda w=w: D.reduce(w), w % p, transport=t,
                detail={"w": hex(w)})

    # --- mod_mul / mod_sqr: exact for any full-width input (asserted) ----
    r1, r2 = rng.randrange(p), rng.randrange(p)
    for lab, a, b in [("(p-1)*(p-1)", p - 1, p - 1), ("(p-1)*1", p - 1, 1),
                      ("0*(p-1)", 0, p - 1), ("rand*rand", r1, r2),
                      ("p*1 (full-width input)", p, 1),
                      ("(p+1)*1 (full-width input)", p + 1, 1),
                      ("W*W (full-width input)", W, W),
                      ("W*(p-1) (full-width input)", W, p - 1),
                      ("p*p (full-width input)", p, p)]:
        S.timed(sec + "/mod-mul", f"mod_mul {lab}",
                lambda a=a, b=b: D.binop("mod_mul", a, b, dst_is_r0=True),
                (a * b) % p, transport=t, detail={"a": hex(a), "b": hex(b)})
    for lab, a in [("rand", r1), ("p-1", p - 1),
                   ("2^(bits-1)", 1 << (8 * nb - 1)), ("W", W), ("p", p)]:
        S.timed(sec + "/mod-mul", f"mod_sqr {lab}",
                lambda a=a: D.unop_r0("mod_sqr", a, timeout=T_FIELD),
                (a * a) % p, transport=t)

    # --- mod_mul_n: in-contract asserted, both >= n INFO (F-8) -----------
    wv = rng.randrange(1, n)
    for lab, a, b in [("(n-1)*(n-1)", n - 1, n - 1), ("h=W * w<n", W, wv),
                      ("h=n * w<n", n, wv), ("h=n+1 * w<n", n + 1, wv),
                      ("h=p * w<n", p, wv), ("w<n * h=W (swapped)", wv, W),
                      ("W*(n-1)", W, n - 1), ("n*1", n, 1), ("1*n", 1, n),
                      ("n*0", n, 0), ("n*(n-1)", n, n - 1)]:
        S.timed(sec + "/mod-mul-n", f"mod_mul_n {lab}",
                lambda a=a, b=b: D.binop("mod_mul_n", a, b, timeout=300.0),
                (a * b) % n, transport=t, detail={"a": hex(a), "b": hex(b)})
    for lab, a, b in [("n*n", n, n), ("W*W", W, W), ("(n+1)*(n+1)", n + 1, n + 1)]:
        try:
            got = D.binop("mod_mul_n", a, b, timeout=300.0)
        except Exception as e:
            got = f"EXC: {e!r}"
        S.case(sec + "/mod-mul-n", f"mod_mul_n both operands >= n: {lab} "
               "(outside documented precondition; INFO)", (a * b) % n, got,
               verdict="PASS" if got == (a * b) % n else "INFO")

    # --- mod_inv (non-hanging inputs) -------------------------------------
    D.modp()
    # 1 + 2^(bits-8) differs from 1 only in the top byte: a termination test
    # of the binary GCD that skips that byte takes it for 1 and returns 1.
    top1 = 1 + (1 << (8 * nb - 8))
    inv_cases = [("p-1", p - 1), ("rand", r1), ("1+2^(bits-8)", top1)]
    if full:
        inv_cases += [("2", 2), ("2^(bits-1)", 1 << (8 * nb - 1))]
    for lab, a in inv_cases:
        S.timed(sec + "/mod-inv", f"mod_inv({lab}) mod p",
                lambda a=a: D.unop_r0("mod_inv", a), pow(a, -1, p),
                transport=t)
    D.modn()
    S.timed(sec + "/mod-inv", "mod_inv(n-1) mod n",
            lambda: D.unop_r0("mod_inv", n - 1), pow(n - 1, -1, n),
            transport=t)
    S.timed(sec + "/mod-inv", "mod_inv(1+2^(bits-8)) mod n",
            lambda: D.unop_r0("mod_inv", top1), pow(top1, -1, n),
            transport=t)
    if full:
        S.timed(sec + "/mod-inv", "mod_inv(rand) mod n",
                lambda: D.unop_r0("mod_inv", wv), pow(wv, -1, n),
                transport=t)
    D.modp()


def sqr_edge_operands(nb, p, rng):
    """Operands that exercise a squaring which folds floor(a_i^2/2) into the
    cross accumulator: the carry-in is a_0 & 1, every odd a_i (i >= 1) owes
    a bit at byte 2i-1, and the top row has no cross terms."""
    W = (1 << (8 * nb)) - 1
    sparse = sum(rng.randrange(1, 256) << (8 * i)
                 for i in range(0, nb, 3))
    alt = sum(0xFF << (8 * i) for i in range(1, nb, 2))
    out = [("0", 0), ("1", 1), ("2", 2), ("3", 3), ("p-1", p - 1),
           ("all-FF", W), ("all-FF even a_0", W - 1),
           ("sparse every 3rd byte", sparse), ("sparse | 1", sparse | 1),
           ("sparse & ~1", sparse & ~1), ("odd bytes only", alt),
           ("odd bytes | a_0=1", alt | 1),
           ("all 01", int.from_bytes(b"\x01" * nb, "little"))]
    for i in range(nb):
        out.append((f"single byte[{i}]=FF", 0xFF << (8 * i)))
        out.append((f"byte[{i}]=B5 + a_0=1", (0xB5 << (8 * i)) | 1))
    # Row i's last cross product is (i, top). The two values differ, so the
    # row entry for the top byte is not the one the a*a head writes anyway:
    # an on-chip row generator one byte short reads a stale entry.
    # nb//2 - 1 is 15 for P-256 and 23 for P-384; 15 is kept for both.
    for i in sorted({0, 1, 15, nb // 2 - 1, nb - 2}):
        out.append((f"pair byte[{i}]=B5, byte[{nb - 1}]=C7",
                    (0xB5 << (8 * i)) | (0xC7 << (8 * (nb - 1)))))
    out.append(("all-FF, top byte FE", W ^ (1 << (8 * (nb - 1)))))
    return out


# Guard bytes around the wide product (group 16). Per curve: the labels the
# four bytes below the buffer and the first byte above it are expected to be,
# as {offset from the wide buffer: (label, offset into it)}. A PRG that lays
# them out differently fails the layout row instead of being poked blind.
#
# Below, what each byte gets:
#   "zero"  wide-4..-2 (P-384), wide-4 (P-256): zero pad of the routine's own
#           copy of the operand. Written at entry, so it must read 0 on exit.
#   "snap"  P-256 wide-3..-2 (REU wait counter) and wide-1 (the sticky
#           nistcurves_reu_dma_timeout): live state, not planted. Read before,
#           compared for equality after, then written back.
#   "carry" P-384 wide-1 (fp384_sqr_pairs): $FF is planted. The routine writes
#           it before it reads it and rewrites it after row 0, so its exit value
#           shows nothing; a stray add into it in row 0 carries out of the
#           planted $FF into byte 0 of the product.
# Above, four bytes are planted and compared, then restored: fp384_tmp1 on
# P-384 (both variants; nothing in either routine uses it) and fp_r0 on P-256
# (fp_sqr only: fp_mod_sqr writes its result there, so it is not checked).
SQR_GUARD_LAYOUT = {
    "p256": ({-4: ("nistcurves_mul_src2_buf", 34, "zero"),
              -3: ("nistcurves_reu_wait_cnt", 0, "snap"),
              -2: ("nistcurves_reu_wait_cnt", 1, "snap"),
              -1: ("nistcurves_reu_dma_timeout", 0, "snap")}, "fp_r0"),
    "p384": ({-4: ("mul_src2_buf_384", 48, "zero"),
              -3: ("mul_src2_buf_384", 49, "zero"),
              -2: ("mul_src2_buf_384", 50, "zero"),
              -1: ("fp384_sqr_pairs", 0, "carry")}, "fp384_tmp1"),
}
SQR_ABOVE = bytes([0xA5, 0x5A, 0xA5, 0x5A])
# Planted after the operand, so a row past the top one has a non-zero a_i.
SQR_TAIL = bytes([0xC3, 0xB7, 0xD9, 0xEB])


def sqr_guarded_call(D, curve, routine, a, result, check_above, carry=0xFF):
    """jsr routine on operand a with guard bytes around the wide product.
    Returns (value of the result buffer, list of guard violations).

    The operand sits in tmp2, not tmp1: on P-384 tmp1 starts at the byte above
    fp384_wide and has to be free for planting."""
    c, t, nb = D.c, D.t, D.nb
    below, above_lab = SQR_GUARD_LAYOUT[curve]
    wide = D.L[c["wide"]]
    op = D.L[c["tmp2"]]
    above = wide + 2 * nb

    write_bytes(t, D.L["nistcurves_mul_dma_lo"], b"\xA5" * 256)
    write_bytes(t, D.L["nistcurves_mul_dma_hi"], b"\xA5" * 256)
    D.wfe(c["tmp2"], a)
    write_bytes(t, op + nb, SQR_TAIL)
    D.wfe(c["r0"], 0xDEADBEEF)
    D.ptrs(src1=c["tmp2"], dst=c["tmp1"])

    saved_below = bytes(read_bytes(t, wide - 4, 4))
    saved_above = bytes(read_bytes(t, above, 4))
    for off, (_, _, kind) in below.items():
        if kind == "carry":
            write_bytes(t, wide + off, bytes([carry]))
        elif kind == "zero":
            write_bytes(t, wide + off, b"\xA5")
    if check_above:
        write_bytes(t, above, SQR_ABOVE)

    jsr(t, D.L[routine], timeout=T_FIELD)
    value = D.rfe(result[0], result[1])

    bad = []
    now = bytes(read_bytes(t, wide - 4, 4))
    for off, (lab, i, kind) in below.items():
        if kind == "carry":
            continue
        want = 0 if kind == "zero" else saved_below[4 + off]
        if now[4 + off] != want:
            bad.append(f"wide{off} ({lab}+{i}): {now[4 + off]:#04x}, "
                       f"want {want:#04x}")
    write_bytes(t, wide - 4, saved_below)
    if check_above:
        got = bytes(read_bytes(t, above, 4))
        if got != SQR_ABOVE:
            bad.append(f"wide+{2 * nb}.. ({above_lab}): {got.hex()}, "
                       f"want {SQR_ABOVE.hex()}")
        write_bytes(t, above, saved_above)
    got = bytes(read_bytes(t, op, nb + 4))
    if got != le(a, nb) + SQR_TAIL:
        bad.append(f"operand {c['tmp2']} or the bytes after it changed: "
                   f"{got.hex()}")
    return value, bad


def sqr_edge_section(S, D, curve, rng):
    """fp_sqr (raw product in fp_wide) and fp_mod_sqr on the operands above.
    The multiply landing pages are poisoned first, so a row entry the
    squaring reads but did not fetch/generate shows up. Every call also gets
    a "guard" row: writes just outside the wide product and into the operand
    (SQR_GUARD_LAYOUT).

    The test PRGs put nistcurves_mul_src2_buf at the start of a page, so the
    page carry in P-256 fp_sqr's onchip row-address patch (`adc #0` after
    `lda #>(nistcurves_mul_src2_buf+1)`) is not exercised by a normal run. To
    exercise it, copy src/c64.cfg, add `start = $78EF` to the
    LIB_NISTCURVES_BSS line (any address ending $EF above the preceding
    segment), then
        make CFG=<copy> BUILD_DIR=build/sqrcarry onchip-prg
    and run this group with C64_PRG_NAME=sqrcarry/nist-curves-onchip.prg,
    C64_LABELS_NAME=sqrcarry/labels_onchip.txt, C64_SKIP_BUILD=1,
    C64_INIT_TIMEOUT=1800, --only=16-sqr-edges. All rows pass; with the carry
    dropped from the source, p256 rows (p-1, the sparse ones) fail.

    The same patch in fp_sqr_384 (mul_src2_buf_384) is exercised the same way
    with `start = $781C` (buffer at $7FE8, the row address crosses at i=23):
    dropping its `adc #0` fails p384 rows (the sparse ones, pair (46, 47))."""
    c = D.c
    p, nb = c["p"], c["nb"]
    sec = f"field-{curve}/16-sqr-edges"
    t = D.t
    suffix = "" if curve == "p256" else "_384"
    D.modp()
    below, above_lab = SQR_GUARD_LAYOUT[curve]
    wide = D.L[c["wide"]]
    moved = [f"{lab}+{i} is not wide{off}" for off, (lab, i, _) in below.items()
             if D.L[lab] + i != wide + off]
    if D.L[above_lab] != wide + 2 * nb:
        moved.append(f"{above_lab} is not wide+{2 * nb}")
    layout = "guard layout: neighbours of the wide product"
    if moved:
        S.require(sec, layout)      # it stops every row below
    S.case(sec, layout, [], moved)
    if moved:
        return

    for lab, a in sqr_edge_operands(nb, p, rng):
        for name, routine, result, expected, check_above in (
                (f"fp_sqr{suffix}", "fp_sqr" + suffix,
                 (c["wide"], 2 * nb), a * a, True),
                (f"mod_sqr{suffix}", c["mod_sqr"],
                 (c["r0"], nb), (a * a) % p, curve == "p384")):
            seen = []
            # The guard row is made from the value row's call.
            if S.wanted(sec, f"guard {name} {lab}"):
                S.require(sec, f"{name} {lab}")

            def run(carry=0xFF, routine=routine, result=result, a=a,
                    check_above=check_above):
                return sqr_guarded_call(D, curve, routine, a, result,
                                        check_above, carry)

            def first(run=run, seen=seen):
                value, bad = run()
                seen.append((value, bad))
                return value

            S.timed(sec, f"{name} {lab}", first, expected, transport=t,
                    detail={"a": hex(a)})
            if not seen:
                continue
            value, bad = seen[0]
            # Attribute a wrong value to the planted carry byte: the same call
            # with $00 there must then be right.
            if (value != expected and below[-1][2] == "carry"
                    and run(carry=0)[0] == expected):
                bad.append(f"wide-1 ({below[-1][0]}): stray add in; right "
                           f"with $00 planted, wrong with $FF "
                           f"(off by {value - expected:+#x})")
            S.case(sec, f"guard {name} {lab}", [], bad, detail={"a": hex(a)})


def need_parent(S, section, parent, row):
    """`row` is checked on the result of the `parent` row's call, so a
    selected `row` runs `parent` too."""
    if S.wanted(section, row):
        S.require(section, parent)


def point_section(S, D, curve, rng, full):
    c = D.c
    p, n, nb = c["p"], c["n"], c["nb"]
    G = c["G"]
    W = (1 << (8 * nb)) - 1
    sec = f"point-{curve}"
    t = D.t
    aff = to_aff(curve)
    D.modp()
    P = kG(curve, rng.randrange(3, n - 1))
    negP = affine_neg(P, curve)
    twoP = affine_add(P, P, curve)
    z = rng.randrange(2, p - 1)
    z2 = rng.randrange(2, p - 1)

    # --- 11. mixed add degeneracies ----------------------------------------
    for lab, p1, p2, exp in [
            ("P(Z=1) + P (must double)", (P[0], P[1], 1), P, twoP),
            ("lift(P,z) + P (H==0 with Z!=1)", lift(P, z, p), P, twoP),
            ("P + (-P) -> infinity", (P[0], P[1], 1), negP, INFINITY),
            ("lift(P,z) + (-P) -> infinity", lift(P, z, p), negP, INFINITY),
            ("inf(Z=0, X/Y garbage) + P -> P", (12345, 6789, 0), P, P),
            ("inf(0,0,0) + P -> P", (0, 0, 0), P, P),
            ("lift(P,z) + G", lift(P, z, p), G, affine_add(P, G, curve)),
            ("G + G (double via add)", (G[0], G[1], 1), G,
             affine_add(G, G, curve))]:
        if exp == INFINITY:
            need_parent(S, sec + "/11-point-add", f"point_add {lab}",
                        f"point_add {lab}: Z==0 encoding")
        jac = S.timed(sec + "/11-point-add", f"point_add {lab}",
                      lambda p1=p1, p2=p2: D.add(p1, p2), exp, transport=t,
                      post=aff)
        if exp == INFINITY and jac is not None:
            S.case(sec + "/11-point-add", f"point_add {lab}: Z==0 encoding",
                   0, jac[2])

    for lab, pt, exp in [("P Z=1", (P[0], P[1], 1), twoP),
                         ("lift(P,z)", lift(P, z, p), twoP),
                         ("Z=0 garbage -> infinity", (99, 77, 0), INFINITY),
                         ("Z=0 all zero -> infinity", (0, 0, 0), INFINITY)]:
        if exp == INFINITY:
            need_parent(S, sec + "/11-point-double", f"point_double {lab}",
                        f"point_double {lab}: Z==0 encoding")
        jac = S.timed(sec + "/11-point-double", f"point_double {lab}",
                      lambda pt=pt: D.dbl(*pt), exp, transport=t, post=aff)
        if exp == INFINITY and jac is not None:
            S.case(sec + "/11-point-double",
                   f"point_double {lab}: Z==0 encoding", 0, jac[2])

    for lab, p1, p2, exp in [
            ("lift(P,z)+lift(P,z2) same point -> 2P", lift(P, z, p),
             lift(P, z2, p), twoP),
            ("lift(P,z)+lift(-P,z2) -> inf", lift(P, z, p), lift(negP, z2, p),
             INFINITY),
            ("lift(P,z)+lift(G,z2)", lift(P, z, p), lift(G, z2, p),
             affine_add(P, G, curve)),
            ("P + inf(Z=0 garbage) -> P", (P[0], P[1], 1), (5, 6, 0), P),
            ("inf(Z=0 garbage) + lift(P,z) -> P", (5, 6, 0), lift(P, z, p), P)]:
        if exp == INFINITY:
            need_parent(S, sec + "/11-point-add-jj", f"point_add_jj {lab}",
                        f"point_add_jj {lab}: Z==0 encoding")
        jac = S.timed(sec + "/11-point-add-jj", f"point_add_jj {lab}",
                      lambda p1=p1, p2=p2: D.addjj(p1, p2), exp, transport=t,
                      post=aff)
        if exp == INFINITY and jac is not None:
            S.case(sec + "/11-point-add-jj",
                   f"point_add_jj {lab}: Z==0 encoding", 0, jac[2])

    # --- 12. scalar_mul_var k edge set --------------------------------------
    sv = [("k=n+1 -> P", n + 1, True),
          ("k=n+2 -> 2P (mid-ladder R==P mixed add)", n + 2, True),
          ("k=2^bits-1", W, True), ("k=2^(bits-1) (top bit only)",
                                    1 << (8 * nb - 1), False),
          ("k=(n-1)/2", (n - 1) // 2, False), ("k=(n+1)/2", (n + 1) // 2, False),
          ("k=n-2", n - 2, False)]
    for lab, k, fast in sv:
        if not (full or fast):
            continue
        S.timed(sec + "/12-scalar-mul-var", f"scalar_mul_var {lab}",
                lambda k=k: D.smulv(k, P[0], P[1]), kP(curve, k, P),
                transport=t, post=aff, detail={"k": hex(k)})
    S.timed(sec + "/12-scalar-mul-var", "scalar_mul_var k=n-1, base=-G -> G",
            lambda: D.smulv(n - 1, G[0], (-G[1]) % p), G, transport=t,
            post=aff)

    # --- 13. comb k edge set ------------------------------------------------
    comb_section(S, D, curve, rng, full)


def comb_section(S, D, curve, rng, full):
    c = D.c
    n, nb = c["n"], c["nb"]
    G = c["G"]
    sec = f"point-{curve}"
    t = D.t
    aff = to_aff(curve)
    a = nb

    def smul_row(section, label, k):
        # C=1 is reserved for "no usable result": a non-zero multiple of n.
        cexp = 1 if (k and k % n == 0) else 0
        exp = kG(curve, k)
        if exp == INFINITY:
            need_parent(S, section, label, f"{label}: Z==0 encoding")
        raw = S.timed(section, label, lambda: D.smul(k), (cexp, exp),
                      transport=t, post=lambda r: (r[0], aff(r[1])),
                      detail={"k": hex(k)})
        if exp == INFINITY and raw is not None:
            S.case(section, f"{label}: Z==0 encoding", 0, raw[1][2])
        return raw

    for lab, k, fast, cols in comb_edge_set(nb, n):
        if not (full or fast):
            continue
        if cols is not None:
            S.case(sec + "/13-comb-map", f"{lab}: column/slot map", cols,
                   comb_columns(k, a))
        smul_row(sec + "/13-comb", f"scalar_mul(comb) {lab}", k)
    # A valid k whose final Jacobian Z has low byte $00: the issue #148 Z test
    # must OR every byte of Z, not reject on the low one. The fixture row fails
    # if a change of formulas moves Z, so the case cannot go quietly inert.
    zk = {"p256": 133, "p384": 368}[curve]
    label = f"scalar_mul(comb) k={zk} (final Z low byte is $00)"
    need_parent(S, sec + "/13-comb", label, f"{label}: fixture, Z & $FF")
    raw = smul_row(sec + "/13-comb", label, zk)
    if raw is not None:
        S.case(sec + "/13-comb", f"{label}: fixture, Z & $FF", 0,
               raw[1][2] & 0xFF)
    k = rng.randrange(1, n)
    exp = kG(curve, k)
    smul_row(sec + "/13-comb", "comb(k) vs hazmat, random k", k)
    S.timed(sec + "/13-comb", "var-base(G, same k) vs hazmat (comb agreement)",
            lambda: D.smulv(k, G[0], G[1]), exp, transport=t, post=aff,
            detail={"k": hex(k)})
    comb_slot_section(S, D, curve)


def comb_slot_section(S, D, curve):
    """Issue #148: an unusable comb slot must give C=1 and a zeroed output."""
    c = D.c
    n, p, nb = c["n"], c["p"], c["nb"]
    G = c["G"]
    a = nb
    sec = f"point-{curve}/13-comb-slot"
    t = D.t
    slot = CombSlot(t, D.L, curve)
    anchor2 = scalar_mul_oracle(1 << a, curve)
    minus2G = affine_neg(kG(curve, 2), curve)
    failed = (1, (0, 0, 0))

    D.modp()
    S.case(sec, "control: T[1] read back from REU is G", G, slot.read(1))
    S.case(sec, "control: T[2] read back from REU is 2^a*G", anchor2,
           slot.read(2))
    for lab, idx, xy, k in [
            ("T[1].y = 0, k=2", 1, (G[0], 0), 2),
            ("T[1].y = p, k=2", 1, (G[0], p), 2),
            ("T[2] = -2G (all Y non-zero), k=2+2^a", 2, minus2G,
             2 + (1 << a))]:
        label = f"planted {lab}: C=1, output zeroed"
        if not S.wanted(sec, label):
            continue
        with slot.planted(idx, *xy):
            S.timed(sec, label, lambda: D.smul(k), failed, transport=t,
                    detail={"k": hex(k)})
    S.timed(sec, "after restore: comb(2+2^a) == oracle, C=0",
            lambda: D.smul(2 + (1 << a)), (0, kG(curve, 2 + (1 << a))),
            transport=t, post=lambda r: (r[0], to_aff(curve)(r[1])))


def reu_residue_section(S, D, curve, rng):
    """g8-1 / issue #33 class: the four field entry points that start REU DMA
    must not depend on what the caller left in $DF04 / $DF0A."""
    c = D.c
    p, nb = c["p"], c["nb"]
    sec = f"field-{curve}/15-reu-residue"
    t = D.t
    suffix = "" if curve == "p256" else "_384"
    D.ptrs(src1=c["tmp1"], src2=c["tmp2"], dst=c["tmp3"])
    for name in ("fp_mul", "fp_sqr"):
        for lab, reg, val in [("$DF04=0 (control)", REU_REU_LO, 0),
                              ("$DF04=1", REU_REU_LO, 1),
                              ("$DF0A=$80", REU_ADDR_CTRL, 0x80),
                              ("$DF0A=$40", REU_ADDR_CTRL, 0x40)]:
            x = rng.randrange(1 << (8 * nb - 1), p)
            y = rng.randrange(1 << (8 * nb - 1), p)
            exp = x * y if name == "fp_mul" else x * x

            def run(name=name, reg=reg, val=val, x=x, y=y):
                D.wfe(c["tmp1"], x)
                D.wfe(c["tmp2"], y)
                D.ptrs(src1=c["tmp1"], src2=c["tmp2"], dst=c["tmp3"])
                call(t, D.L[name + suffix], pokes=[(reg, val)],
                     timeout=T_FIELD)
                return D.rfe(c["wide"], 2 * nb)
            S.timed(sec, f"{name}{suffix} entered with {lab}", run, exp,
                    transport=t, detail={"a": hex(x), "b": hex(y)})
            call(t, pokes=[(REU_REU_LO, 0), (REU_ADDR_CTRL, 0)])


def sha_section(S, transport, labels, rng, full):
    """SHA-384 chaining, against the c64-sha2 archive this PRG links: the pinned
    submodule, placed by our src/c64.cfg."""
    sec = "sha384/14"
    msg_buf = labels["sha384_msg_buf"]

    def init():
        jsr(transport, labels["sha384_init"], timeout=5.0)

    def update(chunk):
        if len(chunk):
            write_bytes(transport, msg_buf, chunk)
        set_ptr(transport, labels["sha2_src"], msg_buf)
        write_bytes(transport, labels["sha2_len"],
                    bytes([len(chunk) & 0xFF, len(chunk) >> 8]))
        jsr(transport, labels["sha384_update"], timeout=200.0)

    def final():
        jsr(transport, labels["sha384_final"], timeout=60.0)
        return read_bytes(transport, labels["sha384_digest"], 48).hex()

    def oneshot(m):
        init()
        for off in range(0, len(m), 1024):
            update(m[off:off + 1024])
        return final()

    def chained(m, splits):
        init()
        off = 0
        for s in splits:
            update(m[off:off + s])
            off += s
        update(m[off:])
        return final()

    lengths = [0, 1, 55, 56, 57, 63, 64, 65, 111, 112, 113, 119, 120, 127,
               128, 129, 191, 192, 239, 240, 241, 255, 256, 1023, 1024, 1025,
               2047, 2048]
    if not full:
        lengths = [0, 1, 56, 64, 65, 111, 112, 119, 120, 128, 191, 192, 239,
                   240, 241, 1024, 1025, 2047, 2048]
    for L in lengths:
        m = rng.randbytes(L)
        S.timed(sec, f"len={L}", lambda m=m: oneshot(m),
                hashlib.sha384(m).hexdigest(), transport=transport)
    m = rng.randbytes(300)
    splits = [(0,), (1,), (64,), (100,), (111,), (112,), (127,), (128,),
              (255,), (0, 0), (1, 1, 1), (128, 128), (127, 1), (112, 0, 1),
              (255, 45)]
    if not full:
        splits = [(0,), (1,), (64,), (100,), (111,), (112,), (127,), (128,),
                  (255,), (0, 0), (112, 0, 1)]
    for sp in splits:
        S.timed(sec, f"chained updates splits={sp} (300 B)",
                lambda sp=sp: chained(m, sp), hashlib.sha384(m).hexdigest(),
                transport=transport)

    def zero_update_alone():
        init()
        update(b"")
        return final()
    S.timed(sec, "init; update(len=0); final == sha384(b'')",
            zero_update_alone, hashlib.sha384(b"").hexdigest(),
            transport=transport)

    m2 = rng.randbytes(1025)
    S.timed(sec, "1024 + 1 chained", lambda: chained(m2, (1024,)),
            hashlib.sha384(m2).hexdigest(), transport=transport)

    def reinit():
        init()
        update(b"x" * 10)
        init()
        update(b"abc")
        return final()
    S.timed(sec, "re-init discards previous partial data", reinit,
            hashlib.sha384(b"abc").hexdigest(), transport=transport)

    m3 = rng.randbytes(4096 + 37)
    S.timed(sec, "len=4133 in 1024-B chunks", lambda: oneshot(m3),
            hashlib.sha384(m3).hexdigest(), transport=transport)


def boot_section(S, transport):
    """0. The BASIC stub must enter at `start:` so the bank-out runs.
    Asserted from a CPU-executed probe (BOOT_PROBE_CODE); the monitor's
    view is INFO only, since a monitor memory bank need not be the
    CPU's. Runs before anything else touches the machine."""
    sec = "boot/0"
    write_bytes(transport, BOOT_PROBE, BOOT_PROBE_CODE)

    def probe():
        regs = jsr(transport, BOOT_PROBE, timeout=10.0)
        a, x, y = regs.get("A"), regs.get("X"), regs.get("Y")
        return {"port": y, "a000": x, "readback": a}

    raw = S.timed(sec, "after init: CPU sees LORAM clear and RAM at $A000 "
                  "(BASIC banked out by start:)", probe,
                  {"loram": 0, "a000_is_ram": True}, transport=transport,
                  post=lambda r: {
                      "loram": r["port"] & 1,
                      "a000_is_ram": r["readback"] == (r["a000"] ^ 0xFF)},
                  detail={"note": "stub SYS literal vs start: ($080D)"})
    if raw is not None:
        S.case(sec, "probe raw: $01 / $A000 / readback (CPU view)",
               None, {k: f"${v:02X}" for k, v in raw.items()},
               verdict="INFO",
               detail={"basic_rom_a000": f"${BASIC_ROM_A000:02X}"})
    mon = read_bytes(transport, 0x0001, 1)[0], \
        read_bytes(transport, 0xA000, 1)[0]
    S.case(sec, "monitor view: $01 / $A000 (not the CPU view; INFO)",
           None, {"port": f"${mon[0]:02X}", "a000": f"${mon[1]:02X}"},
           verdict="INFO")


def hang_section(S, D, curve):
    """10. Audit F-1 / issue #132: fp_mod_inv on the residue class 0 and
    ec_jacobian_to_affine on Z=0 used to hang. The guard's documented
    encoding is asserted: C=1 and a zeroed output (fp_r0 / affine x,y)
    for 0, the modulus (mod p and mod n) and Z in {0, p}; C=0 and the
    oracle value on a normal inversion / conversion. Each runs under
    T_HANG and the transport is recovered after a timeout. Runs last."""
    c = D.c
    p, n = c["p"], c["n"]
    gx, gy = c["G"]
    sec = f"hang-{curve}/10-F1"
    NOINV = (1, 0)                       # (C, fp_r0): no inverse
    INF = (1, 0, 0)                      # (C, affine_x, affine_y): infinity

    D.modp()
    S.timed(sec, "fp_mod_inv(0) mod p -> C=1, r0=0 (issue #132 guard)",
            lambda: D.unop_r0_c("mod_inv", 0, timeout=T_HANG), NOINV,
            transport=D.t,
            detail={"note": "binary GCD: u=0 stayed even forever"})
    S.timed(sec, "fp_mod_inv(p) mod p -> C=1, r0=0 (u=p==0 mod p)",
            lambda: D.unop_r0_c("mod_inv", p, timeout=T_HANG), NOINV,
            transport=D.t)
    S.timed(sec, "fp_mod_inv(2) mod p -> C=0, oracle value",
            lambda: D.unop_r0_c("mod_inv", 2, timeout=T_INV),
            (0, pow(2, -1, p)), transport=D.t)
    S.timed(sec, "fp_mod_inv(p-1) mod p -> C=0, oracle value",
            lambda: D.unop_r0_c("mod_inv", p - 1, timeout=T_INV),
            (0, pow(p - 1, -1, p)), transport=D.t)

    D.modn()
    S.timed(sec, "fp_mod_inv(0) mod n -> C=1, r0=0 (issue #132 guard)",
            lambda: D.unop_r0_c("mod_inv", 0, timeout=T_HANG), NOINV,
            transport=D.t)
    S.timed(sec, "fp_mod_inv(n) mod n -> C=1, r0=0 (u=n==0 mod n)",
            lambda: D.unop_r0_c("mod_inv", n, timeout=T_HANG), NOINV,
            transport=D.t)
    S.timed(sec, "fp_mod_inv(n-1) mod n -> C=0, oracle value",
            lambda: D.unop_r0_c("mod_inv", n - 1, timeout=T_INV),
            (0, pow(n - 1, -1, n)), transport=D.t)
    D.modp()

    S.timed(sec, "ec_jacobian_to_affine(Z=0) -> C=1, x=y=0 (infinity)",
            lambda: D.j2a(5, 6, 0), INF, transport=D.t,
            detail={"note": "Z=0 is the library's own infinity encoding"})
    S.timed(sec, "ec_jacobian_to_affine(Z=p) -> C=1, x=y=0 (Z==0 mod p)",
            lambda: D.j2a(5, 6, p), INF, transport=D.t)
    S.timed(sec, "ec_jacobian_to_affine(lift(G,3)) -> C=0, G",
            lambda: D.j2a(*lift((gx, gy), 3, p), timeout=T_INV),
            (0, gx, gy), transport=D.t)
    # Post-probe sanity: the transport must still compute correctly.
    S.timed(sec, "post-probe sanity: mod_inv(2) mod p",
            lambda: D.unop_r0("mod_inv", 2), pow(2, -1, p), transport=D.t)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    opts = parse_args(sys.argv[1:], USAGE)
    warn_if_vice_running()
    os.chdir(PROJECT_ROOT)
    extra = opts["extra"]
    rng = random.Random(opts["seed"])
    mode = "full" if opts["full"] else "fast"
    print(f"Mode: {mode}")
    print(f"Random seed: {opts['seed']} (reproduce with --seed {opts['seed']})")
    curves = [cv for cv in ("p256", "p384") if f"--no-{cv}" not in extra]
    for cv in curves:
        self_check(rng, cv, 2)
    print("  affine group law self-check OK (vs cryptography oracle)")

    build_prg()
    required = ["fp_src1", "fp_src2", "fp_dst", "fp_misc", "ec_scalar_ptr",
                "sha384_init", "sha384_update", "sha384_final",
                "sha384_digest", "sha384_msg_buf", "sha2_src", "sha2_len"]
    for cv in curves:
        suffix = "" if cv == "p256" else "_384"
        required += COMB_LABELS[cv] + ["fp_mul" + suffix, "fp_sqr" + suffix]
        required += ["nistcurves_mul_dma_lo", "nistcurves_mul_dma_hi"]
        required += [v for k, v in C[cv].items()
                     if isinstance(v, str) and k not in ("G",)]
    labels = load_labels(required)

    suite = ReplaySuite("prims-adversarial", opts["seed"],
                        only=only_from_args(extra), strict=opts["strict"],
                        record=opts["record"], verbose=opts["verbose"])
    try:
        with Machine() as m:
            transport = m.transport
            if "--no-boot" not in extra:
                suite.note("\n--- boot banking (0; first) ---")
                boot_section(suite, transport)
            if "--no-sha" not in extra:
                suite.note("\n--- SHA-384 (14) ---")
                sha_section(suite, transport, labels, rng, opts["full"])
            for cv in curves:
                D = Drv(transport, labels, cv)
                suite.note(f"\n--- field {cv} (9 + reduce/mul/mul_n/inv) ---")
                field_section(suite, D, cv, rng, opts["full"])
                sqr_edge_section(suite, D, cv,
                                 random.Random(f"{opts['seed']}:sqr:{cv}"))
                suite.note(f"\n--- points {cv} (11, 12, 13) ---")
                point_section(suite, D, cv, rng, opts["full"])
                suite.note(f"\n--- REU register residue {cv} (15) ---")
                reu_residue_section(suite, D, cv,
                                    random.Random(f"{opts['seed']}:reu:{cv}"))
            if "--no-hang" not in extra:
                for cv in curves:
                    suite.note(f"\n--- hang probes {cv} (10, audit F-1; "
                               f"last) ---")
                    hang_section(suite, Drv(transport, labels, cv), cv)
    except Exception as e:
        suite.case("harness", "run to completion", "completed",
                   f"aborted: {e!r}")
    ok = suite.summary(seed=opts["seed"], mode=mode)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
