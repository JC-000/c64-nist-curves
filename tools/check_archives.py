#!/usr/bin/env python3
"""Archive linkability contract ratchet for the c64-nist-curves .a targets.

The five ``make lib*`` archives (Makefile SEGMENTS §6) each ship a documented
subset of the library's objects, so a consumer linking one archive gets a
*known* set of resolvable symbols -- and a *known* set of deliberate gaps.
The most important gap: the trimmed verify archives exclude the Lim-Lee
fixed-base comb, so the packaged verifiers ``ecdsa_verify_256`` /
``ecdsa_verify_384`` (which call ``ec_scalar_mul`` / ``ec_scalar_mul_384``)
are NOT linkable from those archives alone -- see issue #60 and API.md §8.4.1.

This script is a *ratchet*: it pins that contract so it cannot silently drift.
For each archive it checks two things against the documented ``KNOWN_EXTERNAL``
allowlist below:

  (a) Import/export closure sweep (od65). Every import of every object in the
      archive's object set must be exported somewhere within that same set,
      OR appear on the archive's allowlist. A NEW unresolved import that is
      not on the allowlist fails the ratchet (a real regression). An allowlist
      entry that is now satisfied within the set also fails (the gap closed --
      update the docs and shrink the allowlist).

  (b) ld65 dummy-link smoke tests. A small table of supported entry points
      per archive is assembled with ca65 and linked against the built
      archive. A supported entry point must link clean; a documented consumer
      gap (an entry point the archive deliberately does not provide, e.g.
      reu_mul_init in the onchip archives) must fail on unresolved symbols
      that all appear in CONSUMER_GAPS -- a table separate from the closure
      allowlist since issue #167, which is what made such a row passable.

The closure sweep is two-directional, which is what makes it a ratchet rather
than a one-way smoke test: reality drifting looser OR tighter than the
documented contract exits non-zero, forcing the docs and this table to move
together. With every allowlist empty the tighter direction (an allowlisted gap
closing) has nothing to examine; the leg says so on every run rather than
printing an OK that reads the same as "checked and fine" (issue #167).

Every leg runs under a crash guard (``run_leg``): an exception in one leg is
recorded as that leg's failure and the run continues, and the run ends with a
count of legs that ran against legs that exist. A leg that raises used to
abort the process and take every later leg with it (issue #167).

Object lists are derived by parsing the Makefile ``ar65 a`` recipe lines
(the single source of truth for archive composition) rather than hardcoded.

Dependencies: python3 stdlib + the cc65 toolchain (od65, ca65, ld65) on PATH.
Requires the archives to be built first (the ``check-archives`` Makefile
target builds them, then runs this). Exit 0 = contract intact, 1 = drift.
"""

import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import functools
from pathlib import Path

MAKE_PROG = "make"  # the make under test: --make, passed $(MAKE) by the Makefile

# --- Leg run log (issue #167 re-review A/B/C) --------------------------------
# Every leg AND sub-leg carries @leg. The wrapper records entry and completion;
# _run_all_legs then requires every decorated function to have been ENTERED,
# so a sub-leg dropped from its caller, a deleted registration (including the
# registry leg's own) or a leg nobody calls fails the run instead of quietly
# shrinking "N of N". leg_registry_check separately scans this file's AST for
# leg-shaped functions that lack the decorator.
LEG_FUNCS = {}
LEG_ENTERED = set()
LEG_COMPLETED = set()
# "Entered" is not "examined" (issue #167 re-review E2): a leg whose first
# statement is `return` was entered, completed, and checked nothing. Each leg
# reports what it examined, in real units, via note_examined(); a completed
# invocation that examined nothing is a zero-examination failure, collected
# here and asserted by _run_all_legs. A leg that may LEGITIMATELY examine
# nothing must be listed in LEGS_MAY_EXAMINE_NONE (ratcheted: a listed leg that
# did examine something fails as stale). Empty today.
LEGS_MAY_EXAMINE_NONE = {}
LEG_EXAMINED = {}          # leg name -> list of per-invocation {unit: count}
LEG_ZERO_EXAMINED = []     # leg names whose invocation examined nothing
_LEG_STACK = []
ARCHIVES_CONTRACTED = set()   # names archive_contract_check was entered for


def note_examined(n, unit):
    """Record that the innermost running leg examined `n` items of `unit`."""
    if _LEG_STACK:
        counts = _LEG_STACK[-1][1]
        counts[unit] = counts.get(unit, 0) + n


def leg(fn):
    LEG_FUNCS[fn.__name__] = fn

    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        LEG_ENTERED.add(fn.__name__)
        counts = {}
        _LEG_STACK.append((fn.__name__, counts))
        try:
            result = fn(*args, **kwargs)
        finally:
            _LEG_STACK.pop()
        LEG_COMPLETED.add(fn.__name__)
        LEG_EXAMINED.setdefault(fn.__name__, []).append(counts)
        if not any(counts.values()):
            LEG_ZERO_EXAMINED.append(fn.__name__)
        return result
    return wrapper


REPO = Path(__file__).resolve().parent.parent
# The build directories the Makefile was run with. make exports a command-line
# `BUILD_DIR=` / `LIB_DIR=` to its recipes, so `make BUILD_DIR=other
# check-archives` must examine what it just built, not a stale ./build (scrub
# c8-build-1). Relative paths are relative to the repo root, as in make.
BUILD_OVERRIDES = {k: os.environ[k] for k in ("BUILD_DIR", "LIB_DIR")
                   if os.environ.get(k)}
BUILD = REPO / BUILD_OVERRIDES.get("BUILD_DIR", "build")
LIBDIR = (REPO / BUILD_OVERRIDES["LIB_DIR"] if "LIB_DIR" in BUILD_OVERRIDES
          else BUILD / "lib")
MAKEFILE = REPO / "Makefile"

# --- Documented contract: deliberate unresolved externals per archive --------
# Each entry is a gap stated in API.md §8.4.1 / the Makefile banner. Changing
# reality without changing this table (and the docs) trips the ratchet.
# SHA-384 comes from the sibling library c64-sha2, which no archive here
# bundles. Exactly one member needs it, ecdsa384_msg.o (the one-shot
# ecdsa_verify_with_message_384 wrapper), and it needs exactly these names;
# sha2_surface_check pins both facts per member.
SHA2_EXTERNALS = {"sha384_init", "sha384_update", "sha384_final",
                  "sha384_digest", "sha2_src", "sha2_len", "sha512_update"}
KNOWN_EXTERNAL = {
    # The only documented gap is SHA2_EXTERNALS, in the five archives that ship
    # the message wrapper. Every other historical gap is closed: issue #63 fixed the
    # test-trampoline leak (trampoline moved to the never-archived main.s);
    # issue #61 closed the comb gaps: the verify archives ship the
    # -D ECDSA_NO_COMB ecdsa*_nocomb.o variants whose u1*G routes through
    # the variable-base ladder seeded at G, so the packaged verifiers link
    # standalone without points256_comb.o / points384_comb.o.
    "nistcurves.a": set(SHA2_EXTERNALS),
    "nistcurves-p256-verify.a": set(),
    "nistcurves-p384-verify.a": set(),
    "nistcurves-p384-curve.a": set(SHA2_EXTERNALS),
    # FP_ONCHIP_MUL turbo-profile archives (issue #69): same contract as
    # their DMA-table counterparts -- no gaps of their own.
    # The onchip mul_8x8 object exports the shared og_common row generator;
    # each curve object carries its own entry stub, so no cross-curve
    # buffer import exists to allowlist.
    # SPEC §6.3 lib-app-owned: every §8.x primitive is deferred, so the four
    # canonical symbols are unresolved BY DESIGN -- the consumer's own modules
    # provide them. That is the whole point of the configuration, and it is why
    # this archive is the one place a documented gap is correct rather than a
    # regression. §8.1's import-never-stub rule forbids satisfying them with a
    # local stub.
    # SPEC §6.3 lib-app-owned: every §8.x primitive is deferred to the consumer.
    # No archived object imports the four canonical ENTRY symbols: the only
    # in-archive caller of ct_mul_8x8 was reu_mul_init.o (excluded under
    # SHARED_REU_MUL_INIT), the fetch has no callers at all, and sqtab_init /
    # reu_mul_tables_init are called only from the never-archived main.s.
    # poly_prod_lo/hi WERE unresolved here from issue #123 until issue #155.
    # #123 moved the §8.3 product cells inside the deferral gate, correctly:
    # they are the canonical body's output interface, so a deferring runtime
    # caller must read the PROVIDER's cells. That still holds for og_common
    # under FP_ONCHIP_MUL, which calls the deferred body for real.
    # What did NOT hold was fp256.o/fp384.o importing them: fp_sqr's diagonal
    # pass only ever used them as two bytes of local scratch, write-then-read
    # within three instructions, never as the §8.3 product channel. That
    # borrow made every field-op link pull mul_8x8.o and, with it, the
    # displaceable bare sqtab_lo/sqtab_hi -- issue #155's §6.1 collision.
    # The curves now carry their own fp_diag_lo/_hi (data_p256.s) and
    # fp384_diag_lo/_hi (data_p384.s), so this archive resolves closed and an
    # APP_OWNED consumer owes two fewer definitions than before.
    "nistcurves-app-owned.a": set(SHA2_EXTERNALS),
    "nistcurves-onchip.a": set(SHA2_EXTERNALS),
    "nistcurves-p256-verify-onchip.a": set(),
    "nistcurves-p384-verify-onchip.a": set(),
    "nistcurves-p384-curve-onchip.a": set(SHA2_EXTERNALS),
    # P-256 comb archives (issue #117): the comb-calling ecdsa256.o plus
    # points256_comb.o / data_p256_limlee.o, link-complete in both profiles.
    "nistcurves-p256-comb.a": set(),
    "nistcurves-p256-comb-onchip.a": set(),
}

# --- SPEC §8.2 provider pins (issue #81) -------------------------------------
# The reu_mul provider (reu_mul_init / reu_mul_tables_init, src/reu_mul_init.s)
# must be PRESENT in every default-profile REU-consuming archive (API.md §3
# makes the boot call mandatory, and lib_manifest.o's §8.0 ownership claim
# $0002 must be backed by a shipped body) and ABSENT from the
# FP_ONCHIP_MUL archives (the profile never builds or
# reads the REU multiply table; verify-onchip archives are advertised as
# containing zero REU DMA code, API.md §8.4.2). Both directions ratchet.
REU_MUL_PROVIDER_SYMS = {"reu_mul_init", "reu_mul_tables_init"}

# --- SPEC §8.3 provider surface (issue #123) ---------------------------------
# The canonical body's caller-facing surface: entry, the two SMC bake sites a
# caller patches `a` into, and the 16-bit product cells the body writes. A
# §8.3-owning archive must export all five (og_common and any deferring
# sibling resolve against them); a deferring build must NOT re-export any --
# a re-export collides with the real provider at link. Enumerated explicitly
# upstream by the in-flight §8.3-surface SPEC PR.
CT_MUL_PROVIDER_SYMS = {"ct_mul_8x8", "smc_sum_a_imm", "smc_diff_a_imm",
                        "poly_prod_lo", "poly_prod_hi"}

# --- SPEC §1/§5/§8.4 manifest-surface pins (issue #86) -----------------------
# Every archive carries lib_version.o + lib_manifest.o + precalc_manifest.o
# (Makefile LIB_CORE_OBJS / LIB_CORE_ONCHIP_OBJS), so the consumer-facing
# manifest surface is uniform across all of them and ratchets here.
#
# Library-PREFIXED forms are canonical since contract v0.7.0 (lib-contract
# #43): the bare LIB_VERSION_* / LIB_PRECALC_* families are byte-identical
# across every adopter, so a consumer linking two sibling libraries and
# importing both manifests hits `ld65: Duplicate external identifier`. The
# bare forms stay emitted by default for back-compat and are suppressed
# build-wide with `ca65 -D LIB_NO_BARE_EXPORTS=1`. Their once-scheduled removal
# at contract v1.0 was deferred by contract 1.0.0 to a future MAJOR (SPEC §1;
# §8.4 schedules none). Pinning the prefixed set guards against a regression that
# drops the fifth "NISTCURVES" LIB_PRECALC_TABLE argument or reverts
# src/lib_version.s to bare-only.
MANIFEST_VERSION_SYMS = {
    "LIB_NISTCURVES_VERSION_MAJOR",
    "LIB_NISTCURVES_VERSION_MINOR",
    "LIB_NISTCURVES_VERSION_PATCH",
    "LIB_NISTCURVES_ABI_VERSION",
}
# §5 + §8.0 v0.5.0: the ownership mask and its required companion consumes
# mask. Shipping PRIMITIVES without CONSUMES leaves a consumer unable to
# tell "deferring consumer" (needs a provider in the link) from
# "non-consumer" (needs none) -- the exact ambiguity lib-contract #44 was
# filed against, with this library's own $0005-vs-$0005 pair as the
# demonstrator.
MANIFEST_SHARED_SYMS = {
    "LIB_NISTCURVES_SHARED_PRIMITIVES",
    "LIB_NISTCURVES_SHARED_CONSUMES",
}
MANIFEST_SYMS = MANIFEST_VERSION_SYMS | MANIFEST_SHARED_SYMS

def _precalc_syms(*names):
    """Both the prefixed and the deprecated bare triple, for each table."""
    return {
        f"LIB{p}_PRECALC_{n}_{f}"
        for n in names
        for p in ("", "_NISTCURVES")
        for f in ("SIZE", "REGION", "SHARED")
    }


# §8.4 reu_mul precalc row. Gated out under FP_ONCHIP_MUL (issue #78) -- the
# profile never builds or reads an REU multiply table, so an onchip archive
# that advertised the row would be describing a table it does not have. This
# mirrors the REU_MUL_PROVIDER_SYMS direction at the manifest layer.
PRECALC_REU_MUL_SYMS = _precalc_syms("reu_mul")

# The remaining rows, split so each archive can pin exactly the tables it
# carries (issue #90). Before that the minimal-variant archives each
# enumerated 2-3 tables they do not contain. The SHA-384 rows are c64-sha2's;
# sha2_surface_check pins their absence from every archive here.
PRECALC_SQTAB_SYMS = _precalc_syms("sqtab")
# Split per curve (issue #117): the P-256 comb archives carry the p256 row
# and must NOT advertise the 24 KB p384 table they lack.
PRECALC_COMB_P256_SYMS = _precalc_syms("lim_lee_comb_p256")
PRECALC_COMB_P384_SYMS = _precalc_syms("lim_lee_comb_p384")
PRECALC_COMB_SYMS = PRECALC_COMB_P256_SYMS | PRECALC_COMB_P384_SYMS

# --- §8.2 placement equates must stay unexported (issue #82) -----------------
# LIB_SHARED_REU_MUL_BANK / _OFFSET / _BANKS_USED are consumer-supplied
# placement values: .ifndef-guarded and overridden with `ca65 -D`, exactly like
# §8.1's LIB_SHARED_SQTAB_BASE. Exporting them puts unprefixed names into the
# link namespace, and every §8.2 consumer defines the same three -- so a
# consumer linking two REU adopters gets `Duplicate external identifier`.
# Reproduced against c64-x25519 v0.10.1, the pair c64-https ships.
# Pinned absent from every archive; the bare names must not come back. If the
# contract later publishes them, it will be in the prefixed
# LIB_NISTCURVES_SHARED_REU_MUL_* form, which this pin does not block.
# --- §8.2 prefixed OUTPUT counterparts (contract v0.8.5) ---------------------
# The other half of the v0.8.5 ruling: each §8.2-consuming library MUST export
# library-prefixed outputs whose values are the values its code reads, so a
# consumer can assert co-linked libraries agree on placement. Pinned present in
# every archive that consumes §8.2 -- i.e. every default-profile archive with
# field arithmetic. The onchip archives export them too (reu_config.o ships in
# them and the header imports them ungated); their claim mask,
# LIB_NISTCURVES_REU_BANKS_USED, is what says no mul bank is used. Nothing here
# pins presence or absence on onchip.
REU_OUTPUT_SYMS = {
    "LIB_NISTCURVES_SHARED_REU_MUL_BANK",
    "LIB_NISTCURVES_SHARED_REU_MUL_OFFSET",
    "LIB_NISTCURVES_SHARED_REU_MUL_BANKS_USED",
}

# §8.1 prefixed OUTPUT (v0.16.0): the sqtab base the archive's code reads.
# §8.1 forbids exporting LIB_SHARED_SQTAB_BASE and sqtab_lo/_hi; the prefixed
# counterpart is how a consumer verifies its own derivation agrees (the §8.2
# LIB_NISTCURVES_SHARED_REU_MUL_* precedent, SPEC.md:389). Exported wherever
# mul_8x8.s carries code that reads the table -- every field archive but the
# fully-deferring app-owned one -- and nowhere else.
SQTAB_OUTPUT_SYMS = {"LIB_NISTCURVES_SHARED_SQTAB_BASE"}

REU_PLACEMENT_SYMS = {
    "LIB_SHARED_REU_MUL_BANK",
    "LIB_SHARED_REU_MUL_OFFSET",
    "LIB_SHARED_REU_MUL_BANKS_USED",
}

# --- RFC 6979 self-test vector pins (issue #91) ------------------------------
# curve256.s / curve384.s used to carry 384 B of RFC 6979 self-test vectors in
# the same translation units as the curve parameters, so ld65's whole-member
# pull shipped them into 7 of 9 consumer archives. Nothing referenced them --
# zero importers across every built object, and the test suites take their
# expected values from the oracle and tools/vectors/, never from on-chip
# constants -- so issue #91 deleted them outright rather than relocating them.
# Pinned absent from every archive so a future edit cannot reintroduce dead
# data into the consumer surface the way the originals did.
TESTVEC_SYMS = {
    "ecdsa_test_privkey", "ecdsa_test_k", "ecdsa_test_hash",
    "ecdsa_test_r", "ecdsa_test_s", "ecdsa_test_pubx", "ecdsa_test_puby",
    "ecdsa_test_2gx", "ecdsa_test_2gy",
    "ecdsa_test_2gx_384", "ecdsa_test_2gy_384",
}

# --- Zero-page claim pins (issues #88 / #90) ---------------------------------
# Each archive exports only the slots its own objects .importzp; everything
# else must NOT ship in it. Zero page is the scarcest resource on a 6502 -- on
# a C64 with BASIC and KERNAL live the genuinely free bytes number in the low
# tens -- so exporting the whole-library set against a real need of 15 can
# make a consumer's collision check reject an integration that would have fit.
# Both directions ratchet: the slots an archive's objects import must be
# present (it cannot link without them) and the rest absent.
#
# The field/point layer plus an ecdsa*_nocomb verifier -- what every curve
# archive has in common (9 slots, 15 B).
ZP_VERIFY_SYMS = {
    "fp_src1", "fp_src2", "fp_dst", "fp_misc",
    "fp_carry", "fp_mul_i", "fp_mul_j",
    "ec_scalar_ptr", "zp_ptr2", "nistcurves_zp_ptr2",
}
# Used only by points256_comb.o / points384_comb.o. Split per curve (issue
# #117): zp_ptr1 is the anchor-copy pointer both ec_precompute_* bodies use,
# but zp_tmp1/zp_tmp2 belong to sm384w_calc_reu_offset alone -- the P-256
# comb archives import zp_ptr1 and must not export the two temps.
ZP_COMB_P256_SYMS = {"zp_ptr1", "nistcurves_zp_ptr1"}
ZP_COMB_P384_ONLY_SYMS = {"zp_tmp1", "zp_tmp2",
                          "nistcurves_zp_tmp1", "nistcurves_zp_tmp2"}
ZP_COMB_SYMS = ZP_COMB_P256_SYMS | ZP_COMB_P384_ONLY_SYMS
# Default profile: 12 slots, 19 B.
ZP_DEFAULT_SYMS = ZP_VERIFY_SYMS | ZP_COMB_SYMS
# proc_port, fp_loop, and poly_i/poly_j/poly_carry/poly_tmp are deliberately
# absent from every set above: issue #90 established that no archived object
# references any of them and removed their definitions from zp_config.s
# (proc_port survives as a local equate in the never-archived main.s).

# --- §5 manifest VALUE pins (issues #88 / #90) -------------------------------
# Each archive's §5 equates must describe THAT archive, not the library as a
# whole. Every load-bearing value is pinned:
#
#   ZP_USAGE_BYTES     over-claiming can push a consumer's collision check into
#                      rejecting an integration that would have fit; under-
#                      claiming lets it place a variable in a byte the library
#                      silently clobbers mid-operation
#   REU_BANKS_USED     over-claiming makes a consumer reserve banks it could
#                      have used for something else
#   RESIDENT_BYTES     over-claiming fails the §5 fit check closed against a
#                      region the archive would actually have fit in
#   COLD_BYTES         mis-states how much the consumer can page-overlay
#   SHARED_PRIMITIVES  over-claiming trips a co-linked sibling's §8.0
#                      disjointness assert on a valid composition
#   SHARED_CONSUMES    over-claiming makes the v0.5.0 coverage assert demand a
#                      provider the link has no use for
#
# RESIDENT_BYTES / COLD_BYTES for the curve archives were previously left
# unpinned because they carried whole-library figures pending issue #90; that
# re-derivation has now landed, so they ratchet here like everything else.
# Values are the per-variant measurement: ZP by variant only (the profile does
# not change which ZP scratch the field layer uses), REU banks and COLD by
# variant AND profile (the onchip archives ship no reu_mul table and no
# reu_mul_init body), RESIDENT by variant only (one figure covering the larger
# of each default/onchip pair).
MANIFEST_VALUES = {
    "nistcurves.a": {
        "LIB_NISTCURVES_ZP_USAGE_BYTES": 19,
        "LIB_NISTCURVES_REU_BANKS_USED": 0x07,
        "LIB_NISTCURVES_RESIDENT_BYTES": 17050,
        "LIB_NISTCURVES_COLD_BYTES": 1850,
        "LIB_NISTCURVES_SHARED_PRIMITIVES": 0x0007,
        "LIB_NISTCURVES_SHARED_CONSUMES": 0x0007,
    },
    "nistcurves-onchip.a": {
        "LIB_NISTCURVES_ZP_USAGE_BYTES": 19,
        "LIB_NISTCURVES_REU_BANKS_USED": 0x04,
        "LIB_NISTCURVES_RESIDENT_BYTES": 17050,
        "LIB_NISTCURVES_COLD_BYTES": 1650,
        "LIB_NISTCURVES_SHARED_PRIMITIVES": 0x0005,
        "LIB_NISTCURVES_SHARED_CONSUMES": 0x0005,
    },
    "nistcurves-p256-verify.a": {
        "LIB_NISTCURVES_ZP_USAGE_BYTES": 15,
        "LIB_NISTCURVES_REU_BANKS_USED": 0x03,
        "LIB_NISTCURVES_RESIDENT_BYTES": 7800,
        "LIB_NISTCURVES_COLD_BYTES": 440,
        "LIB_NISTCURVES_SHARED_PRIMITIVES": 0x0007,
        "LIB_NISTCURVES_SHARED_CONSUMES": 0x0007,
    },
    "nistcurves-p256-verify-onchip.a": {
        "LIB_NISTCURVES_ZP_USAGE_BYTES": 15,
        "LIB_NISTCURVES_REU_BANKS_USED": 0x00,
        "LIB_NISTCURVES_RESIDENT_BYTES": 7800,
        "LIB_NISTCURVES_COLD_BYTES": 250,
        "LIB_NISTCURVES_SHARED_PRIMITIVES": 0x0005,
        "LIB_NISTCURVES_SHARED_CONSUMES": 0x0005,
    },
    "nistcurves-p384-verify.a": {
        "LIB_NISTCURVES_ZP_USAGE_BYTES": 15,
        "LIB_NISTCURVES_REU_BANKS_USED": 0x03,
        "LIB_NISTCURVES_RESIDENT_BYTES": 8500,
        "LIB_NISTCURVES_COLD_BYTES": 440,
        "LIB_NISTCURVES_SHARED_PRIMITIVES": 0x0007,
        "LIB_NISTCURVES_SHARED_CONSUMES": 0x0007,
    },
    "nistcurves-p384-verify-onchip.a": {
        "LIB_NISTCURVES_ZP_USAGE_BYTES": 15,
        "LIB_NISTCURVES_REU_BANKS_USED": 0x00,
        "LIB_NISTCURVES_RESIDENT_BYTES": 8500,
        "LIB_NISTCURVES_COLD_BYTES": 250,
        "LIB_NISTCURVES_SHARED_PRIMITIVES": 0x0005,
        "LIB_NISTCURVES_SHARED_CONSUMES": 0x0005,
    },
    "nistcurves-p384-curve.a": {
        "LIB_NISTCURVES_ZP_USAGE_BYTES": 15,
        "LIB_NISTCURVES_REU_BANKS_USED": 0x03,
        "LIB_NISTCURVES_RESIDENT_BYTES": 8550,
        "LIB_NISTCURVES_COLD_BYTES": 440,
        "LIB_NISTCURVES_SHARED_PRIMITIVES": 0x0007,
        "LIB_NISTCURVES_SHARED_CONSUMES": 0x0007,
    },
    "nistcurves-p384-curve-onchip.a": {
        "LIB_NISTCURVES_ZP_USAGE_BYTES": 15,
        "LIB_NISTCURVES_REU_BANKS_USED": 0x00,
        "LIB_NISTCURVES_RESIDENT_BYTES": 8550,
        "LIB_NISTCURVES_COLD_BYTES": 250,
        "LIB_NISTCURVES_SHARED_PRIMITIVES": 0x0005,
        "LIB_NISTCURVES_SHARED_CONSUMES": 0x0005,
    },
    "nistcurves-app-owned.a": {
        "LIB_NISTCURVES_ZP_USAGE_BYTES": 19,
        # Deferring the §8 primitives changes ownership, not what is read or
        # placed: banks/RESIDENT are the full arm's; COLD is its (safe-
        # direction) upper bound, the archive's own cold set measuring 1406.
        "LIB_NISTCURVES_REU_BANKS_USED": 0x07,
        "LIB_NISTCURVES_RESIDENT_BYTES": 17050,
        "LIB_NISTCURVES_COLD_BYTES": 1850,
        "LIB_NISTCURVES_SHARED_PRIMITIVES": 0x0000,
        "LIB_NISTCURVES_SHARED_CONSUMES": 0x0007,
    },
    # P-256 comb archives (issue #117). REU banks: the comb bank $02 is
    # claimed in BOTH profiles (ec_precompute_256 populates it, the comb
    # evaluate loop DMA-fetches from it); onchip drops only the mul-table
    # banks. RESIDENT is variant-shared (measured 8048 DMA / 8232 onchip);
    # COLD splits per profile (the 186 B reu_mul_init delta).
    "nistcurves-p256-comb.a": {
        "LIB_NISTCURVES_ZP_USAGE_BYTES": 17,
        "LIB_NISTCURVES_REU_BANKS_USED": 0x07,
        "LIB_NISTCURVES_RESIDENT_BYTES": 8300,
        "LIB_NISTCURVES_COLD_BYTES": 1060,
        "LIB_NISTCURVES_SHARED_PRIMITIVES": 0x0007,
        "LIB_NISTCURVES_SHARED_CONSUMES": 0x0007,
    },
    "nistcurves-p256-comb-onchip.a": {
        "LIB_NISTCURVES_ZP_USAGE_BYTES": 17,
        "LIB_NISTCURVES_REU_BANKS_USED": 0x04,
        "LIB_NISTCURVES_RESIDENT_BYTES": 8300,
        "LIB_NISTCURVES_COLD_BYTES": 870,
        "LIB_NISTCURVES_SHARED_PRIMITIVES": 0x0005,
        "LIB_NISTCURVES_SHARED_CONSUMES": 0x0005,
    },
}

# Per-archive precalc row sets, straight from what each archive contains:
# the comb rows only where points*_comb.o ships (the two full archives), the
# reu_mul row only in the DMA profile. Pinning both directions is what regression-tests the issue #90 bug
# class -- a future edit that re-broadens a gate would otherwise stay green.
PRECALC_FULL = PRECALC_SQTAB_SYMS | PRECALC_COMB_SYMS
PRECALC_VERIFY = PRECALC_SQTAB_SYMS
PRECALC_CURVE = PRECALC_SQTAB_SYMS

# Documented member exclusions (API.md §8.4): the Lim-Lee comb code + anchor
# RAM and the Fermat-inverse reference ship ONLY in the archives listed here.
# The names are read from the BUILT objects, so a new export of one of these
# TUs is covered without editing a symbol list. Needed because nothing else
# sees an extra member that imports nothing: closure stays clean, its BSS is
# footprint-excluded, and no SMOKE link pulls it.
_FULL_ARCHIVES = ("nistcurves.a", "nistcurves-onchip.a",
                  "nistcurves-app-owned.a")
RESTRICTED_TUS = {
    ("points256_comb", "data_p256_limlee"): _FULL_ARCHIVES + (
        "nistcurves-p256-comb.a", "nistcurves-p256-comb-onchip.a"),
    ("points384_comb", "data_p384_limlee"): _FULL_ARCHIVES,
    ("inv256", "data_p256_invref"): _FULL_ARCHIVES,
}

MUST_EXPORT = {
    "nistcurves.a": (REU_MUL_PROVIDER_SYMS | MANIFEST_SYMS
                     | PRECALC_FULL | PRECALC_REU_MUL_SYMS | ZP_DEFAULT_SYMS | REU_OUTPUT_SYMS),
    "nistcurves-p256-verify.a": (REU_MUL_PROVIDER_SYMS | MANIFEST_SYMS
                                 | PRECALC_VERIFY | PRECALC_REU_MUL_SYMS
                                 | ZP_VERIFY_SYMS | REU_OUTPUT_SYMS),
    "nistcurves-p384-verify.a": (REU_MUL_PROVIDER_SYMS | MANIFEST_SYMS
                                 | PRECALC_VERIFY | PRECALC_REU_MUL_SYMS
                                 | ZP_VERIFY_SYMS | REU_OUTPUT_SYMS),
    "nistcurves-p384-curve.a": (REU_MUL_PROVIDER_SYMS | MANIFEST_SYMS
                                | PRECALC_CURVE | PRECALC_REU_MUL_SYMS
                                | ZP_VERIFY_SYMS | REU_OUTPUT_SYMS),
    "nistcurves-onchip.a": MANIFEST_SYMS | PRECALC_FULL | ZP_DEFAULT_SYMS,
    "nistcurves-p256-verify-onchip.a": MANIFEST_SYMS | PRECALC_VERIFY | ZP_VERIFY_SYMS,
    "nistcurves-p384-verify-onchip.a": MANIFEST_SYMS | PRECALC_VERIFY | ZP_VERIFY_SYMS,
    "nistcurves-p384-curve-onchip.a": (MANIFEST_SYMS | PRECALC_CURVE
                                       | ZP_VERIFY_SYMS),
    "nistcurves-app-owned.a": MANIFEST_SYMS | REU_OUTPUT_SYMS,
    "nistcurves-p256-comb.a": (REU_MUL_PROVIDER_SYMS | MANIFEST_SYMS
                               | PRECALC_SQTAB_SYMS | PRECALC_REU_MUL_SYMS
                               | PRECALC_COMB_P256_SYMS
                               | ZP_VERIFY_SYMS | ZP_COMB_P256_SYMS
                               | REU_OUTPUT_SYMS),
    "nistcurves-p256-comb-onchip.a": (MANIFEST_SYMS | PRECALC_SQTAB_SYMS
                                      | PRECALC_COMB_P256_SYMS
                                      | ZP_VERIFY_SYMS | ZP_COMB_P256_SYMS),
}
MUST_NOT_EXPORT = {
    "nistcurves.a": set() | TESTVEC_SYMS | REU_PLACEMENT_SYMS,
    "nistcurves-p256-verify.a": (PRECALC_COMB_SYMS
                                 | ZP_COMB_SYMS | TESTVEC_SYMS | REU_PLACEMENT_SYMS),
    "nistcurves-p384-verify.a": (PRECALC_COMB_SYMS
                                 | ZP_COMB_SYMS | TESTVEC_SYMS | REU_PLACEMENT_SYMS),
    "nistcurves-p384-curve.a": PRECALC_COMB_SYMS | ZP_COMB_SYMS | TESTVEC_SYMS | REU_PLACEMENT_SYMS,
    "nistcurves-onchip.a": REU_MUL_PROVIDER_SYMS | PRECALC_REU_MUL_SYMS | TESTVEC_SYMS | REU_PLACEMENT_SYMS,
    "nistcurves-p256-verify-onchip.a": (REU_MUL_PROVIDER_SYMS | PRECALC_REU_MUL_SYMS
                                        | PRECALC_COMB_SYMS
                                        | ZP_COMB_SYMS | TESTVEC_SYMS | REU_PLACEMENT_SYMS),
    "nistcurves-p384-verify-onchip.a": (REU_MUL_PROVIDER_SYMS | PRECALC_REU_MUL_SYMS
                                        | PRECALC_COMB_SYMS
                                        | ZP_COMB_SYMS | TESTVEC_SYMS | REU_PLACEMENT_SYMS),
    "nistcurves-p384-curve-onchip.a": (REU_MUL_PROVIDER_SYMS | PRECALC_REU_MUL_SYMS
                                       | PRECALC_COMB_SYMS | ZP_COMB_SYMS | TESTVEC_SYMS | REU_PLACEMENT_SYMS),
    "nistcurves-app-owned.a": REU_MUL_PROVIDER_SYMS | REU_PLACEMENT_SYMS | TESTVEC_SYMS,
    "nistcurves-p256-comb.a": (PRECALC_COMB_P384_SYMS
                               | ZP_COMB_P384_ONLY_SYMS
                               | TESTVEC_SYMS | REU_PLACEMENT_SYMS),
    "nistcurves-p256-comb-onchip.a": (REU_MUL_PROVIDER_SYMS | PRECALC_REU_MUL_SYMS
                                      | PRECALC_COMB_P384_SYMS
                                      | ZP_COMB_P384_ONLY_SYMS
                                      | TESTVEC_SYMS | REU_PLACEMENT_SYMS),
}

# §8.3 provider-surface pins (issue #123): every §8.3-OWNING archive exports
# the five-symbol surface; the deferring app-owned archive must export none of
# it (a re-export collides with the app's provider at link).
for _a in MUST_EXPORT:
    if _a != "nistcurves-app-owned.a":
        MUST_EXPORT[_a] = MUST_EXPORT[_a] | CT_MUL_PROVIDER_SYMS
MUST_NOT_EXPORT["nistcurves-app-owned.a"] = (
    MUST_NOT_EXPORT["nistcurves-app-owned.a"] | CT_MUL_PROVIDER_SYMS)

# §8.1 sqtab-base output: both directions, same split as the §8.3 surface --
# the app-owned arm's mul_8x8 reads no table (every reader is deferred), so
# publishing a base there would be a number no code in the archive reads.
for _a in MUST_EXPORT:
    if _a == "nistcurves-app-owned.a":
        MUST_NOT_EXPORT[_a] = MUST_NOT_EXPORT[_a] | SQTAB_OUTPUT_SYMS
    else:
        MUST_EXPORT[_a] = MUST_EXPORT[_a] | SQTAB_OUTPUT_SYMS

# --- Dummy-link smoke tests: (label, [import symbols], expect_link) ----------
# expect_link True  -> documented as linkable, must link clean.
# expect_link False -> documented as NOT provided by this archive: the link
#                      must fail on unresolved symbols, every one of them
#                      listed in CONSUMER_GAPS[archive] (below).
# Every archive the Makefile builds must have an entry (issue #167: the
# app-owned archive had none and was silently skipped). Until #167 all 36
# rows were True and the False branches were unreachable, because a False
# row's unresolved set had to sit inside KNOWN_EXTERNAL -- the closure
# table -- which made one unpassable; CONSUMER_GAPS decouples them.
SMOKE = {
    "nistcurves.a": [
        ("packaged ecdsa_verify_256", ["ecdsa_verify_256"], True),
        ("packaged ecdsa_verify_384", ["ecdsa_verify_384"], True),
        ("boot init sequence incl. SPEC 8.2 provider (issue #81)",
         ["sqtab_init", "reu_mul_init", "reu_mul_tables_init"], True),
    ],
    "nistcurves-p256-verify.a": [
        ("variable-base building blocks",
         ["ec_scalar_mul_var", "ec_jacobian_to_affine", "fp_mod_inv", "fp_mod_mul"], True),
        ("packaged ecdsa_verify_256 (nocomb variant)", ["ecdsa_verify_256"], True),
        ("boot init sequence incl. SPEC 8.2 provider (issue #81)",
         ["sqtab_init", "reu_mul_init", "reu_mul_tables_init"], True),
    ],
    "nistcurves-p384-verify.a": [
        ("variable-base building blocks",
         ["ec_scalar_mul_var_384", "ec_jacobian_to_affine_384",
          "fp_mod_inv_384", "fp_mod_mul_384"], True),
        ("packaged ecdsa_verify_384 (nocomb variant)", ["ecdsa_verify_384"], True),
        ("boot init sequence incl. SPEC 8.2 provider (issue #81)",
         ["sqtab_init", "reu_mul_init", "reu_mul_tables_init"], True),
    ],
    "nistcurves-p384-curve.a": [
        ("variable-base building blocks",
         ["ec_scalar_mul_var_384", "ec_jacobian_to_affine_384",
          "fp_mod_inv_384", "fp_mod_mul_384"], True),
        ("packaged ecdsa_verify_384 (nocomb variant)", ["ecdsa_verify_384"], True),
        ("boot init sequence incl. SPEC 8.2 provider (issue #81)",
         ["sqtab_init", "reu_mul_init", "reu_mul_tables_init"], True),
    ],
    "nistcurves-onchip.a": [
        ("packaged ecdsa_verify_256", ["ecdsa_verify_256"], True),
        ("packaged ecdsa_verify_384", ["ecdsa_verify_384"], True),
    ],
    "nistcurves-p256-verify-onchip.a": [
        ("variable-base building blocks",
         ["ec_scalar_mul_var", "ec_jacobian_to_affine", "fp_mod_inv", "fp_mod_mul"], True),
        ("packaged ecdsa_verify_256 (nocomb variant)", ["ecdsa_verify_256"], True),
    ],
    "nistcurves-p384-verify-onchip.a": [
        ("variable-base building blocks",
         ["ec_scalar_mul_var_384", "ec_jacobian_to_affine_384",
          "fp_mod_inv_384", "fp_mod_mul_384"], True),
        ("packaged ecdsa_verify_384 (nocomb variant)", ["ecdsa_verify_384"], True),
    ],
    "nistcurves-p384-curve-onchip.a": [
        ("variable-base building blocks",
         ["ec_scalar_mul_var_384", "ec_jacobian_to_affine_384",
          "fp_mod_inv_384", "fp_mod_mul_384"], True),
        ("packaged ecdsa_verify_384 (nocomb variant)", ["ecdsa_verify_384"], True),
    ],
    # P-256 comb archives (issue #117): the comb-fast packaged verifier and
    # the fixed-base machinery it needs must both link -- this is the whole
    # point of the target. The DMA arm also carries the §8.2 boot provider.
    "nistcurves-p256-comb.a": [
        ("packaged ecdsa_verify_256 (comb-fast variant)", ["ecdsa_verify_256"], True),
        ("fixed-base comb machinery",
         ["ec_scalar_mul", "ec_precompute_256"], True),
        ("variable-base building blocks",
         ["ec_scalar_mul_var", "ec_jacobian_to_affine", "fp_mod_inv", "fp_mod_mul"], True),
        ("boot init sequence incl. SPEC 8.2 provider (issue #81)",
         ["sqtab_init", "reu_mul_init", "reu_mul_tables_init"], True),
    ],
    "nistcurves-p256-comb-onchip.a": [
        ("packaged ecdsa_verify_256 (comb-fast variant)", ["ecdsa_verify_256"], True),
        ("fixed-base comb machinery",
         ["ec_scalar_mul", "ec_precompute_256"], True),
        ("variable-base building blocks",
         ["ec_scalar_mul_var", "ec_jacobian_to_affine", "fp_mod_inv", "fp_mod_mul"], True),
    ],
    # SPEC §6.3 APP_OWNED: the field/point/ECDSA surface links from the
    # archive alone; every §8.x primitive is the consumer's (rows below).
    # This archive had NO rows until issue #167, and SMOKE.get() yielded
    # nothing for it without complaint.
    "nistcurves-app-owned.a": [
        ("packaged ecdsa_verify_256", ["ecdsa_verify_256"], True),
        ("packaged ecdsa_verify_384", ["ecdsa_verify_384"], True),
        ("fixed-base comb machinery", ["ec_scalar_mul", "ec_precompute_256"], True),
    ],
}

# --- Documented CONSUMER gaps (issue #167) -----------------------------------
# Entry points a consumer may NOT resolve from an archive, by design. This is
# deliberately separate from KNOWN_EXTERNAL: that table lists names the
# archive's own members import and leave unresolved (a closure property),
# while these are names the archive does not provide at all. Coupling the two
# made an expect_link=False row unpassable -- its unresolved set had to sit
# inside KNOWN_EXTERNAL, which the closure leg then failed as stale.
# Ratcheted both ways in archive_contract_check: a False row may only fail on
# names listed here, and every name listed here must be observed unresolved
# by some False row of that archive.
_ONCHIP_ARCHIVES = ["nistcurves-onchip.a", "nistcurves-p256-verify-onchip.a",
                    "nistcurves-p384-verify-onchip.a",
                    "nistcurves-p384-curve-onchip.a",
                    "nistcurves-p256-comb-onchip.a"]
_REU_MUL_SURFACE = ["reu_mul_init", "reu_mul_tables_init", "reu_fetch_mul_row"]
_FIELD_INIT_SURFACE = ["sqtab_init", "mul_tables_init", "ct_mul_8x8"]
CONSUMER_GAPS = {a: set(_REU_MUL_SURFACE) for a in _ONCHIP_ARCHIVES}
CONSUMER_GAPS["nistcurves-app-owned.a"] = set(_REU_MUL_SURFACE + _FIELD_INIT_SURFACE)
for _a in _ONCHIP_ARCHIVES:
    SMOKE[_a] = SMOKE[_a] + [
        # API.md §8.4.2: "onchip consumers need only sqtab_init".
        ("onchip boot init: sqtab_init only", ["sqtab_init"], True),
        # API.md §8.4.2: "reu_mul_init is deliberately unlinkable from them";
        # mul_8x8.s drops the fetch export under FP_ONCHIP_MUL too.
        ("§8.2 provider + fetch deliberately unlinkable", _REU_MUL_SURFACE, False),
    ]
SMOKE["nistcurves-app-owned.a"] = SMOKE["nistcurves-app-owned.a"] + [
    ("every §8.x primitive deferred to the consumer (§6.3)",
     _REU_MUL_SURFACE + _FIELD_INIT_SURFACE, False),
]

# The message wrapper is unlinkable from any archive ALONE, on exactly the
# c64-sha2 names; sha2_colink_check links it with that library beside it.
for _a, _ext in KNOWN_EXTERNAL.items():
    if _ext:
        CONSUMER_GAPS[_a] = CONSUMER_GAPS.get(_a, set()) | _ext
        SMOKE[_a] = SMOKE[_a] + [
            ("ecdsa_verify_with_message_384 needs c64-sha2",
             ["ecdsa_verify_with_message_384"], False)]

# Minimal ld65 config: ZP + one catch-all region, every LIB_NISTCURVES_*
# segment optional so any archive subset places cleanly.
CONSUMER_CFG = """\
MEMORY {
    ZP:   file = "", start = $0002, size = $00FE, type = rw, define = yes;
    MAIN: file = %O, start = $0801, size = $B000;
}
SEGMENTS {
    ZEROPAGE:                       load = ZP,   type = zp,  optional = yes;
    CODE:                           load = MAIN, type = rw;
    LIB_NISTCURVES_MAIN_CODE:       load = MAIN, type = rw,  optional = yes;
    LIB_NISTCURVES_MUL_CODE:        load = MAIN, type = rw,  optional = yes;
    LIB_NISTCURVES_P256_CODE:       load = MAIN, type = rw,  optional = yes;
    LIB_NISTCURVES_P384_CODE:       load = MAIN, type = rw,  optional = yes;
    LIB_NISTCURVES_MAIN_RODATA:     load = MAIN, type = ro,  optional = yes;
    LIB_NISTCURVES_P256_RODATA:     load = MAIN, type = ro,  optional = yes;
    LIB_NISTCURVES_P384_RODATA:     load = MAIN, type = ro,  optional = yes;
    LIB_NISTCURVES_TABLES:          load = MAIN, type = rw,  align = $100, optional = yes;
    LIB_NISTCURVES_BSS:             load = MAIN, type = rw,  optional = yes;
    LIB_NISTCURVES_P256_BSS:        load = MAIN, type = rw,  optional = yes;
    LIB_NISTCURVES_P256_INVREF_BSS: load = MAIN, type = rw,  optional = yes;
    LIB_NISTCURVES_P256_LIMLEE_BSS: load = MAIN, type = rw,  optional = yes;
    LIB_NISTCURVES_P384_BSS:        load = MAIN, type = rw,  optional = yes;
    LIB_NISTCURVES_P384_DATA_BSS:   load = MAIN, type = rw,  optional = yes;
    LIB_NISTCURVES_P384_LIMLEE_BSS: load = MAIN, type = rw,  optional = yes;
    LIB_NISTCURVES_TEST_BSS:        load = MAIN, type = rw,  optional = yes;
}
"""


def sh(cmd):
    """Run a command, return (returncode, stdout+stderr). The outer make's
    MAKE/MAKEFLAGS/MAKELEVEL are stripped so inner makes start clean."""
    env = {k: v for k, v in os.environ.items()
           if k not in ("MAKE", "MAKEFLAGS", "MAKELEVEL",
                        "BUILD_DIR", "LIB_DIR")}
    p = subprocess.run(cmd, capture_output=True, text=True, env=env)
    return p.returncode, p.stdout + p.stderr


def od65_names(obj, mode):
    """Set of symbol names from od65 --dump-{imports,exports} on one object."""
    _, out = sh(["od65", mode, str(obj)])
    return set(re.findall(r'Name:\s*"([^"]+)"', out))


def od65_value(objs, sym):
    """Exported integer value of `sym`, searched across an archive's objects.

    od65 reads single .o files only -- pointed at a .a it prints
    '(no xo65 object file)' and exits 0 -- so callers pass the archive's
    constituent objects, which is how this tool resolves archives anyway.
    """
    for obj in objs:
        recs = od65_export_records(obj)
        # per Index record: a label export has no Value: line, and a search not
        # bounded to its record returned a LATER symbol's number.
        if isinstance(recs, dict) and sym in recs:
            return recs[sym]
    return None


class _CountMismatch:
    """od65_export_names() read the dump but extraction disagreed with od65's
    declared export Count. Distinct from None ("could not read it at all")."""
    def __repr__(self):
        return "<extraction dropped names vs od65 Count>"


COUNT_MISMATCH = _CountMismatch()


# --- §5 footprint measurement (issue #142) -----------------------------------
# Which segments count as the "code+rodata footprint" §5's RESIDENT/COLD pair
# describes. Stated as an explicit classification rather than a name pattern so
# that a segment added later lands in neither set and trips the unclassified
# failure above -- the accounting stays a decision, not an accident.
#
# Counted: executable code and read-only data.
# Not counted: RW state. §5 scopes both equates to code+rodata, and the manifest
# derivations exclude BSS on the same basis -- LIB_NISTCURVES_TABLES holds the
# two 256-byte REU DMA landing pages, which are RW buffers, not rodata.
FOOTPRINT_SEGMENTS = {
    "LIB_NISTCURVES_MAIN_CODE", "LIB_NISTCURVES_MUL_CODE",
    "LIB_NISTCURVES_P256_CODE", "LIB_NISTCURVES_P384_CODE",
    "LIB_NISTCURVES_MAIN_RODATA", "LIB_NISTCURVES_P256_RODATA",
    "LIB_NISTCURVES_P384_RODATA",
}
FOOTPRINT_EXCLUDED = {
    "LIB_NISTCURVES_TABLES",            # RW: the REU DMA landing pages
    "LIB_NISTCURVES_BSS", "LIB_NISTCURVES_P256_BSS",
    "LIB_NISTCURVES_P256_INVREF_BSS", "LIB_NISTCURVES_P256_LIMLEE_BSS",
    "LIB_NISTCURVES_P384_BSS", "LIB_NISTCURVES_P384_LIMLEE_BSS",
    "LIB_NISTCURVES_P384_DATA_BSS",
    "LIB_NISTCURVES_TEST_BSS",
    # ca65 emits these as zero-length placeholders in every object.
    "CODE", "RODATA", "DATA", "BSS", "ZEROPAGE", "NULL", "LOADADDR",
}

_SEG_RE = re.compile(
    r'Name: *"([^"]+)"\s*\n\s*Flags:\s*\d+\s*\n\s*Size:\s*(\d+)')


# Segments the cfg page-aligns. ld65 inserts 0-255 bytes of padding AHEAD of
# each when it places them. That padding is NOT part of the §5 measurand and is
# deliberately not charged here (issue #161): the draft §5 measurand clause --
# "charge what is inside each segment, and nothing between or before them" --
# scopes it out, because `(-previous_end) mod alignment` is fixed by where the
# CONSUMER places our segments and in what order. Reordering relocates such a
# pad rather than removing it, and only the consumer's own link map has the
# per-segment extents needed to compute it. Charging it billed every consumer
# 255 B they may not spend, in an amount they can derive exactly and we cannot.
#
# The set is still needed: footprint_basis_check() uses it to locate the
# page-aligned segments whose real inter-segment gap it measures as a bounded
# change detector, against INTER_SEGMENT_FILL_BOUND below.
FOOTPRINT_ALIGNED = {"LIB_NISTCURVES_TABLES"}
# Not a budget line. The most fill a single page-aligned segment boundary can
# carry; footprint_basis_check() asserts the measured inter-segment fill stays
# under this so a structural change to the placement shows up as a failure.
INTER_SEGMENT_FILL_BOUND = 255


def measured_code_rodata(mods):
    """Placed code+rodata bytes an archive's members contain.

    The raw sum of the footprint segments' sizes across the archive's member
    objects -- no pre-segment alignment padding is added (see FOOTPRINT_ALIGNED
    above and issue #161).

    §5's measurand is "the placed span ... not the sum of member object sizes",
    and a sum equals the placed span only while no segment takes fragments from
    two objects with alignment between them. That is a property of this tree,
    not a guarantee, so it is verified rather than assumed:
    footprint_basis_check() links for real, reads the ld65 map, and asserts
    `od65 sums == placed sizes` over every segment. That leg is what makes this
    sum-based measurand conformant -- if it goes, so does the basis for this
    function.

    Returns (total, unknown_segment_names). Zero-length segments are ignored --
    ca65 emits placeholders for the default names in every object. Missing
    objects are a hard failure, not a skip: a partially-built tree would
    otherwise measure low and pass.
    """
    total = 0
    unknown = set()
    for m in mods:
        obj = BUILD / (m + ".o")
        if not obj.exists():
            unknown.add(f"<missing object {obj.name}>")
            continue
        dump = sh(["od65", "--dump-segments", str(obj)])[1]
        for seg, size in _SEG_RE.findall(dump):
            size = int(size)
            if size == 0:
                continue
            if seg in FOOTPRINT_SEGMENTS:
                total += size
            elif seg not in FOOTPRINT_EXCLUDED:
                unknown.add(seg)
    return total, unknown


# --- §5 cold set, measured (scrub t4-archives-a-1 / t6-archives-c-3) ---------
# The members / label spans lib_manifest.s's COLD_BYTES block names as cold.
# RESIDENT and COLD are each held against THIS measurement, never against each
# other: `resident < measured - declared_cold` is algebraically the sum check,
# so a RESIDENT/COLD split error passed both.
COLD_WHOLE_MEMBERS = ("mul_8x8", "mul_8x8_appowned", "reu_mul_init", "inv256")
COLD_LABEL_SPANS = {
    # onchip: only sqtab_init is boot-only. The §8.3 cells and body behind it
    # (poly_prod_lo onwards) run on every row: og_common jsr's ct_mul_8x8.
    "mul_8x8_onchip": ("sqtab_init", "poly_prod_lo"),
    "points256_comb": ("ec_precompute_256", "ec_scalar_mul"),
    "points384_comb": ("ec_precompute_384", "ec_scalar_mul_384"),
}


def link_members(mods):
    """(labels, image bytes, {member: [(start, end) of its footprint chunks]})
    for the archive's members, linked whole with CONSUMER_CFG.

    Externals no member defines (c64-sha2's, or the app-owned deferrals) are
    stubbed. Raises on any toolchain failure: no labels means no measurement.
    """
    objs = [BUILD / (m + ".o") for m in mods]
    imports, exports = {}, set()
    for o in objs:
        rc, out = sh(["od65", "--dump-imports", str(o)])
        if rc:
            raise RuntimeError(f"od65 --dump-imports {o.name}: {out.strip()}")
        for asize, name in re.findall(
                r'Address size:\s*0x(\d+)[^\n]*\n\s*Name:\s*"([^"]+)"', out):
            imports[name] = int(asize, 16)
        exports |= od65_names(o, "--dump-exports")
    stub = ""
    for name in sorted(set(imports) - exports):
        if name.startswith("__"):
            continue
        if imports[name] == 1:
            stub += f".exportzp {name}\n{name} = $80\n"
        else:
            stub += f".export {name}\n{name} = $1000\n"
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        (td / "cfg").write_text(CONSUMER_CFG)
        (td / "s.s").write_text(stub)
        rc, out = sh(["ca65", "--cpu", "6502", "-o", str(td / "s.o"),
                      str(td / "s.s")])
        if rc:
            raise RuntimeError(f"cold-set stub does not assemble: {out.strip()}")
        rc, out = sh(["ld65", "-C", str(td / "cfg"), "-Ln", str(td / "l.txt"),
                      "-m", str(td / "map"),
                      "-o", str(td / "o.prg"), str(td / "s.o"),
                      *map(str, objs)])
        if rc:
            raise RuntimeError(f"cold-set link failed: {out.strip()}")
        labels = {n: int(a, 16) for a, n in re.findall(
            r"^al ([0-9A-Fa-f]+) \.(\S+)$", (td / "l.txt").read_text(), re.M)}
        maptext = (td / "map").read_text()
        image = (td / "o.prg").read_bytes()
    try:
        modlist = maptext.split("Modules list:", 1)[1].split("Segment list:", 1)[0]
        seglist = maptext.split("Segment list:", 1)[1].split("Exports list", 1)[0]
    except IndexError:
        raise RuntimeError("cold-set link map is unreadable")
    segstart = {n: int(a, 16) for n, a in re.findall(
        r"^(\w+)\s+([0-9A-F]{6})\s+[0-9A-F]{6}\s+[0-9A-F]{6}", seglist, re.M)}
    chunks, cur = {}, None
    for line in modlist.splitlines():
        head = re.match(r"(\S.*)\.o:\s*$", line)
        if head:
            cur = Path(head.group(1)).name
            continue
        c = re.match(r"\s+(\w+)\s+Offs=([0-9A-F]+)\s+Size=([0-9A-F]+)", line)
        if c and cur and c.group(1) in FOOTPRINT_SEGMENTS and int(c.group(3), 16):
            start = segstart[c.group(1)] + int(c.group(2), 16)
            chunks.setdefault(cur, []).append((start, start + int(c.group(3), 16)))
    return labels, image, chunks


def measured_cold(mods):
    """(bytes, intrusions) of the archive's cold set: whole members plus label
    spans. `intrusions` lists every way resident code reaches into that set,
    which would mean those bytes are not cold at all (ct_mul_8x8 inside the
    onchip span, jsr'd by og_common on every row, left RESIDENT 63 B loose):

      - a jsr/jmp opcode in resident code whose target is a label in a cold
        range (catches the intra-member call). A byte scan, not a
        disassembly, so it fails closed on data that happens to read so;
      - a resident member importing a symbol a cold range of another member
        defines.
    """
    labels, image, chunks = link_members(mods)
    base = 0x0801                       # CONSUMER_CFG's MAIN start
    total, cold = 0, []                 # cold: [(start, end, member)]
    for m in mods:
        if m in COLD_WHOLE_MEMBERS:
            total += measured_code_rodata([m])[0]
            cold.extend((a, b, m) for a, b in chunks.get(m, []))
        elif m in COLD_LABEL_SPANS:
            first, last = COLD_LABEL_SPANS[m]
            if first not in labels or last not in labels or labels[last] <= labels[first]:
                raise RuntimeError(
                    f"cold span {first}..{last} in {m}.o is unreadable "
                    f"({labels.get(first)}..{labels.get(last)})")
            total += labels[last] - labels[first]
            cold.append((labels[first], labels[last], m))

    def cold_at(addr):
        return next((m for a, b, m in cold if a <= addr < b), None)

    # Every name at an address. A cheap local (`@...`) cannot be named from
    # another translation unit, so a byte pattern in one member that spells a
    # transfer to another member's cheap local is taken for operand bytes and
    # not reported. Any other name at the same address keeps the hit.
    # Known limits: a transfer written as a resident symbol plus/minus an
    # offset, or as a hard-coded address, that lands on another member's cheap
    # local is not reported, and no import catches it; and `labels` is keyed
    # by name, so repeated cheap-local names overwrite each other.
    names = {}
    for n, a in sorted(labels.items(), key=lambda kv: (kv[0].startswith("@"), kv)):
        names.setdefault(a, n)
    intrusions, scanned = [], 0
    for m in mods:
        for a, b in chunks.get(m, []):
            for addr in range(a, b - 2):
                if cold_at(addr):
                    continue
                scanned += 1
                op = image[addr - base]
                if op not in (0x20, 0x4C):
                    continue
                target = image[addr - base + 1] | image[addr - base + 2] << 8
                # a real transfer lands on a label; an operand byte that
                # merely reads as $20/$4C mostly does not
                if cold_at(target) and target in names:
                    # non-@ names sort first, so "@" here means only locals
                    if names[target].startswith("@") and cold_at(target) != m:
                        continue
                    intrusions.append(
                        f"{m}.o ${addr:04X} {'jsr' if op == 0x20 else 'jmp'} "
                        f"{names[target]} (cold, in "
                        f"{cold_at(target)}.o)")
    if not scanned:
        raise RuntimeError("cold-set reach scan examined no resident code")
    exported = {m: od65_names(BUILD / (m + ".o"), "--dump-exports")
                for m in {c[2] for c in cold}}
    for m in mods:
        if m in COLD_WHOLE_MEMBERS:
            continue
        for n in sorted(od65_names(BUILD / (m + ".o"), "--dump-imports")):
            for owner, syms in sorted(exported.items()):
                if owner != m and n in syms and cold_at(labels.get(n, -1)):
                    intrusions.append(f"{m}.o imports {n} (cold, in {owner}.o)")
    return total, intrusions


def _makefile_text_and_expand():
    """(joined Makefile text, expand()) -- shared by the archive-member parser
    and the object-rule parser below.

    `expand` resolves simple `$(VAR)` / `${VAR}` references only. A GNU make
    function call (`$(subst ...)`, `$(patsubst ...)`) contains commas and so
    does NOT match the name pattern -- it survives expansion literally, and
    the object-rule parser treats a surviving `$(` as a hard failure rather
    than quietly reading the wrong switches. That is deliberate: the Makefile
    writes its archive member lists and its per-variant `-D` sets out longhand
    for exactly this reason (see the comment above LIB_CORE_APP_OWNED_OBJS),
    and a parser that silently degraded to the default objects would pass an
    archive -- or an arm -- it had never inspected.

    ONE ASYMMETRY, deliberate and currently harmless: `expand` resolves an
    UNKNOWN `$(VAR)` to "" silently, and only `expand_checked` rejects a
    surviving `$(`. That matches make, which also expands an undefined
    variable to nothing, so today the two agree. It stops matching the moment
    the Makefile grows a `define`/`endef` block or an assignment inside a
    conditional -- neither of which the `^NAME =` scan below sees -- and the
    disagreement would again be a silently SHORTER token list. The
    reconciliations downstream (rule heads vs parsed rules, parsed members vs
    `ar65 t`, parsed -D sets vs build/*.o) are what would catch it; this note
    exists so the next reader does not mistake the asymmetry for a guarantee.
    """
    text = _src_text(MAKEFILE)
    joined = re.sub(r"\\\n\s*", " ", text)  # fold backslash continuations

    # `:=`, `?=` and `+=` are matched too. Reading only `NAME =` left every
    # other flavour undefined, and an undefined variable expands to the empty
    # string -- so one character (`OBJS :=`) silently shrank an archive's
    # parsed member list, and the tokens that vanished did not end in `.o`, so
    # nothing downstream noticed. `+=` is accumulated rather than overwritten.
    vars_ = {}
    for m in re.finditer(r"^([A-Za-z_][A-Za-z0-9_]*)\s*(\+?[:?]?=)\s*(.*)$",
                         joined, re.M):
        name, op = m.group(1), m.group(2)
        # make treats an unescaped `#` as a comment, and several assignments
        # here carry a trailing one. Reading it as part of the VALUE injected
        # prose into the expansion of every recipe using the variable.
        val = re.split(r"(?<!\\)#", m.group(3))[0].strip()
        if op == "+=":
            vars_[name] = (vars_.get(name, "") + " " + val).strip()
        else:
            vars_[name] = val

    vars_.update(BUILD_OVERRIDES)   # command line beats the Makefile

    def expand(s, depth=0):
        if depth > 20:
            raise RuntimeError(f"variable expansion too deep: {s!r}")
        out = re.sub(r"\$[({]([A-Za-z_][A-Za-z0-9_]*)[)}]",
                     lambda mm: expand(vars_.get(mm.group(1), ""), depth + 1), s)
        return out

    def expand_checked(s, what):
        """expand(), but a surviving `$(` is a hard failure.

        Without this the degradation is silent AND in the green direction: an
        unexpandable token simply does not end in `.o`, so it drops out of a
        member list and the population shrinks with no diagnostic. Losing one
        equate-only member (nothing imports it) took a gate-owning arm out of
        the sweep while every leg still printed OK."""
        out = expand(s)
        residue = out.replace("$(SRC_DIR)", "").replace("$(BUILD_DIR)", "")
        if "$(" in residue or "${" in residue:
            raise RuntimeError(
                f"{what}: unexpandable make function or unknown variable "
                f"survives expansion, so the parsed token list is a SUBSET of "
                f"the real one: {out!r}")
        return out

    return joined, expand, expand_checked


# Explicit per-object rules: `$(BUILD_DIR)/<obj>.o: $(SRC_DIR)/<tu>.s` with a
# one-line ca65 recipe. An object NOT matched here is built by the catch-all
# pattern rule, i.e. the default arm with no variant define.
#
# The recipe is the WHOLE block of tab-indented lines that follows, with
# blank/comment lines between head and body tolerated. Binding only "the one
# line immediately after the head" made two benign Makefile edits silently
# wrong in the green direction: prepending an `@echo` to a recipe made the
# parser read that line, find no `-D`, and sweep the arm as the DEFAULT arm
# (issue #159's own fixture then passed again); inserting a `# comment` made
# the rule vanish entirely, dropping the arm from the roster.
_OBJ_RULE_RE = re.compile(
    r"^\$[({]BUILD_DIR[)}]/(?P<obj>[A-Za-z0-9_]+)\.o:\s*"
    r"\$[({]SRC_DIR[)}]/(?P<src>[A-Za-z0-9_]+)\.s[^\n]*\n"
    r"(?P<recipe>(?:[ \t]*#[^\n]*\n|[ \t]*\n)*(?:\t[^\n]*\n)+)", re.M)
# Any explicit object rule head at all, used to reconcile what the regex above
# actually matched against what the Makefile actually declares.
#
# This must be INDEPENDENT of _OBJ_RULE_RE in the dimension that matters, or
# it is not a reconciliation at all -- it was sharing the "colon immediately
# after .o" assumption, so `target : deps` (legal GNU make, one space) and
# multi-target heads were missed by BOTH and no mismatch was reported. The arm
# then vanished through shipped_object_arms()'s `rules.get(mod, (mod, ()))`
# fallback. That was loud only by accident: the fallback sets the source stem
# to the OBJECT name, and no such .s file exists -- which stops being true the
# moment any rule has obj == src stem. So: optional whitespace before the
# colon, and every `$(BUILD_DIR)/x.o` target on a possibly-multi-target head.
_OBJ_HEAD_LINE_RE = re.compile(
    r"^(?P<targets>\$[({]BUILD_DIR[)}]/[A-Za-z0-9_]+\.o"
    r"(?:[ \t]+\$[({]BUILD_DIR[)}]/[A-Za-z0-9_]+\.o)*)[ \t]*:(?!=)", re.M)
_OBJ_TARGET_RE = re.compile(r"\$[({]BUILD_DIR[)}]/([A-Za-z0-9_]+)\.o")


def _declared_object_rule_heads(joined):
    """Every object name that appears as an explicit rule target."""
    heads = set()
    for m in _OBJ_HEAD_LINE_RE.finditer(joined):
        heads |= set(_OBJ_TARGET_RE.findall(m.group("targets")))
    return heads


def parse_makefile_object_rules():
    """objname -> (source stem, tuple of ca65 `-D` switches) for every object
    with an explicit rule.

    DERIVED, not restated. The per-variant define sets already live in the
    Makefile -- they are what actually produces `precalc_manifest_p384curve.o` --
    and a second hand-maintained copy here would be a roster that can drift
    from the build it claims to describe. This tree has been burned by exactly
    that twice: BARE_GATED listed none of the bare LIB_PRECALC_* names it was
    supposed to police, and GATE_TUS kept `zp_config` after its aliases moved
    away. A restated table is green about the arms it happens to list; a
    derived one grows the moment the Makefile grows a variant, and an arm that
    disappears from the Makefile disappears from the sweep instead of sitting
    here proving nothing.
    """
    joined, _expand, expand_checked = _makefile_text_and_expand()
    rules = {}
    for m in _OBJ_RULE_RE.finditer(joined):
        obj = m.group("obj")
        recipe = expand_checked(m.group("recipe"), f"object rule for {obj}.o")
        # The switch set must come from the ASSEMBLER line, not from whatever
        # line happened to be first. Requiring exactly one ca65 invocation
        # means an `@echo` preamble, a second assemble, or a rename of the
        # assembler variable fails loudly instead of yielding a wrong -- and
        # always weaker -- arm.
        ca_lines = [ln for ln in recipe.splitlines() if re.search(r"\bca65\b", ln)]
        if len(ca_lines) != 1:
            raise RuntimeError(
                f"object rule for {obj}.o has {len(ca_lines)} ca65 lines in its "
                f"recipe; the arm's -D set cannot be read unambiguously and a "
                f"wrong read is silently the DEFAULT arm: {recipe!r}")
        defines = tuple(re.findall(r"(?<!\S)-D\s*(\S+)", ca_lines[0]))
        rules[obj] = (m.group("src"), defines)
    # RECONCILIATION. Everything above is regex against a hand-written
    # Makefile, and its failure mode is a smaller roster, silently. Every
    # explicit object-rule head the Makefile declares must have been parsed;
    # a head the pattern missed is an arm the sweep would never look at while
    # printing a clean count.
    heads = _declared_object_rule_heads(joined)
    unparsed = sorted(heads - set(rules))
    if unparsed:
        raise RuntimeError(
            f"Makefile declares explicit object rules for {unparsed} that this "
            f"parser did not match (rule head shape changed?). Their arms would "
            f"silently fall back to the default arm or vanish from the sweep.")
    return rules


def shipped_object_arms(archives):
    """objname -> (source stem, defines tuple, [archives shipping it]).

    The population is the objects that actually SHIP, taken from the parsed
    ar65 member lists, so a rule the build no longer uses is not swept, and a
    member with no explicit rule falls back to the pattern rule's default arm.
    """
    rules = parse_makefile_object_rules()
    arms = {}
    for aname, mods in archives.items():
        for mod in mods:
            src, defines = rules.get(mod, (mod, ()))
            arms.setdefault(mod, (src, defines, []))[2].append(aname)
    return {k: (v[0], v[1], sorted(set(v[2]))) for k, v in arms.items()}


def _arm_label(obj, defines, archives_using):
    """One-line identification of an arm: the object, the switches that build
    it, and the archives that ship it. A failure naming only the TU cannot be
    acted on -- every archive but one uses a variant arm."""
    d = " ".join(f"-D {x}" for x in defines) or "(default arm, no -D)"
    return f"{obj}.o [{d}] in {', '.join(archives_using)}"


def parse_makefile_archives():
    """Map archive filename -> [object module names], from the ar65 recipes.

    Parses the Make variable assignments (LIB_*_OBJS, BUILD_DIR) with line
    continuations, then the `ar65 a $(LIB_DIR)/<name>.a <tokens>` lines, and
    expands $(VAR) / $(BUILD_DIR) references down to build/<mod>.o paths.

    Expansion is CHECKED. This parser used to drop anything that failed to
    expand -- an unknown variable became "", a `$(subst ...)` survived
    literally, and either way the token no longer ended in `.o` and simply
    left the member list. The population then shrank silently, which every
    downstream leg reports as a smaller-but-clean count. Losing a single
    equate-only member that nothing imports took a gate-owning arm out of the
    sweep with all twelve archives still reporting OK.
    """
    joined, _expand, expand_checked = _makefile_text_and_expand()

    # Each archive rule is `$(LIB_DIR)/<name>.a: <prereqs>` followed by its
    # recipe. Capture the target name from the rule head and the WHOLE recipe
    # block, then take the object tokens from every `ar65 a $@` line in it.
    #
    # EVERY such line, not the first. `ar65 a` APPENDS -- which is why each
    # recipe does `rm -f $@` first -- so splitting a member list across two
    # `ar65 a` lines is an ordinary, legal Makefile shape that make builds
    # identically. Binding only the first line silently dropped the members on
    # the second: 21 arms -> 20, 72 objects -> 71, every leg still OK, and the
    # gated link rebuilt and linked an archive missing a real member and
    # called it OK. With #159's own fixture also planted, the gated-surface
    # leg printed OK and never named the leak; the run went red only through a
    # neighbouring leg with a wrong diagnosis.
    archives = {}
    rule = re.compile(
        r"^\$[({]LIB_DIR[)}]/(?P<name>\S+\.a):[^\n]*\n"
        r"(?P<recipe>(?:[ \t]*#[^\n]*\n|[ \t]*\n)*(?:\t[^\n]*\n)+)",
        re.M,
    )
    for m in rule.finditer(joined):
        name = m.group("name")
        recipe = m.group("recipe")
        ar_lines = re.findall(r"^\tar65 a \$@ ([^\n]*)$", recipe, re.M)
        if not ar_lines:
            raise RuntimeError(f"archive rule for {name} has no `ar65 a $@` line")
        mods = []
        for raw in ar_lines:
            tokens = expand_checked(raw, f"ar65 recipe for {name}")
            toks = tokens.split()
            # Every token on an ar65 line is an object path. One that is not
            # means the expansion produced something this parser does not
            # understand, and the list it just built is a subset of the real one.
            stray = [t for t in toks if not t.endswith(".o")]
            if stray:
                raise RuntimeError(
                    f"ar65 recipe for {name} has non-object tokens {stray} after "
                    f"expansion; the parsed member list is a SUBSET of the real one")
            mods += [Path(t).stem for t in toks]
        if not mods:
            raise RuntimeError(f"ar65 recipe for {name} parsed to zero members")
        archives[name] = mods
    return archives


def makefile_archive_targets():
    """Names of every `<something>.a` rule target that lands in $(LIB_DIR),
    under any spelling of the directory. Independent of the recipe parser's
    rule pattern, which reads only `$(LIB_DIR)/<name>.a:` heads."""
    joined, expand, _checked = _makefile_text_and_expand()
    libdir = os.path.normpath(expand("$(LIB_DIR)"))
    names = set()
    for m in re.finditer(r"^([^\t#\n][^=\n#]*?):(?![:=])", joined, re.M):
        for tok in expand(m.group(1)).split():
            # (a `$(addprefix ...)` head stays unexpanded; its pieces carry
            # the function's `(` / `,` and are not rule targets)
            if (re.fullmatch(r"[^,()$]+\.a", tok)
                    and os.path.dirname(os.path.normpath(tok)) == libdir):
                names.add(os.path.basename(tok))
    return names


def link_test(archive_path, imports):
    """Assemble a tiny consumer importing `imports`, link vs archive.

    Returns (ok, unresolved_set, raw_output).
    """
    src = ".import " + ", ".join(imports) + "\n.segment \"CODE\"\nentry:\n"
    src += "".join(f"\tjsr {s}\n" for s in imports) + "\trts\n"
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        (td / "cfg").write_text(CONSUMER_CFG)
        (td / "c.s").write_text(src)
        rc, out = sh(["ca65", "--cpu", "6502", "-o", str(td / "c.o"), str(td / "c.s")])
        if rc != 0:
            return False, set(), "ca65 failed:\n" + out
        rc, out = sh(["ld65", "-C", str(td / "cfg"), "-o", str(td / "out.prg"),
                      str(td / "c.o"), str(archive_path)])
        unresolved = set(re.findall(r"Unresolved external '([^']+)'", out))
        return rc == 0, unresolved, out


# --- src/c64.cfg placement invariant (issue #98) -----------------------------
# A `type = bss` segment emits no bytes but still advances the address counter.
# Placed AHEAD of any file-emitting segment in the same memory area, it makes
# the image shorter than its address span, so every following byte loads low by
# that segment's size. ld65 gives no diagnostic when the segment is zero-filled
# -- and zero-filled `.res` is the normal shape for library scratch, so the
# silent case is the common one, not the exotic one.
#
# That shipped for several releases: LIB_NISTCURVES_P384_BSS was `bss` while
# every sibling was `rw`, leaving the PRG 53 bytes short with everything above
# $83C6 loading low. It was benign only because the trailing content happened
# to be zeros and every affected buffer happened to be written before read --
# two properties nothing enforced. Fixed in issue #98; pinned here so the class
# cannot return, since neither ld65 nor a reviewer reliably catches it.
CFG = REPO / "src" / "c64.cfg"


def cfg_bss_before_emitting(path):
    """(segments parsed into MAIN, [(bss segment, emitting one after it)]).

    Entries are split on `;`, as ld65 reads them, so an attribute on a second
    line or written `load=MAIN` is still seen, and keywords match in any case,
    as ld65 reads them. Returns (None, []) when the SEGMENTS block cannot be
    parsed.
    """
    text = _src_text(path)
    text = "\n".join(ln.split("#", 1)[0] for ln in text.splitlines())
    m = re.search(r"^SEGMENTS\s*\{(.*?)\}", text, re.S | re.M | re.I)
    if not m:
        return None, []
    examined = 0
    seen_bss = []
    offenders = []
    for entry in m.group(1).split(";"):
        d = re.match(r"\s*([A-Za-z_]\w*)\s*:(.*)", entry, re.S)
        if not d:
            continue
        name, attrs = d.group(1), d.group(2)
        if not re.search(r"\bload\s*=\s*MAIN\b", attrs, re.I):
            continue
        examined += 1
        if re.search(r"\btype\s*=\s*bss\b", attrs, re.I):
            seen_bss.append(name)
        elif seen_bss:
            # this segment emits bytes and sits after a bss one
            offenders.extend((b, name) for b in seen_bss)
            seen_bss = []
    return examined, offenders


BARE_GATED = {
    # every deprecated bare name the LIB_NO_BARE_EXPORTS gate must suppress
    "zp_tmp1", "zp_tmp2", "zp_ptr1", "zp_ptr2",
    "mul_dma_lo", "mul_dma_hi", "mul_cached_a", "mul_src2_buf",
    # sqtab_lo/sqtab_hi left this roster at v0.16.0: they are no longer
    # gated-but-exported, they are exported by nothing (FORBIDDEN_EXPORTS).
    "LIB_VERSION_MAJOR", "LIB_VERSION_MINOR", "LIB_VERSION_PATCH",
    "LIB_ABI_VERSION",
}
# ...plus the whole bare LIB_PRECALC_<name>_{SIZE,REGION,SHARED} family, which
# the §8.4 macro GENERATES one triple per table and so cannot be enumerated by
# hand. Enumerating it by hand is exactly what went wrong: the roster above
# listed none of the 18 bare LIB_PRECALC_* names precalc_manifest.o exports, so
# gated_surface_check's `names & BARE_GATED` was the empty set for that TU on
# every run from issue #113 until the ungated-ownership sentinel added at issue
# #154 refused to accept it. The leg printed "0 bare names" for a TU it had
# never actually examined. (LIB_NISTCURVES_PRECALC_* is the prefixed form and
# must NOT match -- it does not, the prefix differs from the first character.)
BARE_GATED_RE = re.compile(r"^LIB_PRECALC_")


def bare_gated(names):
    """Subset of `names` that the LIB_NO_BARE_EXPORTS gate is required to
    suppress: the fixed roster plus the generated bare LIB_PRECALC_* family."""
    return {n for n in names if n in BARE_GATED or BARE_GATED_RE.match(n)}
# TUs that OWN at least one deprecated bare name, i.e. whose ungated build
# exports something in BARE_GATED and whose gated build must export none.
#
# `zp_config` is deliberately NOT in this list any more (issue #154): its bare
# aliases moved to `zp_aliases`. Leaving it here would have been the exact
# vacuous-pass trap this file is otherwise careful about -- the leg would have
# gone on printing "0 bare names" for a TU that no longer has any to suppress,
# reporting green whether the gate worked, the split worked, or the file failed
# to build. Membership is now SENTINELLED: each listed TU must export >= 1 bare
# name UNGATED, or the leg fails and says so. `zp_config`'s own obligation --
# it must export no bare name in either configuration -- is asserted by
# zp_alias_audit() below, which has the populated-dump sentinel that makes an
# absence assertion mean something.
GATE_TUS = ["zp_aliases", "mul_aliases", "data_shared",
            "lib_version", "precalc_manifest"]
# `mul_8x8` left this list at issue #155: it owns no bare name any more, the
# two it used to own (sqtab_lo/sqtab_hi) having moved to `sqtab_aliases.s`.
# The sentinel above would fail it as a permanently-green entry -- which is
# the check working, and is how this edit was found rather than remembered.
# `sqtab_aliases` left at v0.16.0, with the file: SPEC §8.1 forbids the
# export outright, so the pair went rather than riding the window. Left in,
# two legs fire -- "are in GATE_TUS but ship in no archive" and "are in
# GATE_TUS but own no displaceable name" (observed). Their absence from
# every archive is forbidden_export_check's job, not this roster's.


# --- R2 exported-vs-summed ZP audit (issue #113, chacha-template method) -----
# Canonical slot table: name -> (address-agnostic) width in bytes. Width truth
# was established by usage audit (issue #90: `sta slot+1` / `lda (slot),y`
# prove 2-byte pointers), not by comments -- the ec_scalar_ptr comment said
# 1 byte for months while the code used 2.
ZP_CANONICAL_WIDTHS = {
    "nistcurves_zp_tmp1": 1, "nistcurves_zp_tmp2": 1,
    "nistcurves_zp_ptr1": 2, "nistcurves_zp_ptr2": 2,
    "fp_src1": 2, "fp_src2": 2, "fp_dst": 2, "fp_misc": 2,
    "fp_carry": 1, "fp_mul_i": 1, "fp_mul_j": 1,
    "ec_scalar_ptr": 2,
}
# Intended §2 bare->canonical alias pairs (the §6.5 gated window). Any OTHER
# name sharing an address with a canonical slot is a defect: an unintended
# alias SHRINKS the address union and can hide a real collision -- the case
# total-only comparison cannot see.
ZP_INTENDED_ALIASES = {
    "zp_tmp1": "nistcurves_zp_tmp1", "zp_tmp2": "nistcurves_zp_tmp2",
    "zp_ptr1": "nistcurves_zp_ptr1", "zp_ptr2": "nistcurves_zp_ptr2",
}
ZP_ARM_OBJECTS = {   # zp_config variant object -> archives sharing that arm
    "zp_config": ["nistcurves.a", "nistcurves-onchip.a", "nistcurves-app-owned.a"],
    "zp_config_p256verify": ["nistcurves-p256-verify.a", "nistcurves-p256-verify-onchip.a"],
    "zp_config_p384verify": ["nistcurves-p384-verify.a", "nistcurves-p384-verify-onchip.a"],
    "zp_config_p384curve": ["nistcurves-p384-curve.a", "nistcurves-p384-curve-onchip.a"],
    "zp_config_p256comb": ["nistcurves-p256-comb.a", "nistcurves-p256-comb-onchip.a"],
}
# ca65 switches selecting each arm, hoisted out of zp_alias_audit so the
# zp_config and zp_aliases builds of an arm are guaranteed to use the same set.
ZP_ARM_DEFINES = {
    "zp_config": [],
    "zp_config_p256verify": ["-D", "LIB_P256_VERIFY_ONLY"],
    "zp_config_p384verify": ["-D", "LIB_P384_VERIFY_ONLY"],
    "zp_config_p384curve": ["-D", "LIB_P384_CURVE_ONLY"],
    "zp_config_p256comb": ["-D", "LIB_P256_COMB_ONLY"],
}
# Issue #154: the alias TU that ships beside each zp_config arm, and the EXACT
# bare set that arm must export. Both halves are asserted -- the negative one
# (no bare name in zp_config*.o) and the positive one (exactly these names in
# zp_aliases*.o) -- because after a TU split an absence assertion alone goes
# green for the wrong reasons: an empty dump satisfies "must not export X"
# trivially, so a build failure, a wrong object path or a dropped archive
# member would all read as success. The positive half is what distinguishes
# "the alias moved" from "the alias vanished", and a vanished alias is a
# removed export -- a §6.5 event we must not commit by accident.
#
# zp_alias_audit additionally requires the union across all arms to be
# non-empty and every alias object to be od65-readable.
ZP_ALIAS_ARMS = {
    "zp_config":            ("zp_aliases",            {"zp_tmp1", "zp_tmp2",
                                                       "zp_ptr1", "zp_ptr2"}),
    "zp_config_p256verify": ("zp_aliases_p256verify", {"zp_ptr2"}),
    "zp_config_p384verify": ("zp_aliases_p384verify", {"zp_ptr2"}),
    "zp_config_p384curve":  ("zp_aliases_p384curve",  {"zp_ptr2"}),
    "zp_config_p256comb":   ("zp_aliases_p256comb",   {"zp_ptr1", "zp_ptr2"}),
}


def _zp_arm_ragged(failures, leg, arm):
    """True (and a recorded, NAMED failure) when `arm` -- taken from
    ZP_ARM_OBJECTS -- is missing from one of the other two ZP rosters.

    The legs that walk ZP_ARM_OBJECTS index the other two by the same key.
    A ragged roster used to raise KeyError there, which aborted the whole run
    ~15 legs before zp_roster_reconciliation_check could name the defect and
    swallowed every leg after it (issue #167). The arm is now reported as
    unaudited by this leg and skipped, the run continues, and the
    reconciliation leg still reports the raggedness in its own words."""
    absent = [r for r, d in (("ZP_ALIAS_ARMS", ZP_ALIAS_ARMS),
                             ("ZP_ARM_DEFINES", ZP_ARM_DEFINES)) if arm not in d]
    if not absent:
        return False
    failures.append(f"{leg} {arm}: arm missing from {absent} -- ragged ZP "
                    "roster, this arm is unaudited by this leg")
    print(f"  ROSTER FAIL {arm}: not in {', '.join(absent)}; "
          "arm skipped by this leg (see ZP roster reconciliation)")
    return True


def od65_zp_exports(obj):
    """name -> address for zeropage-sized exports of one object.
    Sentinel: od65 exits 0 on non-objects, so an unreadable input must fail
    loudly here rather than return an empty (= vacuously passing) set."""
    rc, out = sh(["od65", "--dump-exports", str(obj)])
    if "(no xo65 object file)" in out or rc:
        return None
    got, name = {}, None
    for block in re.split("\\n(?=\\s+Index:)", out):
        n = re.search(r'Name:\s*"([^"]+)"', block)
        a = re.search(r"Address size:\s*0x01", block)
        v = re.search(r"Value:\s*0x([0-9A-Fa-f]+)", block)
        if n and a and v:
            got[n.group(1)] = int(v.group(1), 16)
    return got


def od65_export_names(obj):
    """Set of export names for one object, or None if the dump is not
    trustworthy. Distinguishes "this object exports nothing" from "od65 could
    not read this", which a bare set() cannot -- and that distinction is the
    whole sentinel: every absence assertion downstream is meaningless over an
    unread dump. The declared Count is cross-checked against the number of
    Name: lines so a truncated dump fails rather than under-reporting."""
    rc, out = sh(["od65", "--dump-exports", str(obj)])
    if rc or "(no xo65 object file)" in out:
        return None                       # unreadable: no dump at all
    m = re.search(r"Exports:\s*\n\s*Count:\s*(\d+)", out)
    if not m:
        return None                       # unreadable: no Count record
    names = set(re.findall(r'Name:\s*"([^"]+)"', out))
    if len(names) != int(m.group(1)):
        # Readable, but the extraction disagrees with od65's own declared
        # Count -- names were dropped. Distinct from "unreadable", and callers
        # conflating the two report a file that assembles fine as one that does
        # not. Sentinel rather than None so they cannot.
        return COUNT_MISMATCH
    return names


def _vfmt(v):
    return "(label)" if v is None else f"{v}"


def od65_export_records(obj):
    """{name: value-or-None} for one object's exports, or None / COUNT_MISMATCH
    on the same terms as od65_export_names().

    Values exist only for constant equates -- a label's address is unresolved
    until link, so od65 prints no Value: line for one. That is precisely the
    class at risk here: the SPEC 1 version and ABI equates, the SPEC 8.4
    precalc triples and the SPEC 3 placement equates are all constants a
    consumer compiles against, and a name-only comparison cannot see one of
    them change value across the gate (issue #158 review finding F3).
    """
    rc, out = sh(["od65", "--dump-exports", str(obj)])
    if rc or "(no xo65 object file)" in out:
        return None
    m = re.search(r"Exports:\s*\n\s*Count:\s*(\d+)", out)
    if not m:
        return None
    recs = {}
    for block in re.split(r"\n\s*Index:", out)[1:]:
        nm = re.search(r'Name:\s*"([^"]+)"', block)
        if not nm:
            continue
        vm = re.search(r"Value:\s*(0x[0-9a-fA-F]+)", block)
        recs[nm.group(1)] = int(vm.group(1), 16) if vm else None
    if len(recs) != int(m.group(1)):
        return COUNT_MISMATCH
    return recs


@leg
def zp_alias_audit(failures):
    """Issue #113 + #154: per variant arm --

    (1) union the exported slot ADDRESSES of zp_config<arm>.o with canonical
        widths and compare against the exported ZP_USAGE_BYTES equate;
    (2) account for every address shared by two exported names -- it must be
        exactly an intended bare->canonical pair;
    (3) §6.1: zp_config<arm>.o must export NO bare `zp_` name at all -- they
        live in zp_aliases<arm>.o since issue #154;
    (4) zp_aliases<arm>.o must export EXACTLY the arm's expected bare set and
        nothing else;
    (5) a LIB_NO_BARE_EXPORTS build of BOTH files must export no bare name,
        with the canonical union unchanged.

    (3) is an absence assertion, so it is sentinelled, and so is (4): (3) only runs once the zp_config dump is confirmed
    populated and carrying canonical slots, (4) fails if od65 cannot read the
    alias object, and the union of alias exports across all arms must be
    non-empty before the leg reports OK. Without that, "no bare names here"
    and "nothing here at all" are the same observation."""
    import tempfile
    print("\n=== R2 ZP audit: exported union vs equate + alias accounting ===")
    alias_seen = set()
    for arm, archives in ZP_ARM_OBJECTS.items():
        if _zp_arm_ragged(failures, "zp-audit", arm):
            continue
        alias_obj, want_bare = ZP_ALIAS_ARMS[arm]
        exports = od65_zp_exports(BUILD / (arm + ".o"))
        if exports is None:
            failures.append(f"zp-audit: cannot read build/{arm}.o")
            print(f"  AUDIT FAIL: build/{arm}.o unreadable")
            continue
        # SENTINEL for the absence leg below: an empty or canonical-free dump
        # would satisfy "exports no bare zp_ name" for the wrong reason.
        if not (set(exports) & set(ZP_CANONICAL_WIDTHS)):
            failures.append(
                f"zp-audit {arm}: build/{arm}.o exports no canonical slot "
                "-- absence assertions over this dump would be vacuous")
            print(f"  AUDIT FAIL {arm}: dump carries no canonical slot; "
                  "refusing to conclude anything from what is missing")
            continue
        bad = False
        note_examined(len(exports), "zp export")
        # (0) PARTITION RECONCILIATION. The sentinel above proves the dump has
        # something in it; this proves we have accounted for ALL of it. Every
        # name in the member must land in exactly one known bucket -- bare
        # alias / prefixed canonical / other importable slot -- and the buckets
        # must sum to od65's own declared export Count (od65_export_names fails
        # closed if they do not). Without it, a name lost by the extraction and
        # a name genuinely absent look identical, and so do "no bare names
        # here" and "nothing examined here".
        allnames = od65_export_names(BUILD / (arm + ".o"))
        if allnames is None:
            failures.append(f"zp-audit {arm}: export dump of build/{arm}.o "
                            "does not reconcile against its declared Count")
            print(f"  AUDIT FAIL {arm}: build/{arm}.o dump truncated or "
                  "unreadable -- every conclusion below would be unfounded")
            continue
        bare_n = {n for n in allnames if n.startswith("zp_")}
        pref_n = {n for n in allnames if n.startswith("nistcurves_")}
        othr_n = allnames - bare_n - pref_n
        unknown = (pref_n | othr_n) - set(ZP_CANONICAL_WIDTHS)
        if unknown:
            failures.append(f"zp-audit {arm}: unaccounted exports {sorted(unknown)}")
            print(f"  AUDIT FAIL {arm}: exports {sorted(unknown)} fall in no "
                  "known bucket -- the partition does not cover the dump")
            bad = True
        if allnames != set(exports):
            # every export must also have been visible to the address audit
            failures.append(
                f"zp-audit {arm}: {sorted(allnames ^ set(exports))} appear in "
                "one dump reading but not the other")
            print(f"  AUDIT FAIL {arm}: address audit saw {len(exports)} of "
                  f"{len(allnames)} exports -- {sorted(allnames ^ set(exports))} "
                  "unexamined")
            bad = True
        if len(bare_n) + len(pref_n) + len(othr_n) != len(allnames):
            failures.append(f"zp-audit {arm}: bucket counts do not sum to the "
                            f"member's {len(allnames)} exports")
            bad = True
        # (3) §6.1 absence leg (issue #154), now that the dump is known good.
        stray = sorted(n for n in exports if n.startswith("zp_"))
        if stray:
            failures.append(f"zp-audit {arm}: zp_config exports bare {stray} "
                            "(§6.1: they belong in src/zp_aliases.s)")
            print(f"  AUDIT FAIL {arm}: build/{arm}.o exports bare {stray} "
                  f"beside {len(exports) - len(stray)} importable slots -- "
                  "the issue #154 defect is back")
            bad = True
        # (4) positive leg: the alias TU must carry EXACTLY this arm's bare set.
        anames = od65_export_names(BUILD / (alias_obj + ".o"))
        if anames is None:
            failures.append(f"zp-audit {arm}: cannot read build/{alias_obj}.o")
            print(f"  AUDIT FAIL {arm}: build/{alias_obj}.o unreadable -- "
                  "the alias half of this arm is unverified")
            bad = True
        else:
            alias_seen |= anames
            notbare = sorted(n for n in anames if n not in ZP_INTENDED_ALIASES)
            if notbare:
                failures.append(f"zp-audit {arm}: {alias_obj}.o exports "
                                f"non-alias {notbare} -- §6.1 requires this TU "
                                "to carry the displaceable names and nothing else")
                print(f"  AUDIT FAIL {arm}: {alias_obj}.o exports {notbare}, "
                      "which are not bare aliases")
                bad = True
            if anames != want_bare:
                missing = sorted(want_bare - anames)
                extra = sorted(anames - want_bare)
                failures.append(
                    f"zp-audit {arm}: {alias_obj}.o exports {sorted(anames)}, "
                    f"want {sorted(want_bare)}")
                print(f"  AUDIT FAIL {arm}: {alias_obj}.o missing {missing}, "
                      f"unexpected {extra}")
                if missing:
                    print("             a dropped alias is a REMOVED EXPORT "
                          "(§6.5 window), not a tidy-up")
                bad = True
        # (2) alias accounting, by address
        by_addr = {}
        for name, addr in exports.items():
            by_addr.setdefault(addr, set()).add(name)
        covered = set()
        for addr, names in sorted(by_addr.items()):
            canon = [n for n in names if n in ZP_CANONICAL_WIDTHS]
            others = names - set(canon)
            if len(canon) != 1:
                failures.append(f"zp-audit {arm}: address ${addr:02x} has canonical set {sorted(canon)}")
                print(f"  AUDIT FAIL {arm}: ${addr:02x} exported by {sorted(names)} -- not exactly one canonical slot")
                bad = True
                continue
            for o in others:
                if ZP_INTENDED_ALIASES.get(o) != canon[0]:
                    failures.append(f"zp-audit {arm}: unintended alias {o} -> {canon[0]} at ${addr:02x}")
                    print(f"  AUDIT FAIL {arm}: '{o}' shares ${addr:02x} with '{canon[0]}' but is not an intended pair")
                    bad = True
            covered |= set(range(addr, addr + ZP_CANONICAL_WIDTHS[canon[0]]))
        # (1) union vs equate, against each archive sharing this arm.
        # A missing equate used to be silently skipped, which made the union
        # -- this leg's own populated-dump evidence -- assert nothing at all
        # for that arm. An arm with no equate to compare against is a failure.
        union = len(covered)
        matched = 0
        for a in archives:
            want = MANIFEST_VALUES.get(a, {}).get("LIB_NISTCURVES_ZP_USAGE_BYTES")
            if want is None:
                continue
            matched += 1
            if want != union:
                failures.append(f"zp-audit {arm}: union {union} != {a} equate {want}")
                print(f"  AUDIT FAIL {arm}: address-union {union} B != {a}'s ZP_USAGE_BYTES {want}")
                bad = True
        if not matched:
            failures.append(f"zp-audit {arm}: no archive pins ZP_USAGE_BYTES "
                            "-- the union was computed and compared to nothing")
            print(f"  AUDIT FAIL {arm}: union {union} B compared against no equate")
            bad = True
        # (5) gated builds of BOTH files: no bare name survives, and the
        # canonical union is unmoved (the gate must not drop a real slot).
        with tempfile.TemporaryDirectory() as td:
            defines = ZP_ARM_DEFINES[arm]
            gobj = Path(td) / "g.o"
            rc, _ = sh(["ca65", "--cpu", "6502", "-D", "LIB_NO_BARE_EXPORTS=1", *defines,
                        "-I", "src", "-o", str(gobj), "src/zp_config.s"])
            g = od65_zp_exports(gobj) if not rc else None
            if g is None:
                failures.append(f"zp-audit {arm}: gated assemble failed")
                bad = True
            else:
                leftover = [n for n in g if n in ZP_INTENDED_ALIASES]
                gunion = set()
                for n, addr in g.items():
                    if n in ZP_CANONICAL_WIDTHS:
                        gunion |= set(range(addr, addr + ZP_CANONICAL_WIDTHS[n]))
                if leftover:
                    failures.append(f"zp-audit {arm}: gated build still exports bare {leftover}")
                    bad = True
                if len(gunion) != union:
                    failures.append(f"zp-audit {arm}: gated union {len(gunion)} != default union {union}")
                    bad = True
            aobj = Path(td) / "ga.o"
            rc, _ = sh(["ca65", "--cpu", "6502", "-D", "LIB_NO_BARE_EXPORTS=1", *defines,
                        "-I", "src", "-o", str(aobj), "src/zp_aliases.s"])
            ga = od65_export_names(aobj) if not rc else None
            if ga is None:
                failures.append(f"zp-audit {arm}: gated zp_aliases assemble failed")
                bad = True
            elif ga:
                failures.append(f"zp-audit {arm}: gated zp_aliases.o still exports {sorted(ga)}")
                bad = True
        if not bad:
            names = len(exports)
            print(f"  {arm:24s} union={union:2d} B  "
                  f"exports={names:2d} = {len(bare_n)} bare + {len(pref_n)} "
                  f"prefixed + {len(othr_n)} other  "
                  f"aliases={len(want_bare)} in {alias_obj}.o  "
                  f"equate match: {', '.join(archives)}")
    # Global sentinel: at least one arm must actually have exported a bare
    # alias. If the split ever leaves every alias object empty, each arm's
    # per-arm comparison could still pass if its expectation were emptied too.
    if not alias_seen:
        failures.append("zp-audit: no arm exported ANY bare alias -- the whole "
                        "alias surface is missing, not merely relocated")
        print("  AUDIT FAIL: not one bare alias found across any arm")
    else:
        print(f"  alias surface present: {sorted(alias_seen)}")


@leg
def zp_alias_link_identity(failures):
    """Issue #154: drive every bare alias through a REAL ld65 link against the
    archive that is supposed to carry it, and require it to resolve to its
    canonical slot's address.

    This is the leg that cannot go vacuous, and it is here because the object
    dumps cannot do this job: `zp_aliases*.o` re-exports each alias as an
    EXPRESSION over an import (`Type: SYM_EQUATE,SYM_EXPR`, no `Value:`), which
    is precisely what makes the two spellings undriftable -- and precisely what
    stops od65 from reporting an address for them. Only the linker knows.

    Three failures are caught in one mechanism:
      * alias missing from the archive  -> ld65 'Unresolved external' (this is
        the check that a dropped member is a removed export, not a tidy-up);
      * alias resolving elsewhere       -> address mismatch;
      * archive not linkable at all     -> non-zero ld65.

    Every arm must expect at least one alias, so no row links an empty probe."""
    import tempfile
    print("\n=== §6.1 bare-alias link identity (issue #154) ===")
    for arm, archives in ZP_ARM_OBJECTS.items():
        if _zp_arm_ragged(failures, "zp-alias link", arm):
            continue
        _, want_bare = ZP_ALIAS_ARMS[arm]
        for name in archives:
            archive = LIBDIR / name
            if not archive.exists():
                failures.append(f"zp-alias link: {name} not built")
                print(f"  LINK FAIL: {name} missing -- run `make lib*` first")
                continue
            if not want_bare:
                failures.append(f"zp-alias link {name}: {arm} expects no alias, "
                                "so the probe would link nothing")
                print(f"  LINK FAIL {name}: empty alias expectation for {arm}")
                continue
            pairs = sorted((b, ZP_INTENDED_ALIASES[b]) for b in want_bare)
            src = "".join(f".importzp {b}\n.importzp {c}\n" for b, c in pairs)
            src += '.segment "CODE"\nentry:\n'
            src += "".join(f"\tlda {b}\n\tlda {c}\n" for b, c in pairs)
            src += "\trts\n"
            with tempfile.TemporaryDirectory() as td:
                td = Path(td)
                (td / "cfg").write_text(CONSUMER_CFG)
                (td / "p.s").write_text(src)
                rc, out = sh(["ca65", "--cpu", "6502", "-o", str(td / "p.o"),
                              str(td / "p.s")])
                if rc:
                    failures.append(f"zp-alias link {name}: probe will not assemble")
                    print(f"  LINK FAIL {name}: probe will not assemble:\n{out}")
                    continue
                rc, out = sh(["ld65", "-C", str(td / "cfg"), "-Ln", str(td / "lbl"),
                              "-o", str(td / "o.prg"), str(td / "p.o"), str(archive)])
                note_examined(len(pairs), "alias link")
                unresolved = set(re.findall(r"Unresolved external '([^']+)'", out))
                if rc:
                    failures.append(f"zp-alias link {name}: link failed "
                                    f"(unresolved {sorted(unresolved)})")
                    print(f"  LINK FAIL {name}: {sorted(unresolved) or out.strip()}")
                    if unresolved & set(ZP_INTENDED_ALIASES):
                        print("             a bare alias no longer resolves from "
                              "this archive: that is a REMOVED EXPORT (§6.5), "
                              "not a relocation")
                    continue
                labels = {sym: int(addr, 16) for addr, sym in re.findall(
                    r"^al\s+([0-9A-Fa-f]+)\s+\.(\S+)",
                    (td / "lbl").read_text(), re.M)}
                bad = False
                shown = []
                for b, c in pairs:
                    if b not in labels or c not in labels:
                        failures.append(f"zp-alias link {name}: {b}/{c} absent "
                                        "from the link map")
                        print(f"  LINK FAIL {name}: {b} or {c} missing from -Ln map")
                        bad = True
                        continue
                    if labels[b] != labels[c]:
                        failures.append(
                            f"zp-alias link {name}: {b}=${labels[b]:02x} != "
                            f"{c}=${labels[c]:02x} -- the alias has DRIFTED")
                        print(f"  LINK FAIL {name}: {b} resolves to "
                              f"${labels[b]:02x}, {c} to ${labels[c]:02x}")
                        bad = True
                    else:
                        shown.append(f"{b}=${labels[b]:02x}")
                if not bad:
                    print(f"  {name:34s} {', '.join(shown)} (each == its canonical slot)")


@leg
def version_identity_check(failures):
    """§1 identity: the VERSION file and the lib_version.o equates MUST agree.
    v0.10.0 shipped self-misreporting as 0.10.1 -- PATCH carried over from the
    previous release because the bump edited MINOR/ABI and a human 'lockstep
    verified' grep never printed the PATCH line. A tag that misstates itself is
    exactly what §1 exists to prevent, so the comparison is now mechanical and
    total: all three components, read from the BUILT object, against the
    VERSION file."""
    print("\n=== §1 version identity (VERSION file vs built equates) ===")
    want = (REPO / "VERSION").read_text().strip().split(".")
    obj = BUILD / "lib_version.o"
    got = []
    for part in ("MAJOR", "MINOR", "PATCH"):
        v = od65_value([obj], "LIB_NISTCURVES_VERSION_" + part)
        got.append("?" if v is None else str(v))
        note_examined(1, "version component")
    if got != want:
        failures.append(f"version identity: VERSION file {'.'.join(want)} != equates {'.'.join(got)}")
        print(f"  IDENTITY FAIL: VERSION file says {'.'.join(want)}, built equates say {'.'.join(got)}")
    else:
        print(f"  identity OK ({'.'.join(got)})")

    # §1 equates under consumer switches. The build above is the default one;
    # lib_version.o is assembled with the consumer's CONTRACT_DEFINES, so an
    # equate gated on a deferral switch vanishes from exactly the archives
    # that consumer links, while every default-build leg stays green. Every
    # subset of SWITCH_UNITS, plus the documented combinations.
    #
    # lib_manifest.o likewise, as an export NAME SET: deferral switches move
    # its values (the §8.0 masks) but no export in src/lib_manifest.s is
    # conditional, so every configuration exports exactly the names
    # MANIFEST_VALUES pins for the full archive.
    #
    # Not swept: a §1 equate gated on a knob VALUE, and the bare
    # LIB_ABI_VERSION alias gated on a switch.
    reference = {s: od65_value([obj], s) for s in sorted(MANIFEST_VERSION_SYMS)}
    sets = []
    for mask in range(1 << len(SWITCH_UNITS)):
        unit_names = [x for i, u in enumerate(SWITCH_UNITS)
                      if mask & (1 << i) for x in u]
        sets.append([a for x in unit_names for a in ("-D", x + "=1")])
    sets += [d.split() for d in SWITCH_COMBOS.values()]
    bad, checked, mchecked = [], 0, 0
    manifest_want = set(MANIFEST_VALUES["nistcurves.a"])
    with tempfile.TemporaryDirectory() as td:
        o = Path(td) / "lib_version.o"
        m = Path(td) / "lib_manifest.o"
        for dargs in sets:
            rc, out = sh(["ca65", "--cpu", "6502", "-I", "src", *dargs,
                          "-o", str(o), "src/lib_version.s"])
            label = " ".join(a for a in dargs if a != "-D") or "(no switch)"
            if rc:
                bad.append(f"[{label}] does not assemble: {out.strip()[:200]}")
                continue
            checked += 1
            note_examined(1, "switch configuration")
            for sym, want_v in reference.items():
                v = od65_value([o], sym)
                if v is None or v != want_v:
                    bad.append(f"[{label}] {sym} = "
                               f"{'not exported' if v is None else v}, "
                               f"default build has {want_v}")
        for dargs in sets:
            rc, out = sh(["ca65", "--cpu", "6502", "-I", "src", *dargs,
                          "-o", str(m), "src/lib_manifest.s"])
            label = " ".join(a for a in dargs if a != "-D") or "(no switch)"
            if rc:
                bad.append(f"[{label}] lib_manifest.s does not assemble: "
                           f"{out.strip()[:200]}")
                continue
            mchecked += 1
            note_examined(1, "manifest switch configuration")
            names = od65_names(m, "--dump-exports")
            for sym in sorted(manifest_want - names):
                bad.append(f"[{label}] lib_manifest.o: {sym} = not exported")
            for sym in sorted(names - manifest_want):
                bad.append(f"[{label}] lib_manifest.o: {sym} exported, not in "
                           "the §5/§8.0 manifest set")
    if (not checked or not mchecked or not manifest_want
            or None in reference.values()):
        failures.append("version identity: the switch sweep had nothing to "
                        "compare")
        print("  IDENTITY FAIL: switch sweep vacuous")
    for b in bad:
        failures.append(f"version identity: {b} (SPEC §1/§5)")
        print(f"  IDENTITY FAIL: {b}")
    if checked and mchecked and not bad:
        print(f"  §1 equates OK under {checked} consumer switch configurations")
        print(f"  manifest export set OK ({len(manifest_want)} names) under "
              f"{mchecked} consumer switch configurations")


@leg
def gated_surface_check(failures, archives):
    """§6.5 window ratchet: a -D LIB_NO_BARE_EXPORTS=1 build of every
    gate-owning TU must export zero deprecated bare names. This is the whole
    point of the rename window -- one ungated .export quietly re-opens the
    #82/#83 collision class for composed consumers, and nothing else checks
    the gated configuration (the default build legitimately exports both
    spellings).

    SWEPT OVER ARMS, NOT TUs (issue #159). Through v0.14.0 this leg assembled
    each GATE_TU once, with `-I src` and no variant define -- the DEFAULT arm.
    But `precalc_manifest.s` and `zp_aliases.s` are built once per variant, and
    every shipped archive but the full one links a variant arm, so the gate's
    behaviour in the arm a real consumer links was unread. Driven red (in the
    SHA-384-only arm this library had until SHA-384 moved to c64-sha2) by
    planting, in src/precalc_manifest.s,

        .ifdef LIB_SHA384_ONLY
        .ifdef LIB_NO_BARE_EXPORTS
        LIB_PRECALC_adversarial_SIZE = 1
        .export LIB_PRECALC_adversarial_SIZE:abs
        .endif
        .endif

    which put a deprecated bare name into that one archive, with
    `make check-archives` exiting 0.

    The arm roster is DERIVED from the Makefile's own per-object recipes (see
    parse_makefile_object_rules) and intersected with the parsed ar65 member
    lists, so it is the population that ships rather than a list maintained
    here. Restating it would reproduce the defect one level up: a hand-written
    roster is green about the arms it happens to name.

    Per-arm, the ungated-ownership sentinel is RELAXED to a per-TU one. An arm
    may legitimately own no bare name at all (the former SHA-384-only alias
    object did not), so requiring every arm to own one would fail a correct
    build. What is still asserted, and is what the sentinel was for,
    is that every roster TU owns at least one bare name in at least one arm,
    that every arm's two dumps were read, and that the ">=" half (survivors
    and their values) holds in every arm including the empty-owning ones.

    The honest limit of that relaxation: within THIS leg, an arm whose ungated
    export set had gone empty passes every assertion, because `owns`,
    `expected`, `dropped`, `gained` and `shifted` are then all empty sets.
    What rules that out is elsewhere -- MUST_EXPORT pins the bare
    LIB_PRECALC_* triples per archive and ZP_ALIAS_ARMS pins the exact
    per-arm alias set, both read from the built build/lib/*.a. That is a real
    cross-leg dependency, so it is written down rather than left implied."""
    import tempfile
    print("\n=== LIB_NO_BARE_EXPORTS gated surface (all shipped variant arms) ===")
    arms = {obj: rec for obj, rec in shipped_object_arms(archives).items()
            if rec[0] in GATE_TUS}
    if not arms:
        failures.append("gated surface: no shipped arm found for any GATE_TU -- "
                        "the sweep would be vacuous")
        print("  GATE FAIL: derived arm roster is empty")
        return
    missing_tus = sorted(set(GATE_TUS) - {rec[0] for rec in arms.values()})
    if missing_tus:
        failures.append(f"gated surface: {missing_tus} are in GATE_TUS but ship "
                        "in no archive -- their gated result binds nothing")
        print(f"  GATE FAIL: roster TUs shipping in no archive: {missing_tus}")
    bad = []
    owned = {}
    lost = {}
    gained = {}
    shifted = {}
    survivors = {}
    with tempfile.TemporaryDirectory() as td:
        for obj in sorted(arms):
            tu, defines, using = arms[obj]
            arm = _arm_label(obj, defines, using)
            dargs = []
            for d in defines:
                dargs += ["-D", d]
            # SENTINEL: assemble the arm UNGATED first. Without a populated
            # ungated dump the leg is an absence assertion over something it
            # never proved was there -- it would print "0 bare names" for an
            # arm that had been emptied, renamed, or had simply failed to
            # build in a way ca65 exited 0 on. Ownership itself is asserted
            # per TU below rather than per arm: an arm may legitimately own
            # none, and failing that would redden a correct build.
            uobj = Path(td) / (obj + "_ungated.o")
            rc, out = sh(["ca65", "--cpu", "6502", *dargs,
                          "-I", "src", "-o", str(uobj), f"src/{tu}.s"])
            if rc:
                failures.append(f"gated surface [{arm}]: does not assemble ungated")
                print(f"  GATE FAIL [{arm}]: does not assemble ungated: "
                      f"{out.splitlines()[0] if out else ''}")
                continue
            # Issue #168: rc and an unreadable dump used to share one None
            # and one message, so an od65 failure on an object ca65 had just
            # built was reported as "does not assemble ungated" -- sending the
            # operator to the wrong tool. Same two-branch split as the gated
            # arm below.
            urecs = od65_export_records(uobj)
            unames = set(urecs) if isinstance(urecs, dict) else urecs
            if unames is COUNT_MISMATCH:
                failures.append(f"gated surface [{arm}]: name extraction "
                                "disagrees with od65's declared export Count; "
                                "the file assembles, the reader is broken")
                print(f"  GATE FAIL [{arm}]: extraction dropped names vs Count")
                continue
            if unames is None:
                failures.append(f"gated surface [{arm}]: ungated dump is unreadable "
                                "(ca65 assembled it; od65 could not read it)")
                print(f"  GATE FAIL [{arm}]: ungated dump unreadable")
                continue
            owns = bare_gated(unames)
            note_examined(1, "shipped arm")
            owned[obj] = sorted(owns)

            gobj = Path(td) / (obj + "_gated.o")
            rc, out = sh(["ca65", "--cpu", "6502", "-D", "LIB_NO_BARE_EXPORTS=1",
                          *dargs, "-I", "src", "-o", str(gobj), f"src/{tu}.s"])
            if rc:
                failures.append(f"gated surface [{arm}]: does not assemble under the gate")
                print(f"  GATE FAIL [{arm}]: does not assemble: {out.splitlines()[0] if out else ''}")
                continue
            # Same trustworthy reader on BOTH sides. The gated dump used to go
            # through od65_names(), which has no Count cross-check -- so a
            # truncated gated dump under-reported, and every assertion below is
            # a set difference that a short read makes LOOK better. Asymmetric
            # extractors are the "diff whose readers break symmetrically and
            # agree" shape; here they would not even break symmetrically.
            grecs = od65_export_records(gobj)
            gnames = set(grecs) if isinstance(grecs, dict) else grecs
            if gnames is COUNT_MISMATCH:
                failures.append(f"gated surface [{arm}]: gated name extraction "
                                "disagrees with od65's declared export Count; "
                                "the file assembles, the reader is broken")
                print(f"  GATE FAIL [{arm}]: gated extraction dropped names vs Count")
                continue
            if gnames is None:
                failures.append(f"gated surface [{arm}]: gated dump is unreadable")
                print(f"  GATE FAIL [{arm}]: gated dump unreadable")
                continue

            leaked = bare_gated(gnames)
            if leaked:
                bad.append((arm, sorted(leaked)))

            # POSITIVE half (issue #158). The assertions above are all
            # absence-shaped: they say the gate removed what it must remove.
            # Nothing said it KEPT what it must keep -- and the prefixed
            # exports are the entire surface a composing consumer imports in
            # this mode, since LIB_NO_BARE_EXPORTS=1 is exactly what a
            # four-library link builds with. Moving a prefixed .export inside
            # the `.ifndef LIB_NO_BARE_EXPORTS` block (fifteen lines away in
            # lib_version.s) deleted LIB_NISTCURVES_VERSION_PATCH from every
            # gated build and BOTH gates stayed green; a consumer would have
            # met it as an ld65 unresolved external.
            #
            # The gate's whole contract, as one equation:
            #     gated exports == ungated exports - names the gate suppresses
            # "<=" is the leak check above; this is ">=". Neither direction
            # alone is the contract.
            # NOTE (review finding F4): `expected` is the roster's
            # COMPLEMENT, so every ungated export not in BARE_GATED is now
            # asserted to survive the gate -- including deprecated spellings
            # not yet on the roster, e.g. mul_8x8's `mul_8x8` (a back-compat
            # alias of ct_mul_8x8) and `sqtab_init` / `mul_tables_init`. When
            # those are gated at the next MAJOR, BARE_GATED must be updated in
            # the SAME commit as the source, or this leg reddens with a
            # message that misdescribes a correct change. Fail-closed, but the
            # diagnostic points the wrong way.
            expected = set(unames) - owns
            survivors[obj] = sorted(expected)
            dropped = expected - gnames
            if dropped:
                lost[arm] = sorted(dropped)
            extra = gnames - set(unames)
            if extra:
                gained[arm] = sorted(extra)

            # Values, not just names (review finding F3). A name-set equation
            # is satisfied by an equate that survives the gate holding a
            # DIFFERENT value -- and a composing consumer compiles against the
            # value. Planting
            #     .ifdef LIB_NO_BARE_EXPORTS / ABI_VERSION = 99 / .else / = 4
            # kept every name in place and passed every leg, while the gated
            # object really did export 99. The SPEC 7 counter that CLAUDE.md
            # calls load-bearing is exported from this very TU.
            for nm in sorted(expected & gnames):
                uv, gv = urecs.get(nm), grecs.get(nm)
                if uv != gv:
                    shifted.setdefault(arm, []).append(
                        f"{nm} {_vfmt(uv)} -> {_vfmt(gv)}")
    for arm, names in bad:
        failures.append(f"gated surface [{arm}]: exports bare {names} under the gate")
        print(f"  GATE FAIL [{arm}]: exports bare names under the gate: {names}")
    for arm, names in lost.items():
        failures.append(f"gated surface [{arm}]: LOSES {names} under the gate -- "
                        "the gate may only suppress deprecated bare names, and "
                        "these are the surface a composing consumer imports")
        print(f"  GATE FAIL [{arm}]: drops non-bare exports under the gate: {names}")
    for arm, names in gained.items():
        failures.append(f"gated surface [{arm}]: GAINS {names} under the gate -- "
                        "the gated build must be a subset of the ungated one")
        print(f"  GATE FAIL [{arm}]: exports names only under the gate: {names}")
    # Completion is keyed off `survivors`, not `owned`. `owned[obj]` is
    # recorded BEFORE the gated assemble, so every skip after that point
    # (gated assemble fails, COUNT_MISMATCH, unreadable dump) leaves `owned`
    # complete for an arm that was never examined under the gate. Keying the
    # banner off it printed "0 under the gate" for an arm whose gated build was
    # never read -- an absence assertion over a dump that does not exist, the
    # exact shape this leg's sentinel exists to prevent, one level up.
    # `survivors[obj]` is assigned only on the path that read both dumps, so it
    # is the honest completion record.
    for arm, entries in shifted.items():
        failures.append(f"gated surface [{arm}]: CHANGES exported values under "
                        f"the gate: {entries} -- the gate may only suppress "
                        "deprecated bare names, never restate a value")
        print(f"  GATE FAIL [{arm}]: exports different values under the gate: {entries}")
    # Per-TU ownership sentinel, aggregated over the TU's arms. Per-arm it
    # would be wrong (some arms legitimately own nothing); dropped entirely it
    # would let a roster entry that owns nothing anywhere sit here reporting a
    # vacuous zero, which is what it caught at issue #154.
    vacuous = []
    for tu in GATE_TUS:
        tu_arms = [o for o in arms if arms[o][0] == tu]
        if tu_arms and not any(owned.get(o) for o in tu_arms):
            vacuous.append(tu)
            failures.append(
                f"gated surface: {tu} owns no bare name in ANY shipped arm "
                f"({sorted(tu_arms)}) -- its gated result proves nothing; drop "
                "it from GATE_TUS or fix the TU")
            print(f"  GATE FAIL: {tu} exports no bare name UNGATED in any arm, "
                  "so '0 bare names under the gate' is vacuous for it")
    if (not bad and not lost and not gained and not shifted
            and len(survivors) == len(arms) and not vacuous and not missing_tus):
        total = sum(len(v) for v in owned.values())
        kept = sum(len(v) for v in survivors.values())
        print(f"  gated surface OK ({len(arms)} shipped arms of {len(GATE_TUS)} "
              f"TUs owning {total} bare names ungated, 0 under the gate; {kept} "
              "non-bare exports kept intact across the gate)")
        for obj in sorted(arms):
            tu, defines, using = arms[obj]
            d = " ".join(f"-D {x}" for x in defines) or "(default)"
            print(f"    {obj:36s} {d}")
            print(f"    {'':36s} suppresses {owned[obj]}")
            print(f"    {'':36s} keeps      {len(survivors[obj])} name(s)")


APP_OWNED_DEFINE_ARGS = ["-D", "SHARED_SQTAB_INIT", "-D", "SHARED_REU_MUL_INIT",
                         "-D", "SHARED_REU_MUL_FETCH", "-D", "SHARED_CT_MUL_8X8"]


@leg
def app_owned_reachability_check(failures):
    """Reachability of APP_OWNED x profile (issue #123). §6.3 was RETIRED at
    contract 1.0.0 and the citations here are history, not a live obligation --
    we keep the check because it caught a real unreachable combination. The full
    deferral define set must ASSEMBLE against both profile arms of
    mul_8x8.s -- the onchip arm shipped for two releases with same-TU
    references (og_common -> ct_mul_8x8 / smc_* / poly_prod) that the gate
    removed without importing, so APP_OWNED x onchip was unreachable and no
    CI target exercised the combination. The onchip deferring object must
    IMPORT the five-symbol §8.3 provider surface and re-export none of it."""
    import tempfile
    print("\n=== APP_OWNED x profile reachability (issue #123; was §6.3) ===")
    with tempfile.TemporaryDirectory() as td:
        for profile_args, label in ([], "dma"), (["-D", "FP_ONCHIP_MUL"], "onchip"):
            obj = Path(td) / f"m8_{label}.o"
            rc, out = sh(["ca65", "--cpu", "6502", *APP_OWNED_DEFINE_ARGS,
                          *profile_args, "-I", "src", "-o", str(obj),
                          "src/mul_8x8.s"])
            if rc:
                failures.append(f"app-owned x {label}: mul_8x8.s does not assemble under full deferral")
                print(f"  REACH FAIL [{label}]: {out.splitlines()[0] if out else 'assemble error'}")
                continue
            imports = od65_names(obj, "--dump-imports")
            exports = od65_names(obj, "--dump-exports")
            note_examined(1, "deferring profile")
            leaked = sorted(exports & CT_MUL_PROVIDER_SYMS)
            if leaked:
                failures.append(f"app-owned x {label}: deferring TU re-exports provider surface {leaked}")
                print(f"  REACH FAIL [{label}]: re-exported provider surface: {leaked}")
                continue
            if label == "onchip":
                missing = sorted(CT_MUL_PROVIDER_SYMS - imports)
                if missing:
                    failures.append(f"app-owned x onchip: og_common's provider-surface imports missing {missing}")
                    print(f"  REACH FAIL [onchip]: provider-surface imports missing: {missing}")
                    continue
            print(f"  reachability OK [{label}] (assembles; surface imported, not re-exported)")


# --- SPEC §6.1 packaging + §3 header-guard leg --------------------------------
#
# The header and example cfg are NOT contract-required: 1.0.0 briefly made
# §6.1 say "Every library MUST provide `make lib`, producing
# build/lib/<shortname>.a PLUS the consumer-facing .inc header and an example
# .cfg" -- and 1.1.1 withdrew it, as a tightening the text cut had carried
# unannounced. We ship both anyway (consumers were transcribing symbols out of
# API.md prose), so what binds is §3's header-import rule, which governs any
# header that exists. Presence alone is a weak pin, so this leg also drives the header the
# way a consumer does, against the SHIPPED copy under build/lib/ rather than
# the source, and asserts BOTH halves of the §3 rule that governs it:
#
#   "Guard the .import with .ifndef iff the defining TU guards the definition,
#    and pair every such guard with an .else branch asserting the override
#    against the library's exported value -- a bare guard alone converts a
#    compile error into silent divergence."
#
# Half one (the .ifndef): a `-D` of a guarded equate must ASSEMBLE against the
# header. Without the guard it is `Symbol already defined`, i.e. the header
# breaks exactly the consumers following the documented override path.
#
# Half two (the .else): a WRONG `-D` must FAIL AT LINK. This is the half that
# makes the leg capable of failing: drop any one `.else` branch from
# src/nistcurves.inc and that symbol's wrong-value row links clean and is
# reported here. Verified by doing it -- see the docstring below.
#
# Each symbol is driven at its REAL archive value (must link) and at that
# value XOR 1 (must not). XOR rather than +1 so the wrong value stays in range
# for the zero-valued offsets and a 16-bit maximum alike.
HEADER_GUARDED_SYMS = [
    # §3 REU placement -- src/reu_config.s guards all five with .ifndef.
    "LIB_NISTCURVES_REU_BANK_MUL",
    "LIB_NISTCURVES_REU_BANK_COMB",
    "LIB_NISTCURVES_REU_OFFSET_COMB_P256",
    "LIB_NISTCURVES_REU_OFFSET_COMB_P384",
    "LIB_NISTCURVES_REU_SETTLE_ITER",
    # §5 aggregate manifest + §8.0 masks -- src/lib_manifest.s guards all six.
    "LIB_NISTCURVES_REU_BANKS_USED",
    "LIB_NISTCURVES_ZP_USAGE_BYTES",
    "LIB_NISTCURVES_RESIDENT_BYTES",
    "LIB_NISTCURVES_COLD_BYTES",
    "LIB_NISTCURVES_SHARED_PRIMITIVES",
    "LIB_NISTCURVES_SHARED_CONSUMES",
]

# Symbols whose defining TU assigns UNCONDITIONALLY. §3 says leave those
# imports bare so a `-D` collides loudly; a guard there would mask a
# deliberate parse-time rejection. Pinned in the opposite direction: a `-D` of
# one of these must FAIL TO ASSEMBLE against the header.
# Each archive and the ca65 switch set it is built with, so the header can be
# driven the way that archive's consumer drives it.
HEADER_ARCHIVE_SWITCHES = {
    "nistcurves.a": [],
    "nistcurves-onchip.a": ["FP_ONCHIP_MUL"],
    "nistcurves-app-owned.a": ["SHARED_SQTAB_INIT", "SHARED_CT_MUL_8X8",
                               "SHARED_REU_MUL_INIT", "SHARED_REU_MUL_FETCH"],
    "nistcurves-p256-verify.a": ["LIB_P256_VERIFY_ONLY"],
    "nistcurves-p256-verify-onchip.a": ["LIB_P256_VERIFY_ONLY", "FP_ONCHIP_MUL"],
    "nistcurves-p384-verify.a": ["LIB_P384_VERIFY_ONLY"],
    "nistcurves-p384-verify-onchip.a": ["LIB_P384_VERIFY_ONLY", "FP_ONCHIP_MUL"],
    "nistcurves-p384-curve.a": ["LIB_P384_CURVE_ONLY"],
    "nistcurves-p384-curve-onchip.a": ["LIB_P384_CURVE_ONLY", "FP_ONCHIP_MUL"],
    "nistcurves-p256-comb.a": ["LIB_P256_COMB_ONLY"],
    "nistcurves-p256-comb-onchip.a": ["LIB_P256_COMB_ONLY", "FP_ONCHIP_MUL"],
}

HEADER_BARE_SYMS = [
    "LIB_NISTCURVES_ABI_VERSION",                # src/lib_version.s:71
    "LIB_NISTCURVES_SHARED_REU_MUL_BANK",        # src/reu_config.s
    "LIB_NISTCURVES_SHARED_SQTAB_BASE",          # src/mul_8x8.s (v0.16.0)
    "LIB_NISTCURVES_PRECALC_sqtab_SIZE",         # src/precalc_table.inc:86
]

# Exports the shipped header deliberately does NOT declare. The header leg
# compares each archive's REAL exports against what the header declares under
# that archive's switch set (scrub t5-archives-b-1: with the population taken
# from the header's own text, a deleted or never-added import was invisible),
# so every export is either declared or listed here, explicitly, one name at a
# time. A new export fails until someone decides which. Ratcheted both ways: a
# listed name no archive exports, or that the header declares, fails as stale.
_HW_CONSTANTS = """cassette_buf chrout cia1_cra cia1_ta_hi cia1_ta_lo color_ram getin
    jiffy_clock reu_addr_ctrl reu_c64_hi reu_c64_lo reu_command reu_len_hi
    reu_len_lo reu_reu_bank reu_reu_hi reu_reu_lo reu_status screen_ram vic_bg
    vic_border vic_ctrl1"""
# Zero-page slots: the header declares none (a consumer `.importzp`s them).
_ZP_SLOTS = """fp_src1 fp_src2 fp_dst fp_misc fp_carry fp_mul_i fp_mul_j
    ec_scalar_ptr zp_ptr1 zp_ptr2 zp_tmp1 zp_tmp2 nistcurves_zp_ptr1
    nistcurves_zp_ptr2 nistcurves_zp_tmp1 nistcurves_zp_tmp2"""
# Library-private code and RW scratch.
_PRIVATE = """og_common og_src_ld nistcurves_reu_wait_cnt fp_diag_lo fp_diag_hi
    fp384_diag_lo fp384_diag_hi fp_sqr_extra fp_sqr_pairs fp_tmp1 fp_rev_buf
    fp_rev_buf_384 fp_inv_u fp_inv_v fp_inv_x1 fp_inv_x2 fp384_inv_u
    fp384_inv_v fp384_inv_x1 fp384_inv_x2 fp384_r1 fp384_r2 fp384_r3
    fp384_red_tmp fp384_tmp1 fp384_tmp2 fp384_tmp3 fp384_tmp4
    ec_t1 ec_t2 ec_t3 ec_t4 ec_t5 ec_t6 ec_jj_tmp ec_sc_byte ec_sc_mask
    ec384_t1 ec384_t2 ec384_t3 ec384_t4 ec384_t5 ec384_t6 ec384_jj_tmp
    ec384_precomp_i ec384_sc_byte ec384_sc_half ec384_sc_mask ec384_sc_nibble
    cm_k cm_k_384 ec_aff2g_256_x ec_aff2g_256_y
    ecdsa_r ecdsa_s ecdsa_h ecdsa_qx ecdsa_qy ecdsa_w ecdsa_u1 ecdsa_u2
    ecdsa_u1_be ecdsa_u2_be ecdsa_u1g_jac
    ecdsa384_r ecdsa384_s ecdsa384_h ecdsa384_qx ecdsa384_qy ecdsa384_w
    ecdsa384_u1 ecdsa384_u2 ecdsa384_u1_be ecdsa384_u2_be ecdsa384_u1g_jac
    ecdsa384_msg_struct_ptr"""
_ANCHORS = " ".join(f"ec_anchor{i}{c}_{xy}" for i in range(1, 9)
                    for c in ("", "_384") for xy in ("x", "y"))
# The deprecated bare precalc triples; the header declares the prefixed forms.
_BARE_PRECALC = " ".join(
    f"LIB_PRECALC_{t}_{f}"
    for t in ("sqtab", "reu_mul", "lim_lee_comb_p256", "lim_lee_comb_p384")
    for f in ("SIZE", "REGION", "SHARED"))
HEADER_INTERNAL_EXPORTS = frozenset(
    " ".join((_HW_CONSTANTS, _ZP_SLOTS, _PRIVATE, _ANCHORS,
              _BARE_PRECALC)).split())

# A consumer TU: includes the shipped header, emits the 2-byte PRG load
# address the example cfg expects, and REFERENCES every name the header
# declares for the switch set in force (header_stub_for).
#
# The reference is load-bearing (issue #170). The header is nothing but
# `.import`s and equates, and ca65 DROPS an import nothing references: the
# stub without references assembled to an object whose only import was
# __LOADADDR__, so linking it "against an archive" pulled zero archive
# members, and a header declaring a symbol no archive exports printed twelve
# `header OK [<archive>]` rows anyway. With every declared name referenced,
# each one survives into the object and ld65 must resolve it from the archive.
HEADER_STUB = """\
.include "nistcurves.inc"

.segment "LOADADDR"
    .import __LOADADDR__
    .word   __LOADADDR__

.segment "CODE"
entry:
    rts
"""

_HDR_IMPORT_RE = re.compile(r"^\s*\.import(?:zp)?\s+(.+)$", re.I)
# Any import-declaring directive ANYWHERE on a line (a label in front, a
# .define body, a macro body). Only the line-start form above is modelled.
_HDR_ANY_IMPORT_RE = re.compile(r"\.(import|importzp)\b", re.I)
# Import-declaring directives the enumeration below does not model. Finding
# one is a failure, not a skip: a name it declares would go unreferenced, and
# an unreferenced import is exactly the vacuity this machinery exists to end.
_HDR_UNMODELLED_RE = re.compile(
    r"\.(global|globalzp|forceimport)\b", re.I)
# Macros allowed to contain an import, and why. Ratcheted both ways by
# header_declared_imports: an import inside any OTHER macro (or a .define)
# fails, and an entry here whose macro no longer exists or no longer imports
# fails too. NISTCURVES_PIN_OVERRIDE's `.import sym` sits in a private .scope
# and is referenced by the macro's own link-time assert, so ca65 keeps it and
# the guard rows drive it with a real -D; it needs no stub reference.
# Value: the ONLY import line the macro body may contain, whitespace-normalised
# (issue #170 re-review D: allowlisting the whole body let a second
# `.import bogus` inside the macro's .scope pass unexamined).
HEADER_IMPORT_MACROS_ALLOWED = {
    "NISTCURVES_PIN_OVERRIDE": ".import sym",
}


def header_declared_imports(td, incdir, defines):
    """The names `incdir/nistcurves.inc` .imports under `defines`, as ca65
    itself decides them -- not as a regex over every conditional arm guesses.

    An instrumented copy of the header gets a `.out` after each line-start
    `.import`/`.importzp`. ca65 executes a `.out` only in an ACTIVE
    conditional arm, so the printed names are exactly the ones this switch
    set declares.

    Any import this model cannot see is UNMODELLED and fails the caller
    (issue #170 review M3): an import not at line start (`lbl: .import x`), one
    inside a `.define` body, one inside any macro but the allowlisted
    NISTCURVES_PIN_OVERRIDE, and .global/.globalzp/.forceimport.

    Returns (declared, text_names, unmodelled, rc, out): `declared` is None
    when the instrumented copy does not assemble (the caller then reports the
    real header's own assemble error), `text_names` is every name any arm
    could declare, `unmodelled` lists what this does not handle.
    """
    text = _src_text(Path(incdir) / "nistcurves.inc")
    out_lines, text_names, unmodelled = [], set(), []
    macro = None
    macro_imports = []
    macros_importing = set()
    for ln in text.splitlines():
        out_lines.append(ln)
        code = ln.split(";", 1)[0]
        mm = re.match(r"^\s*\.macro\s+(\w+)", code, re.I)
        if mm:
            macro, macro_imports = mm.group(1), []
            continue
        if re.match(r"^\s*\.endmacro\b", code, re.I):
            allowed = HEADER_IMPORT_MACROS_ALLOWED.get(macro)
            if allowed is not None and macro_imports:
                macros_importing.add(macro)
                if macro_imports != [allowed]:
                    unmodelled.append(
                        f"macro {macro} may contain exactly one import line, "
                        f"'{allowed}'; found {macro_imports}")
            macro = None
            continue
        if macro is not None:
            if _HDR_ANY_IMPORT_RE.search(code) or _HDR_UNMODELLED_RE.search(code):
                if macro in HEADER_IMPORT_MACROS_ALLOWED:
                    macro_imports.append(" ".join(code.split()))
                else:
                    unmodelled.append(f"import inside macro {macro}: {ln.strip()}")
            continue
        if _HDR_UNMODELLED_RE.search(code):
            unmodelled.append(ln.strip())
            continue
        if re.match(r"^\s*\.define\b", code, re.I) and _HDR_ANY_IMPORT_RE.search(code):
            unmodelled.append(f"import inside .define: {ln.strip()}")
            continue
        m = _HDR_IMPORT_RE.match(code)
        if not m:
            if _HDR_ANY_IMPORT_RE.search(code):
                unmodelled.append(f"import not at line start: {ln.strip()}")
            continue
        for n in m.group(1).split(","):
            n = n.split(":", 1)[0].strip()
            if n:
                text_names.add(n)
                out_lines.append(f'.out "NCHDRIMPORT {n}"')
    for mac in sorted(set(HEADER_IMPORT_MACROS_ALLOWED) - macros_importing):
        unmodelled.append(f"HEADER_IMPORT_MACROS_ALLOWED names {mac}, which "
                          "imports nothing in the header -- shrink the table")
    idir = Path(td) / "hdr_instr"
    idir.mkdir(exist_ok=True)
    (idir / "nistcurves.inc").write_text("\n".join(out_lines) + "\n", encoding="latin-1")
    src = idir / "enum.s"
    src.write_text('.include "nistcurves.inc"\n')
    rc, out = sh(["ca65", "--cpu", "6502", *defines, "-I", str(idir),
                  "-o", str(idir / "enum.o"), str(src)])
    if rc:
        return None, text_names, unmodelled, rc, out
    declared = set(re.findall(r"^NCHDRIMPORT (\S+)\s*$", out, re.M))
    return declared, text_names, unmodelled, rc, out


def header_stub_for(declared):
    """HEADER_STUB plus one `.dword` per declared name, so ca65 keeps every
    import and ld65 has to resolve each one. `.dword` because several declared
    equates exceed 16 bits (the 128 KB reu_mul precalc SIZE, for one)."""
    refs = "".join(f"    .dword {n}\n" for n in sorted(declared))
    return (HEADER_STUB
            + "\n; issue #170: reference every declared import so none is dropped\n"
            + refs)


def _ld65_warnings(out):
    """ld65 warning lines, path-stripped so they read the same every run.
    Every one fails a header row: a consumer build referencing the name gets
    the same warning. (There was a one-entry known-warning table for the far
    reu_mul SIZE; the header now imports it far under .p816, issue #170
    review item 6, and the table is gone.)"""
    return [re.sub(r"/\S*/", "", ln.strip())
            for ln in (out or "").splitlines() if "Warning:" in ln]


def referencing_header_stub(td, incdir, defines):
    """(stub_text, probe_err, declared) for the header under `defines`.

    stub_text is None when the instrumented copy does not assemble (the
    caller assembles the plain stub to surface the REAL header's error).
    probe_err is a string when the probe cannot vouch for a result built from
    this stub: unmodelled import forms, or an empty declared set. Shared by the
    header leg and the gated-link leg so neither can fall back silently to
    the non-referencing stub (issue #170 review item 5)."""
    declared, _, unmodelled, _, eout = header_declared_imports(td, incdir, defines)
    if declared is None:
        return None, None, None
    if unmodelled:
        return None, (f"header uses import forms this probe does not "
                      f"reference: {unmodelled}"), declared
    if not declared:
        return None, ("header declares no import under this switch set -- a "
                      "link would bind nothing"), declared
    return header_stub_for(declared), None, declared


def _header_link(td, incdir, cfg, archive, defines, labels=None):
    """Assemble the referencing header stub (+ defines) against `incdir`,
    link vs `archive`.

    Returns (asm_rc, asm_out, link_rc, link_out, probe_err); link_* are
    (None, "") when the assemble failed. `probe_err` is a string when the
    probe itself cannot vouch for its result -- an unmodelled import
    directive, an empty declared set, or a declared name ca65 still dropped --
    and None otherwise. A caller must treat a non-None probe_err as a failure
    in its own right, never as "assembles/links fine".
    """
    stub, perr, declared = referencing_header_stub(td, incdir, defines)
    src = td / "hdr_consumer.s"
    obj = td / "hdr_consumer.o"
    if stub is None and perr is None:
        # The instrumented copy failed, so the real one will too (the bare-
        # import rows rely on exactly that). Report the REAL header's error.
        src.write_text(HEADER_STUB)
        arc, aout = sh(["ca65", "--cpu", "6502", *defines, "-I", str(incdir),
                        "-o", str(obj), str(src)])
        if arc == 0:
            return arc, aout, None, "", (
                "the instrumented header copy failed to assemble while the "
                "real one assembled -- the import enumeration is broken")
        return arc, aout, None, "", None
    if perr:
        return 0, "", None, "", perr
    src.write_text(stub)
    arc, aout = sh(["ca65", "--cpu", "6502", *defines, "-I", str(incdir),
                    "-o", str(obj), str(src)])
    if arc != 0:
        return arc, aout, None, "", None
    kept = od65_names(obj, "--dump-imports")
    dropped = sorted(declared - kept)
    if dropped:
        return arc, aout, None, "", (f"ca65 dropped declared imports {dropped} "
                                     "-- the link would not resolve them")
    # The message wrapper's c64-sha2 names come from a stand-in, and only for
    # the archives that ship the wrapper. The header itself must not declare
    # one of them, or the stand-in would vouch for it.
    foreign = sorted(declared & SHA2_EXTERNALS)
    if foreign:
        return arc, aout, None, "", (f"header declares c64-sha2 names {foreign}")
    extra = ([str(sha2_standin(td))]
             if Path(archive).name in SHA2_WRAPPER_ARCHIVES else [])
    ln = ["-Ln", str(labels)] if labels else []
    lrc, lout = sh(["ld65", "-C", str(cfg), *ln,
                    "-o", str(td / "hdr_consumer.prg"),
                    str(obj), *extra, str(archive)])
    return arc, aout, lrc, lout, None


@leg
def packaging_check(failures, archives):
    """SPEC §6.1 packaging artifacts + SPEC §3 header-import guard rule.

    NEGATIVE-TEST PROVENANCE. This leg was confirmed capable of failing by
    deleting the `.else` branch of the LIB_NISTCURVES_REU_BANK_COMB guard in
    src/nistcurves.inc (leaving the bare `.ifndef` guard), rebuilding, and
    re-running: the wrong-value row for that symbol linked clean and the leg
    reported

        GUARD FAIL [LIB_NISTCURVES_REU_BANK_COMB]: wrong -D value linked
        clean -- the .else assert is missing or does not compare against the
        archive

    A second confirmation removed the `.ifndef` entirely (bare `.import`),
    which trips the other direction: the matching-value row fails to assemble
    with `Symbol 'LIB_NISTCURVES_REU_BANK_COMB' is already defined`.
    """
    print("\n=== §6.1 consumer packaging + §3 header guards ===")

    src_inc = REPO / "src" / "nistcurves.inc"
    src_cfg = REPO / "cfg" / "nistcurves-example.cfg"
    shipped_inc = LIBDIR / "nistcurves.inc"
    shipped_cfg = LIBDIR / "cfg" / "nistcurves-example.cfg"
    src_sqb = REPO / "src" / "nistcurves_sqtab_base.inc"
    shipped_sqb = LIBDIR / "nistcurves_sqtab_base.inc"
    archive = LIBDIR / "nistcurves.a"

    # (1) `make lib` produced all three artifacts, and the shipped header/cfg
    # are byte-identical to the in-tree sources (a stale copy in build/lib is
    # exactly the drift this pin exists to catch).
    ok = True
    for label, p in (("archive", archive), ("header", shipped_inc),
                     ("example cfg", shipped_cfg),
                     ("sqtab base include", shipped_sqb)):
        if not p.exists():
            failures.append(f"packaging: `make lib` did not produce the {label} ({p})")
            print(f"  PACKAGING FAIL: missing {label}: {p}")
            ok = False
    for label, s, d in (("header", src_inc, shipped_inc),
                        ("example cfg", src_cfg, shipped_cfg),
                        ("sqtab base include", src_sqb, shipped_sqb)):
        if s.exists() and d.exists() and s.read_bytes() != d.read_bytes():
            failures.append(f"packaging: shipped {label} differs from {s}")
            print(f"  PACKAGING FAIL: build/lib copy of the {label} is stale")
            ok = False
    # (1a) Every shipped file is in this library's filename namespace. A
    # consumer vendoring two libraries puts both build/lib directories on its
    # include and library paths, so a shipped name another library also ships
    # resolves to whichever path comes first, silently, and neither library's
    # own build can see it. v0.16.0's first cut shipped `sqtab_base.inc`,
    # which c64-mlkem also ships (default $9000) and c64-https vendors both
    # (c64-lib-contract review of #183, item 2).
    # The shipped set is what the MAKEFILE ships -- every archive it declares
    # plus $(LIB_PACKAGING) -- not whatever build/lib happens to hold: a
    # listing of the directory failed on a stale file a removed rule left
    # behind (review R4, mutant N reverted without `make clean`) and could
    # not see a rule that ships to elsewhere. A naming failure is recorded
    # and the leg CONTINUES: returning here hid every sub-check below.
    _j, _e, expand_checked = _makefile_text_and_expand()
    try:
        pkg = expand_checked("$(LIB_PACKAGING)", "LIB_PACKAGING").split()
    except RuntimeError as e:
        pkg = []
        failures.append(f"packaging: {e}")
    # Compare normalised absolute paths, not string prefixes: an entry is
    # spelled however BUILD_DIR was (absolute, `./bd`, a trailing slash).
    libdir = os.path.normpath(LIBDIR)
    libdir_rel = os.path.relpath(libdir, REPO)
    placed = {p: os.path.normpath(os.path.join(REPO, p)) for p in pkg}
    outside = [p for p in pkg if not placed[p].startswith(libdir + os.sep)]
    shipped = sorted(set(archives) | {
        p if p in outside else os.path.relpath(placed[p], libdir) for p in pkg})
    note_examined(len(shipped), "shipped file")
    foreign = [p for p in shipped if not Path(p).name.startswith("nistcurves")]
    naming_ok = True
    if not pkg or not archives:
        failures.append(f"packaging: the Makefile declares {len(archives)} "
                        f"archives and LIB_PACKAGING {pkg!r} -- the namespace "
                        "check examined nothing")
        print("  PACKAGING FAIL: empty shipped set")
        naming_ok = False
    if outside:
        failures.append(f"packaging: LIB_PACKAGING ships {outside} outside "
                        f"{libdir_rel}/")
        print(f"  PACKAGING FAIL: shipped outside {libdir_rel}/: {outside}")
        naming_ok = False
    if foreign:
        failures.append(f"packaging: the Makefile ships {foreign}, outside the "
                        "`nistcurves*` filename namespace -- a sibling library "
                        "shipping the same name shadows it on a shared -I path")
        print(f"  PACKAGING FAIL: unprefixed shipped file(s) {foreign}")
        naming_ok = False
    if naming_ok:
        print(f"  naming OK (all {len(shipped)} files the Makefile ships -- "
              f"{len(archives)} archives + LIB_PACKAGING -- are `nistcurves*`)")
    if not ok:
        return
    print("  artifacts OK (.a + .inc + nistcurves_sqtab_base.inc + example "
          ".cfg, shipped copies match src/)")

    # (1b) nistcurves_sqtab_base.inc is self-contained from build/lib alone (v0.16.0).
    # With the bare sqtab_lo/sqtab_hi exports gone (SPEC §8.1), deriving them
    # in the consumer's own TU is the ONLY way to obtain them, and
    # nistcurves.inc tells consumers to do it with this include. So assemble
    # exactly that, with -I pointing at build/lib and nowhere else, and check
    # the derived value both at the shipped default and under a -D override.
    # The default is not restated here: it is parsed from src/nistcurves_sqtab_base.inc,
    # which (1) has just proved byte-identical to the shipped copy.
    mdef = re.search(r"LIB_SHARED_SQTAB_BASE\s*=\s*\$([0-9a-fA-F]+)",
                     _src_text(src_sqb))
    sqb_ok = mdef is not None
    if not mdef:
        failures.append("packaging: cannot parse the default out of "
                        "src/nistcurves_sqtab_base.inc -- the derivation probe would "
                        "compare against nothing")
        print("  SQTAB INC FAIL: default unparsed")
    # Failures here do not end the leg: the header rows below are independent
    # of this file, and returning early would hide their result.
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        rows = ((int(mdef.group(1), 16), []),
                (0xA000, ["-D", "LIB_SHARED_SQTAB_BASE=0xA000"])) if mdef else ()
        for want, dargs in rows:
            (td / "d.s").write_text(
                '.include "nistcurves_sqtab_base.inc"\n'
                "sqtab_lo = LIB_SHARED_SQTAB_BASE\n"
                "sqtab_hi = LIB_SHARED_SQTAB_BASE + $0200\n"
                f".assert sqtab_lo = ${want:04X}, error, \"derived sqtab_lo\"\n"
                f".assert sqtab_hi = ${want + 0x200:04X}, error, \"derived sqtab_hi\"\n")
            rc, out = sh(["ca65", "--cpu", "6502", "-I", str(LIBDIR), *dargs,
                          "-o", str(td / "d.o"), str(td / "d.s")])
            note_examined(1, "sqtab derivation probe")
            if rc:
                failures.append(f"packaging: deriving sqtab_lo from the shipped "
                                f"nistcurves_sqtab_base.inc {dargs or '(default)'} failed: "
                                f"{out.strip()[:200]}")
                print(f"  SQTAB INC FAIL {dargs or '(default)'}: {out.strip()[:200]}")
                sqb_ok = False
    if sqb_ok:
        print("  nistcurves_sqtab_base.inc OK (consumer derivation from build/lib alone: "
              "default and -D override both land where asserted)")

    # (2) Every LIB_NISTCURVES_* segment the sources emit must be mapped by the
    # example cfg. A consumer copies that SEGMENTS block; an unmapped segment
    # is a hard ld65 error for them and a silently-rotted example for us.
    emitted = set()
    for s in sorted((REPO / "src").glob("*.s")):
        emitted |= set(re.findall(r'\.segment\s+"(LIB_NISTCURVES_[A-Z0-9_]+)"',
                                  _src_text(s)))
    cfg_text = _src_text(src_cfg)
    m = re.search(r"^SEGMENTS\s*\{(.*?)^\}", cfg_text, re.S | re.M)
    mapped = set(re.findall(r"^\s*(LIB_NISTCURVES_[A-Z0-9_]+)\s*:",
                            m.group(1) if m else "", re.M))
    unmapped = sorted(emitted - mapped)
    if unmapped:
        failures.append(f"packaging: example cfg does not map {unmapped}")
        print(f"  CFG FAIL: segments emitted by src/*.s but absent from the example cfg: {unmapped}")
    else:
        print(f"  cfg segment coverage OK ({len(emitted)} LIB_NISTCURVES_* segments mapped)")

    # (3) SPEC §4 load-bearing attributes must travel with the example cfg,
    # not just with src/c64.cfg -- the example is the file consumers copy.
    for seg, attr in (("LIB_SHA2_SHA512_TABLES", r"align\s*=\s*\$100"),
                      ("LIB_NISTCURVES_TABLES", r"align\s*=\s*\$100"),
                      ("LIB_NISTCURVES_TABLES", r"type\s*=\s*rw"),
                      ("LIB_NISTCURVES_MUL_CODE", r"type\s*=\s*rw"),
                      ("LIB_NISTCURVES_P256_CODE", r"type\s*=\s*rw"),
                      ("LIB_NISTCURVES_P384_CODE", r"type\s*=\s*rw")):
        line = re.search(rf"^\s*{seg}\s*:(.*)$", cfg_text, re.M)
        if not line or not re.search(attr, line.group(1)):
            failures.append(f"packaging: example cfg {seg} is missing `{attr}`")
            print(f"  CFG FAIL: {seg} lacks the load-bearing attribute {attr}")
    print("  cfg §4 load-bearing attributes OK (align/rw declared where they matter)")

    # (4) + (5) drive the shipped header the way a consumer does.
    full_mods = archives.get("nistcurves.a", [])
    obj_paths = [BUILD / (mo + ".o") for mo in full_mods]

    with tempfile.TemporaryDirectory() as td:
        td = Path(td)

        # Population sentinel for the per-archive rows below: every name the
        # header could declare, and which of them some archive row actually
        # drives. A name no row drives is unproven by this leg, and is listed
        # every run rather than silently left out (issue #170).
        _, all_names, unmodelled, _, _ = header_declared_imports(td, LIBDIR, [])
        if unmodelled:
            failures.append(f"header: import directives the probe does not "
                            f"model: {unmodelled}")
            print(f"  HEADER FAIL: unmodelled import directives {unmodelled}")
        driven = set()
        all_exports, all_declared = set(), set()

        arc, aout, lrc, lout, perr = _header_link(td, LIBDIR, src_cfg, archive, [])
        if perr:
            failures.append(f"header: probe cannot vouch for nistcurves.a: {perr}")
            print(f"  HEADER FAIL: probe vs nistcurves.a: {perr}")
            return
        if arc != 0:
            failures.append("header: the shipped .inc does not assemble")
            print(f"  HEADER FAIL: plain include does not assemble:\n{aout}")
            return
        if lrc != 0:
            unres = sorted(set(re.findall(r"Unresolved external '([^']+)'", lout)))
            failures.append(f"header: a consumer including the shipped .inc does "
                            f"not link vs nistcurves.a (unresolved {unres})")
            print(f"  HEADER FAIL: plain include does not link vs nistcurves.a:\n{lout}")
        elif _ld65_warnings(lout):
            # Recorded, not returned on: the per-archive rows below still run
            # and say which archives share the defect.
            failures.append(f"header: plain include links vs nistcurves.a with "
                            f"ld65 warnings: {_ld65_warnings(lout)}")
            print("  HEADER FAIL: plain include links with ld65 warnings:")
            for w in _ld65_warnings(lout):
                print(f"      {w}")
        else:
            print("  header OK (plain .include assembles; every declared name "
                  "resolves against nistcurves.a, no ld65 warning)")

        # (3b) ... and against EVERY archive, with the variant switch set that
        # archive is built with. The header gates ~650 lines by those switches,
        # and linking only the full archive exercises none of that gating --
        # while API.md and CLAUDE.md both claimed every archive was covered.
        # A claim of mechanical verification the mechanism does not perform is
        # worse than no claim, so the mechanism now performs it.
        for aname, adefs in sorted(HEADER_ARCHIVE_SWITCHES.items()):
            apath = LIBDIR / aname
            if not apath.exists():
                failures.append(f"header: {aname} not built, cannot check header against it")
                print(f"  HEADER FAIL [{aname}]: archive missing")
                continue
            dargs = []
            for d in adefs:
                dargs += ["-D", d]
            arc, aout, lrc, lout, perr = _header_link(td, LIBDIR, src_cfg, apath, dargs)
            note_examined(1, "header archive row")
            declared = header_declared_imports(td, LIBDIR, dargs)[0] or set()
            driven |= declared
            # The other direction, population from the ARCHIVE: every public
            # export must be declared to this archive's consumer.
            exports = set()
            for mod in archives.get(aname, []):
                exports |= od65_names(BUILD / (mod + ".o"), "--dump-exports")
            note_examined(len(exports), "archive export")
            all_exports |= exports
            all_declared |= declared
            hidden = sorted(exports - declared - HEADER_INTERNAL_EXPORTS)
            if not exports:
                failures.append(f"header [{aname}]: no export read from the "
                                "archive's members -- nothing to compare")
                print(f"  HEADER FAIL [{aname}]: no exports read")
            elif hidden:
                failures.append(
                    f"header [{aname}]: archive exports {hidden} but the header "
                    "declares none of them under its switch set, and they are "
                    "not in HEADER_INTERNAL_EXPORTS")
                print(f"  HEADER FAIL [{aname}]: exported but undeclared: {hidden}")
            warns = _ld65_warnings(lout)
            if perr:
                failures.append(f"header [{aname}]: probe cannot vouch: {perr}")
                print(f"  HEADER FAIL [{aname}]: {perr}")
            elif arc != 0:
                failures.append(f"header: does not assemble for {aname}'s switch set")
                print(f"  HEADER FAIL [{aname}]: assemble:\n{aout}")
            elif lrc != 0:
                unres = sorted(set(re.findall(r"Unresolved external '([^']+)'", lout)))
                failures.append(f"header: declares {unres or '(see ld65)'} for "
                                f"{aname}'s switch set, but the archive does not "
                                "resolve them")
                print(f"  HEADER FAIL [{aname}]: link, unresolved {unres}:\n{lout.strip()}")
            elif warns:
                # A warning here lands in every consumer build that references
                # the name, e.g. an import whose address size disagrees with
                # the defining TU's export. The header is what decides that,
                # so it is the header's defect.
                failures.append(f"header [{aname}]: links with ld65 warnings: {warns}")
                print(f"  HEADER FAIL [{aname}]: ld65 warnings:")
                for w in warns:
                    print(f"      {w}")
            else:
                print(f"  header OK [{aname}] ({len(declared)} declared names "
                      "referenced, each resolved from the archive, no ld65 warning)")
        # Every name the header can declare must be declared -- and so
        # resolved -- by at least one archive row (issue #170 review item 4).
        # A name reachable only under a consumer -D switch is unproven here;
        # give that switch set its own header row rather than let it pass as
        # a printed footnote.
        stale_internal = sorted(
            (HEADER_INTERNAL_EXPORTS - all_exports)
            | (HEADER_INTERNAL_EXPORTS & all_declared))
        if stale_internal:
            failures.append(f"header: HEADER_INTERNAL_EXPORTS entries "
                            f"{stale_internal} are exported by no archive or "
                            "are declared by the header -- shrink the list")
            print(f"  HEADER FAIL: stale internal-export entries {stale_internal}")

        undriven = sorted(all_names - driven)
        if undriven:
            failures.append(f"header: {undriven} are declared by the header "
                            "under no archive row's switch set, so no row "
                            "proves they resolve -- add a header row for the "
                            "switch set that reaches them")
            print(f"  HEADER FAIL: names no archive row drives: {undriven}")
        else:
            print(f"  header names driven by an archive row: {len(driven)} of "
                  f"{len(all_names)}")

        # The roster below must be the header's own set of `.ifndef X` blocks
        # that import X: a guard added without an entry would never be driven,
        # so a missing `.else` on it would go unseen (t4-archives-a-7).
        guarded = set()
        for gm in re.finditer(
                r"^\s*\.ifndef\s+(\w+)[^\n]*\n(.*?)^\s*\.(?:else|endif)\b",
                _src_text(LIBDIR / "nistcurves.inc"), re.M | re.S):
            if re.search(rf"^\s*\.import(?:zp)?\s+{gm.group(1)}\b",
                         gm.group(2), re.M):
                guarded.add(gm.group(1))
        note_examined(len(guarded), "guarded import")
        if guarded != set(HEADER_GUARDED_SYMS):
            failures.append(
                f"header: .ifndef-guarded imports not in HEADER_GUARDED_SYMS "
                f"{sorted(guarded - set(HEADER_GUARDED_SYMS))}, listed but not "
                f"guarded {sorted(set(HEADER_GUARDED_SYMS) - guarded)}")
            print(f"  GUARD FAIL: roster and header disagree: unlisted "
                  f"{sorted(guarded - set(HEADER_GUARDED_SYMS))}, not guarded "
                  f"{sorted(set(HEADER_GUARDED_SYMS) - guarded)}")

        # (4c) The §8.2 knob pins (t5-archives-b-3): consumer INPUT, so they
        # are `.ifdef` agreement asserts rather than guarded imports. The
        # STAGE addresses are labels, so their real value is read from the
        # plain link's own label file.
        lbl = td / "hdr_labels.txt"
        arc, aout, lrc, lout, perr = _header_link(td, LIBDIR, src_cfg, archive,
                                                  [], labels=lbl)
        addrs = ({n: int(a, 16) for a, n in re.findall(
            r"^al ([0-9A-Fa-f]+) \.(\S+)$", lbl.read_text(), re.M)}
            if lrc == 0 and lbl.exists() else {})
        for knob, real, step in (
                ("LIB_SHARED_REU_MUL_STAGE_LO",
                 addrs.get("nistcurves_mul_dma_lo"), 0x100),
                ("LIB_SHARED_REU_MUL_STAGE_HI",
                 addrs.get("nistcurves_mul_dma_hi"), 0x100),
                ("LIB_SHARED_REU_MUL_BANK", od65_value(
                    obj_paths, "LIB_NISTCURVES_SHARED_REU_MUL_BANK"), 1)):
            if real is None:
                failures.append(f"header: {knob}: the archive's value is "
                                "unreadable, so the pin was not driven")
                print(f"  KNOB PIN FAIL [{knob}]: no archive value")
                continue
            for value, want_link in ((real, True), (real ^ step, False)):
                arc, aout, lrc, lout, perr = _header_link(
                    td, LIBDIR, src_cfg, archive, ["-D", f"{knob}={value}"])
                note_examined(1, "knob pin row")
                if perr or arc != 0:
                    bad = (perr or aout).strip()[:300]
                    failures.append(f"header: -D {knob}={value} does not "
                                    f"assemble: {bad}")
                    print(f"  KNOB PIN FAIL [{knob}={value}]: assemble: {bad}")
                elif want_link and lrc != 0:
                    failures.append(f"header: -D {knob}={value} (the archive's "
                                    f"own value) fails to link: {lout.strip()[:300]}")
                    print(f"  KNOB PIN FAIL [{knob}={value}]: matching value rejected")
                elif not want_link and lrc == 0:
                    failures.append(f"header: -D {knob}={value} links clean "
                                    f"against an archive at {real} -- the §8.2 "
                                    "agreement assert is missing")
                    print(f"  KNOB PIN FAIL [{knob}={value}]: wrong value linked "
                          "clean -- the agreement assert is missing")
                elif not want_link and f"{knob} disagrees" not in lout:
                    failures.append(f"header: -D {knob}={value} failed to link, "
                                    f"but not on its pin: {lout.strip()[:300]}")
                    print(f"  KNOB PIN FAIL [{knob}={value}]: wrong reason")
                elif not want_link:
                    print(f"  knob pin OK [{knob}]: {real} links, {value} trips "
                          "the lderror")

        # (4) Guarded symbols: right value assembles AND links; wrong value
        # assembles but MUST be rejected at link by the .else assert.
        for sym in HEADER_GUARDED_SYMS:
            real = od65_value(obj_paths, sym)
            if real is None:
                failures.append(f"header: guarded symbol {sym} is not exported by nistcurves.a")
                print(f"  GUARD FAIL [{sym}]: not exported by the archive")
                continue

            arc, aout, lrc, lout, perr = _header_link(
                td, LIBDIR, src_cfg, archive, ["-D", f"{sym}={real}"])
            if perr:
                failures.append(f"header: -D {sym}={real}: probe cannot vouch: {perr}")
                print(f"  GUARD FAIL [{sym}]: {perr}")
                continue
            if arc != 0:
                failures.append(f"header: -D {sym}={real} does not assemble ({sym} import is not .ifndef-guarded)")
                print(f"  GUARD FAIL [{sym}]: documented override does not assemble "
                      f"-- expected the .ifndef guard, got:\n{aout.strip()}")
                continue
            if lrc != 0:
                failures.append(f"header: -D {sym}={real} (the archive's own value) fails to link")
                print(f"  GUARD FAIL [{sym}]: matching override rejected at link:\n{lout.strip()}")
                continue

            wrong = real ^ 1
            arc, aout, lrc, lout, perr = _header_link(
                td, LIBDIR, src_cfg, archive, ["-D", f"{sym}={wrong}"])
            if perr:
                failures.append(f"header: -D {sym}={wrong}: probe cannot vouch: {perr}")
                print(f"  GUARD FAIL [{sym}]: {perr}")
                continue
            if arc != 0:
                failures.append(f"header: -D {sym}={wrong} does not assemble")
                print(f"  GUARD FAIL [{sym}]: wrong override does not assemble:\n{aout.strip()}")
                continue
            if lrc == 0:
                failures.append(f"header: -D {sym}={wrong} linked clean against an archive at {real} "
                                "-- the .else assert is missing or does not compare against the archive")
                print(f"  GUARD FAIL [{sym}]: wrong -D value linked clean -- the .else assert "
                      "is missing or does not compare against the archive")
                continue
            if "override disagrees" not in lout:
                failures.append(f"header: -D {sym}={wrong} failed at link, but not on the override assert")
                print(f"  GUARD FAIL [{sym}]: link failed for some other reason:\n{lout.strip()}")
                continue
            print(f"  guard OK [{sym}] = {real}: matching -D links, {wrong} trips the .else assert")

        # (4b) §8.1 consumer-base pin (v0.16.0). A consumer derives
        # sqtab_lo/_hi itself from LIB_SHARED_SQTAB_BASE (§8.1 forbids the
        # library exporting either), so the one silent failure left is a
        # consumer whose base disagrees with the archive's: its table and the
        # library's reads land on different pages, and the link is clean. The
        # header must turn that into an lderror against the archive's
        # LIB_NISTCURVES_SHARED_SQTAB_BASE. Driven with -D, which is how both
        # a CONTRACT_DEFINES-style build and an earlier
        # `.include "nistcurves_sqtab_base.inc"` present it to the header. The matching
        # value is the default parsed from src/nistcurves_sqtab_base.inc, which the
        # default-built archive under test was assembled with; it is NOT read
        # back from the archive, so a missing export cannot make the row pass.
        if mdef:
            real = int(mdef.group(1), 16)
            wrong = real ^ 0x0100          # still page-aligned, so §8.1-valid
            arc, aout, lrc, lout, perr = _header_link(
                td, LIBDIR, src_cfg, archive,
                ["-D", f"LIB_SHARED_SQTAB_BASE={real}"])
            note_examined(1, "sqtab base pin row")
            if perr or arc != 0 or lrc != 0:
                failures.append(f"header: a consumer at the archive's own sqtab "
                                f"base ${real:04X} does not link: "
                                f"{(perr or aout or lout).strip()[:300]}")
                print(f"  SQTAB PIN FAIL: matching base ${real:04X} rejected")
            else:
                arc, aout, lrc, lout, perr = _header_link(
                    td, LIBDIR, src_cfg, archive,
                    ["-D", f"LIB_SHARED_SQTAB_BASE={wrong}"])
                note_examined(1, "sqtab base pin row")
                if perr or arc != 0:
                    failures.append(f"header: sqtab base ${wrong:04X} consumer "
                                    f"does not assemble: {(perr or aout).strip()[:300]}")
                    print(f"  SQTAB PIN FAIL: wrong-base row did not assemble")
                elif lrc == 0:
                    failures.append(
                        f"header: a consumer deriving sqtab at ${wrong:04X} "
                        f"links clean against an archive built at ${real:04X} "
                        "-- its table and the library's reads are on different "
                        "pages and nothing says so (§8.1 base pin missing)")
                    print(f"  SQTAB PIN FAIL: ${wrong:04X} vs ${real:04X} linked clean")
                elif "sqtab base disagrees" not in lout:
                    failures.append(f"header: sqtab base ${wrong:04X} failed to "
                                    f"link, but not on the base pin: {lout.strip()[:300]}")
                    print(f"  SQTAB PIN FAIL: link failed for another reason")
                else:
                    print(f"  sqtab pin OK: consumer base ${real:04X} links, "
                          f"${wrong:04X} trips the lderror")

        # (5) Bare-import symbols: their defining TU assigns unconditionally,
        # so §3 says the -D must collide loudly rather than be absorbed.
        for sym in HEADER_BARE_SYMS:
            arc, aout, _, _, _ = _header_link(td, LIBDIR, src_cfg, archive,
                                           ["-D", f"{sym}=1"])
            if arc == 0:
                failures.append(f"header: -D {sym}=1 assembled -- a derived equate's import "
                                "must stay bare so the override collides")
                print(f"  BARE FAIL [{sym}]: -D absorbed by a guard; §3 requires a bare import here")
            elif "already defined" not in aout:
                failures.append(f"header: -D {sym}=1 failed to assemble for the wrong reason")
                print(f"  BARE FAIL [{sym}]: assemble failed, but not on redefinition:\n{aout.strip()}")
            else:
                print(f"  bare OK [{sym}]: -D collides loudly, as a derived equate must")


@leg
def gated_link_check(failures, archives):
    """§6.5 at the level a consumer meets it: an ld65 LINK of a GATED archive.

    Everything else about `LIB_NO_BARE_EXPORTS=1` is verified at the object
    level -- six TUs, and (before issue #159) one arm. But the mode a consumer
    composing several libraries MUST build in is
    `make lib-<variant> CONTRACT_DEFINES='-D LIB_NO_BARE_EXPORTS=1'` followed
    by a link, and through v0.14.0 no leg ever performed one: the §3 header
    leg resolves nistcurves.inc against the archives UNGATED only.

    SCOPE: the link uses a stub that references every name the header
    declares under each switch set (issue #170, referencing_header_stub), so
    a header still declaring a name the gate deletes fails here too.

    The gap is not academic, because the object level cannot see it. Each
    object can be individually correct under the gate while the LINK fails:
    the gate deletes a bare `.export` in one TU, another TU still `.import`s
    that bare spelling, and every per-object assertion stays green because
    imports resolve at link, not at assemble. The consumer meets it as

        ld65: Error: Unresolved external 'zp_tmp1' referenced in ...

    Method: rebuild every member of every archive with that archive's own
    switch set plus the gate -- which is exactly what CONTRACT_DEFINES
    forwarding does -- and link the shipped header against them. The UNGATED
    rebuild is linked too, from the same code path, as the control: without it
    a failure could be blamed on this leg's rebuild rather than on the gate,
    and the ungated leg's own green would prove nothing about the gated one.

    Each distinct member object is assembled ONCE per direction and reused
    across the archives that share it (275 member slots collapse to 72 real
    objects), which is what keeps the leg at a few seconds.

    SENTINELS, because "the gated archive links" is a success-shaped claim
    that an empty or unbuilt archive also satisfies:
      * the ungated rebuild must export at least one bare name (otherwise
        there was nothing for the gate to suppress and the pair is vacuous);
      * the gated rebuild must export none (otherwise the gate did not run at
        all and the link result says nothing about the gated mode);
      * both links must actually be performed, and the completion banner is
        keyed off the archives that got that far.
    """
    import tempfile
    print("\n=== §6.5 gated LINK (every archive rebuilt under the gate) ===")
    n_before = len(failures)
    arms = shipped_object_arms(archives)
    src_cfg = REPO / "cfg" / "nistcurves-example.cfg"
    # HEADER_ARCHIVE_SWITCHES is a hand-maintained roster, and it is the
    # population BOTH this leg and the §3 header leg (3b) iterate. Nothing
    # reconciled it against the archives the Makefile actually builds, so a
    # thirteenth archive would be skipped by both while each printed a clean
    # per-entry OK -- the roster-that-never-grew shape, the same one
    # gate_tus_derivation_check and zp_roster_reconciliation_check exist to
    # close for their own rosters. Reconciled here because this leg's result
    # is meaningless over an incomplete population.
    # MEMBER-LIST RECONCILIATION against an INDEPENDENT source. Everything in
    # this file that says "the archive contains X" comes from regexing the
    # Makefile, and that parse's failure mode is a SHORTER list, silently --
    # a shorter list is a smaller population, and a smaller population is what
    # every leg here reports as a clean count. Two shapes have already done
    # it: an unexpandable token dropping out, and a second `ar65 a` line being
    # ignored. So compare against `ar65 t` on the archive make actually built,
    # which is downstream of make's own expansion and of ar65 itself. Both
    # directions: a member we invented is as wrong as one we lost.
    for aname in sorted(archives):
        apath = LIBDIR / aname
        if not apath.exists():
            failures.append(f"gated link [{aname}]: archive not built, so the "
                            "parsed member list cannot be reconciled against it")
            print(f"  GATED LINK FAIL [{aname}]: archive missing, member list unverified")
            continue
        rc, out = sh(["ar65", "t", str(apath)])
        if rc:
            failures.append(f"gated link [{aname}]: `ar65 t` failed, so the "
                            f"parsed member list is unverified: {out.strip()}")
            print(f"  GATED LINK FAIL [{aname}]: ar65 t failed")
            continue
        real = {Path(ln.strip()).stem for ln in out.splitlines() if ln.strip().endswith(".o")}
        note_examined(1, "archive member list")
        if not real:
            failures.append(f"gated link [{aname}]: `ar65 t` listed no members, "
                            "so the reconciliation would be vacuous")
            print(f"  GATED LINK FAIL [{aname}]: ar65 t listed nothing")
            continue
        parsed = set(archives[aname])
        lost, invented = sorted(real - parsed), sorted(parsed - real)
        if lost or invented:
            failures.append(
                f"gated link [{aname}]: the member list parsed from the Makefile "
                f"disagrees with `ar65 t` on the built archive -- missing from "
                f"the parse {lost}, parsed but not in the archive {invented}; "
                "every leg keyed off this population was measuring a different "
                "archive from the one that ships")
            print(f"  GATED LINK FAIL [{aname}]: parsed member list != ar65 t "
                  f"(parse is missing {lost}, invented {invented})")
    uncovered = sorted(set(archives) - set(HEADER_ARCHIVE_SWITCHES))
    phantom = sorted(set(HEADER_ARCHIVE_SWITCHES) - set(archives))
    if uncovered:
        failures.append(f"gated link: {uncovered} are built by the Makefile but "
                        "absent from HEADER_ARCHIVE_SWITCHES -- this leg and the "
                        "§3 header leg both skip them silently")
        print(f"  GATED LINK FAIL: archives with no switch set on record: {uncovered}")
    if phantom:
        failures.append(f"gated link: {phantom} are in HEADER_ARCHIVE_SWITCHES "
                        "but built by no ar65 recipe -- a roster entry that "
                        "binds nothing")
        print(f"  GATED LINK FAIL: phantom archives in the switch roster: {phantom}")
    # ARM-DERIVATION PIN. Everything above -- and the whole arm sweep in
    # gated_surface_check -- rests on this file's reading of the Makefile
    # being the same as make's. Both rebuild from source and compare only to
    # themselves, so a misread switch set is self-consistent and invisible:
    # the arm is assembled with the wrong -D, swept, and reported OK. (That
    # was live: the four APP_OWNED switches reach mul_8x8_appowned.o through
    # a $(APP_OWNED_DEFINES) variable, and reading it wrong swept the
    # app-owned arm as the default arm.) So compare the ungated rebuild of
    # each arm against the object `make` actually produced. The comparand is
    # genuinely independent: build/<obj>.o came out of make's own recipe, not
    # out of the regex being checked.
    #
    # NAMES ARE NOT ENOUGH, and the earlier version of this comment claiming
    # "different -D, different export set" was false. Enumerated against
    # wrong-switch candidates, 16 (object, wrong-set) pairs are name-identical:
    # the lib_manifest arms collapse to a couple of export-NAME signatures,
    # while a variant misparsed as the default arm differs in its §5
    # VALUES and each *_onchip arm losing FP_ONCHIP_MUL differs in four. That
    # TU exists precisely to emit different numbers per variant, so values are
    # the discriminator. precalc_manifest_p256verify == p384verify and
    # zp_aliases_p256verify == p384curve == p384verify by name as well.
    # So compare export names AND VALUES and the import set. What this pin
    # discriminates, stated honestly: any misparse that changes an export
    # name, an exported constant's value, or an import -- which covers every
    # degrade-to-default among the GATE_TUs, and the lib_manifest arms that
    # names alone could not separate.
    drift, unbuilt = [], []
    for obj, (src, defines, _using) in sorted(arms.items()):
        real = BUILD / f"{obj}.o"
        if not real.exists():
            unbuilt.append(obj)
            continue
        dargs = []
        for d in defines:
            dargs += ["-D", d]
        with tempfile.TemporaryDirectory() as ptd:
            mine = Path(ptd) / f"{obj}.o"
            rc, out = sh(["ca65", "--cpu", "6502", *dargs, "-I", "src",
                          "-o", str(mine), f"src/{src}.s"])
            if rc:
                drift.append(f"{obj} (rebuild with the parsed -D set fails: "
                             f"{out.splitlines()[0] if out else ''})")
                continue
            a, b = od65_export_records(mine), od65_export_records(real)
            ai, bi = od65_names(mine, "--dump-imports"), od65_names(real, "--dump-imports")
        if not isinstance(a, dict) or not isinstance(b, dict):
            drift.append(f"{obj} (export dump unreadable or short on one side)")
            continue
        # Only the first few differences: a misparse typically hits every arm
        # at once, and the full symmetric difference over 28 arms is thousands
        # of characters that bury the object names -- the part you act on.
        diffs = []
        for nm in sorted(set(a) ^ set(b)):
            diffs.append(f"{nm} {'only in the rebuild' if nm in a else 'only in build/'}")
        for nm in sorted(set(a) & set(b)):
            if a[nm] != b[nm]:
                diffs.append(f"{nm} = {_vfmt(a[nm])} rebuilt, "
                             f"{_vfmt(b[nm])} in build/{obj}.o")
        if ai != bi:
            diffs.append(f"imports differ: {sorted(ai ^ bi)[:4]}")
        if diffs:
            shown = "; ".join(diffs[:3]) + (f"; +{len(diffs) - 3} more"
                                            if len(diffs) > 3 else "")
            drift.append(f"{obj} parsed as {list(defines) or '(default)'}: "
                         f"disagrees with build/{obj}.o ({shown})")
    if unbuilt:
        failures.append(f"gated link: {unbuilt} are archive members but were "
                        "never built, so the arm-derivation pin cannot compare "
                        "this parser's reading against make's")
        print(f"  GATED LINK FAIL: unbuilt members {unbuilt}")
    if drift:
        head = drift[:5] + ([f"...and {len(drift) - 5} more arms"]
                            if len(drift) > 5 else [])
        failures.append(f"gated link: the Makefile switch sets this file parsed "
                        f"do not reproduce the built objects ({len(drift)} of "
                        f"{len(arms)} arms): {head}")
        print(f"  GATED LINK FAIL: arm derivation disagrees with the build "
              f"({len(drift)} of {len(arms)} arms):")
        for d in head:
            print(f"      {d}")
    elif not unbuilt:
        print(f"  arm derivation OK ({len(arms)} shipped objects reproduced "
              "from the parsed -D sets, exports match build/*.o)")
    done = []
    with tempfile.TemporaryDirectory() as topdir:
        topdir = Path(topdir)
        built = {}       # (mod, gated) -> Path or None
        barenames = {}   # (mod, gated) -> set or None (unreadable)

        def member(mod, gated):
            key = (mod, gated)
            if key in built:
                return built[key]
            src, defines, _ = arms.get(mod, (mod, (), []))
            dargs = []
            for d in defines:
                dargs += ["-D", d]
            if gated:
                dargs += ["-D", "LIB_NO_BARE_EXPORTS=1"]
            o = topdir / f"{'g' if gated else 'u'}_{mod}.o"
            rc, out = sh(["ca65", "--cpu", "6502", *dargs, "-I", "src",
                          "-o", str(o), f"src/{src}.s"])
            built[key] = None if rc else o
            names = od65_export_names(o) if not rc else None
            barenames[key] = bare_gated(names) if isinstance(names, set) else None
            return built[key]

        for aname in sorted(HEADER_ARCHIVE_SWITCHES):
            mods = archives.get(aname)
            if not mods:
                failures.append(f"gated link [{aname}]: no ar65 recipe parsed -- "
                                "nothing to rebuild under the gate")
                print(f"  GATED LINK FAIL [{aname}]: no member list")
                continue
            switches = []
            for d in HEADER_ARCHIVE_SWITCHES[aname]:
                switches += ["-D", d]
            td = topdir
            results = {}
            broke = False
            for gated in (False, True):
                objs = []
                for mod in mods:
                    o = member(mod, gated)
                    if o is None:
                        failures.append(
                            f"gated link [{aname}]: {mod}.o does not assemble "
                            f"{'under the gate' if gated else 'ungated'}")
                        print(f"  GATED LINK FAIL [{aname}]: {mod}.o assemble "
                              f"({'gated' if gated else 'ungated'})")
                        broke = True
                        break
                    objs.append(o)
                if broke:
                    break
                bare, unread = set(), []
                for mod in mods:
                    b = barenames[(mod, gated)]
                    if b is None:
                        unread.append(mod)
                    else:
                        bare |= b
                if unread:
                    failures.append(f"gated link [{aname}]: unreadable rebuilt "
                                    f"objects {sorted(unread)} -- the bare-name "
                                    "sentinel would be an absence over an unread dump")
                    print(f"  GATED LINK FAIL [{aname}]: unreadable objects {sorted(unread)}")
                    broke = True
                    break
                # The consumer TU is the shipped header, assembled with this
                # archive's switch set (plus the gate). It is linked ALONGSIDE
                # every member object rather than against an ar65 archive, and
                # that is load-bearing: ca65 drops an `.import` that nothing
                # references, so the header stub's object carries exactly one
                # import (__LOADADDR__) and a link against an archive pulls
                # almost no member at all. Passing the objects explicitly links
                # the whole library, which is what makes an intra-library
                # reference to a name the gate deleted show up as ld65's
                # `Unresolved external` -- the failure this leg exists for, and
                # the one no per-object assertion can see.
                #
                # Issue #170: the stub also REFERENCES every name the header
                # declares under this switch set (+ the gate). Without that,
                # every header import was dropped and "links against the
                # shipped header" bound nothing about the header: a bare
                # `.import mul_dma_lo` moved outside the header's
                # `.ifndef LIB_NO_BARE_EXPORTS` linked clean here.
                dargs = list(switches)
                if gated:
                    dargs += ["-D", "LIB_NO_BARE_EXPORTS=1"]
                hs = td / f"{'g' if gated else 'u'}_hdr.s"
                # No silent fallback to the non-referencing stub (issue #170
                # review item 5): an unmodelled/empty enumeration is a failure.
                hstub, hperr, _ = referencing_header_stub(td, LIBDIR, dargs)
                if hperr:
                    failures.append(f"gated link [{aname}]: header probe cannot "
                                    f"vouch ({'gated' if gated else 'ungated'}): {hperr}")
                    print(f"  GATED LINK FAIL [{aname}]: header probe: {hperr}")
                    broke = True
                    break
                # hstub None => the instrumented header does not assemble; the
                # plain stub below then surfaces the real header's error.
                hs.write_text(hstub if hstub is not None else HEADER_STUB)
                ho = td / f"{'g' if gated else 'u'}_hdr.o"
                arc, aout = sh(["ca65", "--cpu", "6502", *dargs, "-I", str(LIBDIR),
                                "-o", str(ho), str(hs)])
                if arc != 0:
                    results[gated] = (bare, arc, aout, None, "", set())
                    continue
                # The wrapper's c64-sha2 names come from a stand-in, so a
                # wrapper archive's link is expected to close like the rest.
                extra = ([str(sha2_standin(td))]
                         if aname in SHA2_WRAPPER_ARCHIVES else [])
                lrc, lout = sh(["ld65", "-C", str(src_cfg), "-o",
                                str(td / f"{'g' if gated else 'u'}.prg"),
                                str(ho), *extra, *[str(o) for o in objs]])
                unres = set(re.findall(r"Unresolved external '([^']+)'", lout))
                results[gated] = (bare, arc, aout, lrc, lout, unres)
            if broke:
                continue

            ubare, uarc, uaout, ulrc, ulout, uunres = results[False]
            gbare, garc, gaout, glrc, glout, gunres = results[True]
            if not ubare:
                failures.append(
                    f"gated link [{aname}]: the UNGATED rebuild exports no bare "
                    "name, so the gated link proves nothing about the gate")
                print(f"  GATED LINK FAIL [{aname}]: nothing for the gate to suppress")
                continue
            if gbare:
                failures.append(
                    f"gated link [{aname}]: the GATED rebuild still exports bare "
                    f"{sorted(gbare)} -- the archive a consumer builds with "
                    "CONTRACT_DEFINES='-D LIB_NO_BARE_EXPORTS=1' is not gated")
                print(f"  GATED LINK FAIL [{aname}]: gated archive exports bare {sorted(gbare)}")
                continue
            if uarc != 0:
                failures.append(
                    f"gated link [{aname}]: the UNGATED control header does not "
                    "assemble -- this leg's rebuild is broken, so its gated result "
                    "is not attributable to the gate")
                print(f"  GATED LINK FAIL [{aname}]: ungated control assemble:\n{uaout.strip()}")
                continue
            if garc != 0:
                failures.append(f"gated link [{aname}]: the header does not assemble "
                                "with the gate defined")
                print(f"  GATED LINK FAIL [{aname}]: gated header assemble:\n{gaout.strip()}")
                continue
            # The sharp assertion, and the one that does not depend on the
            # documented-gap allowlist: the gate may suppress deprecated bare
            # exports, so it may never leave a reference UNRESOLVED that resolved
            # without it. Comparing the two sets rather than demanding a clean
            # gated link is what would keep a genuinely documented external
            # from reading as a gate defect.
            #
            # NOTE: the only KNOWN_EXTERNAL names today are SHA2_EXTERNALS, which
            # the stand-in above resolves, so every archive's gated link here
            # resolves closed -- app-owned
            # included, because in the DMA profile the `.import
            # poly_prod_lo/hi` is unreferenced and ca65 drops it. So the
            # `beyond` branch below never fires on a correct tree; `new_unres`
            # is what carries this leg day to day. Its negative test (issue
            # #167): append `.import beyond_probe_167` + `jsr beyond_probe_167`
            # to src/ecdsa384_msg.s -- unresolved with AND without the gate, so
            # new_unres/stale stay empty -- and this leg reports
            #   GATED LINK FAIL [nistcurves.a]: unresolved beyond allowlist:
            #   ['beyond_probe_167']
            # for each of the five archives shipping ecdsa384_msg.o.
            new_unres = sorted(gunres - uunres)
            if new_unres:
                failures.append(
                    f"gated link [{aname}]: -D LIB_NO_BARE_EXPORTS=1 leaves "
                    f"{new_unres} unresolved at ld65 while the ungated build of the "
                    "same objects resolves them -- a consumer composing libraries "
                    "cannot link this archive")
                print(f"  GATED LINK FAIL [{aname}]: gate creates unresolved externals: {new_unres}")
                continue
            stale = sorted(uunres - gunres)
            if stale:
                failures.append(
                    f"gated link [{aname}]: {stale} are unresolved WITHOUT the gate "
                    "but resolve with it -- the gated build must be a subset")
                print(f"  GATED LINK FAIL [{aname}]: gate resolves {stale} that the "
                      "ungated build does not")
                continue
            beyond = sorted(gunres - (KNOWN_EXTERNAL.get(aname, set()) - SHA2_EXTERNALS))
            if beyond:
                failures.append(
                    f"gated link [{aname}]: gated link unresolved beyond the "
                    f"documented gaps: {beyond}")
                print(f"  GATED LINK FAIL [{aname}]: unresolved beyond allowlist: {beyond}")
                continue
            if glrc != 0 and not gunres:
                failures.append(
                    f"gated link [{aname}]: the gated link failed for a non-symbol "
                    f"reason:\n{glout.strip()}")
                print(f"  GATED LINK FAIL [{aname}]: gated link failed, no unresolved "
                      f"externals reported:\n{glout.strip()}")
                continue
            done.append((aname, len(ubare)))
            note_examined(1, "gated archive link")
    # Issue #167: the success line used to print whenever all the gated
    # links completed, even directly beneath a row of "archive missing" /
    # member-reconciliation failures from this same leg.
    if len(failures) == n_before and len(done) == len(HEADER_ARCHIVE_SWITCHES):
        total = sum(n for _, n in done)
        print(f"  gated link OK ({len(done)} archives rebuilt with "
              f"-D LIB_NO_BARE_EXPORTS=1, {total} bare names suppressed across "
              "them; each archive's member objects, rebuilt under the gate, "
              "linked explicitly with a stub that references every name the "
              "gate-defined header declares)")


@leg
def gate_tus_derivation_check(failures):
    """GATE_TUS is a roster. Derive the same set from the sources and compare.

    The gated-surface leg's pass condition is literally "0 bare names", and a
    count of zero passes when the input is empty: nothing distinguishes "looked
    and found none" from "looked at nothing". This repo has already produced
    two independent ways that leg could report zero falsely -- an extraction
    dropping exactly the bare LIB_PRECALC_* names, and BARE_GATED listing none
    of them. A roster that never grew is the third, and it is upstream of the
    sentinel: if GATE_TUS omits a TU, the leg never looks at it and still
    prints a clean zero.

    So derive: assemble every src/*.s twice, once ungated and once with
    LIB_NO_BARE_EXPORTS, and any TU whose export set SHRINKS owns a displaceable
    name by construction. That set must equal GATE_TUS exactly. A TU that
    starts owning one is then covered automatically, and one that stops is
    flagged rather than sitting in the roster proving nothing.

    ARMS AS WELL AS SOURCES (issue #159). Ownership is arm-dependent: a TU can
    export a displaceable name only under a variant switch and none in the
    default arm, and a default-arm-only derivation would then miss it and let
    the gated-surface leg skip it. So the population is every src/*.s in the
    default arm PLUS every (source, -D set) pair the Makefile actually ships,
    derived by parse_makefile_object_rules() rather than restated here."""
    import tempfile
    print("\n=== GATE_TUS derived from source (roster vs reality, all arms) ===")
    srcs = sorted((REPO / "src").glob("*.s"))
    if not srcs:
        failures.append("gate-tus: no sources found -- derivation is vacuous")
        print("  DERIVE FAIL: no src/*.s")
        return
    # (source stem, defines tuple) -> label. Default arm for every source, plus
    # each shipped variant arm.
    probes = {(s.stem, ()): s.stem for s in srcs}
    for obj, (tu, defines, using) in shipped_object_arms(
            parse_makefile_archives()).items():
        probes.setdefault((tu, defines), obj)
    derived, unreadable = set(), []
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        for (tu, defines), label in sorted(probes.items()):
            src = REPO / "src" / f"{tu}.s"
            dargs = []
            for d in defines:
                dargs += ["-D", d]
            ung, gat = td / f"{label}_u.o", td / f"{label}_g.o"
            r1, _ = sh(["ca65", "--cpu", "6502", "-I", "src", *dargs,
                        "-o", str(ung), str(src)])
            r2, _ = sh(["ca65", "--cpu", "6502", "-I", "src", *dargs, "-D",
                        "LIB_NO_BARE_EXPORTS=1", "-o", str(gat), str(src)])
            if r1 or r2:
                unreadable.append(label)
                continue
            a, b = od65_export_names(ung), od65_export_names(gat)
            note_examined(1, "source arm")
            if a is None or b is None or a is COUNT_MISMATCH or b is COUNT_MISMATCH:
                unreadable.append(label)
                continue
            if a - b:
                derived.add(tu)
    if unreadable:
        failures.append(f"gate-tus: could not derive from {sorted(unreadable)} -- "
                        "an undecided arm is not a clean one")
        print(f"  DERIVE FAIL: undecidable {sorted(unreadable)}")
        return
    roster = set(GATE_TUS)
    missing, extra = sorted(derived - roster), sorted(roster - derived)
    if missing:
        failures.append(f"gate-tus: {missing} own a displaceable name but are "
                        f"not in GATE_TUS -- the gated-surface leg never looks "
                        f"at them and still prints a clean zero")
        print(f"  DERIVE FAIL: unlisted owners {missing}")
    if extra:
        failures.append(f"gate-tus: {extra} are in GATE_TUS but own no "
                        f"displaceable name; their gated result proves nothing")
        print(f"  DERIVE FAIL: roster entries proving nothing {extra}")
    if not (missing or extra):
        print(f"  GATE_TUS OK ({len(derived)} TUs derived from {len(probes)} "
              f"source arms, roster matches exactly)")


@leg
def zp_roster_reconciliation_check(failures):
    """The ZP legs iterate over hand-maintained rosters. Reconcile them against
    the Makefile, or a seventh variant is silently unaudited by all four.

    ZP_ARM_OBJECTS, ZP_ARM_DEFINES and ZP_ALIAS_ARMS are each iterated over
    themselves, and nothing cross-checks them against the archives that
    actually exist. Adding a variant to the Makefile and to none of them leaves
    every ZP leg quietly not covering it: the half-updated case used to raise
    KeyError in zp_alias_audit and abort the run before reaching this leg (it
    is now a named per-leg failure, issue #167, and this leg still runs), the
    not-updated-at-all case says nothing.

    Same mechanism as BARE_GATED, which listed none of the 18 bare
    LIB_PRECALC_* names the §8.4 macro emits and so reported "0 bare names" for
    a TU it had never examined, since issue #113. A roster and a predicate look
    equally reasonable in review; only one survives its subject growing."""
    print("\n=== ZP roster reconciliation (rosters vs the real archive set) ===")
    archives = set(parse_makefile_archives())
    if not archives:
        failures.append("zp rosters: parsed no archives, so this reconciliation "
                        "is vacuous rather than passing")
        print("  ROSTER FAIL: no archives parsed")
        return
    covered = {a for arms in ZP_ARM_OBJECTS.values() for a in arms}
    note_examined(len(archives), "archive")
    missing = sorted(archives - covered)
    phantom = sorted(covered - archives)
    keys = set(ZP_ARM_OBJECTS) | set(ZP_ARM_DEFINES) | set(ZP_ALIAS_ARMS)
    ragged = sorted(k for k in keys
                    if not (k in ZP_ARM_OBJECTS and k in ZP_ARM_DEFINES
                            and k in ZP_ALIAS_ARMS))
    if missing:
        failures.append(f"zp rosters: {missing} exist as archives but no ZP arm "
                        f"covers them -- every ZP leg silently skips them")
        print(f"  ROSTER FAIL: uncovered archives {missing}")
    if phantom:
        failures.append(f"zp rosters: {phantom} named by an arm but built by no "
                        f"recipe")
        print(f"  ROSTER FAIL: phantom archives {phantom}")
    if ragged:
        failures.append(f"zp rosters: {ragged} present in some of the three "
                        f"rosters and not others")
        print(f"  ROSTER FAIL: ragged arms {ragged}")
    if not (missing or phantom or ragged):
        print(f"  rosters OK ({len(keys)} arms cover all {len(archives)} "
              f"archives, all three rosters agree)")


@leg
def footprint_basis_check(failures):
    """The §5 measurement basis is od65 segment sums. Pin that it equals a real
    link, because if it stops doing so the footprint leg understates SILENTLY.

    Since issue #161 this leg is what makes a sum-based measurand legitimate at
    all. §5 says the basis is "the placed span ... not the sum of member object
    sizes"; measured_code_rodata() IS such a sum, and equals the placed span
    only while no segment takes fragments from two objects with alignment
    between them. Nothing in ca65 or ld65 enforces that -- this leg does, by
    linking for real and asserting `od65 sums == placed sizes` per segment.

    c64-ChaCha20-Poly1305 found all five of their RESIDENT_BYTES under-reporting
    a real link by 39-295 B, in §5's dangerous direction, from exactly this
    basis: Sigma of what each MEMBER contributes excludes the fill ld65 inserts
    when it PLACES them, and `od65 basis + fill = real link` held exactly across
    ten of their rows.

    Two kinds of fill, and they are handled differently:

      WITHIN a segment -- if ld65 aligns each contributing object's fragment.
        UNBOUNDED in the number of contributing objects. This is what bit CCP,
        whose fill exceeded 255 and so cannot be a single inter-segment gap. It
        is inside the segment, so it IS part of §5's measurand, and it is the
        `od65 sums == placed sizes` identity below that catches it.
      BETWEEN segments -- up to 255 bytes before each page-aligned segment.
        NOT part of the measurand and no longer charged (issue #161): it is
        `(-previous_end) mod alignment`, fixed by the consumer's own placement
        and order, derivable only from the consumer's link map. Still measured
        here, as a bounded CHANGE DETECTOR rather than a budget line -- a gap
        exceeding INTER_SEGMENT_FILL_BOUND would mean the placement is no
        longer one page-aligned boundary per segment, i.e. that the reasoning
        above stopped describing the artifact. Be honest about its strength,
        because it is deliberately weak: while each aligned segment sits in one
        MEMORY region behind one $100 boundary, its gap is
        `(-previous_end) mod $100` and CANNOT exceed the bound, so the
        comparison reddens only on a cfg-level change (alignment raised past
        $100, or the segment moved region). It is a printed number to diff
        across commits, not a guard.

        Do NOT "strengthen" it by asserting the segment is page-aligned in the
        map -- that assertion cannot fail, and issue #161 tried it and removed
        it again. src/data_mul_stage.s asserts it at LINK time (`reu_mul
        stage_lo must be page-aligned (SPEC §8.2)`), so with the `align = $100`
        gone from src/c64.cfg the reference link dies before the map is parsed.

    We are clean today: no src file contains a source-level `.align`, and each
    aligned segment takes contributions from one object, so od65 sums equal
    placed sizes exactly: delta +0 on every segment of a full link. c64-sha2 is
    not part of this link; its names come from a stand-in that emits no bytes.

    That is a property, not a guarantee. The precise condition, measured during
    issue #161's review because the looser statement that used to sit here was
    wrong: fill becomes INVISIBLE only when the `.align` sits at a FRAGMENT
    HEAD, so ld65 rather than ca65 inserts it. An `.align` mid-file is resolved
    locally by ca65 into object bytes, so the od65 sum and the placed span grow
    together and this leg correctly stays green. "Two objects contribute" is
    neither necessary nor sufficient. A re-runner who mutates the wrong
    position -- or picks an alignment the fragment head already satisfies, e.g.
    `.align 16` at an already-16-aligned offset -- will conclude this leg is
    broken when it is not. So this links for real, reads the map, and asserts
    the identity."""
    import tempfile
    print("\n=== §5 footprint basis (od65 sums == real placed sizes) ===")
    # Assemble from source into a scratch dir rather than reading build/*.o:
    # a leg that silently measures whatever objects happen to survive is the ambient-state
    # version of the vacuity problem. Deriving the module list from the
    # Makefile also means a new src file cannot quietly escape the check.
    mk = _src_text(REPO / "Makefile")
    m = re.search(r"^MODULES\s*=\s*((?:.*\\\n)*.*)$", mk, re.M)
    if not m:
        failures.append("footprint basis: cannot parse MODULES from the Makefile")
        print("  BASIS FAIL: MODULES unparsed")
        return
    modules = m.group(1).replace("\\\n", " ").split()
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        objs = []
        for mod in modules:
            src = REPO / "src" / f"{mod}.s"
            obj = td / f"{mod}.o"
            rc, out = sh(["ca65", "--cpu", "6502", "-I", "src", "-o", str(obj), str(src)])
            if rc:
                failures.append(f"footprint basis: {mod}.s does not assemble")
                print(f"  BASIS FAIL: {mod}.s\n{out[:200]}")
                return
            objs.append(str(obj))
        mp = td / "l.map"
        rc, out = sh(["ld65", "-o", str(td / "o.prg"), "-C", "src/c64.cfg",
                      "-m", str(mp), *objs, str(sha2_standin(td))])
        if rc or not mp.exists():
            failures.append("footprint basis: reference link failed")
            print(f"  BASIS FAIL: link error\n{out[:300]}")
            return
        sums = {}
        for o in objs:
            for n, sz in _SEG_RE.findall(sh(["od65", "--dump-segments", o])[1]):
                if int(sz):
                    sums[n] = sums.get(n, 0) + int(sz)
        mapping_lines = mp.read_text().splitlines()
        placed = {}
        for line in mapping_lines:
            m = re.match(r"(LIB_\S+)\s+[0-9A-F]{6}\s+[0-9A-F]{6}\s+([0-9A-F]{6})",
                         line.strip())
            if m:
                placed[m.group(1)] = int(m.group(2), 16)
    if not placed:
        failures.append("footprint basis: parsed no segments from the map -- "
                        "the check is vacuous, not passing")
        print("  BASIS FAIL: empty map parse")
        return

    # Second half: a bounded change detector on the inter-segment gaps. Those
    # gaps are NOT charged (issue #161) -- they are the consumer's to compute --
    # but their staying under one page per aligned segment is the
    # observable form of "the only fill outside a segment is a single
    # page-alignment boundary". If that stops holding, the placement changed
    # shape and this leg's reasoning no longer describes the artifact, so it
    # fails rather than passing silently. Measured, not argued.
    starts = {}
    for line in mapping_lines:
        m = re.match(r"(LIB_\S+)\s+([0-9A-F]{6})\s+([0-9A-F]{6})\s+([0-9A-F]{6})",
                     line.strip())
        if m:
            starts[m.group(1)] = (int(m.group(2), 16), int(m.group(3), 16))
            note_examined(1, "placed segment")
    real_fill = 0
    for seg in FOOTPRINT_ALIGNED & set(starts):
        st = starts[seg][0]
        prev_end = max((e for n, (b, e) in starts.items()
                        if e < st and n != seg), default=None)
        if prev_end is not None:
            real_fill += st - prev_end - 1
    bound = INTER_SEGMENT_FILL_BOUND * len(FOOTPRINT_ALIGNED & set(starts))
    if real_fill > bound:
        failures.append(
            f"footprint basis: inter-segment fill measures {real_fill} B, over "
            f"the {bound} B bound (one page per aligned segment) -- "
            f"the placement is no longer one alignment boundary per segment, so "
            f"re-derive what the §5 measurand covers before trusting it")
        print(f"  BASIS FAIL: inter-segment fill {real_fill} > bound {bound}")
    else:
        # NOT a pass/fail result -- review finding F4. This number is reported,
        # not checked: nothing pins it and the comparison against `bound` cannot
        # redden (the gap is `(-previous_end) mod $100`, so it cannot exceed
        # 255 by construction). Printing it as "OK" made it read as a passing
        # check to anyone scanning output, which is the failure mode this file
        # exists to prevent. Pinning the value exactly was considered and
        # rejected: any code growth shifts segment offsets, so an exact pin
        # would redden on ordinary commits and be updated reflexively, which is
        # a worse kind of dishonest green. Read it as a value to eyeball across
        # commits, and see issue #159 for the coverage this leg genuinely lacks.
        print(f"  inter-segment fill (reported, not checked): {real_fill} B "
              f"-- consumer-side placement, not charged to the §5 measurand")
    bad = [(k, sums.get(k, 0), v) for k, v in sorted(placed.items())
           if sums.get(k, 0) != v]
    if bad:
        for k, a, b in bad:
            failures.append(
                f"footprint basis: {k} od65 sum {a} != placed {b} (+{b - a} of "
                f"WITHIN-segment fill). measured_code_rodata() is a sum of "
                f"member object sizes and §5's measurand is the placed span; "
                f"this identity is the only thing making them equal, so every "
                f"§5 figure is now low by that fill")
            print(f"  BASIS FAIL [{k}]: od65 {a} vs placed {b} (+{b - a})")
    else:
        print(f"  basis OK ({len(placed)} segments, od65 sums == placed sizes: "
              f"the sum-based §5 measurand equals the placed span)")


# Names the contract says no library may export in ANY configuration -- not
# "gated", not "deprecated", forbidden. Distinct from BARE_GATED, whose names
# a default build legitimately exports for the §6.5 window and only the
# LIB_NO_BARE_EXPORTS build must suppress.
#   §8.0 (SPEC.md:271)  the LIB_SHARED_PRIMITIVES_* bit constants
#   §8.1 (SPEC.md:345)  LIB_SHARED_SQTAB_BASE, and sqtab_lo/sqtab_hi derived
#                       from it -- the latter exported, gated, from v0.10.0
#                       through v0.15.0 and removed at v0.16.0
#   §8.2 (SPEC.md:389)  every LIB_SHARED_REU_MUL_* consumer-input equate
FORBIDDEN_EXPORTS = {"sqtab_lo", "sqtab_hi", "LIB_SHARED_SQTAB_BASE"}
FORBIDDEN_EXPORTS_RE = re.compile(r"^LIB_SHARED_(REU_MUL_|PRIMITIVES_)")


# --- Pass (3): every consumer knob, DERIVED -------------------------------
# Review gap (tX): the knob pass used to perturb a hand-listed four knobs, so
# `.if LIB_NISTCURVES_REU_SETTLE_ITER <> 8 / .export sqtab_lo` in reu_config.s
# passed. The population is now derived from the sources the archives are
# built from (derive_knobs): every `.ifndef X` whose block assigns X, plus
# every `.ifdef X` whose block reads X as a value. Every derived knob must
# have a row here or in KNOB_UNPERTURBABLE (an unclassified knob FAILS), and a
# row whose knob is no longer derived also fails (stale table).
#
# Two passes, each a full Makefile build of every archive:
#   HI -- every perturbable knob moved, upward where it is ordered;
#   LO -- moved again to a second value, downward where the default allows,
#         so an inequality gate (`.if X > d` or `.if X < d`) cannot sit on
#         one side of both. A knob with no row in LO is perturbed in HI only
#         (its default is already the minimum, or its pair is driven there).
# One combined pass per direction is enough: every value below satisfies
# the knob's own asserts (page alignment, bank < 31, the 1..255 settle range,
# the §8.0 mask subset and onchip invariants, the 48 MHz settle-floor
# margins) with every other knob moved at the same time.
# ZP slots are routed through CONTRACT_ZP_DEFINES (§6.2); the rest through
# CONTRACT_DEFINES.
KNOB_PASS_HI = {
    "LIB_SHARED_SQTAB_BASE": 0xA000,
    "LIB_SHARED_REU_MUL_BANK": 0x05,
    "LIB_SHARED_REU_MUL_STAGE_LO": 0x7000,
    "LIB_NISTCURVES_REU_BANK_COMB": 0x0A,
    "LIB_NISTCURVES_REU_OFFSET_COMB_P256": 0x8000,
    "LIB_NISTCURVES_REU_OFFSET_COMB_P384": 0x2000,   # 24 KB below P-256's $8000
    "LIB_NISTCURVES_REU_SETTLE_ITER": 200,
    "REU_SETTLE_FLOOR_CYCLES_48MHZ": 55,     # < the 60 B tightest-site margin
    "LIB_NISTCURVES_REU_BANKS_USED": 0x00FF,
    "LIB_NISTCURVES_ZP_USAGE_BYTES": 200,
    "LIB_NISTCURVES_RESIDENT_BYTES": 60000,
    "LIB_NISTCURVES_COLD_BYTES": 60000,
    "LIB_NISTCURVES_SHARED_PRIMITIVES": 0x0001,
    "LIB_NISTCURVES_SHARED_CONSUMES": 0x0005,
    "LIB_SHARED_PRIMITIVES_SQTAB": 0x0010,
    "LIB_SHARED_PRIMITIVES_REU_MUL": 0x0020,
    "LIB_SHARED_PRIMITIVES_CT_MUL_8X8": 0x0040,
}
KNOB_PASS_LO = {
    "LIB_SHARED_SQTAB_BASE": 0x9800,
    "LIB_NISTCURVES_REU_BANK_MUL": 0x07,     # direct; SHARED_REU_MUL_BANK stays 0
    "LIB_SHARED_REU_MUL_STAGE_LO": 0x5000,
    "LIB_NISTCURVES_REU_BANK_COMB": 0x01,
    "LIB_NISTCURVES_REU_OFFSET_COMB_P384": 0x8000,   # above P-256's $0000..$3FFF
    "LIB_NISTCURVES_REU_SETTLE_ITER": 1,
    "REU_SETTLE_FLOOR_CYCLES_48MHZ": 1,
    "LIB_NISTCURVES_REU_BANKS_USED": 0x0000,
    "LIB_NISTCURVES_ZP_USAGE_BYTES": 1,
    "LIB_NISTCURVES_RESIDENT_BYTES": 1,
    "LIB_NISTCURVES_COLD_BYTES": 1,
    "LIB_NISTCURVES_SHARED_PRIMITIVES": 0x0000,
    "LIB_NISTCURVES_SHARED_CONSUMES": 0x0001,
}
# Knobs that are only meaningful as a pair: the companion is driven alongside
# with the stated offset (§8.2: stage_hi = stage_lo + $100, asserted).
KNOB_COMPANIONS = {"LIB_SHARED_REU_MUL_STAGE_LO": ("LIB_SHARED_REU_MUL_STAGE_HI", 0x100)}
# Knobs that cannot be moved at all, and why.
KNOB_UNPERTURBABLE = {
    "LIB_SHARED_REU_MUL_OFFSET": "asserted = $0000 in src/reu_banks.inc (SPEC §8.2 "
                                 "v0.x.0 constraint); any other value is an "
                                 "assemble error, not a configuration",
}
# Where a perturbed knob is SEEN in the built archives, when that is not the
# knob's own name. Every perturbed knob is checked: each member exporting the
# observed symbol must carry the knob value, and at least one must exist.
KNOB_OBSERVED_AS = {
    "LIB_SHARED_SQTAB_BASE": "LIB_NISTCURVES_SHARED_SQTAB_BASE",
    "LIB_SHARED_REU_MUL_BANK": "LIB_NISTCURVES_SHARED_REU_MUL_BANK",
    "LIB_SHARED_REU_MUL_STAGE_LO": "nistcurves_mul_dma_lo",
}
# Perturbed but not observable in any artifact, and why. Still swept for
# forbidden exports under the perturbation -- the sweep is the point; the
# observation only proves the knob reached the build.
KNOB_UNOBSERVABLE = {
    "REU_SETTLE_FLOOR_CYCLES_48MHZ": "assert-only (src/reu_dma_done.inc): a "
                                     "measured floor, never exported",
    # The three §8.0 bit constants are not exported (SPEC.md:271 forbids it),
    # and their only consumer in the archive, the LIB_NISTCURVES_SHARED_*
    # mask derivation in src/lib_manifest.s, is itself overridden in pass HI
    # (KNOB_PASS_HI sets both masks), so no exported value depends on them
    # in the one pass that moves them.
    "LIB_SHARED_PRIMITIVES_SQTAB": "§8.0 bit constant: not exported (SPEC.md:271); "
                                   "its only reader, the mask derivation, is "
                                   "overridden in the same pass",
    "LIB_SHARED_PRIMITIVES_REU_MUL": "§8.0 bit constant: not exported; its mask "
                                     "reader is overridden in the same pass",
    "LIB_SHARED_PRIMITIVES_CT_MUL_8X8": "§8.0 bit constant: not exported; its mask "
                                        "reader is overridden in the same pass",
}
KNOB_SCAN_EXCLUDE_SUFFIX = "_INCLUDED"      # header include guards, not knobs
# ca65 directives are case-insensitive, and a guard has three spellings:
#   .ifndef X  /  .if .not .defined(X)      -> "ifndef"
#   .ifdef X   /  .if .defined(X)           -> "ifdef"
# Review mutants k1 (`.if .not .defined(NC_K1)`) and k3 (`.IFNDEF NC_K3`) each
# introduced a knob the old, lower-case, `.ifndef`/`.ifdef`-only scan missed.
_KNOB_GUARD_RE = re.compile(
    r"^\s*(?:\.(?P<kw>ifndef|ifdef)\s+(?P<x1>[A-Za-z_]\w*)"
    r"|\.if\s+(?P<neg>\.not\s+)?\.defined\s*\(\s*(?P<x2>[A-Za-z_]\w*)\s*\))"
    r"\s*(?:;.*)?$", re.I)
_INCLUDE_RE = re.compile(r'^\s*\.include\s+"([^"]+)"', re.M | re.I)


def _guard_kind(m):
    """("ifndef"|"ifdef", name) for a _KNOB_GUARD_RE match."""
    if m.group("kw"):
        return m.group("kw").lower(), m.group("x1")
    return ("ifndef" if m.group("neg") else "ifdef"), m.group("x2")


def archived_source_files(archives):
    """Every source a shipped arm is assembled from, plus every file those
    `.include`, transitively (Makefile-derived; .include matched case-
    insensitively, as ca65 does)."""
    srcs = {src for src, _d, _u in shipped_object_arms(archives).values()}
    todo = [REPO / "src" / f"{x}.s" for x in sorted(srcs)]
    files = []
    while todo:
        f = todo.pop()
        if f in files or not f.exists():
            continue
        files.append(f)
        todo += [REPO / "src" / inc for inc in _INCLUDE_RE.findall("\n".join(_src_lines(f)))]
    return sorted(files)


def derive_knobs(archives):
    """{knob: "file:line"} for every consumer-overridable value the archived
    sources read, and the set of those that are ZP slots (CONTRACT_ZP_DEFINES).

    Population: the source of every shipped object arm (Makefile-derived) plus
    every file those sources `.include`, transitively. A guard is a KNOB when
    its block -- up to the matching `.else`/`.endif` -- assigns the name
    (`.ifndef X` ... `X = ...`) or reads it as a value (`.ifdef X` ...
    `... = X`). A pure presence switch (`.ifdef FP_ONCHIP_MUL`), an import
    guard (`.ifndef X` / `.import X`) and a `*_INCLUDED` header guard are not
    knobs."""
    files = archived_source_files(archives)
    knobs, zp = {}, set()
    for f in files:
        lines = _src_lines(f)
        for i, ln in enumerate(lines):
            m = _KNOB_GUARD_RE.match(ln)
            if not m:
                continue
            kind, x = _guard_kind(m)
            if x.endswith(KNOB_SCAN_EXCLUDE_SUFFIX):
                continue
            depth, body = 0, []
            for nxt in lines[i + 1:]:
                if re.match(r"^\s*\.if", nxt, re.I):
                    depth += 1
                elif re.match(r"^\s*\.endif", nxt, re.I):
                    if depth == 0:
                        break
                    depth -= 1
                elif re.match(r"^\s*\.else", nxt, re.I) and depth == 0:
                    break
                body.append(nxt.split(";", 1)[0])
            text = "\n".join(body)
            assigns = re.search(rf"^\s*{x}\s*:?=", text, re.M)   # symbols are case-sensitive
            reads = re.search(rf"^\s*[A-Za-z_]\w*\s*:?=[^\n\"]*\b{x}\b", text, re.M)
            if (kind == "ifndef" and assigns) or (kind == "ifdef" and reads):
                knobs.setdefault(x, f"{f.name}:{i + 1}")
                if f.name == "zp_config.s":
                    zp.add(x)
    return knobs, zp


# --- Pass (4): presence switches -------------------------------------------
# Review mutant k5 keyed a forbidden export on
#   .if .defined(SHARED_SQTAB_INIT) .and (.not .defined(SHARED_CT_MUL_8X8))
# -- the shape of a consumer's deferral build, c64-https's among them -- and
# passed: passes (1)-(3) only ever build each arm with the switches the
# Makefile gives it. Every presence switch the archived sources test is now
# DERIVED (derive_switches) and must be classified here, ratcheted both ways:
#   CONSUMER_SWITCHES -- switches a consumer sets through CONTRACT_DEFINES on
#     EVERY TU. Swept below, alone and in the documented combinations.
#   VARIANT_SWITCHES -- arm selectors the Makefile sets per object rule; each
#     shipped arm is already swept with its own set by passes (1)-(3). The
#     claim is checked: each must appear in a Makefile object rule.
CONSUMER_SWITCHES = {
    "LIB_NO_BARE_EXPORTS": "§6.5 build-wide gate for deprecated bare names",
    "SHARED_SQTAB_INIT": "§8.1 deferral",
    "SHARED_CT_MUL_8X8": "§8.3 deferral",
    "SHARED_REU_MUL_INIT": "§8.2 deferral (moves with _FETCH)",
    "SHARED_REU_MUL_FETCH": "§8.2 deferral (moves with _INIT)",
}
VARIANT_SWITCHES = {
    "ECDSA_NO_COMB", "FP_ONCHIP_MUL", "LIB_P256_COMB_ONLY",
    "LIB_P256_VERIFY_ONLY", "LIB_P384_CURVE_ONLY", "LIB_P384_VERIFY_ONLY",
}
# Switches that may only be set together: lib_manifest.s errors out on
# SHARED_REU_MUL_INIT without SHARED_REU_MUL_FETCH (§8.2 both-or-neither), so
# a "single-switch" arm for either is the pair.
SWITCH_UNITS = [
    ("LIB_NO_BARE_EXPORTS",),
    ("SHARED_SQTAB_INIT",),
    ("SHARED_CT_MUL_8X8",),
    ("SHARED_REU_MUL_INIT", "SHARED_REU_MUL_FETCH"),
]
# Documented consumer combinations, each swept as its own full build. The
# first is c64-https's P-256 CONTRACT_DEFINES verbatim
# (tools/integration/build_nistcurves_p256.sh:395 in that repo), base
# included; the second is the minimal deferral pair the review named; the
# third is full §8.1-§8.3 deferral without the bare-name gate.
SWITCH_COMBOS = {
    "c64-https P-256": "-D SHARED_SQTAB_INIT -D SHARED_REU_MUL_INIT "
                       "-D SHARED_REU_MUL_FETCH -D SHARED_CT_MUL_8X8 "
                       "-D LIB_NO_BARE_EXPORTS=1 -D LIB_SHARED_SQTAB_BASE=0xBC00",
    "bare-gate + sqtab deferral": "-D LIB_NO_BARE_EXPORTS=1 -D SHARED_SQTAB_INIT",
    "full §8.1-§8.3 deferral": "-D SHARED_SQTAB_INIT -D SHARED_CT_MUL_8X8 "
                               "-D SHARED_REU_MUL_INIT -D SHARED_REU_MUL_FETCH",
}
_SWITCH_NAME_RE = re.compile(
    r"\.(?:ifn?def)\s+([A-Za-z_]\w*)|\.defined\s*\(\s*([A-Za-z_]\w*)\s*\)", re.I)


def derive_switches(archives, knobs):
    """{switch: [files]}: every name the archived sources test for presence
    (`.ifdef`, `.ifndef`, `.defined()`, any case) that is not a knob and not a
    `*_INCLUDED` guard."""
    found = {}
    for f in archived_source_files(archives):
        for ln in _src_lines(f):
            for m in _SWITCH_NAME_RE.finditer(ln.split(";", 1)[0]):
                x = m.group(1) or m.group(2)
                if x in knobs or x.endswith(KNOB_SCAN_EXCLUDE_SUFFIX):
                    continue
                found.setdefault(x, set()).add(f.name)
    return {k: sorted(v) for k, v in found.items()}


def knob_pass_values(knobs, zp):
    """(hi, lo) value dicts for every derived knob. ZP slot values are
    computed from each slot's parsed default rather than tabled: +$60 / +$40
    for slots below $80, -$40 / -$30 above, which keeps every moved slot
    clear of every default slot and of each other."""
    zp_text = _src_text(REPO / "src" / "zp_config.s")
    hi, lo = dict(KNOB_PASS_HI), dict(KNOB_PASS_LO)
    for x in sorted(zp):
        m = re.search(rf"^\s*{x}\s*=\s*\$([0-9a-fA-F]+)", zp_text, re.M)
        d = int(m.group(1), 16)
        hi[x] = d + 0x60 if d < 0x80 else d - 0x40
        lo[x] = d + 0x40 if d < 0x80 else d - 0x30
    return hi, lo


def forbidden(names):
    return {n for n in names if n in FORBIDDEN_EXPORTS
            or FORBIDDEN_EXPORTS_RE.match(n)}


@leg
def forbidden_export_check(failures, archives):
    """§8.0/§8.1/§8.2: names no library may export, in the BUILT objects of
    the configurations listed below -- a sample, not every configuration.
    An export keyed on a switch combination or knob value this leg does not
    build passes here; forbidden_export_source_scan reads the source text of
    every arm at once and closes that.

    Four populations, because each misses something the others see:
    (1) every member of every BUILT archive, extracted with `ar65 x` -- the
        artifact a consumer links, including deferral arms (app-owned) that
        no source sweep reproduces unless it reads the Makefile right;
    (2) every shipped object arm re-assembled from source both ungated and
        under LIB_NO_BARE_EXPORTS -- the gated build is one no default
        archive ships, so (1) cannot see it;
    (3) every archive rebuilt by the REAL Makefile, in a throwaway BUILD_DIR,
        twice (KNOB_PASS_HI / KNOB_PASS_LO), with EVERY consumer knob the
        archived sources read moved off its default -- the knob set derived
        by derive_knobs(), not listed. Review mutants sA (`.if
        LIB_SHARED_SQTAB_BASE <> $9c00`) and tX (`.if
        LIB_NISTCURVES_REU_SETTLE_ITER <> 8`) each keyed a forbidden export
        on a knob; (1) and (2) only assemble at defaults and saw neither.
        Driving make keeps the arms Makefile-derived (make decides which TU
        sees CONTRACT_ZP_DEFINES). Each perturbed knob must be SEEN in the
        artifact, or carry a recorded reason it cannot be
        (KNOB_UNOBSERVABLE) -- a pass whose knobs silently missed the build
        would re-test the defaults;
    (4) every presence switch the archived sources test (derive_switches),
        each consumer switch alone (SWITCH_UNITS) and in the documented
        combinations (SWITCH_COMBOS, incl. c64-https's exact P-256 set), one
        real `make -k` build each in a throwaway BUILD_DIR, scanning the
        OBJECTS produced. Review mutant k5 keyed a forbidden export on
        `.defined(SHARED_SQTAB_INIT) .and .not .defined(SHARED_CT_MUL_8X8)`;
        (1)-(3) never build an arm with a switch its Makefile rule lacks. An
        object may be missing only when its own rule already sets one of the
        configuration's switches (ca65 `'X' is already defined` -- the
        app-owned arm, swept as itself by (1)); any other gap fails.
    Every dump must be readable (od65_export_names is None/COUNT_MISMATCH on
    an untrustworthy dump), and an empty population fails: an absence
    assertion over nothing is the empty-population shape.

    KNOWN LIMIT, accepted (review L2 of #183): pass (4) samples the switch
    space (each consumer switch alone plus SWITCH_COMBOS), not its powerset,
    and pass (3) moves every knob to two values, not all. An export keyed
    on an unbuilt combination is caught by forbidden_export_source_scan,
    which reads every arm of the text at once, not here."""
    import tempfile
    print("\n=== §8 forbidden exports (sqtab_lo/hi, LIB_SHARED_* inputs) ===")
    hits, unreadable, members = [], [], 0
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        built = sorted(LIBDIR.glob("*.a"))
        if not built:
            failures.append("forbidden exports: no archives built -- vacuous")
            print("  FORBID FAIL: no archives found")
            return
        for apath in built:
            rc, out = sh(["ar65", "t", str(apath)])
            names = [ln.strip() for ln in out.splitlines()
                     if ln.strip().endswith(".o")]
            if rc or not names:
                unreadable.append(f"{apath.name} (ar65 t)")
                continue
            xdir = td / apath.stem
            xdir.mkdir()
            p = subprocess.run(["ar65", "x", str(apath), *names], cwd=xdir,
                               capture_output=True, text=True)
            if p.returncode:
                unreadable.append(f"{apath.name} (ar65 x)")
                continue
            for mem in names:
                ex = od65_export_names(xdir / mem)
                if ex is None or ex is COUNT_MISMATCH:
                    unreadable.append(f"{apath.name}:{mem}")
                    continue
                members += 1
                note_examined(1, "archive member")
                bad = forbidden(ex)
                if bad:
                    hits.append(f"{apath.name}:{mem} exports {sorted(bad)}")
        arms = shipped_object_arms(archives)
        nsrc = 0
        for obj, (src, defines, using) in sorted(arms.items()):
            for gated in (False, True):
                dargs = []
                for d in defines:
                    dargs += ["-D", d]
                if gated:
                    dargs += ["-D", "LIB_NO_BARE_EXPORTS=1"]
                o = td / f"{'g' if gated else 'u'}_{obj}.o"
                rc, _ = sh(["ca65", "--cpu", "6502", "-I", "src", *dargs,
                            "-o", str(o), f"src/{src}.s"])
                ex = None if rc else od65_export_names(o)
                label = f"{obj}.o{' [gated]' if gated else ''}"
                if ex is None or ex is COUNT_MISMATCH:
                    unreadable.append(label)
                    continue
                nsrc += 1
                note_examined(1, "source arm")
                bad = forbidden(ex)
                if bad:
                    hits.append(f"{label} from src/{src}.s exports {sorted(bad)}")
        # (3) derived consumer knobs, two passes, through the real Makefile.
        nknob = 0
        knobs, zp = derive_knobs(archives)
        note_examined(len(knobs), "derived knob")
        classified = set(KNOB_PASS_HI) | set(KNOB_PASS_LO) | set(KNOB_UNPERTURBABLE) | zp
        companions = {c for c, _o in KNOB_COMPANIONS.values()}
        unclassified = sorted(set(knobs) - classified)
        stale = sorted(classified - set(knobs) - companions)
        if not knobs:
            failures.append("forbidden exports: derived no consumer knobs -- the "
                            "knob scan examined nothing")
        if unclassified:
            failures.append(f"forbidden exports: knobs {unclassified} "
                            f"({[knobs[k] for k in unclassified]}) have no "
                            "perturbation row -- add them to KNOB_PASS_HI (and "
                            "_LO) or KNOB_UNPERTURBABLE with a reason")
            print(f"  FORBID FAIL: unclassified knobs {unclassified}")
        if stale:
            failures.append(f"forbidden exports: perturbation rows {stale} name "
                            "no knob the sources still read -- stale table")
            print(f"  FORBID FAIL: stale knob rows {stale}")
        hi, lo = knob_pass_values(knobs, zp)
        passes_ok = []
        for pname, vals in (("HI", hi), ("LO", lo)):
            vals = {k: v for k, v in vals.items() if k in knobs}
            for k, (c, off) in KNOB_COMPANIONS.items():
                if k in vals:
                    vals[c] = vals[k] + off
            cdef = " ".join(f"-D {k}=0x{v:X}" for k, v in sorted(vals.items())
                            if k not in zp)
            zdef = " ".join(f"-D {k}=0x{v:X}" for k, v in sorted(vals.items())
                            if k in zp)
            kb = td / f"knobs_{pname}"
            kb.mkdir()
            targets = [str(kb / "lib" / a) for a in sorted(archives)]
            rc, out = sh([MAKE_PROG, "-C", str(REPO), f"BUILD_DIR={kb}",
                          f"CONTRACT_DEFINES={cdef}", f"CONTRACT_ZP_DEFINES={zdef}",
                          *targets])
            if rc:
                failures.append(f"forbidden exports: knob pass {pname} build "
                                f"failed: {out.strip()[-400:]}")
                print(f"  FORBID FAIL: knob pass {pname} build failed")
                continue
            exported = {}          # symbol -> [(where, value)]
            for a in sorted(archives):
                apath = kb / "lib" / a
                rc, out = sh(["ar65", "t", str(apath)])
                names = [ln.strip() for ln in out.splitlines()
                         if ln.strip().endswith(".o")]
                xdir = td / f"kx_{pname}_{apath.stem}"
                xdir.mkdir()
                if rc or not names or subprocess.run(
                        ["ar65", "x", str(apath), *names], cwd=xdir,
                        capture_output=True).returncode:
                    unreadable.append(f"{a} (knob pass {pname})")
                    continue
                for mem in names:
                    ex = od65_export_names(xdir / mem)
                    if ex is None or ex is COUNT_MISMATCH:
                        unreadable.append(f"{a}:{mem} (knob pass {pname})")
                        continue
                    nknob += 1
                    note_examined(1, "knob-pass member")
                    bad = forbidden(ex)
                    if bad:
                        hits.append(f"{a}:{mem} [knob pass {pname}] exports "
                                    f"{sorted(bad)}")
                    for k in vals:
                        sym = KNOB_OBSERVED_AS.get(k, k)
                        if sym in ex:
                            exported.setdefault(sym, []).append(
                                (f"{a}:{mem}", od65_value([xdir / mem], sym)))
            unseen = []
            for k, want in sorted(vals.items()):
                if k in KNOB_UNOBSERVABLE or k in companions:
                    continue
                seen = exported.get(KNOB_OBSERVED_AS.get(k, k), [])
                wrong = [(w, v) for w, v in seen if v != want]
                if not seen or wrong:
                    unseen.append(k)
                    failures.append(
                        f"forbidden exports: knob {k} (pass {pname}, want "
                        f"${want:04X}) did not reach the artifacts "
                        f"({'nothing exports ' + KNOB_OBSERVED_AS.get(k, k) if not seen else wrong[:3]})"
                        " -- observe it, or record why it cannot be "
                        "(KNOB_UNOBSERVABLE)")
            if not unseen:
                passes_ok.append(f"{pname}: {len(vals)} knobs")
        # (4) presence switches: single-unit arms + documented combinations.
        switches = derive_switches(archives, knobs)
        note_examined(len(switches), "derived switch")
        arms = shipped_object_arms(archives)
        mk_switches = {d.split("=")[0] for _s, ds, _u in arms.values() for d in ds}
        roster = set(CONSUMER_SWITCHES) | VARIANT_SWITCHES
        unrostered = sorted(set(switches) - roster)
        stale_sw = sorted(roster - set(switches))
        fake_variant = sorted(VARIANT_SWITCHES - mk_switches)
        unit_names = {x for u in SWITCH_UNITS for x in u}
        if not switches:
            failures.append("forbidden exports: derived no presence switches")
        if unrostered:
            failures.append(f"forbidden exports: presence switches {unrostered} "
                            f"({[switches[x] for x in unrostered]}) are in neither "
                            "CONSUMER_SWITCHES nor VARIANT_SWITCHES -- classify "
                            "them so pass (4) sweeps or justifies them")
            print(f"  FORBID FAIL: unclassified switches {unrostered}")
        if stale_sw:
            failures.append(f"forbidden exports: switch roster names {stale_sw}, "
                            "which no archived source tests -- stale roster")
        if fake_variant:
            failures.append(f"forbidden exports: VARIANT_SWITCHES {fake_variant} "
                            "are set by no Makefile object rule, so no arm "
                            "sweeps them -- they are consumer switches")
        if set(CONSUMER_SWITCHES) != unit_names:
            failures.append(f"forbidden exports: SWITCH_UNITS covers "
                            f"{sorted(unit_names)}, CONSUMER_SWITCHES is "
                            f"{sorted(CONSUMER_SWITCHES)} -- every consumer switch "
                            "needs a single-unit arm")
        configs = [(f"switch {'+'.join(u)}",
                    " ".join(f"-D {x}" + ("=1" if x == "LIB_NO_BARE_EXPORTS" else "")
                             for x in u)) for u in SWITCH_UNITS]
        configs += [(f"combo {n}", d) for n, d in SWITCH_COMBOS.items()]
        nswitch, sw_ok = 0, []
        for label, cdef in configs:
            set_here = set(re.findall(r"-D\s+([A-Za-z_]\w*)", cdef))
            kb = td / ("sw_" + re.sub(r"\W+", "_", label))
            kb.mkdir()
            targets = [str(kb / "lib" / a) for a in sorted(archives)]
            # -k: an arm whose own Makefile rule already sets one of these
            # switches cannot take it twice (`'X' is already defined`) --
            # the app-owned arm -- and must not stop the rest of the build.
            # The scan is over the OBJECTS make produced, not a link.
            _rc, out = sh([MAKE_PROG, "-k", "-C", str(REPO), f"BUILD_DIR={kb}",
                           f"CONTRACT_DEFINES={cdef}", *targets])
            scanned, missing = 0, []
            for obj, (src, defines, _using) in sorted(arms.items()):
                o = kb / f"{obj}.o"
                if not o.exists():
                    dup = set_here & {d.split("=")[0] for d in defines}
                    if dup and any(f"'{d}' is already defined" in out for d in dup):
                        continue        # the arm already carries the switch
                    missing.append(obj)
                    continue
                ex = od65_export_names(o)
                if ex is None or ex is COUNT_MISMATCH:
                    unreadable.append(f"{obj}.o ({label})")
                    continue
                scanned += 1
                nswitch += 1
                note_examined(1, "switch-pass object")
                bad = forbidden(ex)
                if bad:
                    hits.append(f"{obj}.o [{label}] exports {sorted(bad)}")
            if missing:
                failures.append(f"forbidden exports: [{label}] objects {missing} "
                                "were not built for a reason other than an arm "
                                "already carrying the switch -- unscanned: "
                                + out.strip()[-300:])
                print(f"  FORBID FAIL: [{label}] unbuilt objects {missing}")
            elif scanned == 0:
                failures.append(f"forbidden exports: [{label}] scanned nothing")
            else:
                sw_ok.append(f"{label}: {scanned}")
        stale_unobs = sorted(set(KNOB_UNOBSERVABLE) - set(knobs))
        if stale_unobs:
            failures.append(f"forbidden exports: KNOB_UNOBSERVABLE names {stale_unobs},"
                            " which are not derived knobs -- stale table")
        knob_summary = (f"{len(knobs)} derived knobs ({len(zp)} ZP), "
                        f"{len(KNOB_UNPERTURBABLE)} unperturbable, "
                        f"{len(KNOB_UNOBSERVABLE)} perturbed-but-unobservable; "
                        f"passes {passes_ok}; {len(switches)} derived switches, "
                        f"{len(configs)} switch builds, {nswitch} objects {sw_ok}")
    if unreadable:
        failures.append(f"forbidden exports: unreadable {unreadable} -- an "
                        "unread dump is not a clean one")
        print(f"  FORBID FAIL: unreadable {unreadable}")
    if members == 0 or nsrc == 0 or nknob == 0:
        failures.append(f"forbidden exports: examined {members} archive "
                        f"members, {nsrc} source arms and {nknob} knob-pass "
                        "members -- vacuous")
        print("  FORBID FAIL: empty population")
    for h in hits:
        failures.append(f"forbidden exports: {h} (SPEC §8.0/§8.1/§8.2 MUST NOT)")
        print(f"  FORBID FAIL: {h}")
    if not hits and not unreadable and members and nsrc and nknob:
        print(f"  forbidden exports OK ({members} archive members across "
              f"{len(built)} archives + {nsrc} source arms, ungated and "
              f"gated + {nknob} members rebuilt in two derived-knob passes: "
              "none exports a §8 forbidden name)")
        print(f"  knob passes: {knob_summary}")


_SRC_EXPORT_RE = re.compile(r"\.(export|exportzp|global|globalzp)\b(.*)$", re.I)
_SRC_EXPORT_DIR_RE = re.compile(r"\.(export|exportzp|global|globalzp)\b", re.I)
_SRC_INCLUDE_RE = re.compile(r'^\s*(?:[A-Za-z_]\w*:)?\s*\.include\s+"([^"]*)"', re.I)
_SRC_DEFINE_RE = re.compile(r"^\s*\.define\s+([A-Za-z_]\w*)(\s*\()?(.*)$", re.I)


def _split_top(args):
    """Split an argument list on commas outside parentheses."""
    out, depth, cur = [], 0, ""
    for ch in args:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    return out + [cur]


def _src_lines(f):
    """A source file's lines. Decoded latin-1: ca65 takes any byte in a
    comment, and a strict UTF-8 read crashed the leg on one 0xFF byte
    (review mutant \\377). latin-1 maps every byte, so the file stays IN the
    population and an export after such a byte is still read. The ONE source
    reader: forbidden_export_check's knob/switch derivation
    (archived_source_files, derive_knobs, derive_switches) uses it too --
    its strict read crashed that leg on the same byte, a false red."""
    return _src_text(f).splitlines()


def _src_text(f):
    """A source or build-input file's whole text, decoded latin-1 (see
    _src_lines). EVERY read of src/, cfg/, an included source, the Makefile
    or a documented-gate file in this tool goes through here: a strict read
    anywhere turns a legal high byte in a comment into a LEG CRASH (review
    L4: 0xFF in src/mul_8x8.s crashed the packaging leg). Everything the
    legs match is ASCII, so a UTF-8 `§` read as two latin-1 characters
    changes no result. Write a derived copy back with
    encoding="latin-1" to keep it byte-identical."""
    return Path(f).read_bytes().decode("latin-1")


def _resolve_include(name, including):
    """The file ca65 would open for `.include "name"` from `including`, as
    the Makefile runs it (`-I src`), in ca65's own order: the including
    file's directory, then the -I directory. The current directory is NOT
    searched -- measured on ca65 V2.18: with leaf.inc only in the cwd,
    `Cannot open include file`; with it in cwd and src/, src/ wins. The
    previous order (including dir, cwd, src) read a decoy in the repo root
    while ca65 assembled src/'s copy (review L3(c), mutant S9). None when no
    candidate exists; the caller records that as a failure -- an include
    this scan cannot open is not a clean one."""
    for base in (including.parent, REPO / "src"):
        p = (base / name).resolve()
        if p.is_file():
            return p
    return None


def source_scan_population(archives):
    """Every file the scan reads: each shipped arm's source (Makefile-derived)
    plus every src/*.s and src/*.inc, and then the TRANSITIVE .include closure
    of all of them, whatever the path or extension. Returns (files,
    unresolved). Review R1 of #183: globbing src/ missed
    `.include "../cfg/evil_s4.inc"` and `.include "evil_s5.h"`."""
    roots = {(REPO / "src" / f"{s}.s").resolve()
             for s, _d, _u in shipped_object_arms(archives).values()}
    roots |= {p.resolve() for p in (REPO / "src").glob("*.s")}
    roots |= {p.resolve() for p in (REPO / "src").glob("*.inc")}
    files, unresolved, todo = [], [], sorted(roots)
    while todo:
        f = todo.pop()
        if f in files:
            continue
        if not f.is_file():
            unresolved.append(f"{f.relative_to(REPO) if f.is_relative_to(REPO) else f}: missing")
            continue
        files.append(f)
        for ln in _src_lines(f):
            m = _SRC_INCLUDE_RE.match(ln.split(";", 1)[0])
            if m:
                p = _resolve_include(m.group(1), f)
                if p is None:
                    unresolved.append(f"{_rel(f)}: .include \"{m.group(1)}\"")
                if p is not None and p not in files:
                    todo.append(p)
    return sorted(files), unresolved


def _rel(f):
    return str(f.relative_to(REPO)) if f.is_relative_to(REPO) else str(f)


# SHA names a source file may export: test buffers in TUs no archive contains.
# A row nothing exports any more fails the scan as stale.
SHA_SOURCE_ALLOWED = {("src/data_test.s", "sha384_msg_buf")}


@leg
def forbidden_export_source_scan(failures, archives):
    """§8.0/§8.1/§8.2: no source line exports a MUST-NOT name, whatever gates it.

    The same goes for SHA names (sha_names), which belong to c64-sha2.
    sha2_surface_check reads only the default build, so `.ifdef
    SHARED_SQTAB_INIT` / `.export sha384_update` in src/fp384.s passed it.
    SHA_SOURCE_ALLOWED lists the test-only exceptions.

    forbidden_export_check examines BUILT objects, so it sees exactly the
    configurations it builds: every shipped arm, two derived-knob passes and
    a fixed list of presence-switch builds. An export keyed on any other
    switch combination or knob value is invisible to it, and both shapes were
    demonstrated on #183 (reviews F1/F4 and c64-lib-contract item 3):
      `.if .defined(SHARED_SQTAB_INIT) .and .defined(SHARED_CT_MUL_8X8)
           .and (.not .defined(SHARED_REU_MUL_INIT))` / `.export sqtab_lo, ...`
      `.if LIB_SHARED_SQTAB_BASE = $8000` / `.export sqtab_lo, sqtab_hi`
    The second ships both names from `make lib CONTRACT_DEFINES='-D
    LIB_SHARED_SQTAB_BASE=0x8000'`.

    This leg reads the TEXT of its population (source_scan_population: every
    shipped arm's source, every src/*.s and *.inc, and the transitive
    .include closure of all of them, any path, any extension; an include it
    cannot open FAILS), ignoring conditional assembly entirely. It fails any
    `.export` / `.exportzp` / `.global` / `.globalzp` (line start or after a
    label, comma lists, `:addrsize`, `name = expr` / `name := expr`) of a
    forbidden name, in every arm at once. Before matching, each line has
    every one-line, parameterless `.define` expanded (so `.define NCX
    .export` / `NCX sqtab_lo` is read as the export it is). Exports inside a
    `.macro` (or `.mac`, ca65's short spelling) whose exported name is a macro parameter -- bare, or through
    `.ident(.sprintf("fmt", p...))` -- are expanded against every invocation
    of that macro (precalc_table.inc's §8.4 rows). Fails closed, as
    UNMODELLED: a parameterised `.define` whose body exports, any other
    `.ident`, an invocation argument it cannot read, an export item that does
    not start with an identifier, `.feature c_comments` and `.linecont`.

    KNOWN LIMITS, accepted (review L3 of #183). This is a text model of
    ca65's preprocessor, not ca65; two shapes still pass it:
      (a) a macro parameter forwarded through ANOTHER macro -- `.macro NCB
          m` / `NCA m`, with NCA exporting its parameter, invoked as `NCB
          sqtab_lo`. Templates are expanded one level, so the inner
          invocation's argument is read as the literal name `m`;
      (b) a `.define` redefined after a use: definitions are collected
          population-wide, last one wins, so a use is expanded with the
          final body rather than the body in force at that line.
      (c) in the other direction, a false red with no instance in the tree:
          `.export` followed by punctuation inside a string literal reads as
          an unmodelled form.
    Closing (a) and (b) means reimplementing ca65's macro and define semantics.
    The threat model is our own developers, not an adversary, and the built
    sweep (forbidden_export_check) plus the measured base pin
    (sqtab_pin_deferral_check) cover the configurations consumers actually
    build. (L3(c), include search order, was fixed instead: see
    _resolve_include.)"""
    print("\n=== §8 forbidden exports, source text (every arm, ungated) ===")
    files, unresolved = source_scan_population(archives)
    texts = {f: _src_lines(f) for f in files}
    hits, unmodelled, nlines = [], [], 0
    allowed_seen = set()

    def banned(names, f):
        sha = sha_names(names)
        ok = {n for n in sha if (_rel(f), n) in SHA_SOURCE_ALLOWED}
        allowed_seen.update((_rel(f), n) for n in ok)
        return forbidden(names) | (sha - ok)
    # Pass 1: one-line .define bodies, population-wide.
    defines = {}
    for f in files:
        for i, ln in enumerate(texts[f], 1):
            m = _SRC_DEFINE_RE.match(ln.split(";", 1)[0])
            if not m:
                continue
            if m.group(2):          # parameterised
                if _SRC_EXPORT_DIR_RE.search(m.group(3)):
                    unmodelled.append(f"{_rel(f)}:{i}: parameterised .define "
                                      f"exporting: {ln.strip()}")
                continue
            defines[m.group(1)] = m.group(3).strip()

    def expand(code):
        for _ in range(8):
            new = code
            for name, body in defines.items():
                new = re.sub(rf"(?<![\w.@]){re.escape(name)}(?!\w)",
                             lambda _m, b=body: b, new)
            if new == code:
                return code
            code = new
        return code

    templates = []        # (macro, kind, fmt, [param index], "file:line")
    for f in files:
        macro, params = None, []
        for i, ln in enumerate(texts[f], 1):
            code = ln.split(";", 1)[0]
            if _SRC_DEFINE_RE.match(code):
                continue
            mm = re.match(r"^\s*\.mac(?:ro)?\s+(\w+)(.*)$", code, re.I)
            if mm:
                macro = mm.group(1)
                params = [p.strip() for p in mm.group(2).split(",") if p.strip()]
                continue
            if re.match(r"^\s*\.endmac(?:ro)?\b", code, re.I):
                macro, params = None, []
                continue
            if re.search(r"\.linecont\b", code, re.I):
                unmodelled.append(f"{_rel(f)}:{i}: .linecont")
            code = expand(code)
            if re.search(r"\.feature\b.*\bc_comments\b", code, re.I):
                # A `/* */` comment can hide a name from the item parse below,
                # or join lines; this scan does not model it.
                unmodelled.append(f"{_rel(f)}:{i}: .feature c_comments")
            m = _SRC_EXPORT_RE.search(code)
            if not m:
                continue
            nlines += 1
            names = []
            for item in _split_top(m.group(2)):
                im = re.match(r'\s*\.ident\s*\(\s*\.sprintf\s*\(\s*"([^"]*)"'
                              r'((?:\s*,\s*\w+)*)\s*\)\s*\)', item, re.I)
                if im:
                    args = [a.strip() for a in im.group(2).split(",") if a.strip()]
                    if macro and all(a in params for a in args):
                        templates.append((macro, "fmt", im.group(1),
                                          [params.index(a) for a in args],
                                          f"{_rel(f)}:{i}"))
                    else:
                        unmodelled.append(f"{_rel(f)}:{i}: {ln.strip()}")
                    continue
                if re.search(r"\.ident\b", item, re.I):
                    unmodelled.append(f"{_rel(f)}:{i}: {ln.strip()}")
                    continue
                nm = re.match(r"\s*([A-Za-z_@][\w@]*)", item)
                if not nm:
                    if item.strip():     # an item we cannot read is not clean
                        unmodelled.append(f"{_rel(f)}:{i}: {ln.strip()}")
                    continue
                if macro and nm.group(1) in params:
                    templates.append((macro, "bare", "%s",
                                      [params.index(nm.group(1))], f"{_rel(f)}:{i}"))
                    continue
                names.append(nm.group(1))
            bad = banned(names, f)
            if bad:
                hits.append(f"{_rel(f)}:{i} `{ln.strip()}` exports {sorted(bad)}")
    # Expand each template against every invocation of its macro. A needed
    # argument that is not a string literal (fmt) or identifier/literal
    # (bare) cannot be read here: unmodelled.
    nexpanded = 0
    for macro, kind, fmt, idx, where in templates:
        for f in files:
            for i, ln in enumerate(texts[f], 1):
                code = expand(ln.split(";", 1)[0])
                inv = re.match(rf"^\s*(?:[A-Za-z_]\w*:)?\s*{macro}\b(?!\s*:)(.*)$", code)
                if not inv or re.match(r"^\s*\.mac(?:ro)?\b", code, re.I):
                    continue
                args = [a.strip() for a in _split_top(inv.group(1))]
                vals = []
                for k in idx:
                    a = args[k] if k < len(args) else ""
                    sm = re.fullmatch(r'"([^"]*)"', a)
                    if not sm and kind == "bare":
                        sm = re.fullmatch(r"([A-Za-z_@][\w@]*)", a)
                    if not sm:
                        unmodelled.append(f"{_rel(f)}:{i}: {macro} argument {k + 1} "
                                          f"({a!r}) feeds the export at {where}")
                        break
                    vals.append(sm.group(1))
                else:
                    name = fmt.replace("%%", "\0")
                    for v in vals:
                        name = name.replace("%s", v, 1)
                    name = name.replace("\0", "%")
                    nexpanded += 1
                    if "%" in name:
                        unmodelled.append(f"{where}: format {fmt!r} not expandable")
                    elif banned([name], f):
                        hits.append(f"{_rel(f)}:{i} `{ln.strip()}` exports "
                                    f"['{name}'] via {where}")
    note_examined(nexpanded, "macro-expanded export")
    note_examined(len(files), "source file")
    note_examined(nlines, "export directive")
    if not files or nlines == 0:
        failures.append(f"forbidden exports (source): examined {len(files)} files "
                        f"and {nlines} export directives -- vacuous")
        print("  FORBID SRC FAIL: empty population")
    for u in unresolved:
        failures.append(f"forbidden exports (source): cannot open {u} -- an "
                        "unread include is not a clean one")
        print(f"  FORBID SRC FAIL: unresolved {u}")
    for u in unmodelled:
        failures.append(f"forbidden exports (source): unmodelled form at {u} -- "
                        "this scan cannot read the exported name")
        print(f"  FORBID SRC FAIL: unmodelled {u}")
    for h in hits:
        failures.append(f"forbidden exports (source): {h} (SPEC §8.0/§8.1/§8.2 "
                        "MUST NOT, or a SHA name that belongs to c64-sha2; no "
                        "conditional excuses it)")
        print(f"  FORBID SRC FAIL: {h}")
    stale = sorted(SHA_SOURCE_ALLOWED - allowed_seen)
    if stale:
        failures.append(f"forbidden exports (source): SHA_SOURCE_ALLOWED rows "
                        f"nothing exports: {stale}")
        print(f"  FORBID SRC FAIL: stale SHA_SOURCE_ALLOWED rows {stale}")
    if files and nlines and not (hits or unmodelled or unresolved or stale):
        outside = sorted(_rel(f) for f in files if f.parent != (REPO / "src").resolve()
                         or f.suffix not in (".s", ".inc"))
        print(f"  forbidden exports (source) OK ({nlines} export directives + "
              f"{nexpanded} macro-expanded names, {len(defines)} .define(s) "
              f"expanded, in {len(files)} files: src/*.s + *.inc + .include "
              f"closure{' ' + str(outside) if outside else ''}; every "
              "conditional arm: none names a §8 forbidden symbol or a SHA name)")


ABI_BASELINE = REPO / "tools" / "abi_baseline.json"
ABI_DOC_FILES = ("API.md", "src/nistcurves.inc", "src/lib_version.s")
_ABI_DOC_RE = re.compile(r"LIB_NISTCURVES_ABI_VERSION\s*=\s*(\d+)\s*,\s*lderror")


def built_archive_exports(apath, td):
    """Union of every member's exports for one BUILT archive, or None if any
    member's dump is untrustworthy (an unread member is not an empty one)."""
    rc, out = sh(["ar65", "t", str(apath)])
    names = [ln.strip() for ln in out.splitlines() if ln.strip().endswith(".o")]
    if rc or not names:
        return None
    xdir = Path(td) / f"x_{apath.stem}"
    xdir.mkdir(exist_ok=True)
    p = subprocess.run(["ar65", "x", str(apath), *names], cwd=xdir,
                       capture_output=True, text=True)
    if p.returncode:
        return None
    exp = set()
    for mem in names:
        ex = od65_export_names(xdir / mem)
        if ex is None or ex is COUNT_MISMATCH:
            return None
        exp |= ex
    return exp


def built_abi_version():
    """LIB_NISTCURVES_ABI_VERSION as the BUILT lib_version.o carries it."""
    return od65_value([BUILD / "lib_version.o"], "LIB_NISTCURVES_ABI_VERSION")


ABI_REASON_MIN_WORDS = 4
_ABI_REASON_REF_RE = re.compile(r"#\d+|\bv\d+\.\d+\.\d+\b")


def abi_step_reason(text, k):
    """The stated reason for ABI step k -> k+1 in src/lib_version.s, or None.

    The reason is the rest of the `; k -> k+1` line. It must name an issue or
    a release and say at least ABI_REASON_MIN_WORDS words; otherwise the step
    is unexplained.

    ACCEPTED LIMIT (review tV2): this is a floor against the accidental bare
    arrow, not a judge of content. Determined filler ("#1 a b c d") satisfies
    it. Reviewing that the reason is true is the PR review's job."""
    for m in re.finditer(rf"^;\s*{k}\s*->\s*{k + 1}\b(.*)$", text, re.M):
        rest = m.group(1)
        words = re.findall(r"[A-Za-z][A-Za-z'-]+", _ABI_REASON_REF_RE.sub(" ", rest))
        if _ABI_REASON_REF_RE.search(rest) and len(words) >= ABI_REASON_MIN_WORDS:
            return rest.strip()
    return None


def abi_step_removals(text, k):
    """name -> [scope, ...] for step k -> k+1's `removes:` lines.

    `; k -> k+1 removes: a b c` declares names gone from EVERY baseline row
    (archive and mode) that exported them. A partial removal says where:
    `; k -> k+1 removes: a b [from x.a y.a]`, optionally naming a mode
    (`default` / `nobare`) inside the brackets. A scope is (archives or None
    for all, modes or None for all). Without the scope, one line written for
    one archive's drop waived the same name everywhere for the rest of the
    cycle.

    The declaration is source text written with the change, never read back
    from the build being checked: a list derived from the archives would
    approve whatever they happen to lack (self-comparison)."""
    decls = {}
    for m in re.finditer(rf"^;\s*{k}\s*->\s*{k + 1}\s+removes:(.*)$", text, re.M):
        body = m.group(1)
        sm = re.search(r"\[([^\]]*)\]", body)
        scope = (None, None)
        if sm:
            toks = [t for t in re.split(r"[\s,]+", sm.group(1)) if t and t != "from"]
            arch = frozenset(t for t in toks if t.endswith(".a"))
            modes = frozenset(t for t in toks if t in ("default", "nobare"))
            if not toks or set(toks) - arch - modes:
                raise ValueError(f"unreadable scope in removes line: {sm.group(0)}")
            scope = (arch or None, modes or None)
            body = body[:sm.start()] + body[sm.end():]
        for n in re.findall(r"[A-Za-z_]\w*", body):
            decls.setdefault(n, []).append(scope)
    return decls


def abi_step_archive_removals(text, k):
    """The archives step k -> k+1 declares dropped: the union of every
    `; k -> k+1 removes-archive: x.a y.a` line."""
    names = set()
    for m in re.finditer(rf"^;\s*{k}\s*->\s*{k + 1}\s+removes-archive:(.*)$", text, re.M):
        names |= set(re.findall(r"[\w.-]+\.a\b", m.group(1)))
    return names


@leg
def abi_surface_check(failures, archives):
    """SPEC §1/§7: a name the last RELEASE exported may disappear only if
    LIB_NISTCURVES_ABI_VERSION has moved past that release's value.

    Nothing tied the counter to the surface before this leg. CLAUDE.md said
    check-archives "pins the counter against the source", but no leg read the
    counter's VALUE: version_identity_check compares MAJOR/MINOR/PATCH only,
    and the manifest roster checks the ABI equate's presence. Review mutant
    sC (v0.16.0) kept the sqtab removal and set the counter back to 4, and
    check-archives passed.

    The comparand is tools/abi_baseline.json: the per-archive exports and ABI
    value of the last TAG, built from that tag by tools/gen_abi_baseline.py.
    Refresh it right after tagging each release. A baseline restated from this
    tree's sources would be self-comparison.

    Rules:
      * a baseline name no longer exported by the same archive, or a baseline
        archive no longer built, needs ABI > baseline ABI;
      * the ABI never goes down;
      * every step k -> k+1 between the two values needs a stated reason: a
        `; k -> k+1 <reason>` comment line in src/lib_version.s, where the
        reason on that line carries an issue reference (`#NNN`) or a release
        (`vX.Y.Z`) AND at least ABI_REASON_MIN_WORDS words. A bare arrow is not
        a reason: review mutant tV went ABI 4 -> 6 on `; 5 -> 6` alone and
        passed. An ABI that moved with no removal is allowed (§7 moves it for
        behaviour too), but not silently;
      * the names gone must EQUAL the union of the `; k -> k+1 removes: ...`
        lines for those steps (abi_step_removals). Without it the first
        removal of a cycle moved the counter and any later one rode through:
        contract review of #183 deleted `vic_bg` from src/constants.s and this
        leg printed "3 name(s) gone [... 'vic_bg']" and passed;
      * a baseline archive that is no longer built must be declared by a
        `; k -> k+1 removes-archive: x.a` line, and a declared archive must be
        in the baseline and absent from the Makefile. Of its names, only those
        NO current archive exports count as gone. Counting all of them forced
        `removes:` to list names every other archive still ships (the version
        and manifest equates), which waived deleting those names outright: the
        review of the SHA-384 move deleted the LIB_VERSION_MINOR / _PATCH
        exports and this leg passed.
    Scope: BOTH configurations the baseline records -- the default build
    ("archives") and the build-wide `LIB_NO_BARE_EXPORTS=1` build
    ("archives_nobare"), which is what c64-https and any multi-library
    consumer links. Until review F5 only the default was compared, so an
    export gated out under LIB_NO_BARE_EXPORTS alone was a removal no leg
    saw. The nobare archives are built here by the real Makefile in a
    throwaway BUILD_DIR, from the archive list the Makefile declares. Other
    CONTRACT_DEFINES (deferral switches, knob values) are not baselined. A
    missing, unparseable or empty baseline (either mode) fails; an empty
    population proves nothing."""
    import json
    print("\n=== §1/§7 ABI counter vs the last release's exported surface ===")
    try:
        base = json.loads(ABI_BASELINE.read_text())
        base_abi = int(base["abi"])
        modes = {"default": base["archives"], "nobare": base["archives_nobare"]}
        rows = modes["default"]
        tag = base.get("tag", "?")
    except FileNotFoundError:
        failures.append(f"abi surface: {ABI_BASELINE.relative_to(REPO)} is "
                        "missing -- nothing to compare the surface against")
        print("  ABI FAIL: baseline missing")
        return
    except (ValueError, KeyError, TypeError) as e:
        failures.append(f"abi surface: baseline unreadable ({e!r})")
        print(f"  ABI FAIL: baseline unreadable: {e!r}")
        return
    sys.path.insert(0, str(REPO / "tools"))
    from gen_abi_baseline import rows_digest
    if (not all(isinstance(r, dict) for r in modes.values())
            or base.get("rows_sha256") != rows_digest(base_abi, modes["default"],
                                                      modes["nobare"])):
        failures.append(
            f"abi surface: baseline content does not match its rows_sha256 "
            f"(recorded {str(base.get('rows_sha256'))[:12]}) -- a row or the ABI "
            "value was edited after generation, or the file predates the "
            "digest; regenerate with tools/gen_abi_baseline.py <tag>")
        print("  ABI FAIL: baseline content digest mismatch")
        return
    empty = sorted(f"{m}:{a}" for m, r in modes.items() for a, v in r.items()
                   if not v)
    if any(not r for r in modes.values()) or empty:
        failures.append(f"abi surface: baseline has no archives, or empty rows "
                        f"{empty} -- an absence check over nothing is vacuous")
        print("  ABI FAIL: baseline population empty")
        return
    cur_abi = built_abi_version()
    if cur_abi is None:
        failures.append("abi surface: LIB_NISTCURVES_ABI_VERSION not readable "
                        "from build/lib_version.o")
        print("  ABI FAIL: built ABI unreadable")
        return
    removed, unread = {}, []          # keys "mode:archive"
    gone_archives = sorted({a for r in modes.values() for a in r} - set(archives))
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        nb = td / "nobare"
        rc, out = sh([MAKE_PROG, "-C", str(REPO), f"BUILD_DIR={nb}",
                      "CONTRACT_DEFINES=-D LIB_NO_BARE_EXPORTS=1",
                      *[str(nb / "lib" / a) for a in sorted(archives)]])
        if rc:
            failures.append("abi surface: the LIB_NO_BARE_EXPORTS=1 build failed: "
                            + out.strip()[-400:])
            print("  ABI FAIL: nobare build failed")
            return
        libdirs = {"default": LIBDIR, "nobare": nb / "lib"}
        for mode, mrows in sorted(modes.items()):
            (td / f"ex_{mode}").mkdir(exist_ok=True)
            for aname, names in sorted(mrows.items()):
                apath = libdirs[mode] / aname
                note_examined(len(names), f"baseline export ({mode})")
                if aname in gone_archives:
                    continue                    # judged below, against the rest
                cur = built_archive_exports(apath, td / f"ex_{mode}")
                if cur is None:
                    unread.append(f"{mode}:{aname}")
                    continue
                gone = sorted(set(names) - cur)
                if gone:
                    removed[f"{mode}:{aname}"] = gone
            if gone_archives:
                live = set()
                for aname in sorted(archives):
                    cur = built_archive_exports(libdirs[mode] / aname,
                                                td / f"ex_{mode}")
                    if cur is None:
                        unread.append(f"{mode}:{aname}")
                    live |= cur or set()
                for aname in gone_archives:
                    gone = sorted(set(mrows.get(aname, ())) - live)
                    if gone:
                        removed[f"{mode}:{aname}"] = gone
    if unread:
        failures.append(f"abi surface: could not read {unread}")
        print(f"  ABI FAIL: unreadable archives {unread}")
    gone_names = sorted({n for v in removed.values() for n in v})
    if cur_abi < base_abi:
        failures.append(f"abi surface: ABI went DOWN, {base_abi} ({tag}) -> "
                        f"{cur_abi}; the counter is monotonic")
        print(f"  ABI FAIL: {base_abi} -> {cur_abi} is a decrease")
    if gone_archives and cur_abi <= base_abi:
        failures.append(f"abi surface: {tag} shipped {gone_archives}, no longer "
                        f"built, but LIB_NISTCURVES_ABI_VERSION is {cur_abi}, not "
                        f"above {tag}'s {base_abi}")
        print(f"  ABI FAIL: archive(s) {gone_archives} gone without a counter move")
    if gone_names and cur_abi <= base_abi:
        failures.append(
            f"abi surface: {len(gone_names)} name(s) {tag} exported are gone "
            f"({gone_names[:8]}{' ...' if len(gone_names) > 8 else ''} from "
            f"{sorted(removed)}) but LIB_NISTCURVES_ABI_VERSION is {cur_abi}, "
            f"not above {tag}'s {base_abi} -- SPEC §1: a removed symbol moves "
            "the counter")
        print(f"  ABI FAIL: removal without a counter move ({base_abi} -> {cur_abi})")
    if cur_abi > base_abi:
        lv = _src_text(REPO / "src" / "lib_version.s")
        missing = [f"{k} -> {k + 1}" for k in range(base_abi, cur_abi)
                   if abi_step_reason(lv, k) is None]
        if missing:
            failures.append(f"abi surface: ABI {base_abi} -> {cur_abi} with no "
                            f"stated reason for step(s) {missing} -- each needs a "
                            "`; k -> k+1 (issue #NNN or vX.Y.Z) <at least "
                            f"{ABI_REASON_MIN_WORDS} words>` line in "
                            "src/lib_version.s; a bare arrow is not a reason")
            print(f"  ABI FAIL: unexplained step(s) {missing}")
        declared, decl_arch = {}, set()
        for k in range(base_abi, cur_abi):
            for n, scopes in abi_step_removals(lv, k).items():
                declared.setdefault(n, []).extend(scopes)
            decl_arch |= abi_step_archive_removals(lv, k)
        for a in sorted(set(gone_archives) - decl_arch):
            failures.append(f"abi surface: {tag} shipped {a}, which is no longer "
                            f"built, but no step {base_abi} -> {cur_abi} declares it "
                            "in a `; k -> k+1 removes-archive: ...` line in "
                            "src/lib_version.s")
            print(f"  ABI FAIL: undeclared archive removal {a}")
        for a in sorted(decl_arch - set(gone_archives)):
            why = ("the Makefile still builds it" if a in archives else
                   f"{tag} did not ship it")
            failures.append(f"abi surface: src/lib_version.s declares archive {a} "
                            f"removed in ABI {base_abi} -> {cur_abi}, but {why}")
            print(f"  ABI FAIL: false archive removal {a}: {why}")
        undeclared = sorted(set(gone_names) - set(declared))
        stale = sorted(set(declared) - set(gone_names))
        # A declared name is held to its own scope, row by row.
        for n in sorted(set(declared) & set(gone_names)):
            had = {(mode, a) for mode, mrows in modes.items()
                   for a, names in mrows.items() if n in names}
            gone_at = {tuple(key.split(":", 1))
                       for key, v in removed.items() if n in v}
            had = {(m_, a) for m_, a in had
                   if a not in gone_archives or (m_, a) in gone_at}
            allowed = {(m_, a) for m_, a in had
                       for arch, ms in declared[n]
                       if (arch is None or a in arch) and (ms is None or m_ in ms)}
            outside = sorted(f"{m_}:{a}" for m_, a in gone_at - allowed)
            kept = sorted(f"{m_}:{a}" for m_, a in allowed - gone_at)
            if outside:
                failures.append(
                    f"abi surface: {n} is gone from {outside}, outside the scope "
                    f"its `removes:` line declares")
                print(f"  ABI FAIL: {n} removed outside its declared scope: {outside}")
            if kept:
                failures.append(
                    f"abi surface: {n} is declared removed from {kept[:6]}"
                    f"{' ...' if len(kept) > 6 else ''} which still export(s) it "
                    "-- an unscoped `removes:` means gone everywhere; scope a "
                    "partial removal as `removes: <names> [from <x.a>]`")
                print(f"  ABI FAIL: {n} declared removed but still exported by {kept[:6]}")
        if undeclared:
            where = sorted(k for k, v in removed.items() if set(v) & set(undeclared))
            failures.append(
                f"abi surface: {undeclared} ({tag} exported them) are gone from "
                f"{where[:6]}{' ...' if len(where) > 6 else ''}, but "
                f"no step {base_abi} -> {cur_abi} lists them in a `; k -> k+1 "
                "removes: ...` line in src/lib_version.s -- a removal needs its "
                "own declaration; a counter that already moved does not cover "
                "it")
            print(f"  ABI FAIL: undeclared removal(s) {undeclared}")
        if stale:
            failures.append(
                f"abi surface: src/lib_version.s declares {stale} removed in "
                f"ABI {base_abi} -> {cur_abi}, but every archive still exports "
                f"them as {tag} did -- stale declaration")
            print(f"  ABI FAIL: declared but not removed {stale}")
    if not failures or not any(f.startswith("abi surface") for f in failures):
        print(f"  abi surface OK ({len(rows)} archives, "
              f"{sum(len(v) for v in rows.values())} default + "
              f"{sum(len(v) for v in modes['nobare'].values())} nobare "
              f"{tag} export rows; "
              f"{len(gone_names)} name(s) gone {gone_names}; "
              f"{len(gone_archives)} archive(s) gone {gone_archives}; ABI {base_abi} -> "
              f"{cur_abi}, every step stated and every removal declared in "
              "src/lib_version.s)")


@leg
def abi_doc_binding_check(failures):
    """The documented consumer gate must equal the built counter.

    API.md, src/nistcurves.inc and src/lib_version.s each show
    `.assert LIB_NISTCURVES_ABI_VERSION = N, lderror, ...` for consumers to
    copy. Under review mutant sC (counter set back to 4), check-docs still
    passed with every snippet saying 5. A consumer copying the snippet then
    fails to link against an archive that is otherwise fine, or worse, the
    snippet lags a real bump and waves a breaking release through. Every
    occurrence must equal the value in the BUILT lib_version.o, and each file
    must carry at least one (population sentinel: an emptied file is not a
    clean one)."""
    print("\n=== documented ABI gate == built LIB_NISTCURVES_ABI_VERSION ===")
    cur = built_abi_version()
    if cur is None:
        failures.append("abi docs: built ABI unreadable from build/lib_version.o")
        print("  ABI DOC FAIL: built ABI unreadable")
        return
    bad = []
    for rel in ABI_DOC_FILES:
        text = _src_text(REPO / rel)
        hits = [(text.count("\n", 0, m.start()) + 1, int(m.group(1)))
                for m in _ABI_DOC_RE.finditer(text)]
        note_examined(len(hits), "documented ABI gate")
        if not hits:
            failures.append(f"abi docs: {rel} shows no `.assert "
                            "LIB_NISTCURVES_ABI_VERSION = N, lderror` gate -- "
                            "nothing to bind")
            print(f"  ABI DOC FAIL: {rel} has no gate snippet")
        bad += [f"{rel}:{ln} says {v}" for ln, v in hits if v != cur]
    for b in bad:
        failures.append(f"abi docs: {b}, built lib_version.o says {cur}")
        print(f"  ABI DOC FAIL: {b} (built: {cur})")
    if not bad:
        print(f"  abi docs OK (every documented gate in {list(ABI_DOC_FILES)} "
              f"says {cur}, as built)")


# --- §8.1 base pin across the deferral x profile arms (review F2 of #183) ----
# src/mul_8x8.s gates the EXPORT of LIB_NISTCURVES_SHARED_SQTAB_BASE and
# src/nistcurves.inc gates its IMPORT (and the base pin) with two hand-copied
# conditions. The packaging leg drives the pin only against the default
# nistcurves.a, where both conditions are trivially true, so dropping
# `.or .defined(FP_ONCHIP_MUL)` from either went unseen: from the export gate,
# a c64-https-mode onchip consumer failed `Unresolved external
# 'LIB_NISTCURVES_SHARED_SQTAB_BASE'`; from the header gate, the pin silently
# vanished in exactly the arms where og_common reads the table.
#
# Whether an archive READS the table is not written down anywhere: it is
# MEASURED (sqtab_readers). Each configuration is built twice, at two
# LIB_SHARED_SQTAB_BASE values a page apart, and the raw Segments section of
# every member is compared; a member whose code or data bytes move with the
# base reads the table. Review R2: a hand-written "reads" column was a third
# copy of the same gate, and an exported reader added under
# `.defined(SHARED_SQTAB_INIT) .and .defined(SHARED_CT_MUL_8X8) .and (.not
# .defined(FP_ONCHIP_MUL))` (mutant P) left app-owned reading the table with
# no base export while every copy agreed.
#
# Rows: CONTRACT_DEFINES (without the base), CONTRACT_ZP_DEFINES, the base
# the row builds at. Every archive the Makefile builds is in every row,
# except one whose own rule already sets a switch the row passes (ca65
# `'X' is already defined`: app-owned under the deferral rows; it is swept
# with its own switches in "shipped defaults").
# The c64-https row is that repo's P-256 build verbatim
# (tools/integration/build_nistcurves_p256.sh:395, ZP set :407, in that repo).
SQTAB_PIN_CONFIGS = {
    "shipped defaults": ("", "", 0x9C00),
    "c64-https P-256": (
        "-D SHARED_SQTAB_INIT -D SHARED_REU_MUL_INIT -D SHARED_REU_MUL_FETCH "
        "-D SHARED_CT_MUL_8X8 -D LIB_NO_BARE_EXPORTS=1",
        "-D nistcurves_zp_ptr2=0x3d -D fp_mul_i=0x39 -D fp_mul_j=0x3a",
        0xBC00),
    "§8.1+§8.3 deferral": ("-D SHARED_SQTAB_INIT -D SHARED_CT_MUL_8X8", "", 0x9C00),
    "§8.1 deferral only": ("-D SHARED_SQTAB_INIT", "", 0x9C00),
}
SQTAB_PIN_MSG = "sqtab base disagrees"


def _xo65_segments(obj):
    """The raw Segments section of a ca65 object: header (objdefs.h) is
    Magic(4) Version(2) Flags(2), then (offset, size) u32 LE pairs for
    Options, Files, Segments, ... -- Segments is the third pair, at 24/28.
    Options and Files (assembly datetime, file mtimes) are thereby excluded,
    which is what makes two builds comparable at all; od65 prints no segment
    bytes, so it cannot be used here. None if the header is not xo65."""
    b = Path(obj).read_bytes()
    if len(b) < 32 or b[:4] != bytes.fromhex("55 7a 6e 61"):
        return None
    off = int.from_bytes(b[24:28], "little")
    size = int.from_bytes(b[28:32], "little")
    if off + size > len(b) or size == 0:
        return None
    return b[off:off + size]


def sqtab_readers(dir_a, dir_b, archive):
    """Members of `archive` whose segment bytes, or any export's VALUE other
    than LIB_NISTCURVES_SHARED_SQTAB_BASE, differ between the build in dir_a
    and the one in dir_b (same config, two sqtab bases). Returns
    (readers, members, err)."""
    xs = []
    for d in (dir_a, dir_b):
        apath = d / "lib" / archive
        rc, out = sh(["ar65", "t", str(apath)])
        names = sorted(ln.strip() for ln in out.splitlines() if ln.strip().endswith(".o"))
        if rc or not names:
            return None, 0, f"{apath}: ar65 t failed"
        xd = d / f"seg_{Path(archive).stem}"
        xd.mkdir(exist_ok=True)
        if subprocess.run(["ar65", "x", str(apath), *names], cwd=xd,
                          capture_output=True).returncode:
            return None, 0, f"{apath}: ar65 x failed"
        xs.append((xd, names))
    (xa, na), (xb, nb) = xs
    if na != nb:
        return None, 0, f"member lists differ between bases: {na} vs {nb}"
    readers = []
    for m in na:
        sa, sb = _xo65_segments(xa / m), _xo65_segments(xb / m)
        if sa is None or sb is None:
            return None, 0, f"{archive}:{m}: not a readable xo65 object"
        if sa != sb:
            readers.append(m)
            continue
        # A member can also HAND the table's address to another member: an
        # export whose value moves with the base (`nc_tab = sqtab_lo`) lets an
        # importer read the table with no base-dependent byte of its own --
        # its fragment is an expression on an import. Review L1 (mutant P'').
        # The base output itself is excluded: it moves by definition, and
        # counting it would make every exporting arm a "reader".
        ra, rb = od65_export_records(xa / m), od65_export_records(xb / m)
        if not isinstance(ra, dict) or not isinstance(rb, dict):
            return None, 0, f"{archive}:{m}: export dump unreadable"
        moved = sorted(n for n in set(ra) | set(rb)
                       if n != "LIB_NISTCURVES_SHARED_SQTAB_BASE"
                       and ra.get(n, "absent") != rb.get(n, "absent"))
        if moved:
            readers.append(f"{m} (exports {', '.join(moved)})")
    return readers, len(na), None


def _pin_link(td, defines, archive, tag):
    """Assemble a consumer that is ONLY `.include "nistcurves.inc"` under
    `defines`, link it against `archive`. The header's pin assert is the only
    reference, so ld65 pulls exactly the member that exports the base.
    Deferred providers the pulled member needs (the consumer's own §8.x
    bodies in a real build) are satisfied by a stub of equates, generated
    from the first link's unresolved list -- never the pinned symbol itself.
    Returns (asm_rc, asm_out, link_rc, link_out, imported)."""
    src = td / f"pin_{tag}.s"
    obj = td / f"pin_{tag}.o"
    src.write_text('.include "nistcurves.inc"\n.segment "CODE"\n    rts\n')
    arc, aout = sh(["ca65", "--cpu", "6502", *defines, "-I", str(REPO / "src"),
                    "-o", str(obj), str(src)])
    if arc:
        return arc, aout, None, "", None
    imported = "LIB_NISTCURVES_SHARED_SQTAB_BASE" in od65_names(obj, "--dump-imports")
    cfg = td / "pin.cfg"
    cfg.write_text(CONSUMER_CFG)
    out_prg = td / f"pin_{tag}.prg"
    lrc, lout = sh(["ld65", "-C", str(cfg), "-o", str(out_prg), str(obj), str(archive)])
    need = sorted(set(re.findall(r"Unresolved external '([^']+)'", lout))
                  - {"LIB_NISTCURVES_SHARED_SQTAB_BASE"})
    if need:
        stub = td / f"prov_{tag}.s"
        stub.write_text("".join(f".export {n}\n{n} = ${0x80 + i:02X}\n"
                                for i, n in enumerate(need)))
        rc, sout = sh(["ca65", "--cpu", "6502", "-o", str(td / f"prov_{tag}.o"),
                       str(stub)])
        if rc:
            return arc, aout, 1, f"provider stub failed: {sout}", imported
        lrc, lout = sh(["ld65", "-C", str(cfg), "-o", str(out_prg), str(obj),
                        str(td / f"prov_{tag}.o"), str(archive)])
    return arc, aout, lrc, lout, imported


@leg
def sqtab_pin_deferral_check(failures, archives):
    """§8.1 base pin, driven in the deferral x profile arms (review F2, R2).

    For every SQTAB_PIN_CONFIGS row, the real Makefile builds every archive
    (minus any whose own rule already sets one of the row's switches) twice
    in throwaway BUILD_DIRs, at the row's base and one page above. Per
    archive:
      * READS is measured (sqtab_readers): some member's segment bytes move
        with the base;
      * it exports LIB_NISTCURVES_SHARED_SQTAB_BASE exactly when it READS,
        at the base it was built with;
      * the header, driven with the row's CONTRACT_DEFINES plus the
        archive's own variant switches (HEADER_ARCHIVE_SWITCHES), imports it
        exactly when the archive exports it -- the two hand-copied gates
        agree;
      * a consumer at the row's base links; a consumer one page off fails on
        the pin's lderror wherever the archive exports the base (and, where
        it does not, links -- there is nothing to compare against).
    Population sentinel: the shipped-defaults row must measure at least one
    reader, or the byte comparison itself is blind.

    KNOWN LIMIT, accepted (review L2 of #183): the deferral space is
    SAMPLED -- four rows (shipped defaults, c64-https's P-256 set, §8.1+§8.3,
    §8.1 alone) out of the powerset of SHARED_SQTAB_INIT, SHARED_CT_MUL_8X8,
    the SHARED_REU_MUL_INIT/_FETCH pair, LIB_NO_BARE_EXPORTS and the knob
    values. A gate that is wrong only in an unsampled combination (e.g.
    §8.3 deferral alone) passes here. Enumerating the powerset multiplies
    the two-base builds; the threat model is our own developers, not an
    adversary, and the rows are the configurations consumers actually use.
    forbidden_export_check's switch pass is sampled the same way."""
    print("\n=== §8.1 sqtab base pin across deferral x onchip arms ===")
    ok_rows, nrows, nreaders = [], 0, 0
    sym = "LIB_NISTCURVES_SHARED_SQTAB_BASE"
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        for label, (cdef, zdef, base) in SQTAB_PIN_CONFIGS.items():
            slug = re.sub(r"\W+", "_", label)
            switches = re.findall(r"-D\s+(\S+)", cdef)
            sw_names = {s.split("=")[0] for s in switches}
            todo = sorted(a for a in archives
                          if not sw_names & set(HEADER_ARCHIVE_SWITCHES[a]))
            dirs = {}
            for b in (base, base + 0x0100):
                bdir = td / f"b_{slug}_{b:04X}"
                rc, out = sh([MAKE_PROG, "-C", str(REPO), f"BUILD_DIR={bdir}",
                              f"CONTRACT_DEFINES={cdef} -D LIB_SHARED_SQTAB_BASE=0x{b:04X}",
                              f"CONTRACT_ZP_DEFINES={zdef}",
                              *[str(bdir / "lib" / a) for a in todo]])
                if rc:
                    failures.append(f"sqtab pin [{label}]: build at ${b:04X} "
                                    f"failed: {out.strip()[-400:]}")
                    print(f"  PIN FAIL [{label}]: build at ${b:04X} failed")
                dirs[b] = bdir
            if any(f.startswith(f"sqtab pin [{label}]: build") for f in failures):
                continue
            bdir = dirs[base]
            for aname in todo:
                apath = bdir / "lib" / aname
                where = f"[{label}] {aname}"
                readers, nmem, err = sqtab_readers(dirs[base], dirs[base + 0x100], aname)
                (td / f"x_{slug}").mkdir(exist_ok=True)
                exp = built_archive_exports(apath, td / f"x_{slug}")
                if err or exp is None:
                    failures.append(f"sqtab pin {where}: unreadable ({err})")
                    print(f"  PIN FAIL {where}: unreadable ({err})")
                    continue
                reads = bool(readers)
                nreaders += reads and label == "shipped defaults"
                exported = sym in exp
                nrows += 1
                note_examined(nmem, "member compared at two sqtab bases")
                note_examined(1, "sqtab pin arm")
                if exported != reads:
                    failures.append(
                        f"sqtab pin {where}: archive "
                        f"{'exports' if exported else 'does not export'} {sym}, "
                        f"but measured at two bases its objects "
                        f"{'read the table (' + ', '.join(readers) + ')' if reads else 'do not read the table'}"
                        " -- src/mul_8x8.s's export gate is wrong for this arm")
                    print(f"  PIN FAIL {where}: exported={exported}, reads={reads} {readers}")
                if exported:
                    v = od65_value(sorted((td / f"x_{slug}" / f"x_{apath.stem}").glob("*.o")), sym)
                    if v != base:
                        failures.append(f"sqtab pin {where}: exports the base as "
                                        f"{v!r}, built at ${base:04X}")
                        print(f"  PIN FAIL {where}: value {v!r} != ${base:04X}")
                hdefs = []
                for d in switches + HEADER_ARCHIVE_SWITCHES[aname]:
                    hdefs += ["-D", d]
                rows = {}
                for tag, b in (("match", base), ("off", base ^ 0x0100)):
                    rows[tag] = _pin_link(td, hdefs + ["-D", f"LIB_SHARED_SQTAB_BASE={b}"],
                                          apath, f"{slug}_{apath.stem}_{tag}")
                arc, aout, lrc, lout, imported = rows["match"]
                if arc:
                    failures.append(f"sqtab pin {where}: consumer does not "
                                    f"assemble: {aout.strip()[:300]}")
                    print(f"  PIN FAIL {where}: consumer does not assemble")
                    continue
                if imported != exported:
                    failures.append(
                        f"sqtab pin {where}: the header "
                        f"{'imports' if imported else 'does not import'} "
                        f"{sym} but the archive "
                        f"{'exports' if exported else 'does not export'} it -- "
                        "src/nistcurves.inc's import gate and src/mul_8x8.s's "
                        "export gate disagree in this arm")
                    print(f"  PIN FAIL {where}: header imports={imported}, archive exports={exported}")
                if lrc:
                    failures.append(f"sqtab pin {where}: a consumer at the "
                                    f"archive's own base ${base:04X} does not "
                                    f"link: {lout.strip()[:300]}")
                    print(f"  PIN FAIL {where}: matching base rejected")
                _a, _o, olrc, olout, _i = rows["off"]
                if exported and (olrc == 0 or SQTAB_PIN_MSG not in olout):
                    failures.append(
                        f"sqtab pin {where}: a consumer at ${base ^ 0x100:04X} "
                        f"vs an archive at ${base:04X} "
                        f"{'linked clean' if olrc == 0 else 'failed for another reason: ' + olout.strip()[:200]}"
                        " -- the base pin is missing in this arm")
                    print(f"  PIN FAIL {where}: off-base consumer not stopped by the pin")
                if not exported and olrc:
                    failures.append(f"sqtab pin {where}: archive publishes no "
                                    f"base, yet an off-base consumer failed: "
                                    f"{olout.strip()[:200]}")
                    print(f"  PIN FAIL {where}: off-base consumer failed with nothing to pin")
                ok_rows.append(f"{label}/{aname.removeprefix('nistcurves-').removesuffix('.a')}:"
                               f"{'+'.join(r.removesuffix('.o') for r in readers) or '-'}")
    if nrows == 0:
        failures.append("sqtab pin: examined no archive -- vacuous")
        print("  PIN FAIL: empty population")
    elif nreaders == 0:
        failures.append("sqtab pin: the shipped-defaults row measured no table "
                        "reader in any archive -- the two-base byte comparison "
                        "is blind")
        print("  PIN FAIL: no reader measured in shipped defaults")
    elif not any(f.startswith("sqtab pin") for f in failures):
        print(f"  sqtab pin OK ({nrows} arms; measured readers per arm: {ok_rows})")


@leg
def sibling_sqtab_collision_check(failures):
    """§6.1 + §8.1: the MANDATORY boot call must not drag a bare sqtab name in.

    The sibling arm above probes one symbol family (`mul_dma_*`) reached through
    a §8.2 output equate. That left this repo's other §6.1 instance unguarded,
    and it was a live defect for the whole of issue #155: `mul_8x8.o` exported
    the displaceable bare `sqtab_lo`/`sqtab_hi` beside `sqtab_init`, and API.md
    step 2 makes `jsr sqtab_init` mandatory for any multiply. So EVERY
    conforming consumer pulled that member and both names, and any sibling
    library deriving the same two canonical names from the same
    LIB_SHARED_SQTAB_BASE collided -- with no consumer definition involved.

    The probe calls `sqtab_init`, deliberately. A probe calling only `fp_mul`
    passes today and proves nothing: in the default profile that link never
    builds the multiply table, so it is a configuration no consumer ships --
    the "fixture encodes the defect it should catch" shape. #155's first fix
    passed exactly that fixture while still colliding for every real consumer.

    Runs over EVERY built archive, not a sample: the same issue's first fix was
    green in the default profile and broken in all five onchip archives, which
    a three-archive sample would have missed.

    Second obligation, same leg: NO archive may resolve `sqtab_lo` or
    `sqtab_hi` for a consumer at all. SPEC §8.1 says they "MUST NOT be
    exported either -- they are source-level names each consuming TU derives".
    Through v0.15.0 this half was a value pin instead -- every archive that
    exported the pair was checked against src/sqtab_base.inc (as it was then
    named) -- because the export was a gated §6.5-window item. The export is gone (v0.16.0), and the
    value pin turned into a leg that passes by finding nothing to pin, so it is
    now the absence assertion it should become. Absence over a link proves
    nothing unless the probe CAN resolve: a positive control links the same
    probe against a stand-in that does export the pair, and must succeed and
    place `sqtab_lo` in the map, before any archive's "unresolved" counts."""
    import tempfile
    print("\n=== §6.1 sibling bare-name collision + §8.1 absence (sqtab_*) ===")

    sibling = ('; stand-in for a sibling §8.1 adopter deriving the same two names\n'
               '.export sqtab_lo, sqtab_hi\n'
               'sqtab_lo = $a000\n'
               'sqtab_hi = $a200\n')
    # The DOCUMENTED boot call (API.md step 2), not a bare field op.
    consumer = ('.import sqtab_init\n'
                '.segment "CODE"\n'
                'entry:\n\tjsr sqtab_init\n\trts\n')
    # Absence probe: a consumer that imports the two names from the library.
    valprobe = ('.import sqtab_lo, sqtab_hi\n'
                '.segment "CODE"\n'
                'entry:\n\tlda sqtab_lo\n\tlda sqtab_hi\n\trts\n')
    want = {"sqtab_lo", "sqtab_hi"}

    archives = sorted(LIBDIR.glob("*.a"))
    if not archives:
        failures.append("sqtab collision: no archives built -- leg is vacuous")
        print("  SQTAB FAIL: no archives found")
        return

    # Positive control: the probe resolves when something exports the pair.
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        (td / "cfg").write_text(CONSUMER_CFG)
        (td / "s.s").write_text(sibling)
        (td / "v.s").write_text(valprobe)
        ok = all(sh(["ca65", "--cpu", "6502", "-o", str(td / f"{f}.o"),
                     str(td / f"{f}.s")])[0] == 0 for f in ("s", "v"))
        mp = td / "pc.map"
        rc, pout = (sh(["ld65", "-C", str(td / "cfg"), "-o", str(td / "pc.prg"),
                        "-m", str(mp), str(td / "v.o"), str(td / "s.o")])
                    if ok else (1, "probe did not assemble"))
        if rc or not mp.exists() or not re.search(
                r"^sqtab_lo\s+00A000", mp.read_text(), re.M):
            failures.append("sqtab absence: positive control failed -- the "
                            "probe does not resolve sqtab_lo even against a "
                            "stand-in exporting it, so 'unresolved' in an "
                            f"archive would prove nothing: {pout.strip()[:200]}")
            print("  SQTAB FAIL: positive control did not resolve the probe")
            return
    note_examined(1, "positive control")

    checked = absent = 0
    for archive in archives:
        name = archive.name
        note_examined(1, "archive")
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            (td / "cfg").write_text(CONSUMER_CFG)
            (td / "s.s").write_text(sibling)
            # app-owned defers sqtab_init to the consumer, so its probe calls
            # an entry point it does ship; calling one it does not pulls no
            # member and examines nothing.
            (td / "c.s").write_text(
                consumer.replace("sqtab_init", "ecdsa_verify_256")
                if name == "nistcurves-app-owned.a" else consumer)
            (td / "v.s").write_text(valprobe)
            bad = False
            for f in ("s", "c", "v"):
                rc, _ = sh(["ca65", "--cpu", "6502", "-o", str(td / f"{f}.o"),
                            str(td / f"{f}.s")])
                if rc:
                    failures.append(f"sqtab collision: probe {f}.s does not "
                                    f"assemble ({name})")
                    print(f"  SQTAB FAIL [{name}]: probe {f}.s assemble error")
                    bad = True
            if bad:
                continue

            extra = ([str(sha2_standin(td))]
                     if name in SHA2_WRAPPER_ARCHIVES else [])
            rc, out = sh(["ld65", "-C", str(td / "cfg"), "-o", str(td / "o.prg"),
                          str(td / "c.o"), str(td / "s.o"), *extra,
                          str(archive)])
            if rc and "Duplicate external identifier" not in out:
                # A probe that did not link pulled no member, so it says
                # nothing about what a consumer's link would drag in.
                failures.append(
                    f"sqtab collision: {name}: the boot-call probe did not "
                    f"link, so nothing was examined: {out.strip()[:200]}")
                print(f"  SQTAB FAIL [{name}]: probe link failed (not a "
                      f"duplicate): {out.strip()[:200]}")
                continue
            if "Duplicate external identifier" in out:
                dup = sorted(set(re.findall(
                    r"Duplicate external identifier: '([^']+)'", out)))
                failures.append(
                    f"sqtab collision: {name} forces bare {dup} on a consumer "
                    f"performing the documented sqtab_init boot call "
                    f"(§6.1 member isolation)")
                print(f"  SQTAB FAIL [{name}]: duplicate {dup}")
                continue
            checked += 1

            # Absence (§8.1 MUST NOT export): the probe must fail to link, and
            # fail on BOTH names. A link that fails for some other reason
            # (cfg, assembler) is not evidence of absence.
            _, vout = sh(["ld65", "-C", str(td / "cfg"), "-o", str(td / "v.prg"),
                          str(td / "v.o"), str(archive)])
            unresolved = set(re.findall(r"Unresolved external '([^']+)'", vout))
            if unresolved == want:
                absent += 1
                print(f"  sqtab OK [{name}] (boot call pulls no bare name; "
                      "resolves neither sqtab_lo nor sqtab_hi)")
                continue
            exported = sorted(want - unresolved)
            failures.append(
                f"sqtab absence: {name} resolves {exported} for a consumer -- "
                "SPEC §8.1: sqtab_lo/sqtab_hi MUST NOT be exported"
                + ("" if exported else f" (probe failed otherwise: {vout.strip()[:200]})"))
            print(f"  SQTAB FAIL [{name}]: archive resolves {exported}")

    if checked == 0:
        failures.append("sqtab collision: no archive completed the probe -- "
                        "the leg passed without examining anything")
        print("  SQTAB FAIL: nothing examined")
    else:
        print(f"  sqtab summary: {checked} archive(s) collision-free, "
              f"{absent} of {len(archives)} export neither sqtab name")


@leg
def sibling_bare_collision_check(failures):
    """§6.1: importing a §8.2 output equate must not drag a bare `mul_` name in.

    `LIB_NISTCURVES_SHARED_REU_MUL_STAGE_LO`/`_HI` are output equates a consumer
    is told to import to verify that two co-linked §8.2 libraries agree on the
    landing page. They are NOT prefixed counterparts of anything displaceable --
    they are different names that happen to hold the same address -- so 1.2.1's
    carve-out does not cover them, and while they shared a TU with the bare
    `mul_dma_lo`/`_hi` aliases, importing one pulled the member and its bare
    names with it.

    Against c64-x25519, which exports `mul_dma_lo`, `mul_dma_hi` and
    `mul_dma_carry` from its own src/mul_stage.s, that is:

        ld65: Error: Duplicate external identifier: 'mul_dma_hi'

    Same failure class and symbol family as the c64-https v0.12.0 outage §6.1
    exists for. The aliases now live alone in src/mul_aliases.s.

    The probe stands in for that composed link: a consumer importing ONLY the
    §8.2 output equate, a sibling exporting the bare pair, and our archive.

    Negative-tested: putting the aliases back into src/data_mul_stage.s
    reproduces the duplicate-external on every archive below."""
    import tempfile
    print("\n=== §6.1 sibling bare-name collision (mul_dma_*) ===")
    sibling = ('; stand-in for c64-x25519 src/mul_stage.s\n'
               '.export mul_dma_lo, mul_dma_hi\n'
               '.segment "SIB"\n'
               'mul_dma_lo:\n\t.res 256, 0\n'
               'mul_dma_hi:\n\t.res 256, 0\n')
    consumer = ('.import LIB_NISTCURVES_SHARED_REU_MUL_STAGE_LO\n'
                '.segment "CODE"\n'
                'entry:\n'
                '\tlda #<LIB_NISTCURVES_SHARED_REU_MUL_STAGE_LO\n'
                '\trts\n')
    cfg = CONSUMER_CFG.replace(
        "SEGMENTS {",
        "SEGMENTS {\n    SIB: load = MAIN, type = rw, align = $100, optional = yes;")
    for name in sorted(HEADER_ARCHIVE_SWITCHES):
        archive = LIBDIR / name
        if not archive.exists():
            failures.append(f"sibling collision: {name} not built")
            print(f"  SIBLING FAIL [{name}]: archive missing")
            continue
        note_examined(1, "archive")
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            (td / "cfg").write_text(cfg)
            (td / "s.s").write_text(sibling)
            (td / "c.s").write_text(consumer)
            rc1, _ = sh(["ca65", "--cpu", "6502", "-o", str(td / "s.o"), str(td / "s.s")])
            rc2, _ = sh(["ca65", "--cpu", "6502", "-o", str(td / "c.o"), str(td / "c.s")])
            if rc1 or rc2:
                failures.append(f"sibling collision: probe does not assemble ({name})")
                print(f"  SIBLING FAIL [{name}]: probe assemble error")
                continue
            rc, out = sh(["ld65", "-C", str(td / "cfg"), "-o", str(td / "o.prg"),
                          str(td / "c.o"), str(td / "s.o"), str(archive)])
        if "Duplicate external identifier" in out:
            dup = sorted(set(re.findall(
                r"Duplicate external identifier: '([^']+)'", out)))
            failures.append(
                f"sibling collision: {name} forces bare {dup} on a consumer that "
                f"imported only a §8.2 output equate (§6.1 member isolation)")
            print(f"  SIBLING FAIL [{name}]: duplicate {dup}")
        elif rc:
            failures.append(
                f"sibling collision: {name}: the probe did not link, so nothing "
                f"was examined: {out.strip()[:200]}")
            print(f"  SIBLING FAIL [{name}]: probe link failed: {out.strip()[:200]}")
        else:
            print(f"  sibling OK [{name}] (§8.2 output equate pulls no bare name)")


@leg
def od65_extraction_canary(failures):
    r"""Pin the assumption every other leg here rests on: that we see every name
    od65 prints.

    od65 emits the field as `printf("Name:%*s\"%s\"", 24 - Len, "", Name)`.
    The padding is therefore `|24 - Len|`, NOT a fixed column: it shrinks to
    zero at Len == 24 and grows again above it, because a negative `%*s` width
    left-justifies rather than truncating. Measured here across name lengths 4
    to 47, every one matching `|24 - Len|`.

    At Len == 24 exactly, the padding is zero and the line is emitted as
    `Name:"LIB_NISTCURVES_P256_CODE"` with no space at all. Anything that
    splits on whitespace -- `awk '/Name:/{print $2}'`, or a regex with
    `Name:\s+"` -- then yields an empty field and drops the symbol SILENTLY.

    The mechanism matters because a fixed-column model licenses two false
    inferences. It suggests the quote sits at a stable offset, so a `cut -c` or
    column-based extraction would be safe -- it is not, the quote column moves
    with every name. And it suggests LONG names are the hazard, so one checks
    the 47-character prefixed names and misses the 24-character bare ones,
    which are the only ones that actually break.

    This is not hypothetical here and it is not harmless. Seven names in this
    tree are exactly 24 characters, and they are precisely the ones the two
    load-bearing legs read:

        LIB_NISTCURVES_MAIN_CODE   segments -> the footprint measurement
        LIB_NISTCURVES_P256_CODE   segments -> the footprint measurement
        LIB_NISTCURVES_P384_CODE   segments -> the footprint measurement
        LIB_PRECALC_reu_mul_SIZE   exports  -> the gated-surface count
        LIB_PRECALC_sqtab_REGION   exports  -> the gated-surface count
        LIB_PRECALC_sqtab_SHARED   exports  -> the gated-surface count
        bench_fp_mod_mul_n_tramp   exports  -> no leg (main.o, never archived)

    Both failures would be in the passing direction. Dropping the three code
    segments understates `measured`, so the footprint leg would certify figures
    that are too low -- the exact unsafe direction §5 exists to prevent, in the
    check written to prevent it. Dropping the three bare names would let a leg
    whose pass condition is "zero bare names" report success on an object
    exporting three, with the prefixed counterparts still visible so the dump
    looks plausible.

    Our extractors use `\s*` (zero-or-more) and are verified immune. This leg
    exercises the ones that feed a comparison -- od65_names, _SEG_RE,
    od65_value, od65_export_names and od65_zp_exports. It does NOT prove every
    reader in the file, and it asserts only that no-space names ARE extracted:
    an extractor dropping every SPACED name would pass it. Stated rather than
    papered over. It works by: it finds the no-space names by substring,
    which cannot tokenise and so cannot be fooled, and asserts our real
    extractors return each one.

    Reported by c64-ChaCha20-Poly1305 via the contract session as needing
    40-plus-character names, which is why they could not reproduce it -- a
    47-character name is fine, only 24 is not."""
    import glob
    print("\n=== od65 extraction canary (name length 24 emits no space) ===")
    seen = 0
    dropped_any = False
    for obj in sorted(glob.glob(str(BUILD / "*.o"))):
        objp = Path(obj)
        for mode in ("--dump-exports", "--dump-imports"):
            raw = sh(["od65", mode, obj])[1]
            note_examined(1, "object dump")
            # Substring, never tokenised: immune to the padding by construction.
            nospace = set(re.findall(r'Name:"([^"]+)"', raw))
            if not nospace:
                continue
            seen += len(nospace)
            got = od65_names(objp, mode)
            missed = sorted(nospace - got)
            if missed:
                dropped_any = True
                failures.append(f"od65 canary: {objp.name} {mode} -- extractor "
                                f"drops no-space name(s) {missed}")
                print(f"  CANARY FAIL [{objp.name} {mode}]: dropped {missed}")
        raw = sh(["od65", "--dump-segments", obj])[1]
        nospace = set(re.findall(r'Name:"([^"]+)"', raw))
        if nospace:
            seen += len(nospace)
            got = {n for n, _ in _SEG_RE.findall(raw)}
            missed = sorted(nospace - got)
            if missed:
                dropped_any = True
                failures.append(f"od65 canary: {objp.name} --dump-segments -- "
                                f"_SEG_RE drops no-space name(s) {missed}")
                print(f"  CANARY FAIL [{objp.name} segments]: dropped {missed}")
    # Every OTHER extraction path, exercised against the same known-hard input.
    # Reading a regex and concluding it is safe is the standard this file has
    # been bitten by; a comparison check in particular does not fail loudly when
    # its extractor breaks SYMMETRICALLY -- it agrees, wrongly, and in a ratchet
    # it then bakes the omission into the recorded baseline. So every helper
    # that feeds a comparison is called for real on a 24-character name.
    probe_obj = BUILD / "precalc_manifest.o"
    if probe_obj.exists():
        HARD = "LIB_PRECALC_sqtab_REGION"          # exactly 24 characters
        assert len(HARD) == 24, "probe symbol is no longer the hard case"
        if od65_value([probe_obj], HARD) is None:
            failures.append("od65 canary: od65_value() cannot read the "
                            f"24-character {HARD} -- every §5 value pin and the "
                            "manifest comparison runs through it")
            print(f"  CANARY FAIL [od65_value]: {HARD} unreadable")
        else:
            print(f"  canary OK [od65_value] ({HARD})")
        # A probe object with the two hard cases no tree object need contain:
        # a 24-character ZEROPAGE name (no slot name has that length, so the
        # zp reader was never shown it) and a LABEL export, which od65 prints
        # with no Value: line -- a reader not bounded to one record returns the
        # next symbol's number for it (t4-archives-a-5).
        zphard = "nistcurves_zp_canary_x24"
        assert len(zphard) == 24, "zp probe symbol is no longer the hard case"
        with tempfile.TemporaryDirectory() as td:
            src, obj = Path(td) / "c.s", Path(td) / "c.o"
            src.write_text(
                f".exportzp {zphard}\n{zphard} = $42\n"
                ".export a_canary_const, m_canary_label, z_canary_const\n"
                "a_canary_const = $1111\nz_canary_const = $2222\n"
                "m_canary_label:\n\t.byte 0\n")
            rc, aout = sh(["ca65", "--cpu", "6502", "-o", str(obj), str(src)])
            zp = None if rc else od65_zp_exports(obj)
            label = "unassembled" if rc else od65_value([obj], "m_canary_label")
            const = None if rc else od65_value([obj], "z_canary_const")
        if label is not None or const != 0x2222:
            failures.append(f"od65 canary: od65_value() gives {label!r} for a "
                            f"label export (want None) and {const!r} for a "
                            "constant (want 8738) -- it reads past its record")
            print(f"  CANARY FAIL [od65_value]: label={label!r} const={const!r}")
        else:
            print("  canary OK [od65_value] (a label export reads as no value)")
        if zp is None or zp.get(zphard) != 0x42:
            failures.append(f"od65 canary: od65_zp_exports() does not return "
                            f"the 24-character {zphard} (got {zp!r})")
            print(f"  CANARY FAIL [od65_zp_exports]: {zphard} missing: {zp!r}")
        else:
            print(f"  canary OK [od65_zp_exports] ({zphard})")
        zpo = BUILD / "zp_config.o"
        zp = od65_zp_exports(zpo) if zpo.exists() else None
        if not zp:
            failures.append("od65 canary: od65_zp_exports() could not read "
                            "zp_config.o, so the ZP audits' reader is unexercised")
            print("  CANARY FAIL [od65_zp_exports]: unreadable")
        else:
            print(f"  canary OK [od65_zp_exports] ({len(zp)} slots read)")
        exp = od65_export_names(probe_obj)
        # COUNT_MISMATCH first: it is the sentinel a dropped name produces,
        # and `in` on it raises instead of diagnosing (g5-6).
        if exp is None or exp is COUNT_MISMATCH or HARD not in exp:
            failures.append("od65 canary: od65_export_names() drops the "
                            f"24-character {HARD} -- the gated-surface and "
                            "zp-alias audits run through it")
            print(f"  CANARY FAIL [od65_export_names]: {HARD} missing")
        else:
            print(f"  canary OK [od65_export_names] ({HARD})")
    else:
        failures.append("od65 canary: build/precalc_manifest.o absent, so the "
                        "helper probes did not run")
        print("  CANARY FAIL: probe object missing, helper paths unexercised")

    if seen == 0:
        # Not a pass. If nothing in the tree is 24 characters long any more, the
        # canary is no longer testing anything and should be told so rather
        # than printing green -- that is the vacuous-evidence failure this file
        # has been bitten by twice.
        failures.append("od65 canary: no no-space names found at all -- the "
                        "canary is now vacuous; re-check whether od65's padding "
                        "changed before trusting any other leg's extraction")
        print("  CANARY FAIL: nothing to test -- leg has gone vacuous")
    elif not dropped_any:
        print(f"  canary OK ({seen} no-space name occurrences, all extracted)")


@leg
def app_owned_buffer_ownership_check(failures):
    """Issue #149: resolving the §8.2 settle state must not drag an APP_OWNED
    buffer definition into the link.

    ld65 pulls whole archive members. Through v0.12.0 the §8.2 DMA-completion
    state (nistcurves_reu_wait_cnt / _dma_timeout) shared a translation unit
    with the multiply-row landing buffers (nistcurves_mul_dma_lo / _hi), which
    a consumer taking the §8.0/§8.3 APP_OWNED route defines itself. Any
    reference to the settle state therefore pulled data_shared.o in and ld65
    refused the link:

        ld65: Error: Duplicate external identifier: 'nistcurves_mul_dma_hi'

    c64-https hit this on all three of its shipped configurations and could not
    take v0.12.0 at all. The failure is invisible to this library's own build:
    nothing here defines those buffers twice.

    The probe stands in for that consumer -- an object that defines and exports
    the two buffers and references the settle state -- and asserts the link
    still succeeds.

    Negative-tested at introduction: reverting the src/data_reu_wait.s split
    makes every archive below report Duplicate external identifier."""
    import tempfile
    print("\n=== §8.0 APP_OWNED buffer ownership (issue #149) ===")
    # The names an APP_OWNED consumer may define itself (API.md §8.0/§8.2);
    # every OTHER export of the archive is one it may call, so the probe
    # references all of them. A probe calling only fp_mul never saw a P-384
    # object pulling the buffers' TU (scrub g5-1).
    owned = {"nistcurves_mul_dma_lo", "nistcurves_mul_dma_hi",
             "mul_dma_lo", "mul_dma_hi",
             "LIB_NISTCURVES_SHARED_REU_MUL_STAGE_LO",
             "LIB_NISTCURVES_SHARED_REU_MUL_STAGE_HI"}
    archives = parse_makefile_archives()
    # The probe must do what a real APP_OWNED consumer does: own the buffers
    # AND call a field operation. An earlier version referenced only the §8.2
    # settle state, which made it blind to the defect it exists to catch --
    # the operand cache (nistcurves_mul_cached_a / _src2_buf) stayed in the
    # buffers' TU, and fp256.o / fp384.o / mul_8x8.o import it, so any consumer
    # calling fp_mul still pulled the member and still collided. A probe that
    # links nothing proves nothing.
    own_defs = (
        '.export nistcurves_mul_dma_lo, nistcurves_mul_dma_hi\n'
        '.segment "APP_TABLES"\n'
        'nistcurves_mul_dma_lo:\n\t.res 256, 0\n'
        'nistcurves_mul_dma_hi:\n\t.res 256, 0\n'
    )
    cfg = CONSUMER_CFG.replace(
        "SEGMENTS {",
        "SEGMENTS {\n    APP_TABLES:                     load = MAIN, type = rw,  align = $100, optional = yes;",
    )
    for name in sorted(HEADER_ARCHIVE_SWITCHES):
        archive = LIBDIR / name
        if not archive.exists() or name not in archives:
            failures.append(f"app-owned buffers: {name} not built")
            print(f"  OWNERSHIP FAIL [{name}]: archive missing")
            continue
        sizes = {}
        for mod in archives[name]:
            _, dump = sh(["od65", "--dump-exports", str(BUILD / (mod + ".o"))])
            for asize, sym in re.findall(
                    r'Address size:\s*0x(\d+)[^\n]*\n\s*Name:\s*"([^"]+)"', dump):
                sizes[sym] = int(asize, 16)
        calls = sorted(set(sizes) - owned)
        if len(calls) < 10:
            failures.append(f"app-owned buffers: only {len(calls)} exports read "
                            f"for {name} -- the probe would reference nothing")
            print(f"  OWNERSHIP FAIL [{name}]: {len(calls)} exports read")
            continue
        consumer = "".join(
            f"{'.importzp' if sizes[n] == 1 else '.import'} {n}\n"
            for n in calls)
        consumer += '.segment "CODE"\nentry:\n'
        consumer += "".join(f"\t.byte <{n}\n" for n in calls) + "\trts\n"
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            (td / "cfg").write_text(cfg)
            (td / "c.s").write_text(consumer + own_defs)
            rc, out = sh(["ca65", "--cpu", "6502", "-o", str(td / "c.o"),
                          str(td / "c.s")])
            if rc:
                failures.append(f"app-owned buffers: probe does not assemble ({name}): {out.strip()[:200]}")
                print(f"  OWNERSHIP FAIL [{name}]: probe assemble error")
                continue
            extra = ([str(sha2_standin(td))]
                     if name in SHA2_WRAPPER_ARCHIVES else [])
            rc, out = sh(["ld65", "-C", str(td / "cfg"), "-o", str(td / "o.prg"),
                          str(td / "c.o"), *extra, str(archive)])
            note_examined(len(calls), "referenced export")
        if "Duplicate external identifier" in out:
            dup = sorted(set(re.findall(
                r"Duplicate external identifier: '([^']+)'", out)))
            failures.append(
                f"app-owned buffers: {name} forces its own definition of {dup} "
                f"on a consumer that owns them (issue #149)")
            print(f"  OWNERSHIP FAIL [{name}]: duplicate {dup}")
        elif rc:
            failures.append(
                f"app-owned buffers: {name}: the probe did not link, so nothing "
                f"was proven: {out.strip()[:200]}")
            print(f"  OWNERSHIP FAIL [{name}]: probe link failed: {out.strip()[:200]}")
        else:
            print(f"  ownership OK [{name}] ({len(calls)} exports referenced "
                  "without duplicating the APP_OWNED buffers)")


@leg
def defines_staleness_check(failures):
    """Knob-staleness guard. §6.3 was RETIRED at contract 1.0.0; what survives
    is §6.2's define-scoping rule, and the artifact-flipped property below is
    now ours to keep rather than something the contract asks for.

    §6.3 looks-reachable rule, staleness shape (SPEC v0.10.5): a make
    re-invocation with a changed CONTRACT_*DEFINES value must rebuild --
    without the Makefile's knob stamp, make reuses every stale object and
    exits 0 with an artifact other than the one requested (shape-3 silent
    no-op, measured live during the issue #123 repro). Drives the REAL make
    flow six ways -- three per knob, CONTRACT_DEFINES then
    CONTRACT_ZP_DEFINES -- and reads the built object's exported surface each
    time, which is SPEC v0.11.1's "assert the artifact flipped, not that
    something rebuilt".

    Runs in a THROWAWAY build directory (`make BUILD_DIR=<tmp>`; LIB_DIR and
    the knob stamp derive from BUILD_DIR), never in build/ (issue #167
    review item 7). A knob change wipes the directory's objects, archives and
    PRG by design; in build/ that wiped the operator's build mid-run, raced
    any concurrent make, and a SIGKILL left it wiped. The two sub-legs below
    each get their own directory, and the §6.2 override sub-leg runs whatever
    the knob sub-leg concluded (review item 12: an early `return` there used
    to skip it entirely)."""
    import shutil
    for sub in (_knob_staleness_legs, _zp_override_leg):
        note_examined(1, "sub-leg")
        kb = Path(tempfile.mkdtemp(prefix="check_archives_knobs_"))
        try:
            sub(failures, kb)
        finally:
            shutil.rmtree(kb, ignore_errors=True)


@leg
def _knob_staleness_legs(failures, kb):
    mk = [MAKE_PROG, "-C", str(REPO), f"BUILD_DIR={kb}"]
    print("\n=== knob-staleness guard (defines change must rebuild; was §6.3) ===")

    # --- Linked-artifact leg (issue #144) ------------------------------------
    # Every other leg in this function reads a built OBJECT's exported surface.
    # Objects are the artifact for `make lib-*`, but for the PRG the link is a
    # separate step, and it was being SKIPPED: the stamp deleted build/*.o but
    # not build/*.prg, objects reassembled in well under a second, and GNU make
    # 3.81 compares mtimes at whole-second granularity -- so make judged the
    # existing PRG up to date and ld65 never ran. Measured before the fix:
    # three consecutive knob values, one link, one PRG hash, exit 0 each time.
    #
    # That is the SPEC v0.11.1 §6.3 property this guard exists to provide
    # ("assert the artifact FLIPPED, not that something rebuilt") failing in
    # the half of the pipeline no leg inspected. The two knobs the other legs
    # drive (CONTRACT_ZP_DEFINES, the sqtab base) cannot exhibit it: for both,
    # the object IS the evidence. So this leg deliberately picks a knob whose
    # failure path is longest -- downstream of the link.
    #
    # Negative test (issue #167 review item 8). Since #178/#180 the PRG is
    # forced by TWO mechanisms: the stamp recipe's `rm $(BUILD_DIR)/*.prg`
    # and the `$(PRG): $(KNOB_FORCE)` prerequisite. Dropping only the rm --
    # the negative test this comment used to cite -- leaves the second one
    # relinking and is correctly green. Drop BOTH and this leg goes red:
    #   ARTIFACT FAIL: changed knob did not flip the PRG
    # deterministically, because the PRG is future-dated below. Before that,
    # the red depended on the rebuild landing in the PRG's own mtime second:
    # with a 2 s delay between builds (a slower host) the same double
    # mutation reported "artifact leg OK".
    def prg_sha():
        prg = kb / "nist-curves.prg"
        if not prg.exists():
            return None
        return hashlib.sha256(prg.read_bytes()).hexdigest()

    art_legs = [
        ([*mk], "default"),
        ([*mk,
          "CONTRACT_DEFINES=-D LIB_NISTCURVES_REU_SETTLE_ITER=4"], "ITER=4"),
        ([*mk], "revert to default"),
    ]
    art_hashes = []
    if not (SHA2_DIR / "Makefile").is_file():
        # The PRG links c64-sha2. The object-level legs below still run.
        failures.append(f"knob-staleness(artifact): NOT EXAMINED: {SHA2_MISSING}")
        print(f"  ARTIFACT FAIL: NOT EXAMINED: {SHA2_MISSING}")
        art_legs = []
    for cmd, label in art_legs:
        rc, _ = sh(cmd)
        h = prg_sha()
        note_examined(1, "PRG build")
        art_hashes.append(h)
        if label == "default" and h is not None:
            # DETERMINISTIC red (issue #167 review item 8). The skipped-link
            # failure needs the old PRG to look newer than the rebuilt
            # objects; left to the clock that only happens when the rebuild
            # lands in the PRG's own second, so the documented negative test
            # did not go red on a fast host. Future-dating the PRG makes it
            # always look newer: if the knob change does not DELETE it, make
            # skips the link every time. Same technique as check_inc_deps.
            import os
            import time
            future = time.time() + 86400
            os.utime(kb / "nist-curves.prg", (future, future))
        if rc or h is None:
            failures.append(
                f"knob-staleness(artifact): {label}: build failed (rc={rc})")
            print(f"  ARTIFACT FAIL [{label}]: rc={rc}")
    if len(art_hashes) == 3 and all(art_hashes):
        if art_hashes[0] == art_hashes[1]:
            failures.append(
                "knob-staleness(artifact): a changed knob left the LINKED PRG "
                f"identical ({art_hashes[0][:16]}...) -- the link was skipped, "
                "so the build carries the previous knob's artifact (issue #144)")
            print("  ARTIFACT FAIL: changed knob did not flip the PRG "
                  f"({art_hashes[0][:16]}...)")
        elif art_hashes[0] != art_hashes[2]:
            failures.append(
                "knob-staleness(artifact): reverting the knob did not restore "
                f"the default PRG ({art_hashes[2][:16]}... != "
                f"{art_hashes[0][:16]}...)")
            print("  ARTIFACT FAIL: revert did not restore the default PRG")
        else:
            print(f"  artifact leg OK (PRG flips {art_hashes[0][:12]}... -> "
                  f"{art_hashes[1][:12]}... -> back)")


    def fp_src1_value():
        return od65_value([kb / "zp_config.o"], "fp_src1")

    # SPEC v0.11.1 states the two properties an invalidation guard must have:
    # unchanged knobs must not rebuild (the mtime leg at the bottom), and the
    # check must assert the ARTIFACT FLIPPED rather than that something
    # rebuilt -- a check with only change-rebuilds legs passes on a guard that
    # has degraded to an unconditional rebuild. Every leg here reads the built
    # object's exported surface, so both properties are covered.
    #
    # CONTRACT_DEFINES leg first: the stamp flattens BOTH knobs
    # (Makefile CURRENT_KNOBS), and through v0.11.2 this check exercised only
    # the ZP half -- so a regression dropping $(CONTRACT_DEFINES) from the
    # stamp passed. Negative-tested by making exactly that edit: with only the
    # ZP legs the check still reported OK; with this leg it fails on the
    # unchanged bare-export surface. Runs before the ZP legs because a knob
    # change wipes kb/*.o, and the ZP legs' final default-build leg is what
    # leaves zp_config.o current for the incrementality assertion.
    def bare_version_exported():
        return "LIB_VERSION_MAJOR" in od65_names(kb / "lib_version.o",
                                                 "--dump-exports")

    defines_legs = [
        ([*mk, f"{kb}/lib_version.o"], True,
         "default build (bare §1 aliases exported)"),
        ([*mk, f"{kb}/lib_version.o",
          "CONTRACT_DEFINES=-D LIB_NO_BARE_EXPORTS=1"], False,
         "changed CONTRACT_DEFINES must take effect (stale reuse would keep the bare exports)"),
        ([*mk, f"{kb}/lib_version.o"], True,
         "revert to default"),
    ]
    for cmd, want, label in defines_legs:
        rc, out = sh(cmd)
        note_examined(1, "object build")
        got = bare_version_exported()
        if rc or got != want:
            failures.append(
                f"knob-staleness: {label}: bare LIB_VERSION_MAJOR "
                f"{'exported' if got else 'absent'}, want "
                f"{'exported' if want else 'absent'} (rc={rc})")
            print(f"  STALENESS FAIL [{label}]: bare LIB_VERSION_MAJOR "
                  f"{'exported' if got else 'absent'}, expected "
                  f"{'exported' if want else 'absent'}")
            return

    legs = [
        ([*mk, f"{kb}/zp_config.o"], 0x22, "default build"),
        ([*mk, f"{kb}/zp_config.o",
          "CONTRACT_ZP_DEFINES=-D fp_src1=0x50"],
         0x50, "changed knob must take effect (stale-reuse would keep 0x22)"),
        ([*mk, f"{kb}/zp_config.o"], 0x22, "revert to default"),
    ]
    for cmd, want, label in legs:
        rc, out = sh(cmd)
        note_examined(1, "object build")
        got = fp_src1_value()
        if rc or got != want:
            failures.append(f"knob-staleness: {label}: fp_src1={got if got is not None else '?'}, want {hex(want)} (rc={rc})")
            print(f"  STALENESS FAIL [{label}]: fp_src1 = {hex(got) if got is not None else '?'}, expected {hex(want)}")
            return
    # incremental sanity: an unchanged-knob re-run must NOT rebuild
    before = (kb / "zp_config.o").stat().st_mtime_ns
    sh([*mk, f"{kb}/zp_config.o"])
    after = (kb / "zp_config.o").stat().st_mtime_ns
    if before != after:
        failures.append("knob-staleness: unchanged knobs re-ran the assembler (stamp churns)")
        print("  STALENESS FAIL: unchanged knobs rebuilt the object -- stamp not stable")
        return
    print("  staleness guard OK (both knobs flip the artifact; revert restores; "
          "no-change is incremental)")


@leg
def _zp_override_leg(failures, kb):
    # --- §6.2 CONTRACT_ZP_DEFINES scoping across the #154 TU split -----------
    # zp_config.s DEFINES the slots and takes the ZP overrides; zp_aliases.s
    # IMPORTS them and must not (`-D` of an imported name is a hard ca65
    # error). That asymmetry is only safe if the alias still MOVES with the
    # slot -- if it did not, an overriding consumer would get an archive whose
    # members disagree about an address, which links cleanly and corrupts at
    # runtime. Nothing else in this file drives a real ZP override through the
    # Makefile's per-recipe flag wiring and out the other side of a link, so
    # this leg is what proves the wiring rather than the source intent.
    # Drive EVERY arm, not just the default pair. The first version of this leg
    # built only build/zp_config.o and build/zp_aliases.o, so most of the
    # recipes were never given an override -- and two real mis-wirings stayed
    # green: adding CONTRACT_ZP_DEFINES to a zp_aliases_* recipe (which makes
    # the documented override fail to assemble, since that TU .importzp's the
    # slot) and removing it from a zp_config_* recipe (which ships an archive
    # whose members disagree about an address, links cleanly, fails at runtime
    # -- §6.2's named silent failure). A leg that proves two recipes is
    # evidence about two recipes.
    print("\n=== §6.2 ZP override reaches slot AND alias together (issue #154) ===")
    # Population from the Makefile, not from the table under test (issue
    # #167): iterating ZP_ALIAS_ARMS meant an arm missing from it was simply
    # never probed and the leg still printed its closing line.
    shipped = sorted(obj for obj, rec in shipped_object_arms(
        parse_makefile_archives()).items() if rec[0] == "zp_config")
    if not shipped:
        failures.append("zp-override: no shipped zp_config arm parsed from the "
                        "Makefile -- the probe population is empty")
        print("  OVERRIDE FAIL: no shipped zp_config arm found")
    unprobed = sorted(set(shipped) - set(ZP_ALIAS_ARMS))
    phantom = sorted(set(ZP_ALIAS_ARMS) - set(shipped))
    if unprobed:
        failures.append(f"zp-override: shipped arms {unprobed} are not in "
                        "ZP_ALIAS_ARMS, so their override wiring is unprobed")
        print(f"  OVERRIDE FAIL: shipped zp_config arms with no alias roster "
              f"entry, NOT probed: {unprobed}")
    if phantom:
        failures.append(f"zp-override: ZP_ALIAS_ARMS names {phantom}, which no "
                        "archive ships")
        print(f"  OVERRIDE FAIL: roster arms no archive ships: {phantom}")
    for arm in shipped:
        if arm not in ZP_ALIAS_ARMS:
            continue
        alias_obj, bare = ZP_ALIAS_ARMS[arm]
        if "zp_ptr2" not in bare:
            print(f"  override SKIP [{arm}]: arm exports no bare zp_ptr2")
            continue
        _zp_override_probe(failures, arm, alias_obj, kb)
        note_examined(1, "zp arm probed")
    print("  (each arm driven with a real -D through make, both spellings read "
          "from an ld65 map)")


def _zp_override_probe(failures, arm, alias_obj, kb):
    mk = [MAKE_PROG, "-C", str(REPO), f"BUILD_DIR={kb}"]
    import tempfile
    for knob, want in ((["CONTRACT_ZP_DEFINES=-D nistcurves_zp_ptr2=0x60"], 0x60),
                       ([], 0xfd)):
        rc, out = sh([*mk, f"{kb}/{arm}.o",
                      f"{kb}/{alias_obj}.o", *knob])
        if rc:
            failures.append(f"zp-override {arm}: build failed with {knob or ['(default)']}")
            print(f"  OVERRIDE FAIL [{arm}]: make failed for {knob or ['(default)']}:\n{out}")
            return
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            (td / "cfg").write_text(CONSUMER_CFG)
            (td / "p.s").write_text(
                ".importzp zp_ptr2\n.importzp nistcurves_zp_ptr2\n"
                '.segment "CODE"\nentry:\n\tlda zp_ptr2\n'
                "\tlda nistcurves_zp_ptr2\n\trts\n")
            rc, out = sh(["ca65", "--cpu", "6502", "-o", str(td / "p.o"),
                          str(td / "p.s")])
            if rc:
                failures.append("zp-override: probe will not assemble")
                print(f"  OVERRIDE FAIL: probe will not assemble:\n{out}")
                return
            rc, out = sh(["ld65", "-C", str(td / "cfg"), "-Ln", str(td / "lbl"),
                          "-o", str(td / "o.prg"), str(td / "p.o"),
                          str(kb / f"{arm}.o"), str(kb / f"{alias_obj}.o")])
            if rc:
                failures.append(f"zp-override: link failed at {hex(want)}")
                print(f"  OVERRIDE FAIL: link failed:\n{out}")
                return
            lbl = {s: int(a, 16) for a, s in re.findall(
                r"^al\s+([0-9A-Fa-f]+)\s+\.(\S+)",
                (td / "lbl").read_text(), re.M)}
        got = (lbl.get("nistcurves_zp_ptr2"), lbl.get("zp_ptr2"))
        if got != (want, want):
            failures.append(
                f"zp-override {arm} {knob or 'default'}: nistcurves_zp_ptr2="
                f"{got[0]!r}, zp_ptr2={got[1]!r}, want both {hex(want)}")
            print(f"  OVERRIDE FAIL: canonical={got[0]!r} alias={got[1]!r}, "
                  f"want both {hex(want)} -- the two spellings have drifted; "
                  "check CONTRACT_ZP_DEFINES reaches zp_config.o (and NOT "
                  "zp_aliases.o)")
            return
        label = knob[0].split("=", 1)[1] if knob else "default"
        print(f"  override OK [{arm}/{label}]: nistcurves_zp_ptr2 and zp_ptr2 "
              f"both link at ${want:02x}")


def run_leg(failures, label, fn, *args):
    """Run one leg. An exception is that leg's FAILURE, not the run's end.

    Returns True when the leg ran to completion (whatever it concluded),
    False when it raised. Only Exception is caught: KeyboardInterrupt and
    SystemExit still stop the run, as an operator would expect."""
    try:
        fn(*args)
        return True
    except Exception as exc:          # noqa: BLE001 -- that is the point
        import traceback
        failures.append(f"leg '{label}' CRASHED ({type(exc).__name__}: {exc}) "
                        "-- it reported nothing; later legs still ran")
        print(f"  LEG CRASH [{label}]: {type(exc).__name__}: {exc}")
        for ln in traceback.format_exc().rstrip().splitlines():
            print(f"    {ln}")
        return False


PRECALC_DOC = REPO / "docs" / "precalc-tables.md"


def precalc_doc_values():
    """table -> {SIZE, REGION, SHARED} from docs/precalc-tables.md, the twin
    src/precalc_manifest.s claims to be in lock-step with. Independent of the
    source on purpose: a number read back from the build proves nothing."""
    out = {}
    for ln in _src_text(PRECALC_DOC).splitlines():
        cells = [c.strip() for c in ln.strip().strip("|").split("|")]
        m = re.fullmatch(r"`(\w+)`", cells[0]) if len(cells) >= 6 else None
        if m and cells[1].isdigit() and cells[2] in ("RAM", "REU"):
            out[m.group(1)] = {
                "SIZE": int(cells[1]),
                "REGION": {"RAM": 1, "REU": 2}[cells[2]],
                "SHARED": 1 if cells[5].startswith("Shareable") else 0,
            }
    return out


@leg
def archive_contract_check(failures, archives, name):
    """Per-archive legs: (a) closure, (a2) provider pins, (a3) manifest
    values, (a4) footprint measurement, (b) dummy-link smoke rows."""
    archive_path = LIBDIR / name
    ARCHIVES_CONTRACTED.add(name)
    print(f"=== {name} ===")
    allow = KNOWN_EXTERNAL.get(name)
    if allow is None:
        # Reported (and reconciled) by archive_population_check; still run
        # every other sub-leg for this archive rather than skipping it.
        print("  CLOSURE FAIL: no KNOWN_EXTERNAL entry; closure checked "
              "against an empty allowlist")
        allow = set()
    if name not in archives:
        failures.append(f"{name}: not found in Makefile ar65 recipes")
        print("  MAKEFILE: no ar65 recipe parsed for this archive")
        return
    if not archive_path.exists():
        failures.append(f"{name}: archive not built ({archive_path})")
        print(f"  MISSING: {archive_path} -- run `make {name.replace('.a','').replace('nistcurves','lib').replace('lib-','lib-')}` first")
        return

    # (a) closure sweep over the object set.
    mods = archives[name]
    imports, exports = set(), set()
    for mod in mods:
        o = BUILD / (mod + ".o")
        imports |= od65_names(o, "--dump-imports")
        exports |= od65_names(o, "--dump-exports")
    unresolved = imports - exports
    note_examined(len(mods), "archive member")
    unexpected = sorted(unresolved - allow)
    stale = sorted(allow - unresolved)
    if unexpected:
        failures.append(f"{name}: unexpected unresolved externals {unexpected}")
        print(f"  CLOSURE FAIL: new unresolved (not on allowlist): {unexpected}")
    if stale:
        failures.append(f"{name}: allowlisted externals now resolved {stale} -- shrink allowlist + update docs")
        print(f"  CLOSURE FAIL: allowlist entries now resolved: {stale}")
    if not unexpected and not stale:
        if allow:
            print(f"  closure OK: documented gaps = {sorted(allow)} "
                  "(both directions examined)")
        else:
            # Issue #167: with an empty allowlist `stale` is empty by
            # construction, so the shrink direction examined nothing. Say so,
            # rather than print an OK that reads like "checked and fine". The
            # direction is live the moment an entry exists: allowlisting a
            # resolved name (e.g. fp_mul on nistcurves.a) prints
            # "CLOSURE FAIL: allowlist entries now resolved: ['fp_mul']".
            print(f"  closure OK: 0 unexpected of {len(unresolved)} unresolved; "
                  "allowlist empty (shrink-direction dormant)")

    # (a1) every zero-page slot the archive defines is imported by one of its
    # own members (t4-a-6): otherwise the §5 ZP claim counts a dead byte, the
    # issue #90 defect. zp_config* define; zp_aliases* only re-export.
    slots, used = set(), set()
    for mod in mods:
        o = BUILD / (mod + ".o")
        if mod.startswith("zp_config"):
            slots |= od65_names(o, "--dump-exports")
        elif not mod.startswith("zp_aliases"):
            used |= od65_names(o, "--dump-imports")
    note_examined(len(slots), "zp slot")
    if not slots or slots - used:
        failures.append(f"{name}: zero-page slot(s) claimed that no member "
                        f"imports: {sorted(slots - used) or '(no slot read)'}")
        print(f"  ZP FAIL: unused slot(s) {sorted(slots - used)}")
    else:
        print(f"  zp use OK (all {len(slots)} claimed slots imported)")

    # (a2) SPEC §8.2 provider presence/absence pins (issue #81).
    missing = sorted(MUST_EXPORT.get(name, set()) - exports)
    leaked = sorted(MUST_NOT_EXPORT.get(name, set()) & exports)
    if missing:
        failures.append(f"{name}: required exports missing {missing}")
        print(f"  EXPORT FAIL: required symbols not exported: {missing}")
    if leaked:
        failures.append(f"{name}: forbidden exports present {leaked}")
        print(f"  EXPORT FAIL: symbols must not ship in this archive: {leaked}")
    if not missing and not leaked:
        print("  provider pins OK (reu_mul_init presence/absence matches contract)")

    # (a2b) documented member exclusions (see RESTRICTED_TUS).
    excluded_bad, npairs = False, 0
    modules = {m for objs in archives.values() for m in objs}
    table_bad = []
    for tus, allowed in RESTRICTED_TUS.items():
        table_bad += [f"RESTRICTED_TUS names {a}, which the Makefile does not "
                      "build" for a in allowed if a not in archives]
        table_bad += [f"RESTRICTED_TUS names {t}, which no archive the Makefile "
                      "builds contains" for t in tus if t not in modules]
    if not any(RESTRICTED_TUS):
        table_bad.append("RESTRICTED_TUS: the table is empty -- no member "
                         "exclusion is examined")
    for b in table_bad:
        excluded_bad = True
        failures.append(f"{name}: {b}")
        print(f"  MEMBER FAIL: {b}")
    for tus, allowed in RESTRICTED_TUS.items():
        for tu in tus:
            npairs += 1
            names = od65_names(BUILD / (tu + ".o"), "--dump-exports")
            note_examined(len(names), "restricted-TU export")
            if not names:
                excluded_bad = True
                failures.append(f"{name}: no export read from {tu}.o -- the "
                                "member exclusion was not examined")
                print(f"  MEMBER FAIL: {tu}.o exports unreadable")
            elif name not in allowed and names & exports:
                excluded_bad = True
                failures.append(f"{name}: ships {sorted(names & exports)[:6]} "
                                f"from {tu}, which this archive is documented "
                                "to exclude")
                print(f"  MEMBER FAIL: excluded TU {tu} present: "
                      f"{sorted(names & exports)[:6]}")
            elif name in allowed and names - exports:
                excluded_bad = True
                failures.append(f"{name}: should ship {tu} but lacks "
                                f"{sorted(names - exports)[:6]}")
                print(f"  MEMBER FAIL: {tu} missing: {sorted(names - exports)[:6]}")
    if not excluded_bad:
        print(f"  member exclusions OK ({npairs} (archive, TU) pair(s) examined: "
              "comb / Fermat-reference TUs only where documented)")

    # (a3) manifest VALUE pins. Symbol presence alone cannot catch a
    # regression that ships the right equate carrying the wrong number --
    # exactly how issue #88 slipped in, where a SHA-384-only archive exported
    # a well-formed manifest describing a different library.
    obj_paths = [BUILD / (m + ".o") for m in mods]
    for sym, want in sorted(MANIFEST_VALUES.get(name, {}).items()):
        got = od65_value(obj_paths, sym)
        if got is None:
            failures.append(f"{name}: manifest equate {sym} not found")
            print(f"  VALUE FAIL: {sym} not exported")
        elif got != want:
            failures.append(f"{name}: {sym} = {got}, contract says {want}")
            print(f"  VALUE FAIL: {sym} = {got}, expected {want}")
    if MANIFEST_VALUES.get(name):
        print("  manifest value pins OK (§5 equates match the pinned table)")

    # (a3b) §8.4 precalc VALUES. Presence alone passed a 24 KB comb table
    # advertised as 16 KB, which lets a neighbour's REU data overlap it.
    doc = precalc_doc_values()
    wrong, compared = [], 0
    # population = what the archive really exports, not MUST_EXPORT: app-owned
    # pins no precalc name there yet ships all four rows.
    for sym in sorted(exports):
        pm = re.fullmatch(
            r"LIB(?:_NISTCURVES)?_PRECALC_(\w+)_(SIZE|REGION|SHARED)", sym)
        if not pm:
            continue
        want = doc.get(pm.group(1), {}).get(pm.group(2))
        got = od65_value(obj_paths, sym)
        note_examined(1, "precalc value")
        compared += 1
        if want is None or got != want:
            wrong.append(f"{sym} = {got}, docs/precalc-tables.md says {want}")
    if not compared:
        failures.append(f"{name}: no precalc equate exported -- no value compared")
        print("  VALUE FAIL: precalc values: none compared")
    elif wrong:
        failures.append(f"{name}: precalc value(s) disagree: {wrong}")
        print(f"  VALUE FAIL: precalc {wrong}")
    else:
        print("  precalc values OK (SIZE/REGION/SHARED match "
              "docs/precalc-tables.md)")

    # (a4) §5 footprint MEASUREMENT (issue #142). The pins above compare
    # the manifest against MANIFEST_VALUES -- a hard-coded copy of the same
    # numbers in this file. Both sides are the table, so the leg reports
    # agreement while checking nothing about the archive, and a figure that
    # has drifted from the bytes it describes passes. That is the shape
    # that left 43 of 45 §5 values wrong before issue #90, sitting inside
    # the gate that exists to prevent a recurrence.
    #
    # This measures instead, and checks the one property §5 states
    # normatively: "Footprint equates MUST be safe-direction: round up,
    # never down", with RESIDENT and COLD a pair a consumer budgets
    # together. So the invariant is
    #
    #     RESIDENT_BYTES + COLD_BYTES  >=  measured code+rodata
    #
    # An understating figure makes a consumer's §5 fit check pass while the
    # library overruns their region, which is the direction that corrupts.
    measured, unknown = measured_code_rodata(mods)
    if unknown:
        # A new segment must not silently escape the accounting: whoever
        # adds one decides whether it is footprint, here, on purpose.
        failures.append(f"{name}: unclassified segment(s) {sorted(unknown)} "
                        f"-- add them to FOOTPRINT_SEGMENTS or the exclusions")
        print(f"  FOOTPRINT FAIL: unclassified segment(s) {sorted(unknown)}")
    else:
        declared = 0
        have_both = True
        for sym in ("LIB_NISTCURVES_RESIDENT_BYTES", "LIB_NISTCURVES_COLD_BYTES"):
            v = od65_value(obj_paths, sym)
            if v is None:
                have_both = False
            else:
                declared += v
        if not have_both:
            failures.append(f"{name}: §5 footprint equates missing")
            print("  FOOTPRINT FAIL: RESIDENT/COLD not both exported")
        resident = od65_value(obj_paths, "LIB_NISTCURVES_RESIDENT_BYTES")
        cold = od65_value(obj_paths, "LIB_NISTCURVES_COLD_BYTES")
        mcold, intrusions = measured_cold(mods)
        note_examined(1, "cold-set measurement")
        if intrusions:
            failures.append(f"{name}: §5 cold set is reached by resident code: "
                            f"{intrusions}")
            print(f"  FOOTPRINT FAIL: resident code reaches the cold set: "
                  f"{intrusions}")
        if have_both:
            # Each half against its OWN measurement, never against the other:
            # a consumer sizes a resident region from one and an overlay from
            # the other.
            short = False
            if cold < mcold:
                short = True
                failures.append(
                    f"{name}: §5 COLD_BYTES understates -- {cold} declared, "
                    f"the cold members measure {mcold}")
                print(f"  FOOTPRINT FAIL: COLD {cold} < measured cold {mcold}")
            if resident < measured - mcold:
                short = True
                failures.append(
                    f"{name}: §5 RESIDENT_BYTES understates -- {resident} "
                    f"declared, but the code+rodata outside the cold set "
                    f"measures {measured - mcold}")
                print(f"  FOOTPRINT FAIL: RESIDENT {resident} < measured "
                      f"resident {measured - mcold}")
            if not short:
                slack = declared - measured
                pct = (slack / measured * 100) if measured else 0.0
                print(f"  footprint OK (RESIDENT {resident} >= {measured - mcold}, "
                      f"COLD {cold} >= {mcold}; sum +{slack} B / {pct:.1f}%)")

    # (b) dummy-link smoke tests (see SMOKE / CONSUMER_GAPS).
    if name not in SMOKE:
        failures.append(f"{name}: no SMOKE rows -- this archive's entry points "
                        "are never link-tested")
        print("  LINK FAIL: no SMOKE entry for this archive")
    gaps = CONSUMER_GAPS.get(name, set())
    gap_seen = set()
    for label, imps, expect_link in SMOKE.get(name, []):
        ok, unres, raw = link_test(archive_path, imps)
        if expect_link:
            if ok:
                print(f"  link OK   [{label}]")
            else:
                failures.append(f"{name}: '{label}' should link but failed: {sorted(unres)}")
                print(f"  LINK FAIL [{label}] expected clean, got unresolved {sorted(unres)}")
        else:
            if ok:
                failures.append(f"{name}: '{label}' should FAIL to link (documented "
                                "consumer gap) but linked clean -- update docs and "
                                "CONSUMER_GAPS")
                print(f"  LINK FAIL [{label}] expected documented-unlinkable, but it linked")
            elif not unres:
                failures.append(f"{name}: '{label}' failed for a non-symbol reason:\n{raw}")
                print(f"  LINK FAIL [{label}] failed but not on unresolved symbols")
            elif not unres <= gaps:
                extra = sorted(unres - gaps)
                failures.append(f"{name}: '{label}' unresolved beyond CONSUMER_GAPS: {extra}")
                print(f"  LINK FAIL [{label}] unresolved beyond CONSUMER_GAPS: {extra}")
            else:
                gap_seen |= unres
                print(f"  link gap OK [{label}] unresolved (documented): {sorted(unres)}")
    stale_gaps = sorted(gaps - gap_seen)
    if stale_gaps:
        failures.append(f"{name}: CONSUMER_GAPS lists {stale_gaps} but no "
                        "expect_link=False row observed them unresolved -- "
                        "add a row, or shrink the table")
        print(f"  LINK FAIL: CONSUMER_GAPS entries never observed unresolved: {stale_gaps}")
    print()


@leg
def archive_population_check(failures, archives):
    """The per-archive legs iterate the archives the MAKEFILE builds. Every
    per-archive table must cover exactly that population (CONSUMER_GAPS: a
    subset of it, since most archives have no gap).

    Issue #167 review F2: the per-archive legs used to iterate KNOWN_EXTERNAL's
    keys, and the "every archive has SMOKE rows" rule iterated the same table
    -- so deleting one KNOWN_EXTERNAL entry dropped that archive's closure,
    pins, manifest, footprint and SMOKE legs and still reported
    "legs: 27 of 27", PASS."""
    print("\n=== per-archive population (Makefile vs every per-archive table) ===")
    built = set(archives)
    note_examined(len(built), "archive")
    if not built:
        failures.append("archive population: no archive parsed from the Makefile")
        print("  POPULATION FAIL: no archives parsed")
        return
    bad = False
    heads = makefile_archive_targets()
    if heads != built:
        failures.append(
            f"archive population: the Makefile has rules for archive(s) "
            f"{sorted(heads - built)} that the recipe parser did not read "
            f"(parsed but no rule head found: {sorted(built - heads)}), so no "
            "per-archive leg covers them")
        print(f"  POPULATION FAIL: rule heads {sorted(heads - built)} unparsed, "
              f"parsed-without-head {sorted(built - heads)}")
        bad = True
    every = set().union(*(set(v) for v in MANIFEST_VALUES.values()))
    for aname, row in sorted(MANIFEST_VALUES.items()):
        short = sorted(every - set(row))
        if short:
            failures.append(f"archive population: MANIFEST_VALUES[{aname!r}] "
                            f"does not pin {short}, so those equates are "
                            "compared with nothing for that archive")
            print(f"  POPULATION FAIL: MANIFEST_VALUES[{aname}] lacks {short}")
            bad = True
    for tname, table, subset in (
            ("KNOWN_EXTERNAL", KNOWN_EXTERNAL, False), ("SMOKE", SMOKE, False),
            ("MUST_EXPORT", MUST_EXPORT, False),
            ("MUST_NOT_EXPORT", MUST_NOT_EXPORT, False),
            ("MANIFEST_VALUES", MANIFEST_VALUES, False),
            ("HEADER_ARCHIVE_SWITCHES", HEADER_ARCHIVE_SWITCHES, False),
            ("CONSUMER_GAPS", CONSUMER_GAPS, True)):
        keys = set(table)
        missing = sorted(built - keys) if not subset else []
        phantom = sorted(keys - built)
        if missing:
            failures.append(f"archive population: {tname} has no entry for "
                            f"built archive(s) {missing}")
            print(f"  POPULATION FAIL: {tname} missing {missing}")
            bad = True
        if phantom:
            failures.append(f"archive population: {tname} names {phantom}, "
                            "which no ar65 recipe builds")
            print(f"  POPULATION FAIL: {tname} phantom {phantom}")
            bad = True
    if not bad:
        print(f"  population OK ({len(built)} archives from the Makefile; all "
              "per-archive tables cover exactly them, CONSUMER_GAPS a subset)")


# --- c64-sha2 dependency (SHA-384 moved out of this library) -----------------
# `ecdsa_verify_with_message_384` (ecdsa384_msg.o) hashes through the sibling
# library c64-sha2, vendored at libs/sha2 for the test PRGs only. No archive
# bundles it: a consumer linking both would get every name twice. These are
# the names the wrapper leaves for c64-sha2 to resolve; API.md §8.4.1
# documents the same seven. Three are `.forceimport`ed, since nothing in the
# wrapper reads them and ca65 would drop them: sha2_src / sha2_len, which the
# caller writes, and sha512_update, which makes a stale
# nistcurves-p384-sha384.a on the link line fail (sha2_colink_check).
SHA2_WRAPPER_MEMBER = "ecdsa384_msg"
SHA2_WRAPPER_ARCHIVES = {
    "nistcurves.a", "nistcurves-onchip.a", "nistcurves-app-owned.a",
    "nistcurves-p384-curve.a", "nistcurves-p384-curve-onchip.a"}
SHA2_DIR = REPO / "libs" / "sha2"
SHA2_MISSING = ("libs/sha2 is not checked out, so nothing here was linked "
                "against c64-sha2. Run `git submodule update --init` (in a "
                "release tarball: clone c64-sha2 into libs/sha2 at the tag "
                "README.md names)")
# Names that belong to c64-sha2 or to this library's removed SHA-384.
_SHA_NAME_RE = re.compile(r"^sha(_|\d+_)|sha384|SHA384|SHA2")


def sha_names(names):
    """The subset of `names` that is SHA surface this library must not export."""
    return {n for n in names if _SHA_NAME_RE.search(n)}


def sha2_standin(td):
    """Object defining exactly SHA2_EXTERNALS, for legs about something else
    (the header rows, the §5 basis link) that must also run without the
    submodule. It emits no bytes. The real library is sha2_colink_check's."""
    src, obj = Path(td) / "sha2_standin.s", Path(td) / "sha2_standin.o"
    zp = sorted(n for n in SHA2_EXTERNALS if n.startswith("sha2_"))
    ab = sorted(SHA2_EXTERNALS - set(zp))
    src.write_text("".join(f"{n} = $80\n.exportzp {n}\n" for n in zp)
                   + "".join(f"{n} = $C000\n.export {n}\n" for n in ab))
    rc, out = sh(["ca65", "--cpu", "6502", "-o", str(obj), str(src)])
    if rc:
        raise RuntimeError(f"c64-sha2 stand-in does not assemble: {out}")
    return obj


@leg
def sha2_surface_check(failures, archives):
    """No archive exports SHA surface, and the wrapper is the only member that
    needs c64-sha2, through exactly SHA2_EXTERNALS.

    Read from the members of the BUILT .a files in the default configuration.
    The closure rows pin each archive's unresolved set as a whole; this leg
    additionally pins WHICH member owns it, so a second object quietly growing
    a SHA reference (and dragging c64-sha2 into a verify-only link) fails here
    by name."""
    print("\n=== c64-sha2 dependency surface ===")
    n0 = len(failures)
    carriers = {a for a, mods in archives.items() if SHA2_WRAPPER_MEMBER in mods}
    if carriers != SHA2_WRAPPER_ARCHIVES:
        failures.append(
            f"sha2 surface: {SHA2_WRAPPER_MEMBER}.o ships in {sorted(carriers)}, "
            f"documented set is {sorted(SHA2_WRAPPER_ARCHIVES)}")
        print(f"  SHA2 FAIL: wrapper carriers {sorted(carriers)}")
    with tempfile.TemporaryDirectory() as td:
        for aname in sorted(archives):
            exp = built_archive_exports(LIBDIR / aname, td)
            if not exp:
                failures.append(f"sha2 surface: cannot read {aname}'s exports")
                print(f"  SHA2 FAIL [{aname}]: exports unreadable")
                continue
            note_examined(len(exp), "archive export")
            leaked = sorted(sha_names(exp))
            if leaked:
                failures.append(f"sha2 surface: {aname} exports SHA names "
                                f"{leaked}; they belong to c64-sha2")
                print(f"  SHA2 FAIL [{aname}]: exports SHA names {leaked}")
            xdir = Path(td) / f"x_{Path(aname).stem}"
            for mem in sorted(xdir.glob("*.o")):
                need = od65_names(mem, "--dump-imports") - exp
                want = SHA2_EXTERNALS if mem.stem == SHA2_WRAPPER_MEMBER else set()
                extra, missing = sorted(need - want), sorted(want - need)
                note_examined(1, "archive member")
                if extra or missing:
                    failures.append(
                        f"sha2 surface: {aname}({mem.name}) unresolved externals "
                        f"differ from the documented c64-sha2 set: extra {extra}, "
                        f"missing {missing}")
                    print(f"  SHA2 FAIL [{aname}({mem.name})]: extra {extra}, "
                          f"missing {missing}")
    if len(failures) == n0:
        print(f"  surface OK ({len(archives)} archives export no SHA name; "
              f"{SHA2_WRAPPER_MEMBER}.o in {len(carriers)} of them is the only "
              f"member with externals: {sorted(SHA2_EXTERNALS)})")


@leg
def sha2_colink_check(failures, archives):
    """Link real consumers against our archives and the real c64-sha2.

    Every archive carrying the wrapper x every c64-sha2 archive with SHA-384
    (fast, compact, full): a consumer that sets sha2_src/sha2_len and calls
    ecdsa_verify_with_message_384 must link with no unresolved name, no
    duplicate and no ld65 warning, using the shipped example cfg. The export
    sets of the two archives must also be disjoint: ld65 reports a duplicate
    only when both members happen to be pulled, so a clean link alone would
    not show one. Then, with NO c64-sha2 on the command line, a consumer of
    ecdsa_verify_384 alone must link from every archive that exports it.

    Last, the link line that still names a v0.16.0 nistcurves-p384-sha384.a
    (a stub with its sha384_* / sha_src / sha_len exports) between ours and
    c64-sha2. It must FAIL, with ld65 naming a duplicate sha384_* symbol. If it
    linked, the wrapper would hash through the old code, which reads sha_src
    while the caller set sha2_src. The wrapper's forced import of
    sha512_update is what pulls the real c64-sha2 member and so the duplicate.

    c64-sha2 is built by its own Makefile into a throwaway directory. If the
    submodule is absent the with-c64-sha2 half FAILS (never a silent pass); the
    without half still runs."""
    print("\n=== c64-sha2 co-link ===")
    n0 = len(failures)
    cfg = LIBDIR / "cfg" / "nistcurves-example.cfg"

    def consumer(td, name, body):
        src = td / f"{name}.s"
        src.write_text('.segment "LOADADDR"\n.import __LOADADDR__\n'
                       '.word __LOADADDR__\n.segment "CODE"\nentry:\n' + body
                       + "    rts\n")
        rc, out = sh(["ca65", "--cpu", "6502", "-o", str(td / f"{name}.o"), str(src)])
        if rc:
            raise RuntimeError(f"stand-in {name} does not assemble: {out}")
        return td / f"{name}.o"

    def link_error(td, obj, libs):
        """None for a clean link, else ld65's output."""
        rc, out = sh(["ld65", "-C", str(cfg), "-o", str(td / "o.prg"), str(obj),
                      *map(str, libs)])
        note_examined(1, "co-link")
        if rc or _ld65_warnings(out):
            return re.sub(r"/\S*/", "", out.strip())[:400] or f"ld65 exit {rc}"
        return None

    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        plain = consumer(td, "plain", "    .import ecdsa_verify_384\n"
                                      "    jsr ecdsa_verify_384\n")
        p384 = [a for a in sorted(archives)
                if "ecdsa_verify_384" in (built_archive_exports(LIBDIR / a, td) or ())]
        if not p384:
            failures.append("sha2 co-link: no archive exports ecdsa_verify_384")
        nok = 0
        for a in p384:
            err = link_error(td, plain, [LIBDIR / a])
            if err:
                failures.append(f"sha2 co-link: {a}: ecdsa_verify_384 alone, no "
                                f"c64-sha2, does not link clean: {err}")
                print(f"  CO-LINK FAIL [{a}, ecdsa_verify_384, no sha2]: {err}")
            else:
                nok += 1
        print(f"  without c64-sha2: ecdsa_verify_384 alone links from {nok} "
              f"of {len(p384)} P-384 archives")

        if not (SHA2_DIR / "Makefile").is_file():
            failures.append(f"sha2 co-link: NOT EXAMINED: {SHA2_MISSING}")
            print(f"  CO-LINK FAIL: NOT EXAMINED: {SHA2_MISSING}")
            return
        have = (SHA2_DIR / "VERSION").read_text().strip()
        pm = re.search(r"pinned to \*\*v([0-9.]+[0-9])\*\*",
                       _src_text(REPO / "README.md"))
        note_examined(1, "c64-sha2 version")
        if not pm or pm.group(1) != have:
            failures.append(
                f"sha2 co-link: libs/sha2 is v{have} but README.md pins "
                f"v{pm.group(1) if pm else '?'} -- run `git submodule update "
                "--init`, or move the README with the pin")
            print(f"  CO-LINK FAIL: libs/sha2 v{have} != README pin "
                  f"v{pm.group(1) if pm else '?'}")
        link_rc, link_out = sh(["git", "-C", str(REPO), "ls-tree", "HEAD",
                                "libs/sha2"])
        lm = re.match(r"160000 commit ([0-9a-f]+)", link_out)
        if not link_rc and lm:          # no git tree: the VERSION check stands
            head_rc, head = sh(["git", "-C", str(SHA2_DIR), "rev-parse", "HEAD"])
            if head_rc or head.strip() != lm.group(1):
                failures.append(
                    f"sha2 co-link: libs/sha2 is at {head.strip()[:12]}, the "
                    f"pinned commit is {lm.group(1)[:12]}")
                print(f"  CO-LINK FAIL: submodule at {head.strip()[:12]}, pin "
                      f"{lm.group(1)[:12]}")
        sb = td / "sha2"
        rc, out = sh([MAKE_PROG, "-C", str(SHA2_DIR), f"BUILD_DIR={sb}",
                      "CONTRACT_DEFINES=", "CONTRACT_ZP_DEFINES=",
                      "lib", "lib-sha512", "lib-sha512-compact"])
        if rc:
            failures.append(f"sha2 co-link: c64-sha2 does not build: {out[-400:]}")
            print(f"  CO-LINK FAIL: c64-sha2 build failed:\n{out[-400:]}")
            return
        wrap = consumer(td, "wrap", """\
    .importzp sha2_src, sha2_len
    .import ecdsa_verify_with_message_384
    lda #<entry
    sta sha2_src
    lda #>entry
    sta sha2_src+1
    lda #3
    sta sha2_len
    lda #0
    sta sha2_len+1
    lda #<entry
    ldx #>entry
    jsr ecdsa_verify_with_message_384
""")
        stub_src, stub = td / "oldsha.s", td / "nistcurves-p384-sha384.a"
        stub_src.write_text(
            'sha_src = $04\nsha_len = $06\n.exportzp sha_src, sha_len\n'
            '.export sha384_init, sha384_update, sha384_final, sha384_digest\n'
            '.segment "CODE"\nsha384_init:\nsha384_update:\nsha384_final:\n'
            '    lda sha_src\n    rts\nsha384_digest: .res 48\n')
        for cmd in (["ca65", "--cpu", "6502", "-o", str(td / "oldsha.o"), str(stub_src)],
                    ["ar65", "a", str(stub), str(td / "oldsha.o")]):
            rc, out = sh(cmd)
            if rc:
                raise RuntimeError(f"old-archive stub: {cmd[0]} failed: {out}")
        linked = refused = 0
        for sname in ("sha2-sha512.a", "sha2-sha512-compact.a", "sha2.a"):
            slib = sb / "lib" / sname
            sexp = built_archive_exports(slib, td)
            if not sexp or not SHA2_EXTERNALS <= sexp:
                failures.append(f"sha2 co-link: {sname} does not export "
                                f"{sorted(SHA2_EXTERNALS - (sexp or set()))}")
                print(f"  CO-LINK FAIL: {sname} lacks documented externals")
                continue
            for aname in sorted(SHA2_WRAPPER_ARCHIVES):
                alib = LIBDIR / aname
                both = sorted((built_archive_exports(alib, td) or set()) & sexp)
                if both:
                    failures.append(f"sha2 co-link: {aname} and {sname} both "
                                    f"export {both}")
                    print(f"  CO-LINK FAIL [{aname} + {sname}]: both export {both}")
                err = link_error(td, wrap, [alib, slib])
                if err:
                    failures.append(f"sha2 co-link: {aname} + {sname}: the message "
                                    f"wrapper does not link clean: {err}")
                    print(f"  CO-LINK FAIL [{aname} + {sname}, message wrapper]: {err}")
                else:
                    linked += 1
                err = link_error(td, wrap, [alib, stub, slib]) or "links clean"
                if re.search(r"Duplicate external identifier: 'sha384_", err):
                    refused += 1
                else:
                    failures.append(
                        f"sha2 co-link: {aname} + a stale nistcurves-p384-sha384.a "
                        f"+ {sname}: want a duplicate sha384_* link error, got: {err}")
                    print(f"  CO-LINK FAIL [{aname} + stale sha384 archive + {sname}]: "
                          f"{err}")
    if len(failures) == n0:
        print(f"  stale nistcurves-p384-sha384.a on the link line: refused in "
              f"{refused} of {linked} links")
        print(f"  co-link OK ({linked} wrapper links: {len(SHA2_WRAPPER_ARCHIVES)} "
              f"archives x fast/compact/full c64-sha2 v{have}, no duplicate, unresolved "
              "name or warning)")


# Leg-shaped functions that are deliberately NOT legs. Ratcheted both ways by
# leg_registry_check: an undecorated leg-shaped function not listed here fails,
# and an entry here that is no longer leg-shaped (or no longer exists) fails.
LEG_REGISTRY_EXEMPT = {
    "run_leg": "the crash guard itself",
    "_run_all_legs": "the runner that calls every leg and checks the run log",
    "_zp_arm_ragged": "per-arm roster helper called by two ZP legs",
    "_zp_override_probe": "per-arm probe called by _zp_override_leg",
}
_MUTATING_METHODS = {"append", "extend", "insert", "add", "update",
                     "setdefault", "__setitem__", "__iadd__"}
_LEG_NAME_RE = re.compile(r".*_(check|canary|leg|legs|audit|identity)")


def _leg_shaped_functions():
    """{name: decorated?} for every function in this file that LOOKS like a
    leg: leg-like name, a parameter whose name contains "fail", or an
    `.append(...)` on one of its own parameters or on any name containing
    "fail" (catches a renamed `failures` and a `_`-prefixed leg, issue #167
    re-review B). Read from the AST, so a `_` prefix or a renamed parameter
    does not hide a function the way the old inspect-based discovery let it."""
    import ast
    tree = ast.parse(Path(__file__).read_text())
    found = {}
    top = [n.name for n in tree.body if isinstance(n, ast.FunctionDef)]
    dups = sorted({n for n in top if top.count(n) > 1})
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef):
            continue
        params = {a.arg for a in node.args.args}
        def hit(name_node):
            return (isinstance(name_node, ast.Name)
                    and (name_node.id in params or "fail" in name_node.id))

        # Any MUTATION of a parameter (or of a name containing "fail"), not
        # only .append (issue #167 re-review E1: `errs.extend([...])` in an
        # unregistered function passed): a mutating method call, an augmented
        # assignment, or a subscript assignment.
        appends_param = False
        for c in ast.walk(node):
            if (isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute)
                    and c.func.attr in _MUTATING_METHODS and hit(c.func.value)):
                appends_param = True
            elif isinstance(c, ast.AugAssign) and (
                    hit(c.target) or (isinstance(c.target, ast.Subscript)
                                      and hit(c.target.value))):
                appends_param = True
            elif isinstance(c, ast.Assign) and any(
                    isinstance(t, ast.Subscript) and hit(t.value)
                    for t in c.targets):
                appends_param = True
        if (_LEG_NAME_RE.fullmatch(node.name)
                or any("fail" in p for p in params) or appends_param):
            decorated = any(isinstance(d, ast.Name) and d.id == "leg"
                            for d in node.decorator_list)
            found[node.name] = decorated
    return found, dups


@leg
def leg_registry_check(failures, registered):
    """Every leg-shaped function must carry @leg (or be an explicit, ratcheted
    exemption), and every registered top-level leg must carry it too.

    Whether each decorated leg actually RAN is asserted at the end of
    _run_all_legs from the run log, outside any leg, so deleting this leg's
    own registration is caught as well (re-review C)."""
    print("\n=== leg registry (leg-shaped functions vs @leg vs registered) ===")
    shaped, dups = _leg_shaped_functions()
    if dups:
        # every count here is keyed by name, so the later definition replaces
        # the earlier leg and nothing else notices (g5-5)
        failures.append(f"leg registry: function(s) {dups} defined more than "
                        "once -- the earlier definition never runs")
        print(f"  REGISTRY FAIL: redefined {dups}")
    note_examined(len(shaped), "leg-shaped function")
    undecorated = {n for n, d in shaped.items() if not d}
    missing = sorted(undecorated - set(LEG_REGISTRY_EXEMPT))
    stale_exempt = sorted(set(LEG_REGISTRY_EXEMPT) - undecorated)
    not_leg = sorted(n for n in registered if n not in LEG_FUNCS)
    if missing:
        failures.append(f"leg registry: {missing} look like legs but carry no "
                        "@leg -- the run log cannot prove they ran")
        print(f"  REGISTRY FAIL: leg-shaped but undecorated {missing}")
    if stale_exempt:
        failures.append(f"leg registry: LEG_REGISTRY_EXEMPT names {stale_exempt}, "
                        "which are no longer undecorated leg-shaped functions")
        print(f"  REGISTRY FAIL: stale exemptions {stale_exempt}")
    if not_leg:
        failures.append(f"leg registry: registered {not_leg} carry no @leg")
        print(f"  REGISTRY FAIL: registered but undecorated {not_leg}")
    if not (missing or stale_exempt or not_leg or dups):
        print(f"  registry OK ({len(LEG_FUNCS)} @leg functions, "
              f"{len(LEG_REGISTRY_EXEMPT)} ratcheted exemptions, "
              f"{len(shaped)} leg-shaped functions scanned)")




@leg
def cfg_placement_check(failures):
    """(c) cfg placement invariant -- see cfg_bss_before_emitting. Both the
    library's own src/c64.cfg and the example cfg consumers copy."""
    for path in (CFG, REPO / "cfg" / "nistcurves-example.cfg"):
        rel = path.relative_to(REPO)
        examined, offenders = cfg_bss_before_emitting(path)
        print(f"\n=== {rel} placement ===")
        if not examined:
            failures.append(f"{rel}: could not parse a MAIN segment out of the "
                            "SEGMENTS block")
            print("  PARSE FAIL: SEGMENTS block not found or empty")
            continue
        note_examined(examined, "MAIN segment")
        if offenders:
            for bss, after in offenders:
                failures.append(f"{rel}: {bss} is type=bss ahead of "
                                f"file-emitting {after}")
                print(f"  CFG FAIL: {bss} is `type = bss` and precedes {after}, "
                      "which emits bytes")
                print("            -> image ends up shorter than its span; "
                      "everything after loads low")
        else:
            print(f"  placement OK ({examined} MAIN segments; no bss one "
                  "precedes a file-emitting one)")


def main():
    """Run the ratchet. No leg writes to build/: the knob-staleness and §6.2
    override legs, which drive real `make` invocations whose knob stamp wipes
    objects, archives and PRG by design, run in their own throwaway
    BUILD_DIR (defines_staleness_check). A passing run used to leave build/
    with 2 objects and no archive (issue #167 extras); a snapshot/restore
    stopped that but still wiped build/ mid-run, which item 7 of the review
    removed at the source."""
    global MAKE_PROG
    if len(sys.argv) == 3 and sys.argv[1] == "--make":
        MAKE_PROG = sys.argv[2]
    elif len(sys.argv) != 1:
        print("usage: check_archives.py [--make PROG]", file=sys.stderr)
        return 2
    print(f"[make] {shutil.which(MAKE_PROG) or MAKE_PROG}")
    print(f"[build] objects in {BUILD}, archives in {LIBDIR}")
    os.chdir(REPO)          # several legs name sources as src/...
    return _run_all_legs()


def _run_all_legs():
    archives = parse_makefile_archives()
    failures = []

    # Every leg runs under run_leg(): a leg that raises is recorded as that
    # leg's failure and the run moves on (issue #167 -- a KeyError in
    # zp_alias_audit used to abort the process ~15 legs early, so the operator
    # saw a traceback instead of the named defect and nothing after it ran).
    legs = [
        ("per-archive population", archive_population_check, (failures, archives)),
        ("c64.cfg placement", cfg_placement_check, (failures,)),
        ("§1 version identity", version_identity_check, (failures,)),
        ("R2 ZP audit", zp_alias_audit, (failures,)),
        ("§6.1 bare-alias link identity", zp_alias_link_identity, (failures,)),
        ("gated surface", gated_surface_check, (failures, archives)),
        ("APP_OWNED reachability", app_owned_reachability_check, (failures,)),
        ("§6.1 packaging + §3 header", packaging_check, (failures, archives)),
        ("§6.5 gated link", gated_link_check, (failures, archives)),
    ]
    # Population: the archives the Makefile builds, never a table under test
    # (issue #167 review F2).
    legs += [(f"archive contract [{name}]", archive_contract_check,
              (failures, archives, name)) for name in sorted(archives)]
    legs += [
        ("GATE_TUS derivation", gate_tus_derivation_check, (failures,)),
        ("ZP roster reconciliation", zp_roster_reconciliation_check, (failures,)),
        ("§5 footprint basis", footprint_basis_check, (failures,)),
        ("sibling bare collision (mul_dma_*)", sibling_bare_collision_check, (failures,)),
        ("§8 forbidden exports", forbidden_export_check, (failures, archives)),
        ("§8 forbidden exports (source)", forbidden_export_source_scan, (failures, archives)),
        ("§1/§7 ABI vs last release", abi_surface_check, (failures, archives)),
        ("documented ABI gate", abi_doc_binding_check, (failures,)),
        ("§8.1 sqtab pin, deferral x onchip", sqtab_pin_deferral_check, (failures, archives)),
        ("sibling bare collision (sqtab_*)", sibling_sqtab_collision_check, (failures,)),
        ("od65 extraction canary", od65_extraction_canary, (failures,)),
        ("APP_OWNED buffer ownership", app_owned_buffer_ownership_check, (failures,)),
        ("c64-sha2 dependency surface", sha2_surface_check, (failures, archives)),
        ("c64-sha2 co-link", sha2_colink_check, (failures, archives)),
        # Last because it is the slowest; its knob changes build in a
        # throwaway BUILD_DIR, so no other leg depends on the order.
        ("knob staleness + §6.2 ZP override", defines_staleness_check, (failures,)),
    ]
    registered = {fn.__name__ for _, fn, _ in legs} | {"leg_registry_check"}
    legs.insert(0, ("leg registry", leg_registry_check, (failures, registered)))
    ran, crashed = 0, []
    for label, fn, args in legs:
        if run_leg(failures, label, fn, *args):
            ran += 1
        else:
            crashed.append(label)
    print(f"\nlegs: {ran} of {len(legs)} ran to completion"
          + (f"; CRASHED: {crashed}" if crashed else "")
          + f" ({len(archives)} of them per-archive, from the Makefile)")
    if ran != len(legs):
        failures.append(f"only {ran} of {len(legs)} guarded legs ran to "
                        f"completion; crashed: {crashed}")
    # Run-log assertion, deliberately OUTSIDE every leg: every @leg function
    # (top-level legs and sub-legs alike) must have been entered. Catches a
    # sub-leg dropped from its caller (re-review A) and a deleted registration
    # -- including the registry leg's own (re-review C).
    never = sorted(set(LEG_FUNCS) - LEG_ENTERED)
    print(f"run log: {len(LEG_ENTERED & set(LEG_FUNCS))} of {len(LEG_FUNCS)} "
          "@leg functions entered" + (f"; NEVER RAN: {never}" if never else ""))
    if never:
        failures.append(f"run log: @leg functions {never} never ran -- a "
                        "registration or a sub-leg call was dropped")
    # Per-archive coverage by NAME: "entered" above is satisfied by one archive.
    skipped = sorted(set(archives) - ARCHIVES_CONTRACTED)
    print(f"per-archive: {len(set(archives) & ARCHIVES_CONTRACTED)} of "
          f"{len(archives)} archives contract-checked")
    if skipped:
        failures.append(f"run log: no archive contract leg ran for {skipped}")
        print(f"  RUN LOG FAIL: no contract leg for {skipped}")
    # Zero-examination guard (re-review E2).
    zero = sorted(set(LEG_ZERO_EXAMINED) - set(LEGS_MAY_EXAMINE_NONE))
    stale_none = sorted(n for n in LEGS_MAY_EXAMINE_NONE
                        if any(any(c.values()) for c in LEG_EXAMINED.get(n, [])))
    total = {}
    for runs in LEG_EXAMINED.values():
        for c in runs:
            for u, k in c.items():
                total[u] = total.get(u, 0) + k
    print(f"examined: {sum(total.values())} items across "
          f"{sum(len(r) for r in LEG_EXAMINED.values())} leg invocations"
          + (f"; ZERO-EXAMINATION: {zero}" if zero else ""))
    if zero:
        failures.append(f"run log: legs {zero} completed having examined "
                        "NOTHING -- an early return or an emptied population; "
                        "a leg with a legitimately empty population must be "
                        "listed in LEGS_MAY_EXAMINE_NONE")
    if stale_none:
        failures.append(f"run log: LEGS_MAY_EXAMINE_NONE lists {stale_none}, "
                        "which examined something -- shrink the table")

    if failures:
        print("ARCHIVE CONTRACT RATCHET: FAIL")
        for f in failures:
            print("  - " + f)
        return 1
    print("ARCHIVE CONTRACT RATCHET: PASS -- reality matches API.md §8.4.1")
    return 0


if __name__ == "__main__":
    sys.exit(main())
