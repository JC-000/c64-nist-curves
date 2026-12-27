# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Releases: https://github.com/JC-000/c64-nist-curves/releases — tagged
releases track `MAJOR.MINOR.PATCH` and are the supported consumption
points for downstream projects (see `API.md` §8 for the integration
contract).

## [Unreleased]

### Documentation

Corrections after v0.18.0. No code changed.

- **`API.md` address tables re-taken from the v0.18.0 build.** The multiply
  DMA pages are `$7600` / `$7700`; a memory map that followed the old tables
  reserved `$7A00` / `$7B00` and left the real pages unprotected.
- **`API.md`:** documented three rejections (zero-page overrides, a comb bank
  overlapping the multiply banks, the staging-page knobs); added the
  `nistcurves-app-owned.a` rows; marked older timings; updated the
  comb-vs-no-comb note; fixed size figures.
- **`CLAUDE.md`, source and linker-config comments:** corrected against the
  v0.18.0 code, including section references to the `sqtab_lo` assert
  (`API.md` §8.6.1).
- **`src/exports.inc` removed**, from the tree and the release tarball:
  nothing included it and its import/export map was wrong in many places.
- **REU-less run repeated on v0.18.0:** the onchip no-comb verify suite passes
  48/48 (fast mode) in VICE with no REU; the docs quoted the older 35/35.
- **The P-384 comb table ends at bank 2 `$9FFF`, not `$9F9F`** (256 × 96 B
  from `$4000`): `README.md`, `API.md`, and the `[0.18.0]` entry and release
  notes. `API.md` had listed bank 2 `$9FA0-$FFFF` as safe for consumer use;
  `$9FA0..$9FFF` is the last comb slot, and the free space starts at `$A000`.
- **`README.md`:** which `-onchip` archives need no REU; older timings marked
  as measured before v0.18.0; consumers, version equate names, the Karatsuba
  cost, the SHA-384 jiffy comparison's source run, and references to a file and
  a branch that do not exist; added the no-comb joint ladder, the
  public-scalars-only rule and the no-comb verify's preserved buffers.
- **`docs/precalc-tables.md`:** the audit command greps `_PRECALC_`, matching
  both export forms.
- **`tools/vectors/README.md`:** the `[KG k=N]` values, the missing vector
  generator, and the other users of the vectors.
- **This file and the v0.18.0 release notes:** added the
  `ecdsa_verify_with_msg_384` row to the hardware table.

## [0.18.0] — 2026-12-27

P-256 and P-384 squaring, the P-256 reduction and the no-comb ECDSA verify
changed, so the test PRGs are no longer byte-identical to v0.17.0's.
`LIB_NISTCURVES_ABI_VERSION` stays 6: no export was added or removed.

The speed figures under "Performance" are VICE measurements from the commits
that made each change; the hardware figures follow them.

### Performance

- **`fp_sqr` (P-256) and `fp_sqr_384` load each multiply row once.** The
  separate diagonal pass is gone: each row folds half of `a_i²` into the
  product while it is loaded for its cross terms. No new RAM. Reaches every
  archive with that curve, in both profiles; under `FP_ONCHIP_MUL` the row
  generator is also restricted to the bytes the row reads. The two diagonal
  REU row-fetch sites are removed, leaving four inline-confirm sites in
  `fp_mul` / `fp_sqr` and 11 DMA execute sites in all.
- **Smaller P-256 Solinas reduction** (`fp_mod_reduce256` keeps its running
  sum in registers). `LIB_NISTCURVES_P256_CODE` in `mod256.o` goes 4043 →
  2958 B (−1085). Reaches every archive with P-256. VICE jiffies
  (`tools/bench_p256.py`), default PRG, before → after:
  `fp_mod_reduce256` ×20 8 → 5, `fp_mod_mul` ×10 49 → 48, `fp_mod_sqr` ×10
  46 → 45, `ec_point_double` 33 → 32, `ec_scalar_mul` 2817 → 2757.
- **The `ECDSA_NO_COMB` verifiers of both curves run one joint (Shamir)
  double-and-add** over {G, Q, G+Q}, in place of two variable-base ladders and
  a J+J add. Reaches the six `*-verify*` and `*-curve*` archives; the comb
  variants are unchanged. No new RAM. `ec_affine_x` / `_y`
  (`ec384_affine_x` / `_y`) are preserved, and these variants no longer write
  `ec_scalar_ptr`. Code: `ecdsa256_nocomb.o` `P256_CODE` 819 → 859 B,
  `ecdsa384_nocomb.o` `P384_CODE` 828 → 859 B. VICE jiffies for no-comb
  `ecdsa_verify_384`, mean of the same three signatures, against the
  two-ladder build it replaced: default 98138.3 → 59452.0, onchip 267358.3 →
  159828.0.

### Measured on hardware

Ultimate 64 Elite, firmware 3.15a, at 48 MHz; baseline is master `141aea2`
(PRGs the size of v0.17.0's), candidate the PRGs of this change set; each run is baseline,
candidate, baseline in one bench invocation, repeated twice with agreeing
results (every row below FASTER both times, wall deltas within 1.4 points of
each other); a calibration run with one PRG (the onchip no-comb candidate) on both sides
read a spread of at
most 0.38 % and wall deltas of −1.47 % to +0.21 %. 64 MHz on the C64 Ultimate
was not measured for this change.

Cells are wall seconds, baseline → candidate (wall delta), from the first
repeat; baseline is the mean of its two baseline runs, rounded half up.

| Routine | default | onchip | no-comb | onchip no-comb |
|---|---|---|---|---|
| `ecdsa_verify_256` | 31.52 → 23.76 (−24.62%) | 15.64 → 10.99 (−29.69%) | 55.88 → 25.40 (−54.54%) | 27.68 → 11.67 (−57.83%) |
| `ecdsa_verify_384` | 76.33 → 58.88 (−22.85%) | 51.38 → 35.68 (−30.54%) | 129.86 → 59.47 (−54.20%) | 87.12 → 36.46 (−58.15%) |
| `ec_scalar_mul_var` | 27.69 → 20.74 (−25.10%) | 13.63 → 9.52 (−30.11%) | 27.41 → 20.76 (−24.24%) | 13.60 → 9.55 (−29.75%) |
| `ec_scalar_mul_var_384` | 65.79 → 50.70 (−22.93%) | 44.09 → 30.65 (−30.49%) | 65.75 → 50.60 (−23.04%) | 44.18 → 30.68 (−30.55%) |
| `ecdsa_verify_with_msg_384` | 76.41 → 59.00 (−22.78%) | 51.26 → 35.62 (−30.51%) | 129.74 → 59.65 (−54.02%) | 87.16 → 36.40 (−58.24%) |

### Sizes per archive

Code + rodata measured by `make check-archives`, split as SPEC §5 does, with
the declared `LIB_NISTCURVES_RESIDENT_BYTES`. Declared `COLD_BYTES` did not
change for these items (see "Changed" below for this release's raises).

| Archive | resident | cold | declared resident, v0.17.0 → now |
|---|---:|---:|---:|
| `nistcurves.a` | 16855 | 1844 | 18250 → 17050 |
| `nistcurves-onchip.a` | 17037 | 1566 | 18250 → 17050 |
| `nistcurves-app-owned.a` | 16855 | 1406 | 18250 → 17050 |
| `nistcurves-p256-comb.a` | 8048 | 1054 | 9300 → 8300 |
| `nistcurves-p256-comb-onchip.a` | 8232 | 776 | 9300 → 8300 |
| `nistcurves-p256-verify.a` | 7571 | 438 | 8800 → 7800 |
| `nistcurves-p256-verify-onchip.a` | 7755 | 160 | 8800 → 7800 |
| `nistcurves-p384-verify.a` | 8307 | 438 | 8450 → 8500 |
| `nistcurves-p384-verify-onchip.a` | 8491 | 160 | 8450 → 8500 |
| `nistcurves-p384-curve.a` | 8356 | 438 | 8500 → 8550 |
| `nistcurves-p384-curve-onchip.a` | 8540 | 160 | 8500 → 8550 |

**The P-384 minimal archives' declared figures went up** by 50 B; a consumer
that sized a region to the old figure should re-check it.

**REU bank 2 claims are unchanged:** the P-256 comb table is at
`$0000..$3FFF` and the P-384 table at `$4000..$9FFF` by default. The full
archives claim both, the P-256 comb archives only the first, and the
`*-verify*` and `*-curve*` archives neither.

The test PRGs are 36480 B (default, onchip, no-comb) and 36736 B (onchip
no-comb); v0.17.0's were 37504 B.

### Changed

- **Placement knobs are now honoured or rejected.** A build that passed with
  one of these values before may now stop with an error.
  - `LIB_NISTCURVES_REU_OFFSET_COMB_P256` is now honoured. It was exported but
    no code read it, so the P-256 comb table stayed at `$0000`.
  - `LIB_NISTCURVES_REU_OFFSET_COMB_P256` / `_P384` are rejected if not
    page-aligned, if the table would run past the end of its bank (P-256
    above `$C000`, P-384 above `$A000`), or if the two tables overlap.
  - `LIB_NISTCURVES_REU_BANK_COMB`, `LIB_NISTCURVES_REU_BANK_MUL` and
    `LIB_SHARED_REU_MUL_BANK`: a comb bank that overlaps the multiply-table
    banks now fails the link of a DMA-profile program that links a comb.
    `FP_ONCHIP_MUL` builds and programs without a comb are not constrained.
  - `LIB_SHARED_REU_MUL_STAGE_HI` without `_LO` is now an error; it was
    silently dropped. Staging pages that overlap the `sqtab` window are
    rejected.
  - `SHARED_CT_MUL_8X8` on its own now links: `reu_mul_init` calls
    `ct_mul_8x8`, not the `mul_8x8` alias a §8.3 provider does not owe.
  - `-D zp_tmp1=`, `zp_tmp2=`, `zp_ptr1=`, `zp_ptr2=` are rejected; they were
    silently ignored. The override names are `nistcurves_zp_*`.
  - Zero-page overrides that leave `$02`-`$FF`, or make two slots claimed by
    the same archive overlap, are rejected.
- **`cfg/nistcurves-example.cfg`: the `ZP` memory area is now `$3D`-`$7F`**
  (67 B; it was `$02`-`$FF`), so a consumer's own `ZEROPAGE` variables no
  longer land on the library's default slots. If you copied the old file,
  copy the new area.
- **`COLD_BYTES` raised in five archives**; the old figures were under the
  measured cold set. `nistcurves.a` 1840 → 1850; `nistcurves-p256-verify.a`,
  `nistcurves-p384-verify.a` and `nistcurves-p384-curve.a` 430 → 440;
  `nistcurves-p256-comb.a` 1050 → 1060. Onchip `COLD_BYTES` figures are
  unchanged. (`RESIDENT_BYTES` moves are in the table above.)
- **`nistcurves.inc` declares `ec_mulp_384`, `ec_sqrp_384` and
  `fp_chk_one_384`.** The archives already exported them.

### Added

- **`make check-knobs`**: checks the built artifacts at non-default knob
  values (comb addresses from the linked PRG, rejected layouts, a link through
  the example cfg, zero-page overrides).
- **`make check-reu-probe`**: the REU probe's offline self-test against a
  freshly built PRG (`--require-prg`).
- **`make check-negative`**: the fixtures under `tools/negative/`, with
  asserted outcomes.

### Fixed

- **Build:** a killed or failed build no longer leaves a half-written object,
  archive or PRG that the next `make` accepts. A PRG whose labels file has
  been deleted is relinked. `make -j clean all` runs serially. A checkout path
  containing spaces now builds (`libs/sha2` must then be a real directory); a
  `BUILD_DIR` containing spaces is refused.
- **`make dist`:** a failed run leaves an existing tarball and sidecar alone;
  an older tag is built by its own copy of `tools/build_release.sh`; and the
  tarball now includes the bench tools, `tools/vectors/` and
  `docs/precalc-tables.md`, with the build failing if a required file is
  missing. `make check-release-state` runs the same completeness check against
  HEAD (`tools/build_release.sh --check`).

### Tests and tools

- **Adversarial rows for the new code.** `test_prims_adversarial.py`:
  squaring edges with guard rows around the wide product and operand, and
  P-256 reduction rows aimed at chosen uncorrected Solinas sums.
  `test_ecdsa_adversarial.py`: joint-ladder degeneracies (both curves,
  including `Q = G`, `Q = -G` and a set top scalar bit) and preservation of the
  caller's affine buffers on the no-comb verify's exits. VICE cannot test the
  REU settle.
- **`bench_ecdsa_u64.py` has a compare mode**
  (`--baseline-prg` / `--baseline-labels` / `--candidate-prg` /
  `--candidate-labels`): baseline, candidate, baseline under one device lock,
  with a FASTER / SLOWER / WITHIN-NOISE / INCONSISTENT / UNVERIFIED verdict.
  One run is one noise sample: exit status 0 is not a signal to keep a change.
- **`check-archives`' cold-set reach scan** ignores a byte pattern that spells
  a transfer to another member's cheap local, and `make check-negative` has a
  fixture for the scan.
- **The field, point and inversion suites and the VICE benches honour
  `C64_PRG_NAME` / `C64_LABELS_NAME`** and print the PRG under test.
- **A skipped group or a run with no tests now exits non-zero**, an unknown
  argument exits 2, and `--seed N` replays the random inputs of the field
  and ECDSA verify suites.
- **New rows**, including ones for each ECDSA / comb guard (planted comb
  slots, on-curve and range gates, cofactor bounds, REU register residue,
  struct pointer page crossing), the literal `Z = 0` infinity encoding, and
  `reu_fetch_mul_row`.
- **Ultimate benches:** a row that passed only on retry is marked (`*`,
  `RETRIED`); a sweep with any unverified, timed-out or unreached row exits 1;
  rows under 50 jiffies are flagged `~`; a 0-jiffy P-256 / P-384 row is re-run
  with 64x the loops (`^`); the PAL jiffy length is used on a PAL boot; and no
  bus-trace delta is printed for a capture that dropped packets.
- **VICE and REU benches:** output buffers are poisoned before the oracle
  gate, `fp_mod_add:wrap` / `fp_mod_sub:borrow` rows time the correction arm,
  and `bench_reu_mult.py` exits 1 on a wrong product. `fp_mod_add:nocarry`
  rows (VICE and Ultimate benches) take the carry-free reduce route, and
  `make check-bench-tools` now drives the VICE benches' gates too.
- **REU settle probe (`test_reu_mul_u64.py`):** a ladder on which nothing
  failed now reads `ANCHORING: INCONCLUSIVE`; a wrong host read or a DMA
  timeout is a FAIL; new exit status 6 (device not restored) and 7
  (crosscheck halt); bad `--speeds` / `--rows` / `--ladder` values are refused.
- **Diag tools:** they exit non-zero on the fault they look for and wait for
  the `$02A7` boot sentinel. `diag_verify384_turbo.py` and
  `debug_u64_hang.py` need `U64_HOST` (no default address), refuse an
  unsupported speed before rebooting, and restore the debug stream mode.
- **Gates** (`check-archives`, `check-docs`, `check-release-state`,
  `check-inc-deps`, `check-harness-routing`) now fail in several cases where
  they passed without examining anything. `check-archives` and `check-docs`
  honour `BUILD_DIR`.

### Documentation

- **`API.md` contract corrections:**
  - `fp_mod_mul_n[_384]` writes `(fp_dst)`, not `fp_r0` / `fp384_r0`.
  - `fp_mod_inv[_384]` does not preserve `fp_dst`.
  - The `-D` override examples are now shell-safe: the unquoted `$4000` form
    passed `000` and moved the P-384 comb table to offset 0.
  - `LIB_NISTCURVES_P384_BSS` is `rw`, not `bss`.
  - Out-of-range `fp_mod_add` / `fp_mod_sub` inputs can give wrong results,
    not only unreduced ones.
  - Added: the decimal-flag, operand-aliasing, point-operand, BASIC zero-page
    and interrupt/REU preconditions, and an `ec_scalar_mul_var` row. The
    scalar multiplies are for public scalars only.

- **README: ECDSA bench table for v0.17.0 on an Ultimate 64-II** (firmware
  3.15a development build, C64 core 1.51, 2026-12-15) at 16, 48 and 64 MHz.
  `ecdsa_verify_256` 38.0 / 28.4 / 25.9 s, `ecdsa_verify_384` 97.5 / 68.8 /
  61.6 s. The same run on core 1.50 a day earlier read within 0.07 s on every
  row.
- **REU settle probe re-run, still no bracket** (`tools/test_reu_mul_u64.py`,
  2026-12-14 on C64 core 1.50 and 2026-12-15 on core 1.51, firmware 3.15a
  development build). Ultimate 64-II at 64, 48 and 16 MHz: all 31 cells
  passed, including the +4 cy arbiter at 64 MHz (0/100). Ultimate 64 Elite at
  48 and 16 MHz: all 21 cells passed. The smallest settle tried, 12 cy, was
  clean at every speed. No cell failed on either device or core, so the probe
  has not shown a floor: **64 MHz ran clean but remains unbracketed**, and the
  default settle is unchanged. No code change.

- **Corrected: when a leftover v0.16.0 `nistcurves-p384-sha384.a` is refused.**
  v0.17.0 said any position ahead of c64-sha2 fails the link. Only the position
  between this library's archive and c64-sha2 does, and only in a program that
  calls `ecdsa_verify_with_message_384`. First on the line, it still supplies
  `sha_src` / `sha_len` to code that missed the rename; ahead of c64-sha2, it can
  supply the old `sha384_*` to code that calls them directly. Both link with exit
  status 0 (measured with the v0.16.0, v0.17.0 and c64-sha2 v0.1.1 archives).
  `API.md`, the release notes and the 0.17.0 entry below are corrected. No code
  change.

## [0.17.0] — 2026-12-08

MINOR, breaking: **`LIB_NISTCURVES_ABI_VERSION` 5 → 6**. SHA-384 moved to
c64-sha2. No P-256 or P-384 arithmetic changed.

### Changed

- **BREAKING: SHA-384 moved to the sibling library
  [c64-sha2](https://github.com/JC-000/c64-sha2). `LIB_NISTCURVES_ABI_VERSION`
  5 → 6.** This library no longer contains a hash. `src/sha384.s`,
  `src/data_sha.s`, the `nistcurves-p384-sha384.a` archive (`make
  lib-p384-sha384`) and the `LIB_SHA384_ONLY` switch are gone, so eleven
  archives ship instead of twelve. `ecdsa_verify_with_message_384` stays, in
  the same five archives, and now needs a c64-sha2 archive in the link. A
  consumer that does not reference it needs no SHA library and only has to
  update its ABI assert.

  **Migration.**

  | Was | Now |
  |---|---|
  | `nistcurves-p384-sha384.a` | c64-sha2's `sha2-sha512.a` (fast) or `sha2-sha512-compact.a` (small) |
  | `nistcurves.a`, `nistcurves-onchip.a`, `nistcurves-app-owned.a`, `nistcurves-p384-curve[-onchip].a`, using the message wrapper or `sha384_*` | the same archive, plus one of `sha2-sha512.a`, `sha2-sha512-compact.a`, `sha2.a` |
  | `sha_src`, `sha_len` (ZP `$04`, `$06`) | `sha2_src`, `sha2_len` (ZP `$80`, `$82`, c64-sha2's slots) |
  | `sha384_init`, `sha384_update`, `sha384_final`, `sha384_digest` | same names, exported by c64-sha2 |
  | `LIB_NISTCURVES_SHA384_UPDATE_MAX` | `LIB_SHA2_UPDATE_MAX` |
  | segments `LIB_NISTCURVES_SHA384_{CODE,RODATA,TABLES,BSS}` | `LIB_SHA2_SHA512_{CODE,RODATA,TABLES,BSS}` |
  | `LIB_NISTCURVES_PRECALC_sha384_*` | c64-sha2's own §8.4 rows |
  | `-D LIB_SHA384_ONLY` | none |

  Take `nistcurves-p384-sha384.a` off the link line, and run `make clean` in
  this library after moving your pin: an incremental build leaves the old
  archive in `build/lib/`. Remove it wherever it is on the line. It is refused
  (`Duplicate external identifier: 'sha384_digest'`) only between this library's
  archive and c64-sha2, in a program that calls the message wrapper. In other
  positions the link can succeed and the program hash the wrong memory; the
  release notes list the cases.

  **`$80`-`$87` is a new zero-page claim** for a program that hashes; v0.16.0
  used `$04`-`$0B`. Keep it free, or move the slots with c64-sha2's own
  `CONTRACT_ZP_DEFINES` (`sha2_src`, `sha2_len`, `sha2_kptr`, `sha2_wptr`). A
  `-D sha_src=...` still passed to this library is ignored without a message.
  The range is in BASIC's area, so a program that returns to BASIC after
  hashing must restore it first (c64-sha2 `API.md` §3).

  `nistcurves.inc` no longer imports `sha384_*`; import them yourself. A
  program that linked only `nistcurves-p384-sha384.a` has no nist-curves
  archive left: drop its `LIB_NISTCURVES_*` asserts and `nistcurves.inc`, and
  gate on `LIB_SHA2_ABI_VERSION` (1 in c64-sha2 v0.1.1).

  The §5 figures shrink with the contents. Zero page: 27 → 19 B for the full
  archives, 23 → 15 B for `p384-curve`. `RESIDENT_BYTES`: 27400 → 18250 and
  17800 → 8500. The other archives' figures are unchanged.

- **The test PRGs link c64-sha2 from a git submodule**, `libs/sha2`, pinned to
  v0.1.1. Run `git submodule update --init` before `make`; without it the PRG
  targets stop with that instruction. `make lib` and every `make lib-*` target
  build without it, as before. The default PRG is 37504 B (was 37743), with
  385 B of slack under the sqtab-window guard (was 146).

- `make check-archives` now checks that no archive exports a SHA name, that
  `ecdsa384_msg.o` is the only member needing c64-sha2 and needs exactly the
  seven documented names, that the message wrapper links from each of its five
  archives with each c64-sha2 archive that has SHA-384, that a stale
  `nistcurves-p384-sha384.a` on that link line is refused, and that
  `ecdsa_verify_384` links without c64-sha2. A dropped archive now needs a
  `removes-archive:` line in `src/lib_version.s`. `make check-inc-deps` tests
  the rule that builds c64-sha2. With the submodule absent, the parts
  that need it fail as `NOT EXAMINED`.

### Removed

- `tools/test_sha384.py` and `tools/bench_sha384.py`; c64-sha2 tests and
  benchmarks its own code. The SHA-384 chaining rows of
  `tools/test_prims_adversarial.py` stay and run against the linked library.

### Fixed

- **Consumer-shipped header and example cfg carried stale and false
  comments (issue #192 review).** `src/nistcurves.inc` and
  `cfg/nistcurves-example.cfg` are what `make lib` copies to consumers, and
  their comments had rotted:
  - **Stale line citations.** `src/reu_config.s:205` (a 145-line file),
    `.ifndef` guards cited at lines that hold none and in the wrong file,
    and `data_shared.s:44-50` for buffers that moved to `data_mul_stage.s`.
  - **A false instruction.** The header told consumers to override
    `LIB_NISTCURVES_REU_BANKS_USED` by hand when relocating a bank, but the
    mask has been derived from the bank equates since v0.13.0.
    `src/lib_manifest.s` said the same.
  - **A too-narrow rule.** The cfg's "must be writable RAM" rule omitted
    `LIB_NISTCURVES_SHA384_CODE`, whose `sha_t_idx` round counter lives in
    the code stream.
  - **An overclaim about `nistcurves_reu_dma_wait`.** The header now says it
    is pulled by the comb code in `nistcurves-onchip.a` /
    `nistcurves-p256-comb-onchip.a`, and only by a consumer reference in the
    comb-less onchip archives. The sticky `nistcurves_reu_dma_timeout` byte
    is documented as needing a zero start if `LIB_NISTCURVES_BSS` is not
    loaded.

  Citations now name files and labels, not line numbers. A new
  `tools/check_shipped_citations.py`, run by `make check-docs`, fails on any
  line-number citation in the files under `build/lib`. Red/green:
  - on master's shipped text it reported 11 citations;
  - after the fix it reports 0;
  - a citation re-inserted into the header makes `make check-docs` exit 2.

  Comment-only for the library: both test PRGs are byte-identical.

- **The Ultimate bench tools' default speed sweep crashed mid-run on every
  device.** `ALL_SPEEDS` in `tools/bench_u64_common.py` was the harness
  schema's cross-generation superset, and the harness now validates speeds
  per device generation. On a C64 Ultimate (fw 1.1.0) a bare
  `bench_p256_u64.py` raised `ValueError: speed 5 not supported by this
  device generation` at the fifth speed (observed 2026-10-21), after five
  reboots and five uploads. A U64E (fw 3.14 per the harness docstring) is
  predicted to fail at 64 only after the full sweep. Validation also ran too
  late: `reboot_and_prepare` reboots and uploads before `set_turbo_mhz`
  rejects the speed. A new `resolve_sweep_speeds()` takes the default sweep
  from the connected device's CPU Speed presets, using the probe that
  `set_turbo_mhz` itself validates with. It rejects an unsupported explicit
  `--speeds` before any reboot or upload, and retries an inconclusive probe 3
  times before refusing. It is used by `bench_p256_u64.py`,
  `bench_p384_u64.py`, `bench_ecdsa_u64.py` and `test_reu_mul_u64.py`.
  New opt-in `make check-bench-tools` runs an offline self-test that drives
  each tool's real `main()` against fake C64U/U64E clients. It was red on the
  pre-fix logic (7 of 12 rows, one of them reproducing the hardware error
  text verbatim) and is 28/28 green after the fix. It goes red again if the
  call is deleted from a tool or moved after the first reboot.

- **The test/bench PRG's BASIC stub entered 3 bytes past `start:`, so BASIC
  ROM was never banked out.** `src/main.s` said `10 SYS 2064` while `start:`
  is `$080D` (2061). VICE autostart and Ultimate `run_prg` both RUN the stub,
  so every test and bench entered at `$0810`, inside the
  `lda $01 / and #$fe / sta $01` bank-out: the CPU decoded `$FE $85 $01` as
  `INC $0185,X`, resynchronised at the following `jsr clrscr`, and never
  stored to `$01`. LORAM stayed set and BASIC ROM stayed mapped over
  `$A000-$BFFF`, although `src/c64.cfg`'s MAIN area runs to `$CFFF` — any
  image or table placed there would have been read back as ROM bytes. (A
  parked w-NAF reland that grew the image past `$A000` hit exactly this; on
  that layout the same 2061 fix then exposed a second, unexplained
  `ec_precompute_256` hang, so this fix is not by itself a w-NAF unblock.
  At the current layout, which ends below `$9C00`, every VICE suite passes
  with BASIC banked out. A C64 Ultimate (fw 1.1.0) booted the fixed PRG on
  2026-10-21/22 and ran the oracle-gated P-384 sweep, the ECDSA bench and the
  REU settle probe to completion. The `boot/0` row's `$01` check is
  VICE-only; it was not repeated on hardware.) The SYS literal is now
  generated from one `SYS_ADDR` constant and pinned by a link-time
  `.assert start = SYS_ADDR, lderror`. `main.o` is in no consumer archive;
  the PRG changes by that one digit byte (size unchanged, 37743 B) and no
  library code is touched. Red/green: setting `SYS_ADDR = 2064` fails the
  link with the new assert (not the `__MAIN_LAST__` guard); a new
  `boot/0` row in `tools/test_prims_adversarial.py` reads the CPU's own view
  of `$01` and of RAM-vs-ROM at `$A000` after the init sentinel, and is red
  on the old stub, green on the fix.
- **`tools/bench_ecdsa_u64.py` and `tools/diag_verify384_turbo.py` reported
  per-call times too short by a factor of mhz / 1.0227** (~15x at 16 MHz,
  ~47x at 48, ~63x at 64). The ECDSA bench's "Wall-clock per call (seconds)"
  summary table, the "ms" field of each of its per-call lines, and the diag
  tool's `time=…ms` RESULT field all divided the cycle column by the CPU
  MHz. That column is jiffies × 17045, already 1-MHz-equivalent wall-clock
  µs, because the NTSC jiffy clock ticks at 60 Hz of wall time whatever the
  turbo. On a C64 Ultimate on 2026-10-22, `ecdsa_verify_256` at 48 MHz
  (1610 jiffies, host wall 27.1 s) printed 571.72 ms and 0.572 s. All three
  now print jiffies / 60 / loops per call (26.83 s), the convention `bench_u64_common`'s
  `ms` field and the P-256/P-384 tools already used; cycles / 1e6 would read
  2.3 % high, since the jiffy is 17045 cycles of a 1.0227 MHz clock. The
  labels now say "jiffy" and "1-MHz-equivalent" so the figure cannot be read
  as turbo machine cycles. The host `[wall …]` reading is unchanged. A new
  offline `--self-test` feeds the measured jiffy counts and checks the
  reported time against the independently measured host wall (±5 %), plus a
  decoy host wall of 999 s so that echoing the host reading back cannot pass,
  and requires the value to equal jiffies / 60 / loops to 2 dp (which the
  band alone cannot tell from cycles / 1e6). A synthetic loops=2 row covers
  the per-call division, and the diag tool's RESULT line is checked through
  its new `format_result_line`. It was red on the old code (16/16 for the
  bench, 4/4 for the diag line) and is 52/52 green.
- **v0.16.0's #184 claim that `make check-inc-deps` holds on GNU make 4.x
  did not.** `gmake check-inc-deps` (and `check-archives`) drove whatever
  `make` was first on PATH — 3.81 here — and the 4.x touch-cluster probe,
  env `MAKEFLAGS=-nt`, was a dry run that touched nothing. Both checks now
  take `--make`, the Makefile passes the invoking make (captured at parse
  time, so `make -n check-*` still only prints), inner makes start without
  the outer `MAKE*` environment, and the 4.x cluster is `-kt`.

### Documentation

- **README: C64 Ultimate full turbo sweep.** New table of `ec_scalar_mul` at
  every C64 Ultimate CPU speed, 1 to 64 MHz (fw 1.1.0, measured 2026-10-21).
  At 64 MHz: **4.0 s** P-256, **8.8 s** P-384, against 48.9 s / 136.3 s at
  1 MHz. 48 → 64 MHz gains only 6% / 7%, the REU row-fetch floor. Also new:
  C64 Ultimate ECDSA rows at 16/48 MHz (`ecdsa_verify_256` 39.1 s / 27.1 s,
  `ecdsa_verify_384` 100.5 s / 66.3 s).
- **README: the U64E ECDSA table's "wall" column was the cycle column divided
  by the CPU clock** (0.66 s for a P-256 verify at 48 MHz), and the convention
  note called that division correct. The cycle column is jiffies × 17045,
  already 1-MHz-equivalent wall-clock µs, so the real figure is ~31.8 s. The
  column and the note are corrected; the cycle values are unchanged.
  The tools printed the same divided figure; PR #191 fixes
  `tools/bench_ecdsa_u64.py` and `tools/diag_verify384_turbo.py`.
- **REU settle probe on the C64 Ultimate** (`tools/test_reu_mul_u64.py`,
  fw 1.1.0, 512 KB REU, 2026-10-22): 21/21 cells clean, arbiter clean
  (0/100 at +4 cy). The smallest clean fetch settle is 12 cy at both 16 and
  48 MHz. The probe's cells run at 16 and 48 MHz only, so **64 MHz remains
  unbracketed**.

## [0.16.0] — 2026-10-17

`LIB_NISTCURVES_ABI_VERSION` **4 → 5** — consumers with an ABI gate must
update it (see Removed below).

Conformant through c64-lib-contract **SPEC v1.3.0** with **no disclosed
exceptions remaining**: the bare `sqtab_lo` / `sqtab_hi` export removal below
closes the last one. SPEC v1.3.0 §7 makes an ABI-moving removal on a pre-1.0
MINOR explicitly conformant, so the reading set out under Removed is now the
contract's own text. Nothing else in 1.3.0 is owed by this library.

### Removed

- **The bare `sqtab_lo` / `sqtab_hi` exports are gone, from every archive
  and every build configuration.** `src/sqtab_aliases.s` is deleted. This
  closes the last disclosed exception to contract conformance. SPEC v1.2.2
  §8.1 (SPEC.md:345): "`sqtab_lo`/`sqtab_hi` derive from it and MUST NOT be
  exported either — they are source-level names each consuming TU derives
  via the pattern above. Two exporters of an unprefixed name collide in any
  composed link." From v0.10.0 through v0.15.0 they were a §6.5-window item
  instead: exported by default, suppressed under `LIB_NO_BARE_EXPORTS` and
  (from v0.13.0) under `SHARED_SQTAB_INIT`.

  **This is a change of plan, and we own it.** v0.10.0 through v0.15.0 —
  this CHANGELOG, `src/mul_8x8.s`, `src/sqtab_aliases.s` and CLAUDE.md —
  said the pair would be "removed at the next MAJOR". It is removed on a
  MINOR instead. The reading this relies on, stated plainly because the
  contract does not grant it in so many words:
  - SPEC §7's MAJOR bullet (SPEC.md:246) reads "MAJOR — breaking change to
    the exported surface (removed or renamed symbols, changed calling
    conventions, changed memory model)". So a removed symbol is a
    MAJOR-class change. The question is what "MAJOR" means for a library
    still at 0.y.z.
  - We read it the semver way: while MAJOR is 0, the MINOR position is the
    breaking position, and a 0.y bump is this library's MAJOR-class release.
    `src/lib_version.s` has documented that policy since v0.9.0, and v0.9.0
    and v0.10.0 shipped removals under it. SPEC §1 (SPEC.md:39) describes
    the same pre-1.0 reality ("a library may break its surface on a MINOR
    bump while pre-1.0"). That sentence explains why the ABI counter cannot
    track MAJOR; it is a description, not a grant, and we do not rest on it
    alone.
  - SPEC v1.2.2 §7 (SPEC.md:253 at v1.2.2; the sentence was deleted in
    v1.3.0, whose §7 makes MINOR the breaking position while MAJOR is 0):
    "Breaking changes go through a one-MINOR-release
    deprecation cycle." That cycle has been satisfied since v0.10.0: the
    window opened there, and five MINORs (0.11–0.15) have shipped since.
  - §6.5's "drop the old form at its next MAJOR" (SPEC.md:240) governs
    *renames*. Nothing is renamed here: the canonical names are unchanged,
    and §8.1 forbids exporting them under any name.
  - Precedent in this library: v0.10.0 removed the three unprefixed §8.2
    `LIB_SHARED_REU_MUL_*` equates outright on a MINOR (ABI 1 → 2), for the
    same reason, a contract MUST NOT. The sqtab pair only got a window then
    because the library's own `main.s` sqtab-window guard imported
    `sqtab_lo`. It no longer does: it asserts against
    `LIB_SHARED_SQTAB_BASE`.

  **ABI 4 → 5.** §1 names "a removed or renamed symbol" as a counter event,
  and §7 (SPEC.md:251) moves the counter "when a consumer conforming to the
  previously documented contract can be broken by the change". The export
  was documented as present for the whole window, so a consumer importing it
  was conforming, and now gets `Unresolved external 'sqtab_lo'` at link.

  **Consumer impact.** There are no known importers. c64-https, the only
  consumer of this library, defines and exports its own `sqtab_lo` /
  `sqtab_hi` (`src/data.s`) and builds its P-256 archive with
  `-D LIB_NO_BARE_EXPORTS=1 -D SHARED_SQTAB_INIT`, so it never took ours.
  c64-wireguard does not link this library. If you imported either name:
  - derive it in your own TU instead, the way SPEC §8.1 prescribes:
    `.include "nistcurves_sqtab_base.inc"`, then `sqtab_lo = LIB_SHARED_SQTAB_BASE`
    and `sqtab_hi = LIB_SHARED_SQTAB_BASE + $0200`;
  - pass the same `-D LIB_SHARED_SQTAB_BASE=0x..` to your own build that
    you pass to the library's `CONTRACT_DEFINES`;
  - update your `.assert LIB_NISTCURVES_ABI_VERSION` gate to 5.
  `src/nistcurves.inc` and `cfg/nistcurves-example.cfg` now show the
  derivation. The example cfg's image guard compares against
  `LIB_SHARED_SQTAB_BASE` rather than `sqtab_lo`.

  **Example cfg: the SQTAB memory area no longer sets `define = yes`.** The
  area and the segment of the same name both did, so both published
  `__SQTAB_SIZE__`, and a consumer placing its table with labels in the
  segment failed with `ld65: Error: Duplicate external identifier:
  '__SQTAB_SIZE__'`. If you linked with `cfg/nistcurves-example.cfg` and
  referenced the memory-area symbols `__SQTAB_START__` or `__SQTAB_LAST__`,
  they are no longer defined. The segment's `__SQTAB_LOAD__`, `__SQTAB_RUN__`
  and `__SQTAB_SIZE__` remain. `make check-docs` now links both forms of the
  API.md §8.1 `sqtab_lo` check against `nistcurves.a` with this cfg.

  No PRG byte moves (sha256 `e975f8e2…`, unchanged). In the archives, the
  `sqtab_aliases.o` member is gone from the ten that shipped it.
  `lib_version.o` and the default PRG's `labels.txt` change accordingly:
  `.sqtab_lo` / `.sqtab_hi` leave `labels.txt`, and no tool here reads them.

### Gates strengthened

- **`make check-archives`: `forbidden_export_check` (new leg).** Fails any
  member of any built archive (`ar65 x` + `od65`), and any shipped object
  arm re-assembled from source both ungated and under
  `LIB_NO_BARE_EXPORTS`, plus two derived-knob rebuilds and a list of
  presence-switch builds, that exports a name the contract forbids in every
  configuration. It examines the configurations it builds, and only those.
  Those names are:
  - the §8.0 `LIB_SHARED_PRIMITIVES_*` bit constants;
  - the §8.1 `LIB_SHARED_SQTAB_BASE`, `sqtab_lo` and `sqtab_hi`;
  - the §8.2 `LIB_SHARED_REU_MUL_*` inputs.

  Unreadable dumps and an empty population fail. Red on the pre-change
  tree: the `sqtab_aliases.o` member was flagged in each of the ten
  archives that shipped it, plus the ungated source arm. Negative-tested
  on the fixed tree by re-adding `.export sqtab_lo` to `src/mul_8x8.s`.
  That fired on all eleven archives containing a `mul_8x8*` member, and on
  all six source arms, gated included.
- **`make check-archives`: `forbidden_export_source_scan` (new leg).** The
  built sweep above is a sample: an export keyed on a switch combination or
  knob value it does not build passed it. Two review mutants showed it, in
  `src/mul_8x8.s`: `.if .defined(SHARED_SQTAB_INIT) .and
  .defined(SHARED_CT_MUL_8X8) .and (.not .defined(SHARED_REU_MUL_INIT))` and
  `.if LIB_SHARED_SQTAB_BASE = $8000`, each guarding `.export sqtab_lo,
  sqtab_hi`. The second ships both names from `make lib
  CONTRACT_DEFINES='-D LIB_SHARED_SQTAB_BASE=0x8000'`. This leg reads the
  text of every archived source, every `src/*.s` and `*.inc`, and the
  transitive `.include` closure of all of them, whatever the path or
  extension (`.include "../cfg/x.inc"` and `.include "x.h"` both escaped a
  glob of `src/`); an include it cannot open fails. It fails any `.export`
  / `.exportzp` / `.global` / `.globalzp` (comma lists, `:addrsize`,
  `name = expr` and `name := expr` forms) of a forbidden name, whatever
  conditional gates it, after expanding one-line `.define`s (`.define NCX
  .export` / `NCX sqtab_lo` also escaped). Exports of a macro parameter,
  bare or through `precalc_table.inc`'s `.ident(.sprintf(...))`, are
  expanded against every invocation. A parameterised `.define` that
  exports, any other `.ident`, an unreadable macro argument and `.linecont`
  are reported as unmodelled, which fails. Files are read as latin-1, so a
  stray high byte in a comment neither crashes the leg nor drops the file.
  Red: both mutants, with the built sweep still printing `forbidden
  exports OK`, and the three escapes above.
- **`make check-archives`: `sqtab_pin_deferral_check` (new leg).** The
  `LIB_NISTCURVES_SHARED_SQTAB_BASE` export gate (`src/mul_8x8.s`) and the
  header's import gate (`src/nistcurves.inc`) are hand copies, and the pin
  was only driven against the default archive. This leg builds every
  archive under four switch sets (the shipped defaults, c64-https's exact
  P-256 set, §8.1+§8.3 deferral, §8.1 deferral alone), each twice, at two
  `LIB_SHARED_SQTAB_BASE` values. Whether an arm reads the table is
  MEASURED: some member's raw segment bytes move with the base (od65 shows
  no segment bytes, so the xo65 Segments section is compared directly,
  which also leaves out the datetime-bearing Options/Files). The archive
  must export the base exactly where it reads the table. The header must
  import it exactly where the archive exports it. A matching-base consumer
  must link, and an off-by-a-page one must fail on the pin. Red: dropping
  `.or .defined(FP_ONCHIP_MUL)` from either gate. Also red: an exported
  table reader added under `SHARED_SQTAB_INIT` + `SHARED_CT_MUL_8X8` without
  `FP_ONCHIP_MUL`, which left app-owned reading the table with no export
  while both gate copies still agreed.
- **`sibling_sqtab_collision_check`'s second half is now an absence
  assertion.** It was a value pin that passed by finding "nothing to pin"
  in any archive that exports nothing, and after this removal that would
  have been every archive. Now a probe importing both names must fail to
  link against every archive with exactly `{sqtab_lo, sqtab_hi}`
  unresolved. A positive control, the same probe against a stand-in
  exporting the pair, must resolve first.
- **Packaging leg: `nistcurves_sqtab_base.inc` is shipped, byte-identical to
  `src/`, and self-contained.** The leg assembles a consumer's derivation
  with `-I build/lib` and nothing else, at the default and at a `-D`
  override. Negative-tested twice. Dropping the file from `LIB_PACKAGING`
  gave `make lib did not produce the sqtab base include`. Adding an
  `.include` of a non-shipped file to it gave `Cannot open include file`.

### Fixed

- **`nistcurves.inc` declared names some archives do not provide, or
  declared them with the wrong address size (issue #170).** The header leg
  of `make check-archives` used to pull no archive member, so none of this
  was visible. Its stub now references every name the header declares
  under each archive's switch set, and any ld65 warning fails the leg.
  Three consumer-visible header changes followed. No archive or PRG bytes
  change.
  - `reu_fetch_mul_row` is no longer declared under `FP_ONCHIP_MUL`. The
    five `*-onchip` archives deliberately do not ship it; `src/mul_8x8.s`
    gates the export on `SHARED_REU_MUL_FETCH` or `FP_ONCHIP_MUL`. A
    consumer referencing it got `Unresolved external 'reu_fetch_mul_row'`
    at link; it now gets an undefined-symbol error at assembly, which names
    the real cause.
  - `FP256_SIZE` / `FP384_SIZE` are now `.importzp`, matching their
    zeropage export from `constants.s`. With the old header,
    `ldx #FP256_SIZE` failed to assemble with `Range error`; it now
    assembles. **Breaking for one pattern:** a consumer TU that includes
    the header AND says `.import FP256_SIZE` itself now fails with
    `Address size mismatch for symbol 'FP256_SIZE'`. Delete the redundant
    `.import`, or write `.importzp`.
  - `LIB_NISTCURVES_PRECALC_reu_mul_SIZE` (131072) is now imported `far`,
    inside `.pushcpu` / `.p816` ... `.popcpu`. The canonical
    `precalc_table.inc` exports it far, and an absolute import drew an
    `Address size mismatch` ld65 warning in every consumer build that
    referenced it. The consumer's CPU is restored after the import (a
    `--cpu 65c02` consumer keeps `stz`). A `.dword` of it still emits
    `00 00 02 00`, and consumers that never reference it are unaffected.

- **`tools/test_reu_mul_u64.py`: provenance, clock and exit status are
  measured from the device in hand (issues #172, #173).** Tool-only; the
  PRG and archives are unchanged.
  - **Firmware field.** The CELL row's fw field was a hardcoded
    `3.15+patch814` on every device. It is now the version `/v1/info`
    reports, with a leading `V` accepted. An explicit `--firmware-note`
    must begin with that version and may hold only `[A-Za-z0-9._+()~-]`.
  - **Device field.** It is now a single row token. Before, the product
    name's spaces split it across three tokens.
  - **CELL row format change.** Rows recorded before this release keep the
    old spelling and are not rewritten. Nothing in this repo parses CELL
    rows; external readers should accept both forms. In new rows:
    - whitespace, `=` and `/` inside a device sub-field become `_`, e.g.
      `device=Ultimate_64_Elite/601A96/fw3.15(patch_level_unverified_by_v1_info)/fpga11F/core1.4F`
      (was `device=Ultimate 64 Elite/...`);
    - the generated fw suffix says `_by_v1_info`, not `_by_/v1/info`;
    - `clock_measured=` is followed by `clock_pm=`, `vic_den=` ($D011
      bit 4) and `sprites=` ($D015, hex). OP_CLOCK captures both
      registers on the C64 side; they are the display conditions the clock
      was measured under;
    - on an unmitigated control build, fetch, stash and NOT_RUN rows read
      `settle_cy=native(unmitigated)` and are named
      `<surface>_<mhz>MHz_native_unpoked-req<cy>`. Before, stash and
      NOT_RUN rows claimed the requested settle, which a control build
      cannot apply.
  - **Identity re-check.** `/v1/info` is re-read after every reboot.
  - **Cycle model.** The clock check modelled its loop as 1279 cycles per
    pass, which is the inner loop only. The pass was really 1305 cycles
    (2.0% low at every clock). The pass counter is now 24-bit, and the
    model is 1309 cycles per pass plus 12 / 5 on mid / high borrows.
  - **Two-point fit.** The clock is now the slope of a 0.5 s window and a
    ~10 s extension. Any fixed overhead is the intercept, reported as
    measured. Each row carries the jiffy-quantisation bound as `clock_pm=`.
  - **What the clock reading is.** `clock_measured` is the effective CPU
    rate with the display on, the same conditions the fetch and stash
    cells run in. It is not a delivered clock. It includes:
    - badlines: ~5.85% of PHI2 cycles on NTSC, ~5.09% on PAL;
    - GideonZ/1541ultimate#874: one PHI2 multiple short at the top two
      speed indices (U64E 40 -> 38.99, 48 -> 47.00);
    - the small KERNAL jiffy-IRQ cost.

    U64E fw 3.15 / fpga 125 / core 1.50 (NTSC) hardware measured 48 -> 45.00 +-0.15
    with intercept 0.0 +-18.4 ms, and 16 -> 15.30 +-0.05 with intercept
    -6.0 +-18.4 ms. So there is no fixed overhead, and badlines plus #874
    predict 45.25 / 15.41. A delivered-clock reading would need
    $D011=$0B, $D015=0, SEI and a free-running CIA timer, which the tool
    does not set up. The measurement is unchanged; only its labelling and
    recorded conditions are new.
  - **Exit status.** It now has a documented contract (module docstring
    and `--help`):
    - 0: complete run
    - 1: abort
    - 2: refused
    - 3: no real verdict
    - 4: partial
    - 5: a FAIL at the shipped 106-cycle settle
    - 130: interrupted

    Before, a run with no or partial verdicts exited 0. Only the selected
    `--only` stages are declared, so a narrowed run that completes exits 0.
    The unimplemented `sqr` stage (the fp_sqr diagonal site) is now refused
    as a usage error (exit 2), alone or combined. Before, `--only sqr`
    exited 3 and `--only fetch,sqr` silently ignored it. `crosscheck`
    without `fetch`, which can never run, is refused the same way.
  - **`--verify-builds`.** It builds in a temporary `BUILD_DIR` and no
    longer wipes the user's `build/`.

- **Header edits now rebuild (issue #178).** No ca65 recipe named the headers
  its source `.include`s (`sqtab_base.inc`, since renamed, `reu_banks.inc`,
  `precalc_table.inc`, `reu_dma_done.inc`), so editing one -- or a checkout
  touching only a header -- left `make` / `make lib-*` reporting "Nothing to
  be done" over a stale PRG or archive. Measured on the pre-fix Makefile with
  a one-token edit per header, the incremental build differed from a clean
  build in 7 to 13 of the 13 artifacts (default PRG plus twelve archives)
  depending on the header. Every recipe now goes through one `$(ASSEMBLE)`
  command carrying `ca65 --create-dep $@.d`, and the `.d` files are
  `-include`d, so all 33 header-to-object edges (every variant object) are
  tracked and a new `.include` needs no Makefile edit. Every object also
  depends on the Makefile, so a recipe-flag change reassembles too.
- **Changed `CONTRACT_DEFINES` no longer destroy or corrupt build/ under
  `-n` / `-q` / `-t` (issues #178, #180; #180 relayed from c64-x25519
  #167/#168).** The knob-staleness invalidation ran its wipe and stamp write
  in a parse-time `$(shell)`. Two consequences:
  - `make -n` / `-q` deleted the tree.
  - `make -t` recorded the new knobs and then touched every artifact as a
    0-byte file. The next real build with the same knobs exited 0 and
    shipped an empty `nistcurves.a`.

  The flags can reach make by many routes: the command line, an environment
  MAKEFLAGS under `make -e`, a MAKEFLAGS set inside a makefile, sub-makes,
  or GNU make 4.x formats. Each of these was measured to defeat any
  parse-time reading of the flags.

  The Makefile now only compares at parse time: it reads the stamp and
  writes nothing. When the knobs differ, every object, archive and PRG gets
  the phony prerequisite `knobs-changed`. Its recipe deletes the old
  outputs and then writes the new stamp. make itself decides whether that
  recipe runs:
  - `-n` prints the wipe and the full rebuild;
  - `-q` answers "stale";
  - `-t` touches outputs but leaves the stamp alone, so the next real build
    still rebuilds everything;
  - goals that build nothing never run it.

  Under `-j` the wipe finishes before any assembly. A build that fails part
  way leaves no old-knob object beside the new stamp. The archives and PRGs
  are forced as well as the objects: 3.81 caches an artifact's mtime before
  the wipe runs, so without that the archive is not rebuilt (issue #144).

  Known make behaviour, unchanged and out of scope: `make -t` on an artifact
  that does not exist yet creates it as a 0-byte file, even with unchanged
  knobs. That is what `-t` means; run a real build afterwards.
- **`make clean` removes the variant test PRGs** (`nist-curves-{nocomb,onchip,
  onchip-nocomb}.prg`), their `labels_*` / `labels_*_raw` files and the `.d`
  files. It deliberately keeps the knob stamp, so `make clean all` followed
  by `make all` does not reassemble anything. Goals that build nothing do not
  read the `.d` files, so `make clean` still works over a corrupt one.
- **`make check-inc-deps` is portable across GNU Make 3.81 and 4.x (PR #184,
  contributed by windstalker-arch — thank you).** Tool-only; no PRG or
  archive byte moves. Two defects, both of which made the knob-invalidation
  guard inert and falsely green on GNU Make 4.x:
  - The flag-route probes hard-coded 3.81's spellings. On 4.4.1, env
    `MAKEFLAGS=--t` and `-ntx` are refused (`option '--t' is ambiguous`,
    `invalid option -- x`), and a command-line `MAKEFLAGS=--t` is ignored
    and runs a full real build. No single spelling is right on both, since
    3.81 has no long options. The tool now reads `make --version` and picks
    the spelling for that make; on 3.x the probe list is byte-identical to
    the one #180 measured. A `make` that is not GNU make fails closed.
  - The `touch` / `dry` routes judged tree state only and never checked an
    exit status, so a flag make refused during option parsing (no recipe
    runs, `build/` pristine) read as a correct no-op. Each route now
    asserts its exit status; `--que` must answer exit 1 (stale), and the
    "make refused the flag" diagnosis is given only when make exits 2.

  Red on 4.4.1 with the 3.x spelling forced: `FAIL [cmdline-makeflags] ...
  72 changed`, and both `env-e` legs `exit 2, expected 0`; before the
  exit-status fix the same run printed `FAIL count: 0`.

### Added

- **`LIB_NISTCURVES_SHARED_SQTAB_BASE`, a prefixed §8.1 output, plus a
  header pin against it.** It is exported from `src/mul_8x8.s` in every arm
  that carries code reading the quarter-square table: `sqtab_init`, the §8.3
  body, or the onchip row generator. With the shipped switch sets that is
  every field archive except the fully-deferring `nistcurves-app-owned.a`;
  under a consumer's deferral switches it can be fewer (c64-https's P-256
  set leaves `nistcurves-p256-verify.a` with no reader and no export, while
  the onchip archives keep both). It replaces the one thing the
  removed bare `sqtab_lo` gave a consumer: a way to learn where the archive's
  code reads the table. Without it, a consumer deriving `sqtab_lo` from
  `-D LIB_SHARED_SQTAB_BASE=0xA000` linked clean against a `$9C00` archive,
  so its table and the library's reads sat on different pages (review
  finding, demonstrated). `src/nistcurves.inc` now asserts the consumer's
  `LIB_SHARED_SQTAB_BASE` against the export with `lderror`
  (`LIB_SHARED_SQTAB_BASE: consumer sqtab base disagrees with the archive`),
  and that pin is narrow: it compares two assemble-time constants, it is
  active only if the base is defined BEFORE the header is read, and it
  exists only in the arms above. It does not see where the consumer's
  `sqtab_lo` actually is. The robust check, documented in API.md §8.1, is the
  consumer's own `.assert sqtab_lo = LIB_NISTCURVES_SHARED_SQTAB_BASE,
  lderror`, in the TU that defines `sqtab_lo`, against an archive that
  exports the base.
  The new name carries the prefix and §8.1 forbids only the unprefixed
  names, so this follows the §8.2 `LIB_NISTCURVES_SHARED_REU_MUL_*` precedent
  (SPEC.md:389). **Additive, so `LIB_NISTCURVES_ABI_VERSION` does not move
  again**; it is 5 for the removal above. An equate adds no segment bytes:
  every PRG and every measured §5 footprint is unchanged.
- **`make lib*` now ships `build/lib/nistcurves_sqtab_base.inc`** beside
  `nistcurves.inc`. It is the library's single `.ifndef`-guarded default for
  `LIB_SHARED_SQTAB_BASE`, byte-identical to `src/nistcurves_sqtab_base.inc`. With the
  exports gone, deriving the two names is the only way to obtain them.
  Before this change the include the header recommended existed only in the
  library's `src/`, so a consumer would have transcribed `$9C00` from prose.

- `make check-inc-deps` (`tools/check_inc_deps.py`): discovers the include
  set and the object set (never hard-coded), then proves in a throwaway copy
  of the tree that:
  - touching each header reassembles every object that includes it;
  - `make clean` leaves no artefact;
  - dry runs are side-effect free;
  - the knob invalidation behaves correctly down every route by which flags
    reach make.

  The routes it drives with real builds:
  - an environment MAKEFLAGS under `make -e`;
  - a command-line MAKEFLAGS;
  - MAKEFLAGS set in a MAKEFILES file or an include wrapper;
  - an MFLAGS defined by a makefile;
  - `$(MAKE) -C` sub-makes;
  - the `MAKEFLAGS=` clearing idiom;
  - `-j4`;
  - c64-https's `make -s -C <dir> lib-p256-verify`.

  It also covers a build that fails part-way, the linked PRG flipping with
  the knobs, and `make -q` on every artifact path. Opt-in; not a
  prerequisite of `all`. All four PRGs are sha256-identical before and
  after this change. All twelve archives have identical member bytes
  outside the Options/Files header sections, which hold an assembly
  datetime.

## [0.15.0] — 2026-09-11

MINOR. `LIB_NISTCURVES_ABI_VERSION` **stays 4** — verified against the frozen
contract's §7 text rather than recalled: the counter moves only when "a
consumer conforming to the previously documented contract can be broken", and
nothing here does that. MINOR because §7's second bullet is "additive (new
symbols…)" and this adds four.

**Consumers should read the APP_OWNED change below before pinning.**

### Fixed

- **§6.1 member isolation: the mandatory boot call no longer drags displaceable
  names into a consumer's link (#155).** `mul_8x8.o` exported the gated bare
  `sqtab_lo` / `sqtab_hi` beside the §8.1 init pair, the §8.3 provider surface
  and the §8.2 row fetch. ld65 links whole members, so a consumer doing the
  documented boot sequence (`jsr sqtab_init`, API.md step 2, mandatory for any
  multiply) pulled the member and both names, and a sibling library deriving
  the same two canonical names from the same `LIB_SHARED_SQTAB_BASE` collided:
  `ld65: Error: Duplicate external identifier: 'sqtab_hi'` — with no consumer
  definition involved anywhere. The names now live alone in
  `src/sqtab_aliases.s`, the shape SPEC 1.2.2 blessed for `zp_aliases.s`.
  **Relocation, not removal:** same values, same export gate, still exported by
  the same archives, still riding the §6.5 window to the next MAJOR.
  Verified across 78 archive-instances × three consumer fixtures, zero
  collisions.

### Changed

- **APP_OWNED consumers owe two fewer definitions (#155).**
  `nistcurves-app-owned.a` no longer carries `poly_prod_lo` / `poly_prod_hi` as
  unresolved externals. `fp_sqr` / `fp_sqr_384` had been borrowing the §8.3
  product cells as two bytes of local diagonal scratch — write-then-read within
  three instructions, never as the §8.3 product channel — and now use their own
  `fp_diag_lo/_hi` (`data_p256.s`) and `fp384_diag_lo/_hi` (`data_p384.s`).
  `mul_8x8_appowned.o` now has zero exports and zero imports. The #123
  invariant is unchanged: the cells still travel with the `SHARED_CT_MUL_8X8`
  body for `og_common`, which calls the deferred body for real.
- `nistcurves_reu_dma_wait` moved from `src/mul_8x8.s` to `src/data_reu_wait.s`,
  beside the state it uses. No behaviour change; the §8.3 canonical body is
  byte-identical (59 B at `$0A16`).
- New source file `src/sqtab_aliases.s`; PRG 37739 → 37743 B (the two scratch
  pairs). `sqtab_aliases.o` contributes 0 bytes, so no §5 footprint figure
  moves.

### Gates strengthened

The release's other half is the ratchet, and every leg below was **driven red
before it was trusted** — the mutation and its exact failure text are in each
commit body.

- **The `LIB_NO_BARE_EXPORTS` gate now checks what it KEEPS, not only what it
  removes (#158).** It was absence-shaped: it asserted no deprecated bare name
  survives, and nothing asserted the prefixed exports — the surface a composing
  consumer imports in that mode — were still there. Moving one prefixed export
  into the gated block deleted it from every gated build and passed **both**
  gates. The leg now enforces the whole equation
  `gated == ungated - suppressed`, in names **and values**: a gated
  `ABI_VERSION = 99` against an ungated `4` kept every name in place and passed
  everything.
- **The gated legs now sweep every variant arm, and every archive is linked
  gated (#159).** They read only the default arm, so **11 of 12 shipped
  archives were never examined**; a bare `LIB_PRECALC_*` planted in the
  SHA-only arm reached `lib-p384-sha384` with the ratchet green. Coverage goes
  from 6 default-arm TUs to **21 arms**, GATE_TUS derivation to **74**, and all
  12 archives are now rebuilt with `-D LIB_NO_BARE_EXPORTS=1` and linked.
  Arm rosters are *derived* from the Makefile's own recipes and reconciled
  against `ar65 t` on the archive make actually built.
- **A standing gate for the §6.1 sqtab collision, with a value pin (#163).**
  The 78-archive matrix that verified #155 was a one-shot; nothing re-ran it.
  The new leg uses a consumer performing the **documented** `sqtab_init` boot
  call — a probe calling `fp_mul` alone links clean and can never compute a
  correct product, which is the fixture trap #155's first fix fell into.
- **The §5 measurand no longer charges pre-segment alignment (#161).** That pad
  is `(-previous_end) mod alignment`, fixed by the consumer's own placement, so
  billing it charges every consumer for a page many never spend. `API.md` §6.6
  is corrected in the same change: it had licensed a consumer `.assert` on
  "declared ≤ budget implies actual ≤ budget", which held **only** while the
  charge existed. Six archives' margins widen by 255 B each.
- **A leg audit with verdicts (#142)**, plus checked-in negative-test tooling:
  30 legs tested, 17 proposed, 3 that structurally cannot fail (#167), 3
  defects (#168, #170). The result worth keeping: mutating `RESIDENT_BYTES`
  *and its pinned table together* left the value pins silent while the
  measurement leg failed alone — settling by evidence what each is worth.

### Removed

- **The legacy ACME build path.** All fourteen `src/*.asm` files and the
  `make build-acme` target are deleted. The ca65 migration finished long ago
  and the side-by-side diff path had not been run in months — issue #155
  caught it silently diverging, the ACME diagonal passes still referencing
  `poly_prod_lo/hi` after the ca65 sources had moved off them. A dead build
  path nobody runs does not catch drift; it manufactures it. The files are
  preserved verbatim on the `archive/acme-legacy-build` branch.
  No consumer impact: the `.asm` files were never shipped in a release tarball
  (`tools/build_release.sh` has excluded them since v0.3.0) and never
  contributed to any archive or to the PRG, which is byte-identical across
  this removal.

### Tooling — device-traffic altitude (no library change)

Touches **no `src/` file**: the PRG is byte-identical to the
pre-tooling tree —
`e975f8e298259803b6e0b2abe23d05ebac143957a6619bdf3da35f5108c3abe6`,
37743 B, verified by building both trees and comparing. Recorded in
this release rather than held back because it reached `master` before
v0.15.0 was cut.

#### Added
- `make check-release-state` — asserts that unreleased work never piles
  on top of an untagged release. If `VERSION` names a version with a
  CHANGELOG section and release notes but **no git tag**, a release is in
  flight and `[Unreleased]` must be empty. This release is the defect it
  was written against: v0.15.0 was prepared, never tagged, and then had
  tooling work merged on top of it. Every artifact was individually
  self-consistent, which is why nothing caught it — the defect lives in
  the relationship between the tree and the tag namespace. No VICE, no
  device, no build.
- `make check-harness-routing` — static gate gating **device-traffic
  altitude**: every tool in `tools/` must enter at the harness's managed
  layer (`transport.write_memory`, `client.run_prg`) and never below it
  (`client.write_mem`, `_post_binary`, `_request`, raw HTTP/sockets), and
  no `sys.path` manipulation may shadow the installed harness. No VICE, no
  device, no network; sub-second. Opt-in like `check-docs`, never a
  prerequisite of `all`.
- `print_harness_provenance()` / `enable_harness_logging()` in
  `tools/bench_u64_common.py`, called at device-lock acquire: prints the
  resolved `c64_test_harness.__file__` and any env overrides, and routes
  the harness's own logger to stderr. Which harness copy is loaded decides
  the device-capability table, which decides `PUT` vs the leaking `POST`,
  so it belongs in the run log rather than in an assumption — and the
  handler is what makes the harness's device grading (INFO, emitted from
  `Ultimate64Client.__init__`) and its disarmed-hygiene warning visible at
  all. The lock is taken before the client is constructed, so the handler
  is in place in time.
- CLAUDE.md § "Device traffic: the harness is the only route".

#### Changed
- `tools/bench_u64_common.py` now sets `U64_REQUIRE_DEVICE_LOCK=1` by
  `setdefault`, matching `test_reu_mul_u64.py`, so a device call outside
  the lock fails rather than relying on every entry point to remember.
- `/Temp` hygiene is explicitly **not** forced from tool code. The
  harness (as of its `feat/u64-temp-hygiene`) arms it from device
  capability and accounts for attachments at the request layer, covering
  every body-carrying POST rather than uploads alone. Setting
  `U64_AUTO_TEMP_GC` here would override that decision from the call
  site; both tools carry a comment saying so.

#### Removed
- The `sys.path` shim in `tools/bench_u64_common.py` that inserted
  `/home/someone/c64-test-harness/src` at position 0 when that directory
  existed. Imported by five hardware tools before `c64_test_harness`
  resolved, it silently decided which harness — and which capability
  table — the whole run used. Inert on macOS, which is why it could rot
  unnoticed.

#### Notes
- Deliberately **not** done: pre-chunking writes at the call site. The
  only helper offering it (`memory.write_bytes`) splits at 84 B for a VICE
  text-monitor reason, not a device one; it clears the Ultimate's 128 B
  ceiling by coincidence. Chunking belongs in the harness's
  `write_memory`, where the threshold is already read to pick PUT vs POST.
  Until that lands, a single write above the device threshold is still one
  leaking POST — see CLAUDE.md for which tools do that.

## [0.14.0] — 2026-09-06

MINOR, and the settling release against the frozen c64-lib-contract **SPEC
v1.2.2**. `LIB_NISTCURVES_ABI_VERSION` **3 → 4** — consumers with an ABI gate
must update it.

### Changed

- **`reu_fetch_mul_row` now takes the row index in `A`, per SPEC §8.2 (issue
  #153).** It previously ignored `A` and read `nistcurves_mul_cached_a`, while
  §8.2 had documented `A = a` since the clause existed — so a consumer who
  followed the contract got whatever row was last cached, for any value of `A`,
  silently. `A` is now stored into that byte, so the cache and the row fetched
  cannot disagree.

  The fleet consequence was worse than the local one: c64-x25519, the other
  §8.2 provider, diverged the same way and reads a byte with a **different**
  name. §8.2 fetch deferral could not work between the two adopters at all —
  both symbols resolved, the link was clean, and the fetch returned the
  provider's last-cached row. Raised as contract#182 rather than fixed
  one-sidedly; upstream ruled both providers implement `A`, with no ordering
  between them.

  **`LIB_NISTCURVES_ABI_VERSION` 3 → 4.** Ruled MINOR, not MAJOR: §7's "changed
  calling conventions" bullet governs the *documented* convention, which §8.2
  states identically before and after — what changed is our conformance to it —
  and no consumer conforming to the documented contract can be broken, since
  one passing `A` is broken today and this fixes them. The counter still moves
  because a consumer who reverse-engineered the cached-byte behaviour **does**
  break, and the counter is the gate that tells them to look.

  **Action:** update any `.assert LIB_NISTCURVES_ABI_VERSION = 3`. If you call
  `reu_fetch_mul_row` directly, pass the row index in `A`; if you relied on
  presetting `nistcurves_mul_cached_a`, switch.

- **§6.1 member isolation: the bare `zp_*` aliases move to their own archived
  translation unit (issue #154, upstream contract#188, ruled at SPEC v1.2.2).**
  `zp_config.o` exported the four displaceable `zp_*` names beside sixteen
  importable `fp_*` / `ec_*` / `sha_*` slots, so a consumer importing `fp_src1`
  pulled the member and collided with any sibling exporting the same four.
  `src/zp_aliases.s` now holds them alone, across all six variant arms. No name,
  value or archive changes, so no §6.5 window is owed.

- **The bare `mul_dma_*` aliases likewise (`src/mul_aliases.s`).** They shared a
  TU with `LIB_NISTCURVES_SHARED_REU_MUL_STAGE_LO`/`_HI` — §8.2 output equates a
  consumer is told to import — which are not prefixed counterparts of anything
  displaceable. Importing one pulled the member and its bare names, and against
  c64-x25519 ld65 refused the link outright. Found by adversarial review.

- **Onchip archives no longer export `reu_fetch_mul_row`.** Three of the twelve
  published `SHARED_PRIMITIVES = $0005` (no reu_mul bit) while exporting the
  canonical fetch, which §8.0 says counts as consuming it. A composed link then
  failed on a duplicate external *while §8.0's own disjointness assert passed*,
  because our mask disclaimed ownership.

### Fixed

- **The §8.2 hardware settle probe was silently broken by #153** and would have
  reported ~100% corruption at every settle length — an instrument with no
  discrimination, failing in the direction that looks like a finding. Its device
  trampoline reached the fetch with `A = 2` while the host still selected rows
  through the byte #153 overwrites. This is the only instrument for the 64 MHz
  floor, and none of its three offline modes can see the fault because none runs
  6502 code. `tools/bench_reu_mult.py` had the same miss.

- Twelve `lderror` invariants pin the page alignment of the SHA-384 rotate LUTs.
  Eleven of the twelve were aligned only *by derivation* — each table exactly
  256 bytes and contiguous — while the block's own comment asserted the property
  for all twelve. A sibling library measured a real constant-time regression
  from exactly this shape: a data-TU split moved the neighbour, cycle spread
  went 0 → 83,342, and every functional test stayed green.

### Testing

Eight check-archives legs added or repaired, each negative-tested at
introduction with the observed output recorded in-file. Several existed but
could not fail:

- the §6.2 override leg proved **2 of 12** recipes while claiming to prove the
  wiring; two real mis-wirings stayed green, one of them §6.2's named silent
  runtime corruption;
- `GATE_TUS` was a roster and had **already gone stale in this release** —
  deriving it from source immediately found `mul_aliases`, added hours earlier,
  which the gated-surface leg had never examined while printing a clean "0 bare
  names";
- `od65` drops symbols of length exactly 24 from whitespace-splitting
  extractors, and the names it drops here are precisely the class a "0 bare
  names" gate counts. A canary now exercises every comparison-feeding extractor
  against a known-hard input;
- the §5 footprint basis is now measured against a real link map rather than
  argued, after a sibling found the same basis under-reporting by up to 295 B.

## [0.13.0] — 2026-09-06

MINOR. `LIB_NISTCURVES_ABI_VERSION` **2 → 3**. Conformance baseline moves
from SPEC v0.15.0 to **v1.2.1**, across a contract that was cut by seven
eighths in between.

### Security

- **The Lim-Lee comb accepted an unusable anchor slot, and ECDSA verify
  failed OPEN (issue #148, reported by c64-https).** The comb reads its
  anchor table straight out of the REU and validated nothing. If a slot
  drove the accumulator to the point at infinity, `ecdsa_verify_*` took
  `ec_point_add_jj`'s P1-infinity branch, `R := u2·Q`, and the check no
  longer involved `G` or the message — the textbook `u1·G = O` forgery,
  satisfiable by anyone holding `Q` without the private key. **Both curves
  were affected**; the report covered P-256 only.

  `ec_scalar_mul` / `ec_scalar_mul_384` now check a **post-condition**:
  having seeded from at least one anchor, the result must not be infinity.
  **C=1 with the output zeroed** when it is; C=0 on every normal path.
  `ecdsa_verify_256` / `_384` reject on C=1.

  The first fix tested each fetched `Y` for zero bytes and was wrong: the
  collapse condition is `Y ≡ 0 (mod p)`, and `Y = p` is representable and
  never reduced before seeding, so it missed the forgery by one value. Two
  further routes also walked past it. Checking the result covers what
  checking the slots could not, and costs one 32/48-byte scan per call
  instead of one per comb column.

  **Scope, stated narrowly:** this covers collapse-to-infinity that
  persists to the last column — the shape *accidental* corruption produces
  (an REU too small for the bank, a precompute that never ran, a
  half-written table). It is **not** a defence against an adversary who can
  write the comb bank, and no post-condition on the result could be: a
  mid-loop collapse is erased by the next column's re-seed, and an attacker
  who picks the planted point needs no collapse at all. Anyone able to write
  REU bank 2 can write the code that reads it. Closing that needs table
  integrity, not a result check. Do not restate this as "fails closed on a
  corrupt table" — it fails closed on a *collapsed* one.

  No false positives: `Y = 0` cannot occur in a healthy table, and on one
  the guard fires only for a scalar that is a non-zero multiple of `n`,
  which has no usable result either. The verifiers cannot reach even that.
  `u1 = 0` still returns the infinity encoding with **C=0**, which valid
  signatures depend on.

### Fixed

- **v0.12.0 could not be linked by an APP_OWNED consumer at all (issue
  #149).** ld65 links whole archive members, and the §8.2 settle state
  shared a translation unit with the multiply-row landing buffers, which a
  consumer providing the multiply tables defines itself. Any reference to
  the settle state dragged the member in and ld65 refused:
  `Duplicate external identifier: 'nistcurves_mul_dma_hi'`. c64-https hit
  this on all three of its shipped configurations. `src/data_reu_wait.s`
  and `src/data_mul_stage.s` now separate the three concerns; a standing
  `check-archives` leg links an APP_OWNED stand-in — one that owns the
  buffers *and* calls a field op — against three archives.

  This is now normative upstream as **SPEC 1.2.0 §6.1 member isolation**,
  from our contract issue #179 (refined by 1.2.1's counterpart carve-out).

- **§5 footprint equates understated six of twelve archives.** The
  "manifest value pins" compared each manifest against a hard-coded copy of
  the same numbers inside the checker, so both sides were the table and the
  leg checked nothing about the archive (issue #142). It now measures each
  archive's real code+rodata, charges worst-case page-alignment padding,
  and requires SPEC §5's safe direction. `RESIDENT_BYTES` refreshed per
  variant; all twelve carry 0.4–2.1% headroom.

- **The §3 bank-collision assert passed falsely for any bank override.**
  `LIB_NISTCURVES_REU_BANKS_USED` — the symbol §3 tells consumers to
  compose — was a per-variant literal that ignored the bank knobs, so two
  libraries relocated onto the same banks compared as disjoint. It is now
  computed from the values the code reads, via `src/reu_banks.inc`.

- The release notes' tarball SHA256 could never be correct: they ship
  inside the tarball they describe (issue #147). `make dist` now writes a
  `<tarball>.sha256` sidecar and `make check-release-notes` keeps the
  self-referential claim out of the notes, so the fill-in step that was
  dropped at v0.12.0 no longer exists. v0.12.0's notes gain an erratum.

- `make CONTRACT_DEFINES=<changed>` reassembled but skipped `ld65`, leaving
  the PRG on the previous knob's value at exit 0 (issue #144) — verified
  fixed against the reporter's repro, including the archives they had not
  been able to check.

### Added

- **SPEC v1.2.0 conformance.** §8.2's base-bank bound tightened `< $FE` →
  `< 31` (the old bound let `1 .shl 32` export 0 and a collision assert
  pass falsely); §8.1's canonical `mul_tables_init` exported, which every
  non-SHA archive's manifest already claimed to provide; §8.2's staging
  knobs `LIB_SHARED_REU_MUL_STAGE_LO`/`_HI` honoured for real, so an
  override moves the buffers the code reads rather than an exported number,
  with prefixed outputs published; §8.4 gains the 3072 B `sha384_rotr_lut`
  row, which was unenumerated.

- `LIB_NISTCURVES_SHA384_UPDATE_MAX` (65535) publishes `sha384_update`'s
  per-call ceiling as a referenceable symbol per §5 (issue #141). It was
  the only bound in the library that fits an equate and was prose-only.

- A consumer-facing `src/nistcurves.inc` and `cfg/nistcurves-example.cfg`,
  shipped by every `make lib*` target. **Not contract-required** — SPEC
  1.0.0 briefly demanded them and 1.1.1 withdrew that — but consumers were
  otherwise transcribing imports and a `SEGMENTS{}` block out of prose.
  §3's header-import rule binds any header that exists, so every guarded
  `.import` carries an `.else` asserting the override against the archive's
  exported value; `check-archives` drives all twelve archives with their
  own switch sets, both directions.

### Changed

- `LIB_NISTCURVES_ABI_VERSION` 2 → 3. `ec_scalar_mul[_384]` documented no
  carry and now return one. SPEC v1.1.0 §7: a return set gaining a value
  moves the counter; it is not thereby MAJOR and owes no deprecation cycle.
  **Consumers with an ABI gate must update it**, and callers of
  `ec_scalar_mul[_384]` should branch on the carry.

- PRG 37483 → 37739 B. ~64 B of code, rounded up by the page-aligned table
  segment. Slack under the `__MAIN_LAST__ <= sqtab_lo` link guard is now
  **150 bytes**, down from 406.

## [0.12.0] — 2026-08-30

### Changed

- **Adopts c64-lib-contract SPEC v0.13.0 §8.2: REU DMA completion is
  confirmed and a post-execute settle observed before the next REU
  register access** (issue #130; upstream
  [c64-lib-contract#144](https://github.com/JC-000/c64-lib-contract/issues/144)
  / #146). On U64E fw 3.15 at 48 MHz the REU's post-transfer restore
  outlasts a turbo CPU, so the register write that follows an execute
  lands on a busy controller — measured upstream as every REU-backed
  Noise handshake failing its AEAD while the same build passed at 1 MHz
  and on fw 3.14d. Every adopter, this library included, had assumed the
  REU's DMA line halting the CPU was the whole story. All thirteen
  `sta reu_command` execute sites now honour the clause, in two forms
  chosen by how soon the next REU register access follows:
  - the six `fp_mul` / `fp_sqr` row fetches (both curves) get an inline
    `bit $DF00 / bvs` end-of-block confirm (7 cycles, A/X/Y preserved)
    that only enters the bounded spin if bit 6 is clear; the settle
    obligation is met structurally there, the accumulate body between
    consecutive fetches being ≥ ~80 cycles;
  - the two `reu_mul_init` stashes, the four comb stash/fetch routines
    (whose `*_restore` rewrites five registers at once) and the exported
    `reu_fetch_mul_row` call the new `nistcurves_reu_dma_wait`: bounded
    16-bit spin on bit 6, then `LIB_NISTCURVES_REU_SETTLE_ITER` × 9-cycle
    settle (default 8 → ~106 cycles execute-to-next-write, 2.16× the
    measured ≥ 49-cycle floor at 48 MHz).

  Cost: +7 cycles per multiply row (~0.25 % of `fp_mul`), +108 B of
  code across six objects (PRG 37480 → 37483 B — page-alignment padding
  absorbed the rest), +3 B BSS. §5 manifest pins unchanged and still
  measured inside the band by `make check-archives`. The oracle suites
  pass on VICE (which sets bit 6 on the first read, so no site ever
  spins). **64 MHz remains unbracketed** in SPEC v0.13.0 and here: the
  settle knob exists precisely so a C64 Ultimate bracket can raise it
  without a code change. Conformance baseline moves to **SPEC v0.14.1**;
  v0.12.0, v0.12.1 and v0.14.0 are §13 (network ABI) releases and impose
  nothing on this library, which does not adopt §13. **v0.14.1** (PATCH,
  written against this PR and x25519#116) names the `bit $DF00` capture
  form conformant and asks that a structurally met settle be *asserted*
  rather than described — so each hot site now carries
  `REU_SETTLE_ASSERT_BYTES`, an assemble-time assert that the straight-line
  byte distance to the next REU register write is ≥ the 49-cycle floor
  (bytes are a conservative cycle floor on a 6502 path). Negative-tested
  by inflating the floor with `-D`: the diagonal-squaring sites (the
  tightest) trip first. No bytes emitted; PRG unchanged.
  Baseline then moves on to **v0.15.0**: v0.14.2 is doc-only (§8.1
  examples `0x`-form — and we carried the same `$` trap in two of our own
  examples, API.md §8.6.1's `ca65 -D LIB_SHARED_SQTAB_BASE=$8800` and
  CLAUDE.md's sqtab note; both fixed to `0x`) and v0.15.0's §8.4 bare
  `LIB_PRECALC_*` carve-out scopes to zero-consumer libraries — this
  library has released consumers and keeps the gated bare triple.

- **Conformance baseline moves to c64-lib-contract SPEC v0.11.1**
  (doc-only; no source, no archive, no manifest change). The two
  releases since our v0.10.6 baseline are the `c64-mlkem` intake pair and
  impose nothing on this library, verified clause-by-clause against the
  `v0.10.6..v0.11.0` SPEC diff: **v0.10.7** registers the `mlkem_` ZP
  prefix (collision-free against our `fp_` / `ec_` / `sha_` /
  `nistcurves_` registry rows; the new library claims zero REU banks,
  zero §8.0 shared-primitive bits and 8 B of ZP, so a consumer co-linking
  it with any of our archives has no disjointness or §3 budget
  interaction), and **v0.11.0** adds two *zero-consumer* carve-outs —
  §6.5 member basenames born prefixed, §1 bare version exports not
  emitted at all. Both scope to libraries with no released consumers;
  `c64-https` pins our v0.11.2, so this library stays on the MAJOR path:
  bare `LIB_VERSION_*` keep being exported (gated behind
  `-D LIB_NO_BARE_EXPORTS=1`) and the `nistcurves_`-prefixed member
  basenames remain a next-MAJOR obligation.

  **v0.11.1** (§6.3, PATCH) names which consequence the v0.10.5
  select-or-reject rule carries in which case: a knob value the target
  cannot honor is rejected at parse time, one it can honor **invalidates
  what it reconfigures**. This library is on the invalidation branch (the
  Makefile knob stamp, shipped in v0.11.2) and upstream's entry records it
  as such — no behaviour change owed. The clause states two properties a
  guard must have, and the second exposed a real gap in our check; see
  below.

### Added

- **`LIB_NISTCURVES_REU_SETTLE_ITER`** (`src/reu_config.s`, exported
  `:abs`, consumer-overridable via `CONTRACT_DEFINES='-D
  LIB_NISTCURVES_REU_SETTLE_ITER=<1..255>'`): iterations of the SPEC
  v0.13.0 §8.2 post-execute settle loop in `nistcurves_reu_dma_wait`.
  Exported as the code-read symbol so a consumer can assert what the
  archive actually settles for.
- **`nistcurves_reu_dma_timeout`** (`src/data_shared.s`, 1 B, sticky):
  set to 1 if any bounded spin on `$DF00` bit 6 ever expires. The
  primitive has no error channel, so this is how a bounded-spin failure
  surfaces (the clause's SHOULD); consumers whose linker config makes the
  BSS segment `bss`-typed must zero it before init.
- **`src/reu_dma_done.inc`**: the `REU_DMA_CONFIRM` macro and the
  per-site rationale; shipped in the release tarball.

- **`make check-archives`: the knob-staleness leg now covers
  `CONTRACT_DEFINES`, not just `CONTRACT_ZP_DEFINES`.** SPEC v0.11.1 states
  that an invalidation check must assert the **artifact flipped** rather
  than that something rebuilt. Ours did assert a flip — but only on the ZP
  axis, while the Makefile stamp flattens *both* knobs, so a regression
  dropping `$(CONTRACT_DEFINES)` from `CURRENT_KNOBS` passed the ratchet.
  Three new legs drive the real make flow with
  `CONTRACT_DEFINES=-D LIB_NO_BARE_EXPORTS=1` and read `lib_version.o`'s
  export surface: bare `LIB_VERSION_MAJOR` present → absent → present.
  Negative-tested by making exactly that Makefile edit: the ZP legs stay
  green (`fp_src1` still flips `0x22`→`0x50`→`0x22`) and the new leg fails
  on the stale bare exports. The incrementality assertion (unchanged knobs
  must not re-run the assembler) covers the clause's first property and was
  already present.

### Fixed

- **`fp_mod_inv` / `fp_mod_inv_384` hung forever on input 0 or on the
  modulus itself; `ec_jacobian_to_affine` / `_384` hung on Z=0 — the
  library's own point-at-infinity encoding (issue #132, adversarial audit
  F-1).** The binary extended GCD only leaves through `u == 1` / `v == 1`,
  so `u = 0` halved forever and `u = modulus` reached `u = 0` after one
  subtraction. Both routines now scan the input on entry (top-down,
  leaving at the first non-zero / mismatching byte — a few cycles on the
  ~750 kcy hot path) and, for the residue class 0 (all-zero **or** equal
  to `(fp_misc)`, so the mod-n case is covered too), return **C=1** with
  `fp_r0` / `fp384_r0` zeroed; every normal exit now returns **C=0**
  (previously C was whatever `fp_chk_one`'s `cmp #1` left — set). The
  affine conversions branch on that flag: Z ≡ 0 (mod p) returns **C=1**
  with `ec_affine_x/y` (`ec384_affine_x/y`) zeroed, normal conversion
  C=0. No in-library caller depended on the old undefined C (the eight
  comb-precompute `ec_jacobian_to_affine` sites convert anchors that are
  never infinity; the packaged verifiers reject `s = 0` before the mod-n
  inversion and test Z ≠ 0 before the cofactor compare, so
  `ecdsa_verify_256/384` and the `ECDSA_NO_COMB` variants are
  behaviourally unchanged). PRG stays 37480 B (the +110 B of code land in
  MAIN's existing alignment slack; `__MAIN_LAST__` unchanged at `$9A67`);
  no §5 footprint pin moved (`make check-archives` green). The six
  formerly red-known rows in `tools/test_prims_adversarial.py` now assert
  the encoding, plus the mod-n twins, Z=p, and C=0 on normal inversions /
  conversions — a regression of the guard fails the run. Contract in
  `API.md` §5.2 / §5.3.
- **Docs: `fp_cmp` "Z=1 if equal" was false; undocumented canonical-input
  preconditions (issue #135, audit F-5 / F-6 / F-8).** The comments at
  the `r >= n` gates in `ecdsa256.s` / `ecdsa384.s` and the `fp_cmp` row
  in `API.md` §5.1 promised Z on equality; the routine's final `dey`
  clears it, so only C is defined (every caller branches on `bcc` /
  `bcs`). `API.md` §5.2 now states that `fp_mod_add` / `fp_mod_sub`
  (`_384`) require canonical inputs (`< modulus`) — one conditional ±p
  leaves e.g. `mod_add(p+1, p−1) = p`, `mod_sub(1, 2^bits−1) = p+2` —
  while `fp_mod_mul` / `fp_mod_sqr` / `fp_mod_reduce*` are exact for any
  full-width input; and documents `fp_mod_mul_n` (`_384`)'s load-bearing
  "at least one operand < n" precondition, which the verifiers satisfy by
  passing `w < n` second. No code change.
- **`API.md` §8.5: the last VICE warp-mode wall-second figure issue #121
  missed.** The "omit both `ec_precompute_*` calls and save the full
  ~100 s precompute cost" sentence still carried a warp figure after that
  sweep corrected the table directly above it; the real saving is ~3146
  Mcyc ≈ 51 min at 1 MHz (default profile) / ~6843 Mcyc ≈ 112 min
  (onchip).

### Added

- **`API.md` §8.4: what `RESIDENT_BYTES` / `COLD_BYTES` actually cover**,
  with a measured worked example for `nistcurves-p256-verify.a` (8945 B
  code+rodata of which 429 B cold, plus 1348 B BSS + 512 B DMA landing
  pages + 1024 B `sqtab`). Written after a consumer sizing a memory
  budget attributed the whole-library 27000 to the verify archive; the
  note points at the per-archive row and records that each archive has
  linked its own `lib_manifest_<variant>.o` since v0.9.0.
- **`API.md` §8.4: archive member basenames are versioned surface** and
  take the `nistcurves_` prefix at the next MAJOR — members cannot
  dual-name, so consumer scripts that name members should read them from
  `ar65 t` at build time rather than hard-coding them across that bump.

## [0.11.2] — 2026-08-15

### Added

- **§6.3 knob-staleness guard (SPEC v0.10.5 alignment).** A make
  re-invocation with a changed `CONTRACT_DEFINES`/`CONTRACT_ZP_DEFINES`
  value used to reuse every stale object and exit 0 with an artifact other
  than the one requested — the v0.10.5 "looks-reachable" shape-3 silent
  no-op, measured live during the issue #123 repro ("Nothing to be done").
  The Makefile now records the flattened knob string in a parse-time
  content stamp (`build/.contract-defines.stamp`); a changed value
  invalidates every object and archive (the knobs reach every TU, so all
  genuinely are stale), an unchanged value stays fully incremental.
  `make check-archives` gains a defines-staleness leg driving the real
  make flow three ways plus an incrementality assertion — negative-tested
  (guard disabled → the changed-knob leg trips on the stale value).
  With this, the library is conformant through **SPEC v0.10.6**: v0.10.4's
  member-set-axis obligation was discharged by v0.11.0's comb targets,
  and v0.10.6's §8.3 provider-surface enumeration is exactly the shape
  v0.11.1 shipped (verified clause-by-clause against the tagged text).
  Doc note per v0.10.5's checkability ruling: archive/object byte
  comparisons are unsound across builds (`ca65` `OPT_DATETIME`); linked
  PRGs and od65 structural dumps are the valid comparands — our gates
  already compare exactly those.

## [0.11.1] — 2026-08-15

### Fixed

- **`-D SHARED_CT_MUL_8X8` now assembles against the on-chip TU — APP_OWNED ×
  onchip reachable per §6.3** (issue #123, reported from the c64-https
  consumer side; the contract-side §8.3-surface gap is tracked upstream).
  `og_common` calls the canonical `ct_mul_8x8` at runtime (the per-row `a*a`
  diagonal product) and SMC-bakes `a` into the body's two `smc_*_a_imm`
  sites; the deferral gate removed those definitions without importing them,
  so every onchip target failed to assemble under the switch — the one
  §8.0 × profile combination no CI target exercised. Fix: the gate's
  else-arm imports the five-symbol §8.3 provider surface under
  `FP_ONCHIP_MUL` (`ct_mul_8x8`, `smc_sum_a_imm`, `smc_diff_a_imm`,
  `poly_prod_lo`, `poly_prod_hi` — cross-TU SMC on imported labels is
  fleet-established, c64-x25519 `fe25519.s`). The **product cells move
  inside the gate** (reversing the earlier "adopter-private" placement,
  which was correct only while no runtime caller crossed the deferral
  boundary): a deferring build's `og_common` must read the cells the
  *provider's* body writes, or every diagonal product is silently garbage.
  Consequence: `nistcurves-app-owned.a` now documents `poly_prod_lo/hi` as
  unresolved externals (the app's §8.3 provider exports them, as both fleet
  providers already do). `make check-archives` gains the §8.3
  provider-surface pins (exported from every owning archive, re-exported by
  none deferring) and a §6.3 reachability leg assembling APP_OWNED × both
  profiles — negative-tested. Default PRG and all owning archives
  byte-unchanged (`18701274…`).

- **Docs: `ec_precompute_256/384` boot cost was documented ~40-86× low**
  (issue #121, reported from the c64-https consumer side with an U64E
  measurement + operation-count cross-check). The Wave 7a source comment
  said "~25 Mcyc" and API.md carried "~25 s / ~80 s on a real C64" —
  root cause: VICE **warp-mode wall seconds** (the §8.5 table even said
  "in warp mode"; README's "89 s" was the bench tool's warp wall) were
  passed off as 1 MHz time, and the ~15× warp factor on the measuring
  host is what the reporter saw as an ~86× gap against their onchip
  build. Measured via the KERNAL jiffy clock under VICE (NTSC, VIC
  blanked): `ec_precompute_256` **~1038 Mcyc ≈ 17 min at 1 MHz** and
  `ec_precompute_384` **~2108 Mcyc ≈ 34 min** in the default profile;
  onchip measures **~2061 Mcyc ≈ 34 min** / **~4782 Mcyc ≈ 78 min** at
  1 MHz but scales with host clock (~45 s @48 MHz consumer-measured —
  the reporter's ~2160 s @1 MHz extrapolation is the *onchip* figure,
  confirmed here within 7%; only onchip divides by the clock
  multiplier, the default profile's REU row fetches being wall-anchored
  at turbo, issue #83). Corrected in
  `src/points256_comb.s`, API.md §3/§2-table/§8.4/§8.4.1/§8.5 (the §8.5
  table is now per-profile with a consumer amortisation note), README,
  CLAUDE.md (including the "sentinel in ~2 s under warp" claim — it is
  minutes; and the boot-cost bullet), and the v0.11.0 release notes
  (annotated correction; GitHub release body synced). Also corrects the
  last stale VIC-blank "+20-25%" comment (`tools/bench_p256.py`,
  issue #116 class). Doc/comment-only — PRG byte-identical.

## [0.11.0] — 2026-08-15

### Added

- **P-256 comb archives: `make lib-p256-comb` / `make lib-p256-comb-onchip`**
  (issue #117, requested from the c64-https consumer side as c64-https#119).
  The comb-accelerated P-256 verify set — verify objects plus the comb-fast
  `ecdsa256.o`, `points256_comb.o`, and `data_p256_limlee.o`, with no P-384
  or SHA-384 members. It is the fastest verify configuration the library
  offers (12.4 s @64 MHz on a C64 Ultimate vs 22.9 s no-comb onchip,
  consumer-measured), but was previously reachable only by building the full
  archive and deleting members by hand — non-conformant per SPEC §6.1 (an
  edited member set is outside every §5/§8.0 manifest claim) and the reason
  c64-https had to exclude the comb profile from its §6.6 footprint asserts.
  New variant switch `LIB_P256_COMB_ONLY` gates all three per-variant
  manifest TUs; measured figures: ZP 17 B (the verify 9 slots +
  `nistcurves_zp_ptr1` — not `zp_tmp1`/`zp_tmp2`, whose only user is the
  P-384 comb), RESIDENT 9216 (measured 8991 DMA / 9094 onchip, shared per
  the ±5% band), COLD 1050 DMA / 870 onchip (verify cold set +
  `ec_precompute_256`'s 616 B), REU banks `$07` DMA / `$04` onchip (the
  comb bank stays claimed in both profiles). The `lim_lee_comb_*` precalc
  row gates split per curve so the archive enumerates its own 16 KB table
  without advertising the 24 KB P-384 one. `make check-archives` pins the
  new archives' member sets, §5 values, ZP unions, precalc rows, and
  comb-fast linkability (negative-tested: a mis-pinned value and a
  falsely-required export both trip). Default PRG byte-identical
  (`18701274…`).

- **Docs: vic_blank speedup figure corrected from ~20-25% to ~6.3% NTSC /
  ~5.5% PAL** (issue #116, established by measurement and badline arithmetic
  in c64-x25519#103). The old figure came from misreading the ~40-43 cycle
  VIC-II steal as per *rasterline* when it is per *badline* (one per
  character row — every 8th rasterline on a text screen). The recovered
  fraction is a property of the caller's display: 25 badlines × ~43 cy /
  17030 cy per NTSC frame ≈ 6.3% (PAL /19656 ≈ 5.5%) on the plain text
  screen the harness runs; 20%+ requires sprites or bitmap fetch load.
  Corrected in `src/main.s`, `CLAUDE.md`, the historical 0.1.0 changelog
  entry (annotated, not rewritten), and the legacy `src/main.asm` comment.
  Comment/doc-only — PRG byte-identical (`18701274…`).

## [0.10.2] — 2026-08-15

### Added

- **R2 exported-vs-summed ZP audit in `make check-archives`** (issue #113 —
  the fleet's last outstanding R2 action, with teeth here because #107 gave
  every general-purpose slot two exported names at one address by design).
  Per variant arm of `zp_config.s`, the ratchet now: unions the exported slot
  **addresses** (widths from the usage-audited canonical table, not comments)
  and compares against that arm's exported `ZP_USAGE_BYTES`; and accounts for
  **every address shared by two exported names** — each must be exactly an
  intended bare→canonical §6.5 pair, since an unintended alias *shrinks* the
  union and can hide a real collision, the case total-only comparison cannot
  see. The gated (`-D LIB_NO_BARE_EXPORTS=1`) build of each arm is audited
  too: aliases must vanish, the union must not move. Negative-tested against
  all three drift modes (understated equate; exported slot without a width;
  unintended alias) — each fails with a named cause. The app-owned archive's
  `ZP_USAGE_BYTES` gains a value pin (27, the default arm it ships).

### Changed

- **Documentation currency pass at SPEC v0.10.3** (full clause-by-clause
  alignment audit — no conformance gaps found; the audit itself is the
  change's evidence). CLAUDE.md's contract-adoption paragraph rewritten from
  the v0.3-era "§1–§6 and §8.0–§8.3" summary to the current v0.10.3 surface
  (ZP registry names, §4 declarations, the §6 build-and-consume chapter,
  §6.6/§6.7, paired §8.2 deferral switches, the three standing gates);
  CLAUDE.md's PRG size updated 37683 → 37480 with the two movements that got
  it there; README's consumer-integration line updated nine → ten targets
  (`lib-app-owned` joined in the v0.9.1-conformance work).

### Fixed

- **The sqtab window guard no longer depends on a doomed export**
  (SPEC v0.10.2's corrected §6.7). The guard in `src/main.s` compared
  `__MAIN_LAST__` against an **imported** `sqtab_lo` — a gated window export
  scheduled for removal at the next MAJOR, at which point the guard itself
  would have stopped linking. Per the corrected clause it now obtains the base
  **source-level**: a new single shared include (`src/sqtab_base.inc`) holds
  the one `.ifndef`-guarded default, included by both the placing TU
  (`mul_8x8.s`) and the guard TU, so two copies of the default can never
  silently disagree about which window the table occupies.

  Re-proven under v0.10.2's three conditions: boundary exact (409 links,
  410 trips); **fires under `FP_ONCHIP_MUL` too** — the other configuration
  that places the table (the clause's new constraint 3, added precisely
  because a profile-gated guard can pass a firing test while verifying
  nothing); and one `-D LIB_SHARED_SQTAB_BASE=…` relocates table and guard
  together (a base below the image top trips the link immediately).
  PRG byte-identical.

### Changed

- Live doc references to the "§8.0 catch-loop" updated to **§8.4**
  (SPEC v0.10.3: the heading now exists; the clause was promoted in place, so
  every existing §8.4 citation became correct retroactively). The canonical
  `precalc_table.inc` is deliberately untouched, per upstream: its historical
  spelling is recorded and byte-identity across adopters wins.

### Fixed

- **Two §5 footprint values violated SPEC v0.10.0 §6.6's safe-direction MUST**
  (each value ≥ the measured sum for its archive). Both were round-to-tens
  artifacts erring in the unsafe direction — flagged by this library's own
  review question on the §6.6 draft, resolved by the merged rule:

  | archive | equate | was | measured | now |
  |---|---|---:|---:|---:|
  | `p384-sha384.a` | `RESIDENT_BYTES` | 9000 | 9001 | **9216** (next 256-byte boundary, the §6.6 fleet convention; +2.4%) |
  | verify-onchip ×2 | `COLD_BYTES` | 240 | 243 | **250** (≥ measured; the 256-boundary would be +5.3%, outside §5's ±5% at this size) |

  The COLD values previously suspected of wrong-sign rounding (1840/1650/430,
  each ≥ measured) are **correct** under the merged rule: COLD is its own
  budget, so it rounds up like RESIDENT — `declared ≤ budget` implies
  `actual ≤ budget` only when declared ≥ actual.

### Added

- **§6.6 consumer footprint-assert worked example** in API.md §8.6.1, with
  this library's real equates — covered by `make check-docs`, so it links
  against the shipped objects.

- **Release-process obligation recorded** (§6.6): release notes MUST state
  footprint deltas per (profile × variant) — one tag carries several footprint
  pairs, so a single per-version delta is meaningless.

## [0.10.1] — 2026-08-15

> **Identity-correction release.** `v0.10.0` ships content that self-reports
> as 0.10.1: `LIB_NISTCURVES_VERSION_PATCH = 1` carried over from v0.9.1 while
> the tag name, `VERSION` file, tarball and release title all said 0.10.0 —
> caught by lib-contract #76's ref verification, which held the wave close on
> it. A consumer pinning `PATCH = 0` against that tag fails at link, and a tag
> that misstates itself is exactly what §1 exists to prevent.
>
> Per the fleet's tags-are-immutable convention (the v0.3.x precedent),
> `v0.10.0` is **documented as self-misreporting, not moved**. This tag's
> content and name agree; consumers pin **v0.10.1**. Zero functional change —
> the PRG, archives, and every export other than `VERSION`-file alignment are
> identical to v0.10.0.

### Fixed

- `VERSION` file brought to 0.10.1, matching the equates the previous release
  already shipped. The root cause was a partial bump (MINOR and ABI edited,
  PATCH untouched) passed by a partial check (the "lockstep verified" grep
  never printed the PATCH line).

### Added

- **§1 version-identity check in `make check-archives`**: the `VERSION` file
  is compared against all three components read from the **built**
  `lib_version.o`. The comparison is total and mechanical, so a partial bump
  can no longer pass a partial reading. Negative-tested: a mismatched
  `VERSION` file fails the ratchet.


## [0.10.0] — 2026-08-15

> **Namespace-wave release** — closes the fleet's §6.5 rename window as its
> last adopter (lib-contract #76 tracker: polyval v0.6.0, chacha v0.8.0,
> x25519 v0.11.0, nist **this release**), and bundles the full contract
> catch-up from v0.8.4 through v0.9.1. Eight PRs: #99, #101, #102, #103,
> #104, #105, #106, #107.
>
> **`LIB_ABI_VERSION` bumps 1 → 2.** Three exported symbols were removed
> unconditionally (#103): `LIB_SHARED_REU_MUL_BANK`, `_OFFSET`,
> `_BANKS_USED` — the unprefixed §8.2 consumer-input equates that collided
> with `c64-x25519` in any composed link. Their prefixed *output*
> counterparts (`LIB_NISTCURVES_SHARED_REU_MUL_*`, #105) replace what a
> consumer could legitimately want from them. Consumers gating on
> `LIB_NISTCURVES_ABI_VERSION <> 1` fail loudly, as intended.
>
> **`build/nist-curves.prg` changes: 37427 → 37480 B** (#102 restores 53
> bytes the image was short — everything above `$83C6` now loads at its
> linked address). Individual entries below that state "byte-identical"
> describe their own change against its predecessor; #102 is the one
> byte-moving change, validated by the full 1090-check oracle run.
>
> Everything else is additive or gated-additive: bare names deprecated by
> the rename window remain exported **by default** and are suppressed only
> under `-D LIB_NO_BARE_EXPORTS=1`. A consumer that changes nothing links
> exactly as before.

### Changed

- **§6.5 rename-window follow-up (lib-contract #83 + v0.9.1 window items) —
  the last adopter half of the fleet's namespace wave.** Three families take
  canonical library-prefixed names; every bare form remains exported **by
  default** as a same-address alias and is suppressed under
  `-D LIB_NO_BARE_EXPORTS=1`, for removal at the next MAJOR:

  | family | canonical | why |
  |---|---|---|
  | general ZP scratch | `nistcurves_zp_{tmp1,tmp2,ptr1,ptr2}` | §2 registry; the trio collided with x25519's exports until its v0.11.0, and chacha `.importzp`s the bare names — silent cross-library aliasing |
  | multiply buffers | `nistcurves_mul_{dma_lo,dma_hi,cached_a,src2_buf}` | `mul_` is registered to c64-x25519 in the §2 registry |
  | sqtab table labels | *(unchanged names)* — bare **export** gated | v0.9.1: canonical does not mean exported; they derive from consumer input and every §8.1 adopter derives the same two |

  Every in-library reference moved to the canonical names, so a gated archive
  stays link-complete. **Measured: a `-D LIB_NO_BARE_EXPORTS=1` build of
  `nistcurves.a` exports zero bare/deprecated names** — matching x25519
  v0.11.0's surface, which closes the #82/#83 collision families for the
  `c64-https` pair at the gate.

  `build/nist-curves.prg` is **byte-identical** (`18701274…`): the change is
  pure symbol surface; aliases sit at the same addresses.

- **Deprecated-spelling ZP overrides now hard-error, deliberately.** A
  consumer's legacy `-D zp_tmp1=0x40` — which assembled at every earlier tag —
  now fails with `Symbol 'zp_tmp1' is already defined`, because the bare name
  is a fixed alias of the canonical slot rather than the `.ifndef`-guarded
  definition. The canonical spelling (`-D nistcurves_zp_tmp1=0x40`) works and
  is the migration. This diverges from c64-ChaCha20-Poly1305's window shape,
  where the deprecated spelling still moves the canonical slot; both are
  window-conformant, and this library takes the loud one on purpose — the
  quartet was never a documented override knob here (unlike `fp_*`, which is
  documented and unchanged), so the only consumers who can hit it are ones
  guessing at undocumented names, and a hard error beats silently splitting a
  slot across two addresses. Recorded per the PR #107 review; the
  both-behaviors question is tracked upstream as a §6.5/A.4 note.

- `mul_src2_buf_384` keeps its unprefixed name, recorded at its definition
  site: the §2 registry governs the *exported* surface, and it is internal —
  referenced only within `fp384.s`, exported by no object across all ten
  archives. If it is ever exported it takes the prefix at that moment.

- `make check-archives` gains a **gated-surface ratchet**: every gate-owning
  TU is assembled under `-D LIB_NO_BARE_EXPORTS=1` and must export zero
  deprecated bare names. Nothing else checks the gated configuration — the
  default build legitimately exports both spellings — and one ungated
  `.export` quietly re-opens the collision class. Negative-tested.

### Added

- **`make lib-app-owned`** (SPEC §6.3, required of every §8.x-consuming
  library). Builds `build/lib/nistcurves-app-owned.a` — the full member set
  with **all four** deferral switches defined, so a consumer can request
  §8.0's `APP_OWNED` shape without knowing which switches this library has.
  The manifest attests it: `SHARED_PRIMITIVES = $0000` (everything deferred),
  `SHARED_CONSUMES = $0007` (the library still reads all three primitives).
  `reu_mul_init.o` is excluded rather than substituted — under
  `SHARED_REU_MUL_INIT` its entire body is gated out, so the object would ship
  nothing. Verified by linking a consumer that supplies the four primitives.

- **`SHARED_REU_MUL_FETCH`** (SPEC §8.2 fetch deferral, contract v0.9.1).
  `SHARED_REU_MUL_INIT` gates the init body only; the per-row fetch was
  exported unconditionally, so a composed link carried two canonical fetches
  regardless of init deferral. The new switch gates the fetch surface, and
  per §8.1's import-never-stub rule a deferring build imports rather than
  stubbing.

  **The two switches now move together, enforced at assemble time.** Defining
  either alone is rejected with a named `.error`: deferring init while still
  exporting the canonical fetch makes the build an owner of the fetch that is
  not an owner of the primitive, which §8.0's three-state table has no row
  for. Bit `$0002` drops exactly when both are defined.

### Fixed

- **Deferring §8.3 deleted scratch this library's own field arithmetic uses.**
  `poly_prod_lo` / `poly_prod_hi` were defined *inside* the
  `SHARED_CT_MUL_8X8` gate, but they are dual-purpose: `ct_mul_8x8`'s 16-bit
  output when we own the body, **and** ordinary scratch that `fp256.s` /
  `fp384.s` write on the diagonal-squaring path of every `fp_sqr`, entirely
  independent of `ct_mul_8x8`. Any `SHARED_CT_MUL_8X8` build therefore left
  them unresolved.

  Latent since the switch was introduced, and invisible until §6.3's
  `lib-app-owned` target built a deferring archive for the first time — the
  switch existed but had never been exercised. Same shape as the
  `c64-x25519` `mul_src2_buf` overreach contract v0.9.1 corrected: a deferred
  buffer points a library's own field arithmetic at another library's memory.
  They now sit outside the gate; the canonical §8.3 body is untouched, so its
  cross-adopter byte-identity gate is unaffected.

### Changed

- The §6.2 defines-forwarding variables take their contract-normative names:
  `CA65FLAGS` → **`CONTRACT_DEFINES`**, `ZPFLAGS` → **`CONTRACT_ZP_DEFINES`**.
  Mechanism and scoping are unchanged — v0.9.0 adopted both from this
  library's implementation, including the pattern-rule caveat — only the
  spelling moves. Never released under the old names.

### Added

- **Build targets now accept consumer-supplied defines** (c64-lib-contract
  #76 item A.1), via two variables:

  ```sh
  make lib-p256-verify CONTRACT_ZP_DEFINES='-D fp_src1=0x50 -D fp_src2=0x54'
  make lib CONTRACT_DEFINES='-D LIB_SHARED_SQTAB_BASE=0x8800'
  make lib CONTRACT_DEFINES='-D SHARED_SQTAB_INIT -D SHARED_REU_MUL_INIT -D SHARED_CT_MUL_8X8'
  ```

  SPEC §2 states normatively that every ZP slot is `.ifndef`-guarded so a
  consumer "can override the slot via `ca65 -D <slot>=$<addr>`", and §6 tells
  that consumer to obtain the library with `make lib-<variant>`. Those two
  clauses did not meet: the recipes hard-coded their flag lists, so an override
  passed to `make` was **silently discarded** — no error, just the default
  address, surfacing later as a ZP collision.

  Two variables rather than one, because they cannot be the same one.
  `CONTRACT_ZP_DEFINES` reaches only the `src/zp_config.s` recipes: every other TU obtains
  a slot with `.importzp`, and a command-line `-D` of an imported name is a
  hard error (`src/fp256.s(6): Error: Symbol 'fp_src1' is already defined`), so
  forwarding a ZP override everywhere fails the build rather than relocating
  the slot. `zp_config.s` is the sole TU that *defines* the slots, so the
  override belongs there alone and every importer picks the new address up
  through the export. Verified end-to-end: a consumer linking the overridden
  archive resolves `fp_src1` to `$0050`.

  This also delivers #76's item A.2 without new targets — a consumer can build
  the `APP_OWNED` configuration (`SHARED_PRIMITIVES = $0000`,
  `SHARED_CONSUMES = $0007`) by passing the deferral switches to an existing
  target, instead of doing `ar65` member surgery on a shipped archive.

  **Use C-style hex (`0x50`), not ca65's `$50`,** in either variable. A `$`
  traverses make *and* the recipe shell; measured on GNU make + `/bin/sh`,
  `$50` → `0`, `$$50` → `0`, and `$$$$50` → the shell's PID, i.e. a
  plausible-looking address that changes per invocation with no diagnostic from
  make, the shell, ca65 or ld65. `\$$50` and `0x50` are both correct; `0x50`
  needs no escaping and is documented as the form to use.

- **§8.2 prefixed output counterparts** (c64-lib-contract v0.8.5 export
  discipline — the second half of the #82 ruling). This library now exports
  `LIB_NISTCURVES_SHARED_REU_MUL_BANK` / `_OFFSET` / `_BANKS_USED`, so a
  consumer can verify co-linked libraries agree on `reu_mul` placement:

  ```asm
  .import LIB_NISTCURVES_SHARED_REU_MUL_BANK
  .import LIB_X25519_SHARED_REU_MUL_BANK
  .assert LIB_NISTCURVES_SHARED_REU_MUL_BANK = LIB_X25519_SHARED_REU_MUL_BANK, lderror, "co-linked libraries disagree on reu_mul placement"
  ```

  The consumer-*input* equates stay unexported (shipped in the previous
  entry) — those are the unprefixed names that collided.

  **The exported values are the values the code reads**, which the clause makes
  normative and which is the part worth care. They alias
  `LIB_NISTCURVES_REU_BANK_MUL` — the symbol `fp256.s`/`fp384.s` actually load
  into the REU bank register — rather than the `LIB_SHARED_REU_MUL_BANK` knob,
  because **both spellings relocate the table**:

  | override | code reads | exported output |
  |---|---:|---:|
  | *(none)* | `$00` | `$00` |
  | `-D LIB_SHARED_REU_MUL_BANK=3` | `$03` | `$03` |
  | `-D LIB_NISTCURVES_REU_BANK_MUL=5` | `$05` | `$05` |

  Aliasing the knob — which is literally what the SPEC's example snippet shows
  — would publish `$00` in the third row while the code read `$05`: an export
  that certifies nothing, i.e. exactly the defect v0.8.5 cites from
  `c64-x25519`'s pre-#92 form. Reported upstream.

  Pinned present in the four default-profile §8.2-consuming archives and
  negative-tested; the documented consumer assert is covered by
  `make check-docs`, so it cannot ship un-assemblable.

### Fixed

- **§8.2 placement equates no longer exported** (c64-lib-contract #82).
  `LIB_SHARED_REU_MUL_BANK` / `_OFFSET` / `_BANKS_USED` were `.export`ed
  unprefixed. Every §8.2 consumer defines the same three names, so a consumer
  linking two REU adopters got a hard link failure:

  ```
  ld65: Error: Duplicate external identifier: 'LIB_SHARED_REU_MUL_BANKS_USED'
  ```

  Reproduced against `c64-x25519` v0.10.1 — the exact pair `c64-https` ships,
  so this broke a real consumer today.

  They are consumer-supplied placement values: `.ifndef`-guarded and overridden
  with `ca65 -D`, exactly like §8.1's `LIB_SHARED_SQTAB_BASE`, which no adopter
  exports. Dropping the exports changes nothing else — no in-tree importer, no
  object import, no archive pin referenced them.

  Note the contrast with the §3 equates in the same file, which **are** exported
  and should be: those carry the `LIB_NISTCURVES_` prefix, so they sit in this
  library's namespace and cannot collide. The §8.2 names are shared by
  construction.

  Pinned absent from all nine archives so they cannot return. If the contract
  later rules that §8.2 placement should be published rather than library-local,
  that form will be prefixed (`LIB_NISTCURVES_SHARED_REU_MUL_*`) per the #43
  family and is additive — whereas keeping the bare names would have had to be
  undone. Dropping was the reversible direction.

### Fixed

- **`LIB_NISTCURVES_P384_BSS` was `type = bss` while every sibling was `rw`
  (issue #98).** Sitting ahead of four file-emitting segments, it made the
  shipped PRG **53 bytes shorter than its address span**, so everything above
  `$83C6` loaded 53 bytes below the address it was linked for.

  It was benign only by coincidence of two properties nothing enforced: all
  trailing content happened to be zeros, and every affected buffer happened to
  be written before it was read. One non-zero initialiser above `$83C6`, or one
  buffer read before first write, would have turned it into whole-image
  corruption — **silently**, because ld65 warns only when a `bss` segment holds
  *non-zero* data, and these are zero-filled `.res`.

  `build/nist-curves.prg` grows 37427 → **37480 B**, exactly the 53 bytes that
  were missing, and the image now matches its address span exactly (measured
  shortfall 53 → **0**).

- **`make check-archives` now pins the placement class, not just this
  instance.** It fails if any `type = bss` segment precedes a file-emitting one
  in the same memory area. Neither ld65 nor a reviewer reliably catches this —
  the diagnostic is absent for the common zero-filled case — so it is checked
  mechanically. Negative-tested: reintroducing the `bss` declaration trips it
  with a named error.

  (The check's own first version was silently vacuous — its regex matched the
  string `SEGMENTS{}` in a header comment rather than the real block, so it
  inspected nothing while reporting OK. Caught by the negative test, which is
  the only reason it works.)

### Fixed

- **Consumer version-guard snippets did not assemble** (c64-lib-contract #73).
  `API.md` §8.6 and `src/lib_version.s` both published guards using `.if` on an
  `.import`ed symbol. `.if` needs an assembly-time constant and an imported
  symbol has no value until link, so ca65 rejects it outright with
  `Error: Constant expression expected` — the guard never assembled at all
  rather than silently passing. Replaced with `.assert ..., lderror, ...`,
  which defers evaluation to ld65, the first stage that knows the value.
  Verified by extracting the published snippet verbatim, assembling it,
  linking it against the real `lib_version.o`, and confirming it *fires* when
  the required version is raised above what the library exports. The cost is
  that the guard now reports at link rather than assemble time; it still
  reports before anything runs.

  Also corrected an adjacent stale claim that `LIB_NISTCURVES_ABI_VERSION`
  "bumps in lockstep with `LIB_NISTCURVES_VERSION_MAJOR`" — it does not and
  must not pre-1.0 (MAJOR is 0, ABI is 1); it is an independent generation
  counter per SPEC §7.

### Added

- **SPEC §4 load-bearing cfg attribute declarations** (c64-lib-contract
  v0.8.0). Consumers author their own `SEGMENTS{}` block, so every placement
  attribute this library's correctness or timing depends on is now declared
  inline in `src/c64.cfg` with the consequence of getting it wrong. Measured
  on ld65 V2.18 rather than assumed:

  | attribute | dropped | ld65 says |
  |---|---|---|
  | `align = $100` on the two table segments | tables land at `$xx04` | **nothing at all** |
  | `type = rw` → `bss` on a zero-filled segment | 512 bytes vanish | **nothing at all** |
  | `type = rw` → `bss` on non-zero content | image shifts | warns, links anyway |

  Declared: `align = $100` on `SHA384_TABLES` (twelve 256 B rotate LUTs read
  `abs,x` over the full 8-bit range) and on `TABLES` (`mul_dma_lo/hi`, ~1024
  indexed reads per `fp_mul`); `type = rw` on `MUL`/`P256`/`P384_CODE`, which
  are **self-modified at run time** and would produce wrong field results in
  ROM with no diagnostic; `type = rw` on `TABLES`, whose 512-byte DMA landing
  pages must stay contiguous and emitted.

  Deliberately *not* declared, having been checked: `type = ro` on the table
  segments (byte-identical either way), `sha384_k` alignment (it is in
  `SHA384_RODATA`, links unaligned, and is read through a ZP pointer — the
  pre-existing comment claiming otherwise was wrong twice), and any
  constant-time claim for `mul_dma` alignment, since `fp_mul`'s inner loop has
  a documented secret-dependent zero-byte skip and is not constant-time.

- **The sqtab window collision is now a link error.** `sqtab_lo`/`sqtab_hi` are
  an absolute equate (`LIB_SHARED_SQTAB_BASE`, SPEC §8.1), not a segment, so
  ld65 does not know the `$9C00..$9FFF` window exists and will place a segment
  straight over it with **no overlap diagnostic**. That is exactly the
  2026-05-17 failure — silent multiply-table corruption, boot hanging at the
  `$02A7` sentinel. The §8.1 asserts only check the base is well-formed;
  nothing checked that the image does not grow *into* it.

  `src/c64.cfg` now gives MAIN `define = yes`, and `src/main.s` asserts
  `__MAIN_LAST__ <= sqtab_lo` with `lderror`. Measured slack: **409 bytes** —
  409 B of added BSS still links, 410 B trips it, boundary verified exact. The
  guard lives in `main.s` because `main.o` is in no consumer archive; in
  `mul_8x8.s` it would force `define = yes` or an unresolved external on every
  consumer. It cannot rot silently either — remove `define = yes` and `main.o`
  stops linking.

  Consumers author their own memory map and get no protection from this; the
  cfg recommends they add the equivalent assert against their own area's
  `__*_LAST__`.

- Corrected the re-entrancy section's `mul_dma_lo`/`mul_dma_hi` addresses:
  `$7a00`/`$7b00`, not `$7b00`/`$7c00`.

## [0.9.1] — 2026-08-14

### Fixed

- **Re-copied `src/precalc_table.inc` from c64-lib-contract v0.7.4** (upstream
  `9da3aca`), which pins the `_REGION` and `_SHARED` exports `: abs`. Both are
  byte-valued by construction, so ca65 inferred **zeropage** for them while a
  consumer's `.import` defaults to absolute — making SPEC §8.4's own published
  cross-check snippet emit, on every composed build:

  ```
  ld65: Warning: Address size mismatch for 'LIB_NISTCURVES_PRECALC_sqtab_SHARED':
        Exported ... as 'zeropage', import ... as 'absolute'
  ```

  Reproduced against the pre-copy tree and confirmed clean after. Diagnostic
  noise rather than breakage — the link succeeded and both asserts evaluated
  correctly — but the natural consumer reaction is `.import ... : zeropage`,
  which pins a manifest constant to an address size that is an artifact of its
  current value rather than a property of the symbol.

  `_SIZE` remains deliberately unhinted: its address size is value-dependent by
  design, and that is what lets the 131072-byte `reu_mul` table export as `far`
  without the "far but exported absolute" warning. Verified both ways after the
  copy — `sqtab_SIZE` absolute at 1024, `reu_mul_SIZE` far at 131072.

  No symbol, value, or semantic change; every existing `.import` resolves to the
  same value. `build/nist-curves.prg` byte-identical (`78b395b8…`, 37427 B).

  Contract currency note: SPEC also moved to v0.7.3 (§8.x bit constants MUST NOT
  be exported) and v0.7.5 (`ABI_VERSION` defined as an independent generation
  counter starting at 1, resolving the §1/§7 contradiction we filed as
  lib-contract #66). This library is already conformant with both — it never
  exported the bit constants, and v0.9.0 shipped `ABI_VERSION = 1`.

## [0.9.0] — 2026-08-13

> **Manifest-honesty release.** Four issues (#86, #88, #90, #91), all
> concerning what the library *tells* consumers about itself rather than what
> it computes. No cryptographic behaviour changed: 1090/1090 oracle-gated
> checks pass across all six suites.
>
> **Two ABI-surface removals, covered by this one MINOR bump.** 17 exported
> symbols are gone: `proc_port`, `fp_loop` and the four `poly_*` zero-page
> slots (#90), plus 11 RFC 6979 self-test-vector symbols (#91). A consumer
> that imported any of them *from this library* rather than defining it
> locally must now supply its own. **`LIB_ABI_VERSION` bumps `0` → `1`** so
> the breakage gate actually fires: a consumer guarding with
> `.if LIB_NISTCURVES_ABI_VERSION <> 0 / .error` will now fail loudly rather
> than silently linking against a reduced export surface.
>
> That value also corrects a long-standing divergence. SPEC §1/§7 describe
> `LIB_ABI_VERSION` as "matching the MAJOR component", but that cannot hold
> pre-1.0 — §7 equally states breaking changes ride MINOR bumps while the
> contract is in v0.x, so MAJOR stays `0` across exactly the breakage the
> gate exists to catch. Every sibling adopter (c64-x25519,
> c64-ChaCha20-Poly1305, c64-polyval) treats it as an independent generation
> counter starting at `1`, and SPEC §7's own worked example gates on `!= 1`.
> This library shipped `0` from v0.3.0 through v0.8.0 and was the outlier.
>
> **`build/nist-curves.prg` changes: 37683 → 37427 B.** #86, #88 and #90 were
> each byte-identical; #91's deletion of 384 B of dead rodata is what moves
> it (the 256 B net drop reflects 128 B reabsorbed as page-alignment
> padding). This is why the full VICE oracle suites were run for this release
> rather than relying on byte-identity.
>
> **Every §5 manifest equate a consumer reads has changed value** for at
> least one archive — see the per-archive table in `API.md` §8.4. Consumers
> running assemble-time fit checks against `RESIDENT_BYTES` / `COLD_BYTES` /
> `ZP_USAGE_BYTES` / `REU_BANKS_USED` should re-read them; several were
> previously overstated by 1.5–3×, so checks that failed may now pass.
>
> SPEC §13 (network backend ABI, contract v0.6.0) is deliberately not
> adopted — this library has no network surface.

### Removed (issue #91)

> **The RFC 6979 test vectors are retained and test coverage is unchanged.**
> What is removed below is a redundant *second* copy of them that was compiled
> into the shipped library and read by nothing. The vectors the test suite uses
> live in `tools/test_ecdsa_verify.py`, transcribed from the RFC itself
> (Appendix A.2.5 for P-256, A.3.1 for P-384), and are untouched — as is the
> entire `tools/vectors/` NIST corpus and all 8 on-chip curve constants.

- **384 B of duplicated RFC 6979 self-test vectors deleted from `curve256.s`
  (288 B, 9 symbols) and `curve384.s` (96 B, 2 symbols).** They shared
  translation units with the curve parameters, so ld65's whole-member pull
  shipped them into **7 of 9 consumer archives** — the same leak shape as the
  issue #63 test-trampoline export and the `data_test.s` split.

  The on-chip copy was not merely misplaced, it was **dead everywhere**: zero
  importers across all 24 built objects, no reference from any `.s` file, and
  none from the Python tooling. That is by design, not oversight — under the
  project's oracle-driven testing model, expected values must come from an
  external source, and test code never hard-codes values from a previous
  implementation run. Checking the library against constants shipped inside
  that same library would be circular, so the on-chip copy could not have
  served as an audit reference even if something had read it. These constants
  were a fossil of an earlier self-test approach.

  No on-chip power-on self-test exists today. If one is ever added it will need
  vectors resident again; they are recoverable from git history or the RFC, and
  should land as an opt-in object excluded from the default archives rather
  than silently present in seven of nine.

  Deleted outright rather than relocated to a test-only object: relocation
  would have preserved data nothing reads in either place, and would have
  added a `src/*.s` file needing to be paired into both the `Makefile`
  MODULES list and `build_release.sh`'s archive list.

  **ABI-surface change** — 11 exported symbols removed. Fine pre-1.0 under
  SPEC §7 with a MINOR bump; see the issue #90 note above, which this
  release shares a bump with.

- **`COLD_BYTES` refreshed across 8 archives** now those bytes are gone:

  | archive | was | now |
  |---|---:|---:|
  | `nistcurves.a` | 2200 | **1840** |
  | `nistcurves-onchip.a` | 2000 | **1650** |
  | `p256-verify.a` | 720 | **430** |
  | `p256-verify-onchip.a` | 530 | **240** |
  | `p384-verify.a` | 530 | **430** |
  | `p384-verify-onchip.a` | 340 | **240** |
  | `p384-curve.a` | 530 | **430** |
  | `p384-curve-onchip.a` | 340 | **240** |

  `RESIDENT_BYTES` is unchanged — the vectors were already classified COLD,
  not resident.

  The three minimal variants now share a single gate arm. Through issue #90
  `LIB_P256_VERIFY_ONLY` needed its own (720/530 against the P-384 variants'
  530/340), and that 190 B gap was *exactly* the 288-vs-96 B of vectors the
  two curve objects carried. With the vectors gone the gap closes and all
  three measure identically, so the `COLD_BYTES` grouping now matches
  `REU_BANKS_USED`'s instead of deliberately differing from it.

- **`build/nist-curves.prg` changes for the first time in this release
  series**: 37683 → 37427 B. The drop is 256 B rather than the 384 B removed,
  because two page-aligned segments (`align = $100`) reabsorb 128 B as
  padding; the object-level reduction is exactly 288 + 96. Every other change
  in `[Unreleased]` held the PRG byte-identical, so this is the one that
  required the VICE oracle suites to be run rather than argued away.

- `tools/check_archives.py` pins all 11 symbols absent from every archive, so
  dead data cannot re-enter the consumer surface the way the originals did.

### Fixed (issue #88)

- **`nistcurves-p384-sha384.a` advertised resources it does not contain.**
  The archive shipped the default-profile `lib_manifest.o` /
  `precalc_manifest.o`, so it described the whole library rather than
  itself — while containing only `sha384.o`, `data_sha.o`, `zp_config.o`
  and the manifest objects. A new `-D LIB_SHA384_ONLY` variant pair
  (`lib_manifest_sha384.o` / `precalc_manifest_sha384.o`) corrects all
  five claims:

  | Equate | was | now | true content |
  |---|---|---|---|
  | `ZP_USAGE_BYTES` | 31 | 8 | four `.importzp` slots at `$04..$0b` |
  | `REU_BANKS_USED` | `$07` | `$00` | issues no REU DMA |
  | `SHARED_PRIMITIVES` | `$0007` | `$0000` | ships none of the three §8 bodies |
  | `SHARED_CONSUMES` | `$0007` | `$0000` | consumes none |
  | `RESIDENT_BYTES` | 27000 | 9000 | 9001 measured from an ld65 map |
  | `COLD_BYTES` | 1800 | 0 | nothing overlay-able in the SHA path |
  | precalc rows | 5 | 1 | only `sha384_k` exists |

  The two mask claims were the breaking ones. A consumer co-linking this
  archive with a sibling that legitimately owns `sqtab` / `ct_mul_8x8`
  got `shared-primitive double-ownership` from the §8.0 disjointness
  assert on a perfectly valid link, and the v0.5.0 coverage assert
  additionally demanded a §8.2 `reu_mul` provider for a link with no use
  for one. Both masks are now `$0000` rather than absent — the equates
  still export, declaring the §8.0 **non-consumer** state for all three
  primitives.

  `RESIDENT_BYTES` failed *closed* rather than silently: a consumer
  running the §5 fit check was told the archive needs 27 KB resident and
  would refuse to build against a region that comfortably fits the real
  9 KB.

  `ZP_USAGE_BYTES` narrows too, via a `zp_config_sha384.o` built under the
  same switch: `sha384.o` `.importzp`s exactly four slots (`sha_src`,
  `sha_len`, `sha_w_ptr`, `sha_w_ptr2` — 8 bytes at `$04..$0b`) and no
  object in the archive references any other, not even `proc_port`, since
  SHA issues no REU DMA and never banks ROM. Zero page is the scarcest
  resource on a 6502 — with BASIC and KERNAL live, genuinely free ZP on a
  C64 runs to the low tens of bytes — so an archive claiming 32 against a
  real need of 8 can push a consumer's collision check into rejecting an
  integration that would have fit.

  Third instance of the defect shape fixed for the onchip profile in #78
  and for the §8.2 provider in #81.

- **`ZP_USAGE_BYTES` was under-claimed by one byte on every other archive**
  (pre-existing, found while narrowing the SHA figure): declared `31`,
  actually `32`. The itemization in `src/lib_manifest.s` has always summed
  to 32; only the total line was mis-added. Enumerating the slot addresses
  confirms 32 distinct bytes — `$01`, `$02-$03`, `$04-$0b`, `$1a-$1d`,
  `$22-$2d`, `$3b`, `$fb-$fe`. This error ran in the dangerous direction:
  a consumer sizing its allocation against 31 could place a variable in
  the byte the library never admitted to owning and have it silently
  clobbered mid-operation. Over-claiming ZP wastes a scarce resource;
  under-claiming corrupts. Within SPEC §5's ±5% band either way, but the
  band is not the point for a collision check.

- **`tools/check_archives.py` gained §5 manifest *value* pins.** Symbol
  presence alone cannot catch an archive shipping a well-formed manifest
  carrying the wrong numbers — which is exactly how this defect survived
  the #78 and #81 ratchets. The tool now asserts concrete values for
  `REU_BANKS_USED` / `SHARED_PRIMITIVES` / `SHARED_CONSUMES` on the full,
  onchip and SHA archives, plus `RESIDENT_BYTES` / `COLD_BYTES` on the
  SHA archive, and pins the four non-SHA precalc table families as absent
  from it.

- **API.md described the SHA archive as four objects**; it has six. The
  line predated `LIB_CORE_OBJS` gaining the two manifest objects.

### Added

- **§5/§8.0 consumption mask `LIB_NISTCURVES_SHARED_CONSUMES`
  (contract v0.5.0, lib-contract #44).** A clear ownership bit was
  ambiguous: it meant either "deferring consumer — a provider MUST exist
  elsewhere in the link" or "non-consumer — no provider obligation", two
  states with opposite obligations for the composed consumer. This
  library was the demonstrator upstream, since its `SHARED_REU_MUL_INIT`
  deferral build and its `FP_ONCHIP_MUL` profile build both export
  `LIB_NISTCURVES_SHARED_PRIMITIVES = $0005`. The new mask separates
  them:

  | Build configuration | `SHARED_PRIMITIVES` | `SHARED_CONSUMES` |
  |---|---|---|
  | default, standalone | `$0007` | `$0007` |
  | default + `-D SHARED_REU_MUL_INIT` | `$0005` | `$0007` |
  | `-D FP_ONCHIP_MUL` | `$0005` | `$0005` |

  Gating rule: profile switches (`FP_ONCHIP_MUL`) drop a bit from **both**
  masks; `SHARED_*` deferral switches drop it from the **ownership mask
  only**. Two new permanent `.assert`s in `src/lib_manifest.s` pin the
  SPEC subset invariant (`PRIMITIVES & ~CONSUMES = 0`) and the onchip
  §8.2 non-consumption. `FP_ONCHIP_MUL` keeps the §8.3 `ct_mul_8x8` bit
  in both masks even though the issue #71 row generator never calls the
  body at runtime — SPEC §8.0 counts shipping the canonical body as
  consumption, because a co-linked sibling's deferral may depend on it.
  API.md §8.6.1.

- **§1/§5/§8.4 library-prefixed manifest exports (contract v0.7.0,
  lib-contract #43).** `src/lib_version.s` now exports
  `LIB_NISTCURVES_VERSION_MAJOR` / `_MINOR` / `_PATCH` /
  `LIB_NISTCURVES_ABI_VERSION`, and each `LIB_PRECALC_TABLE` invocation
  passes `"NISTCURVES"` so `src/precalc_manifest.s` also exports
  `LIB_NISTCURVES_PRECALC_<name>_{SIZE,REGION,SHARED}`. The unprefixed
  families are identical across every contract adopter, so a consumer
  linking two sibling libraries and importing both manifests got
  `ld65: Duplicate external identifier` — measured upstream between
  `c64-x25519` v0.8.0 and `c64-ChaCha20-Poly1305` v0.6.0 on
  `LIB_PRECALC_sqtab_*`. The bare forms remain exported **by default**
  (as aliases of the prefixed ones, so a release bump cannot drift them)
  and are suppressed build-wide with `-D LIB_NO_BARE_EXPORTS=1`; they are
  removed at contract v1.0. §1's TU-isolation requirement was already
  satisfied — `src/lib_version.s` exports only version equates and the §5
  aggregates already lived in `src/lib_manifest.s`. API.md §8.6/§8.6.1.

- **Archive ratchet coverage for the manifest surface.**
  `tools/check_archives.py` now pins the prefixed version equates and
  both §8.0 masks as present in all nine archives, and both the prefixed
  and bare `*_PRECALC_reu_mul_*` triples as absent from the four
  `FP_ONCHIP_MUL` archives — the manifest-layer mirror of the existing
  issue #81 provider pins.

### Fixed

- **`ca65 --asm-define` is not a real flag (contract v0.7.1,
  lib-contract #50).** ca65 rejects it with `Unknown option:
  --asm-define`; the flag is `-D name[=value]`. The broken spelling
  appeared in 12 places a consumer would copy-paste from — API.md §8.5
  (×6), CLAUDE.md (×2), `src/lib_manifest.s`, `src/mul_8x8.s` (×2),
  `src/reu_config.s`, `docs/precalc-tables.md`. Historical
  `docs/RELEASE_NOTES_v0.*.md` keep the old spelling: they are
  point-in-time records, not instructions.

- **API.md published the boolean `.and` in the §8.0 disjointness assert**
  (contract v0.4.2, lib-contract #41 — never picked up here). ca65's
  `.and` evaluates operands for truthiness, so two correctly *disjoint*
  masks such as `$0005` and `$0002` both test true and the assert fires
  spuriously; the bitwise operator is `&`. A consumer following the old
  snippet got an unexplainable double-ownership error on a valid link.

- **`od65` cannot read `.a` archives**, contrary to the cross-reference
  in `docs/precalc-tables.md` (and to SPEC §8.0's own description —
  reported upstream). It prints `(no xo65 object file)` and exits `0`, so
  a script grepping its output silently sees zero symbols and concludes
  the table is absent. The audit command now dumps
  `build/precalc_manifest.o`, and greps `_PRECALC_` rather than
  `LIB_PRECALC_` so it matches the prefixed and bare forms alike.
  `tools/check_archives.py` was never affected — it resolves each archive
  to its constituent `.o` files from the Makefile.

### Changed

- `src/precalc_table.inc` re-copied byte-for-byte from the canonical
  `c64-lib-contract/precalc_table.inc` (upstream `62a5318`); it gained
  the fifth `lib` argument and `LIB_NO_BARE_EXPORTS` handling. Per SPEC
  §8.0 this file is never edited locally.
- The bare `LIB_VERSION_MAJOR` / `_MINOR` / `_PATCH` exports are now
  tagged `:abs` for consistency with `LIB_ABI_VERSION` and the §5
  aggregates. They are scalar parameters, not addresses, and their small
  values would otherwise be tagged `zeropage` and warn at consumer import
  sites.

### Fixed (issue #90)

- **`RESIDENT_BYTES`/`COLD_BYTES`/`ZP_USAGE_BYTES`/`REU_BANKS_USED`/precalc
  rows were whole-library figures inherited by every minimal archive** —
  the same defect shape issue #88 fixed for `lib-p384-sha384`, now closed
  for the other eight. `src/lib_manifest.s` and `src/precalc_manifest.s`
  previously gated only on `LIB_SHA384_ONLY` / `FP_ONCHIP_MUL`, so the
  three verify/curve archives and their onchip counterparts all inherited
  the full-library numbers regardless of what they actually shipped. Four
  new build gates (`LIB_P256_VERIFY_ONLY`, `LIB_P384_VERIFY_ONLY`,
  `LIB_P384_CURVE_ONLY`, alongside the existing `LIB_SHA384_ONLY`) give
  each of the nine archives its own `lib_manifest_<variant>[_onchip].o` /
  `precalc_manifest_<variant>[_onchip].o` / (for ZP) `zp_config_<variant>.o`.
  Full per-archive table: `API.md` §8.4.

  Two defects were the most consequential because they were **wrong in a
  direction that misleads a consumer's own correctness checks**, not just
  imprecise:

  - `REU_BANKS_USED` was wrong in **6 of 9** archives. The three
    non-onchip verify/curve archives claimed `$07` (all three REU banks)
    despite never linking the Lim-Lee comb objects that are bank 2's only
    consumer — true value `$03`. Their three onchip counterparts claimed
    `$04` despite issuing **no REU DMA at all** — true value `$00`. A
    consumer relocating a sibling library's REU footprint to avoid a
    collision, trusting this equate, would have reserved a bank the
    archive never touches.
  - Precalc-row enumeration was false in **6 of 9** archives, most
    strikingly: `nistcurves-p256-verify.a` — a P-256-only archive with
    zero P-384 code linked in — was advertising a 24 KB
    `lim_lee_comb_p384` REU table it does not contain, alongside its own
    (also absent) `lim_lee_comb_p256` table. This is exactly the audit
    surface c64-lib-contract SPEC §8.0's cross-adopter grep relies on to
    detect duplicate table ownership across sibling libraries; a false
    row doesn't just mis-inform a human reader, it can make a
    completely absent table look like a duplicate-ownership conflict to
    that audit.

  A third defect was a correction to a number `RESIDENT_BYTES`/
  `COLD_BYTES` had used as their shared baseline for every archive,
  independent of the per-variant work: **`COLD_BYTES = 1800` for the
  FULL archive was already 19% low** (measured 2219, re-baselined to
  2200) — outside SPEC §5's ±5% commitment even before any minimal
  archive existed. The prior derivation missed `reu_fetch_mul_row` (20 B,
  exported but uncalled by the library — see the `mul_8x8.s` correction
  below) and 384 B of RFC 6979 self-test vectors carried in
  `curve256.s`/`curve384.s`. Re-measured per archive: `COLD_BYTES` does
  **not** share a figure between a variant's onchip and DMA-profile
  archives (unlike `RESIDENT_BYTES`, which does) — every pair differs by
  the ~186-200 B boot-only `reu_mul_init` body, present in DMA-profile
  archives and absent from onchip ones.

- **`ZP_USAGE_BYTES = 32`, set by PR #89 (issue #88) for every archive
  except SHA-384, was itself wrong by one byte** — found while deriving
  the per-variant figures above. `ec_scalar_ptr` was documented in
  `src/zp_config.s`'s header comment and itemized in `src/lib_manifest.s`
  as a 1-byte "scalar index"; it is actually a 2-byte zero-page pointer
  (`sta ec_scalar_ptr+1` / `lda (ec_scalar_ptr),y` at multiple call sites
  in `ecdsa256.s`/`ecdsa384.s`/`points256_core.s`/`points256_comb.s`/
  `points384_comb.s`/`points384_core.s`). Corrected pre-cleanup total: 33,
  not 32.

- **Three zero-page slot groups were claimed but referenced by no
  archived object at all — `fp_loop` (1 B), `poly_i`/`poly_j`/
  `poly_carry`/`poly_tmp` (4 B, leftover from the pre-§8.3 `mul_8x8` body,
  issue #14), and `proc_port` (1 B).** `poly_i`/`poly_j`/`poly_carry`/
  `poly_tmp` were superseded by the canonical `ct_mul_8x8` body's
  `poly_prod_lo`/`poly_prod_hi` RAM cells (not ZP) and had already been
  silently dropped from every object's import table by ca65 — the
  `.importzp` line in `mul_8x8.s` was dead source, confirmed removing it
  changes zero object bytes. `proc_port` is used only by the never-
  archived `main.s` test/bench driver; it moves to a local equate there
  and is **no longer part of the library's ZP contract in any archive**,
  including the full one. Net: 33 (corrected pre-cleanup total above) − 6
  dead bytes = **27**, the new default figure.

  **This is an ABI-surface change and needs a MINOR version bump before
  release** — unlike the rest of this entry's number corrections, which
  only fix documentation/manifest-equate accuracy, dropping three symbol
  groups from `zp_config.s`'s `.exportzp` means a consumer that had
  imported `proc_port`, `fp_loop`, or any `poly_*` slot from this library
  (rather than defining it locally, as the ROM-banking example in API.md
  §3 always assumed) will no longer resolve. No known consumer does this
  — these were dead/hardware-fixed slots, not part of any documented
  integration path — but it is a real subtraction from the exported
  symbol surface, not merely additive, so it cannot ride on a PATCH bump
  under this project's semver policy.

- **`src/mul_8x8.s` — `reu_fetch_mul_row` was documented as "the REU DMA
  row-fetch helper used by `fp_sqr_384`".** False: `fp_sqr_384` (and
  every other REU-consuming field routine) inlines its own row-fetch
  register writes directly; `reu_fetch_mul_row` has zero callers anywhere
  in the library. It remains exported as a public helper for a consumer
  driving the fetch sequence directly, and is classified `COLD` in the
  §5 footprint accounting for exactly that reason (`CLAUDE.md`,
  `API.md` §8.4.2).

  Issue #91 (filed separately, **not** fixed here): `curve256.o`/
  `curve384.o` ship 288 B / 96 B of RFC 6979 self-test vectors in 7 of 9
  consumer archives — dead weight those archives have no use for. The
  `COLD_BYTES` figures in this release correctly count those bytes as
  cold for the archives' **current** contents; they will need
  re-measuring once #91 splits the vectors into their own object.

## [0.8.0] — 2026-07-28

> Net §5 manifest movement in this release: `LIB_NISTCURVES_COLD_BYTES`
> goes **2500 → 1800** (the two Fixed entries below each re-baselined it
> in sequence — 2500 → 2000 in issue #78, then 2000 → 1800 in issue #81;
> the values quoted per-entry are the intermediate steps, not
> alternatives).

### Fixed

- **FP_ONCHIP_MUL manifest alignment (issue #78):** onchip builds no
  longer claim the §8.2 `reu_mul` ownership bit —
  `LIB_NISTCURVES_SHARED_PRIMITIVES` is `$0005` standalone under the
  profile (was `$0007`), guarded by a permanent `.assert` — and the
  onchip archives no longer enumerate the `reu_mul` precalc table
  (`precalc_manifest_onchip.o`); the `lim_lee_comb_*` rows stay
  (bank `$02` is still used). Matches c64-x25519 PR #73. §5 accounting
  refreshed against v0.7.0 labels: `COLD_BYTES` 2500 → 2000 (the
  generated 1 KB sqtab RAM table is excluded as non-code+rodata; the
  old figure was outside the ±5% band), onchip resident/cold
  28200/1900 → shared 27000/2000. Makefile `.PHONY` gains the four
  onchip lib targets. Default PRG byte-identical.
- **SPEC §8.2 provider now ships in the default-profile archives
  (issue #81):** `reu_mul_init` / `reu_mul_tables_init` moved from the
  never-archived `main.s` into the new `src/reu_mul_init.s`
  (`LIB_NISTCURVES_MUL_CODE`, body still gated on
  `.ifndef SHARED_REU_MUL_INIT`), added to `LIB_MUL_OBJS` so
  `nistcurves.a` and the p256-verify / p384-verify / p384-curve
  archives contain the provider. Before this, API.md §3 made
  `jsr reu_mul_init` mandatory yet **no archive contained the symbol**
  (unresolved external for every archive consumer's boot), and the §8.0
  ownership bit `$0002` claimed by `lib_manifest.o` was untruthful in
  every archive — a sibling library genuinely shipping its §8.2
  provider would trip a consumer's disjointness `.assert` spuriously.
  The FP_ONCHIP_MUL archives and `lib-p384-sha384` deliberately do NOT
  gain the object (the onchip profile never builds or reads the REU
  multiply table; verify-onchip stays zero-REU-DMA). `check_archives.py`
  now ratchets both directions (provider exported + boot-sequence smoke
  link in the four default REU archives; provider absent from the
  sha384 + onchip archives). Standalone PRG: same 37683 B, but not
  byte-identical — the boot window `$081E`–`$0B20` is reordered (test
  trampolines now precede `sqtab_init`; `reu_mul_init` sits between
  `reu_fetch_mul_row` and `fp_copy`) and 8 operand bytes track
  `poly_prod_lo/hi` moving `$0ACE/$0ACF` → `$0A14/$0A15`; everything
  from `fp_copy $0B21` up is address-identical. §5 accounting:
  `COLD_BYTES` 2000 → 1800 — the pre-#81 cold sweep's
  "`$08AE` → `reu_fetch_mul_row`" block silently included ~198 B of
  main.s test trampolines; the new layout moves them out of the swept
  window (recomputed 1812, margin ~0.7%).

### Documentation

- **Post-v0.7.0 docs currency sweep** (issue #77; docs-only, PRG
  byte-identical). API.md §2 memory map regenerated from
  `build/labels.txt` at `f29f66c` — the previous table was ~$3000 stale
  (`mul_dma_lo/hi` are at `$7B00`/`$7C00`, not `$4B00`/`$4C00`); the
  map and the §8.3 consumer restrictions are now symbol-anchored with
  `build/labels.txt` named as authoritative. "Running without an REU"
  made discoverable (README Requirements subsection; API.md §1 target
  platform carve-out; §3/§8.3/§8.5 init + REU-bank obligations now
  profile-conditional per §8.4.2). Stale references fixed: `src/data.s`
  → the split `data_*.s` modules, `points256/384.s` → `_core`/`_comb`,
  ZP footprint aligned to 31 bytes everywhere, version-pin examples
  refreshed to the v0.7.x era, §8.4 PRG byte-identity claim re-scoped
  (37683 B current), §8.4.1 "Shipped in" column extended to the
  `*-onchip` archives, CHANGELOG `[0.4.0]`/`[0.3.0]` link definitions
  added. SPEC §8.0 precalc manifest (`src/precalc_manifest.s`,
  `src/precalc_table.inc`, `docs/precalc-tables.md`) now referenced
  from API.md §8.6.1 and the CLAUDE.md source-file table. README
  benchmark tables carry measurement provenance; the integration
  section now shows the archive-fetch pattern. CLAUDE.md re-entrancy
  addresses and PRG-size line corrected.
- **Turbo/onchip claim scoping (issue #83 part 2; docs-only, PRG
  untouched):** the FP_ONCHIP_MUL floor and crossover figures (22.2 s /
  87% of wall @64 MHz, crossovers ~22 MHz P-256 / ~33 MHz P-384) in
  README, API.md §8.4.2, and CLAUDE.md are now explicitly scoped to
  their C64 Ultimate fw 1.1.0 measurement. Cross-device data from the
  c64-x25519 onchip hardware gate (c64-x25519
  `docs/design/issue_72_onchip_mul.md`) shows the per-row REU DMA stall
  is a firmware/generation-dependent wall-clock constant (~160
  wall-ticks C64U fw 1.1.0 vs ~189 U64E fw 3.14 per 512 B row; 532 cy
  on real-1750/VICE) and that neither Ultimate generation reproduces
  real-1750 1 cy/byte DMA under turbo — so floors and crossovers do
  not transfer across devices or workloads, and "real 1750 +
  accelerator" figures are labeled projections. No numeric claim
  changed.

## [0.7.0] — 2026-07-25

### ECDSA verify public-key validation (issue #66)

- **`ecdsa_verify_256` / `ecdsa_verify_384` now validate the public key
  Q at entry** (FIPS 186-5 §3.3): range check `Qx, Qy ∈ [0, p-1]` plus
  on-curve check `Qy² ≡ Qx³ − 3·Qx + b (mod p)`, sequenced as step 3b
  before the mod-n switch. Non-canonical encodings (`Qx ≥ p` or
  `Qy ≥ p`) and off-curve points return C=1 before any scalar
  multiplication — the ABI's "C=1 on malformed inputs" promise now
  holds for the Q fields, not just r/s. Cost: 2 `fp_cmp` + 3 mod-p
  muls + 4 mod-p add/subs per verify (noise vs the multi-second scalar
  mul phase); no new RAM (reuses the dead `ecdsa_w`/`ecdsa_u1`
  scratch); +512 B PRG (37171 → 37683 B). Both the comb-fast and
  `-D ECDSA_NO_COMB` variants carry the gate (common code before the
  step-7 `.ifdef`). New negative-Q cases (non-canonical x+p encoding,
  off-curve bit-flip, random `Qx ≥ p` / `Qy ≥ p`) added to
  `tools/test_ecdsa_verify.py` for both curves.

### Documentation (issue #65)

- **`fp_mod_mul_n` / `fp_mod_mul_n_384` precondition widened** in the
  routine headers (src/mod256.s, src/mod384.s) from "both operands in
  [0, n−1]" to "at least one operand in [0, n−1]" — the invariant the
  bit-serial reduction actually needs, and the one the ECDSA verify
  `u1 = h·w` step relies on when it passes the unreduced digest `h`
  (adversarially reachable ≥ n for P-256 via ~2³² grinding). Names the
  relying caller and warns future editors not to optimize on a
  both-reduced assumption. Comment-only; PRG byte-identical.

## [0.6.0] — 2026-07-20

### FP_ONCHIP_MUL shape 2 — inline quarter-square row generation (issue #71, 2026-07-20)

- **Turbo profile ~26% faster at every speed.** The per-product
  `jsr ct_mul_8x8` in `og_common` (~134 cy incl. reloads) is replaced by
  an inline non-CT quarter-square (~70 cy/product; SMC-baked `a`,
  X=|a−v| diff index, Y=sum index with sum-page branch). The canonical
  §8.3 `ct_mul_8x8` body is untouched (still used for the per-row
  diagonal product); default PRG byte-identical. Measured same-run A/B
  on C64 Ultimate (16/48/64 MHz, oracle-gated): `ecdsa_verify_256`
  @64 MHz **25.5 → 11.8 s vs the DMA-table default (2.16×)**, @48 MHz
  1.78×; `ecdsa_verify_384` @64 MHz 1.59×. Crossovers drop to ~22 MHz
  (P-256) / ~33 MHz (P-384); the stock-1 MHz penalty shrinks to ~2.5×.
  Oracle suite 35/35. Data: `.research/issue71_shape2_2026_07_20/`.
- **Zero-REU operation runtime-validated.** New `make onchip-nocomb-prg`
  (FP_ONCHIP_MUL + ECDSA_NO_COMB — the `*-verify-onchip` archive
  configuration) plus `C64_NO_REU=1` in `tools/test_ecdsa_verify.py`
  (launches VICE with no REU): full oracle suite **35/35 with no REU in
  the machine**, converting the v0.5.0 link-level zero-REU claim into a
  runtime-proven one.
- **Fixed `tools/ct_mul_brute_check.py`** — silently broken since the
  2026-06-19 §8.3 verbatim adoption: its shim still used the pre-§8.3
  register calling convention (A=a/X=b), so it reported 65535/65536
  mismatches against a correct `mul_8x8` (the observed values were the
  canonical body correctly multiplying stale-baked inputs). Now uses the
  canonical convention (Y=b, caller bakes `smc_sum_a_imm+1` /
  `smc_diff_a_imm+1`): PASS 65536/65536.

## [0.5.0] — 2026-07-20

### FP_ONCHIP_MUL turbo profile (issue #69, 2026-07-20)

- **New build profile: on-chip multiply for accelerated hosts.** REU DMA
  transfers at the ~1 MHz bus rate regardless of CPU turbo, so the
  per-row multiply-table fetch inside `fp_mul`/`fp_sqr` is a
  speed-invariant wall-clock floor. Measured on C64 Ultimate fw 1.1.0
  across a 16/48/64 MHz sweep (`wall = F + C/f` fits, residuals ≤2.6%):
  `ecdsa_verify_256` floor **22.2 s** (87% of 25.5 s wall @64 MHz),
  `ecdsa_verify_384` floor 51.7 s. `-D FP_ONCHIP_MUL` replaces all six
  row-fetch sites with sparse on-chip row generation: per-curve entry
  stubs `gen_mul_row` (fp256.s) / `gen_mul_row_384` (fp384.s) SMC-patch
  the shared `og_common` loop (mul_8x8.s), which computes — via the
  canonical §8.3 `ct_mul_8x8`, body untouched — exactly the
  `mul_dma_lo/hi` entries the inner loops read (one product per staged
  src byte + the squaring diagonal). Inner loops, SMC accumulators, and
  the Wave-8a sparse fast path are byte-identical; **default PRG
  byte-identical** (sha256-verified).
- **Measured, oracle-gated (C64U):** verify_256 @64 MHz 25.5 → 16.0 s
  (**1.60×**), @48 MHz 1.32×; verify_384 @64 MHz 62.0 → 53.7 s (1.15×).
  Onchip residual floor ≈0.3 s — scales 3.94× for a 4× clock. Crossover
  ~30 MHz (P-256) / ~55 MHz (P-384); ~3× slower at stock 1 MHz (profile,
  not replacement). Full oracle ECDSA suite: 35/35 against the onchip
  PRG, including CAVP SigVer negatives.
- **Four new archives** (`make lib-onchip`, `lib-p256-verify-onchip`,
  `lib-p384-verify-onchip`, `lib-p384-curve-onchip`) with profile-aware
  §5 manifest (`lib_manifest_onchip.o`: REU banks `$04`; resident 28200 /
  cold 1900 — sqtab + `ct_mul_8x8` become verify-hot). Verify-onchip
  archives issue **no REU DMA at all**; consumer boot obligation shrinks
  to `sqtab_init` only (no §8.2 `reu_mul` provider). `check_archives.py`
  ratchet extended to all nine archives. API.md §8.4.2 documents the
  profile.
- **Tooling:** `make onchip-prg` variant test PRG;
  `tools/test_ecdsa_verify.py` honors `C64_INIT_TIMEOUT` (onchip
  precompute boots ~3× slower under VICE warp); `bench_u64_common.py`
  allows **64 MHz** turbo (C64 Ultimate fw 1.1.0+; U64E firmware
  rejects it at set time).

### Archive linkability — u1·G no-comb fallback (issue #61, 2026-07-18)

- **Every archive is now link-complete.** The verify / curve archives
  ship `-D ECDSA_NO_COMB` variants of the packaged verifiers
  (`ecdsa256_nocomb.o` / `ecdsa384_nocomb.o`): `u1·G` routes through
  `ec_scalar_mul_var[_384]` seeded at G instead of the excluded Lim-Lee
  comb, so `ecdsa_verify_256` / `ecdsa_verify_384` /
  `ecdsa_verify_with_message_384` link standalone from
  `lib-p256-verify` / `lib-p384-verify` / `lib-p384-curve`. Trade-off:
  no comb boot pass or REU bank-2 residency, but a verify costs roughly
  two variable-base scalar mults (up to ~2× slower). Full archive +
  standalone PRG keep the comb-fast variants; **default PRG
  byte-identical**.
- New `make nocomb-prg` target builds the standalone test PRG with the
  nocomb variants substituted; `tools/test_ecdsa_verify.py` grew
  `C64_PRG_NAME` / `C64_LABELS_NAME` env overrides so the full oracle
  suite runs against it (35/35 on the fallback path).
- `check_archives.py` ratchet flipped: all `KNOWN_EXTERNAL` gaps
  closed, packaged-verifier smokes expect clean links everywhere.
  API.md §8.4.1 rewritten as a comb/no-comb variant table; Makefile
  banner caveats replaced.

### Archive linkability (2026-07-18)

- **`ecdsa_verify_with_message_384` now links from consumer archives
  (issue #63).** The test-only trampoline
  `ecdsa_verify_with_msg_384_tramp` moved from `src/ecdsa384_msg.s` to
  `src/main.s` (the test-driver home, never archived), so
  `ecdsa384_msg.o` no longer imports the test-driver buffers
  `ecdsa_inputs_384` / `ecdsa_result_msg_384`. The wrapper links clean
  from the full `nistcurves.a`; from `lib-p384-curve` it now fails only
  on the comb (`ec_scalar_mul_384`, issue #60/#61 territory), no longer
  on test buffers. `check_archives.py` expectations flipped accordingly
  (nistcurves.a: no gaps). Standalone PRG size unchanged (37171 B; code
  relocated between objects, so addresses shift but the test trampoline
  keeps its exported name and the Python driver is unaffected).

## [0.4.0] — 2026-07-17

### Archive linkability contract + ratchet (issue #60, 2026-07-16)

- **Documented the packaged-verifier archive contract (API.md §8.4.1).**
  The trimmed verify archives exclude the Lim-Lee fixed-base comb by
  design, so the packaged verifiers `ecdsa_verify_256` /
  `ecdsa_verify_384` — which `jsr` the comb (`ec_scalar_mul` /
  `ec_scalar_mul_384`) for the `u1·G` step — are **not linkable from
  those archives alone**. Pre-existing since PR #40; now stated
  explicitly where consumers look (API.md §8.4.1, the Makefile archive
  banner, CLAUDE.md Known issues) with the supported variable-base
  building-block path and the comb add-on link recipe
  (`points256_comb.o` + `data_p256_limlee.o`, or the full `nistcurves.a`)
  plus its boot cost (`ec_precompute_*` ~25 s / ~80 s at 1 MHz) and REU
  bank-2 residency.
- **Blast-radius finding:** verified the P-384 mirror
  (`lib-p384-verify` / `lib-p384-curve`) and additionally found that
  `ecdsa_verify_with_message_384` is unlinkable even from the full
  `nistcurves.a` — its object `ecdsa384_msg.o` carries a *test-only*
  trampoline referencing the test-driver buffers `ecdsa_inputs_384` /
  `ecdsa_result_msg_384` (excluded from every archive). Documented as a
  second gap; tracked in #63 (relocate the test-only trampoline out of
  `ecdsa384_msg.o`).
- **New `tools/check_archives.py` + `make check-archives` target.** A
  contract ratchet: an od65 import/export closure sweep plus `ld65`
  dummy-link smoke tests per archive, checked against a documented
  per-archive allowlist of deliberate gaps. Fails if reality drifts
  *looser* (a new unresolved symbol — regression) or *tighter* (a
  documented gap that unexpectedly resolves — stale docs). Object lists
  are parsed from the Makefile `ar65` recipes (single source of truth),
  not hardcoded. python3 stdlib only; no VICE. Standalone PRG unchanged
  (byte-identical); docs + tooling only.

### Archive slimming (2026-07-16)

- **`lib-p256-verify` BSS trimmed to verify-path-only slots (issue #54,
  −261 B).** `LIB_NISTCURVES_P256_BSS` extent on a consumer link drops
  1573 B → **1312 B**:
  - `fp_tmp1` (32 B) → new `src/data_p256_invref.s` (segment
    `LIB_NISTCURVES_P256_INVREF_BSS`) riding with `inv256.o` — full
    archive + standalone PRG only;
  - `ec_sc_byte` / `ec_sc_mask` (2 B) → `src/data_p256_limlee.s`
    (comb-only scalar-walker state, already excluded from the verify
    archive);
  - `fp_tmp2..4` (96 B) → `src/data_test.s`: referenced by NO .s code,
    but the Python test/bench harness stages field operands there, so
    they move to the test-only object instead of the outright delete
    the issue proposed (consumer-side effect identical);
  - `fp_r1..3`, `fp_inv_iter`, `fp_red_tmp` (131 B) deleted —
    unreferenced by any .s or tool.
  Standalone PRG: 37302 B → 37171 B. Verified: full P-256 field
  (471/471) + point (41/41) + ECDSA-verify suites pass; dummy consumer
  link against the trimmed archive resolves every import on the
  variable-base verify path.
- **Known pre-existing gap (NOT introduced here):** `lib-p256-verify`
  cannot link the packaged `ecdsa_verify_256` — it `jsr`s the fixed-base
  comb `ec_scalar_mul` (u1·G step), which `points256_comb.o` provides
  and the archive excludes by design since #40. Confirmed identical on
  the pre-trim baseline. Tracked separately.

### Tooling / research — REU multiply-table audit (PR #58, 2026-07-16)

- **Committed the REU multiply-table footprint/ROI audit**
  (`.research/reu_mult_audit_2026_05_21/report.md`) and its measurement
  tool `tools/bench_reu_mult.py` (added to the Test-section command
  list). Verdict: keep the 128 KB table (~2× fp_mul speedup vs the
  no-table alternative; REU banks 0–1 are otherwise idle).
- **Corrected the CLAUDE.md per-row DMA-cost claims.** The prior "20
  cycles per row / <1% of fp_mul" figures counted only the register
  setup head. Measured full row fetch is ~542 cy (20 cy setup + ~512 cy
  DMA cycle-steal stall); DMA is ~23% of `fp_mul` / ~18% of
  `fp_mul_384`. The Wave 4c Karatsuba negative-finding passage was
  reworded to match. Docs/tooling only — standalone PRG byte-identical.

### Shared-primitives shape (2026-07-15)

- **§8.3 manifest bit landed + §8.0 conditional mask adopted
  (c64-lib-contract v0.4.0).** `src/lib_manifest.s` now defines
  `LIB_SHARED_PRIMITIVES_CT_MUL_8X8 = $0004` and builds
  `LIB_NISTCURVES_SHARED_PRIMITIVES` in the conditional form required by
  SPEC §8.0 (issue #21): each bit is included iff this build does NOT
  defer that primitive via its migration switch. Standalone build
  exports `$0007` (sqtab | reu_mul | ct_mul_8x8); a build with
  `-D SHARED_CT_MUL_8X8` drops to `$0003`; deferring all three yields
  `$0000` (verified via `od65 --dump-exports`). PRG byte-identical
  (37302 B) — equates only, no runtime impact.

### Shared-primitives shape (2026-06-19)

- **`mul_8x8` body migrated to the canonical `ct_mul_8x8` shape
  (c64-lib-contract issue #14 / §8.3 candidate).** The constant-time
  quarter-square body in `src/mul_8x8.s` is now byte-identical to
  c64-ChaCha20-Poly1305's canonical `ct_mul_8x8` (59 B, sum-first,
  SMC-baked `a` + `b` in Y, `ct_diff_raw`/`ct_sign_mask` scratch),
  replacing the prior register-entry adaptation (A=a/X=b with a
  `tay`/`stx mul_b` preamble + Y-shuttle). This satisfies the
  cross-adopter byte-identity gate `tools/ct_mul_brute_check.py`
  (`chacha vs nist-curves = YES`). `mul_8x8` is retained as a
  back-compat alias of `ct_mul_8x8`; the body is gated on
  `.ifndef SHARED_CT_MUL_8X8` (mirrors §8.1 `SHARED_SQTAB_INIT`).
- **`reu_mul_init` (src/main.s) rewired** to SMC-bake `a` into
  `smc_sum_a_imm+1` / `smc_diff_a_imm+1` once per outer-a iteration and
  pass `b` in Y across the inner loop — chacha's amortized calling
  convention. Boot-only path; no runtime field/point op calls `mul_8x8`.
- No functional or size change: PRG stays 37302 B and all P-256/P-384
  field tests pass. The §8.3 manifest bit (`$0004`) is deferred to a
  follow-up after the contract clause allocates it.

### Shared-primitives shape (c64-lib-contract SPEC v0.3.x, 2026-05-24)

- **§8.2 `reu_mul` promoted to a placement-overridable shared primitive
  (PR #55).** `src/reu_config.s` adds `.ifndef`-guarded
  `LIB_SHARED_REU_MUL_BANK` / `_OFFSET` equates (spec `.assert`s:
  offset `$0000`, bank `< $FE`) plus the derived two-bank mask
  `LIB_SHARED_REU_MUL_BANKS_USED`. The legacy
  `LIB_NISTCURVES_REU_BANK_MUL` stays as a back-compat alias.
  `src/main.s` wraps the `reu_mul_init` body under
  `.ifndef SHARED_REU_MUL_INIT` and exports the SPEC-canonical alias
  `reu_mul_tables_init = reu_mul_init` (safe-to-call-twice). The manifest
  gains `LIB_SHARED_PRIMITIVES_REU_MUL = $0002`, OR-ed into
  `LIB_NISTCURVES_SHARED_PRIMITIVES` alongside the §8.1 sqtab bit.
- **§8.0 step-6 catch-loop enumeration (PR #55).** New
  `src/precalc_table.inc` (copied verbatim from c64-lib-contract so the
  `LIB_PRECALC_TABLE` macro is byte-identical across adopters) and
  `src/precalc_manifest.s` enumerate every precalculated table: the two
  normative shared primitives (sqtab §8.1, reu_mul §8.2) plus three
  library-private tables, with `lim_lee_comb` split per-curve
  (`_p256` 16 KB / `_p384` 24 KB) to match the per-curve verify-archive
  membership. Human-readable rationale in new `docs/precalc-tables.md`
  (authoritative against the manifest; asymmetry blocks adopter PRs).
- **No build-output change:** PRG byte-identical at 37302 B (equates +
  new assemble-only manifest modules; no code growth).

## [0.3.0] — 2026-05-20

### Shared-primitives shape (2026-05-20)

- **`sqtab` migrated to c64-lib-contract SPEC §8.1 placement contract.**
  `sqtab_lo` / `sqtab_hi` in `src/mul_8x8.s` now derive from
  `LIB_SHARED_SQTAB_BASE` — `.ifndef`-guarded with the historical `$9c00`
  default for standalone builds, overridable by consumers linking against
  multiple sqtab-using sibling libs into one PRG via
  `ca65 --asm-define LIB_SHARED_SQTAB_BASE=$<addr>`. Two `.assert` guards
  catch the failure mode that drove the 2026-05-17 `$7800 → $9c00` move
  at assemble time rather than at boot:
  `(LIB_SHARED_SQTAB_BASE & $00ff) = 0` (page-aligned base for cycle-stable
  `abs,x`) and `sqtab_hi = sqtab_lo + $0200` (SMC dispatch's lo→hi delta).
- **`sqtab_init` body gated on `.ifndef SHARED_SQTAB_INIT`.** When a
  consumer defines `SHARED_SQTAB_INIT`, the library's per-lib init body
  (and its scratch) is excluded so a shared-primitives module can supply
  the canonical `mul_tables_init` per SPEC §8.1 without source patching.
  Standalone build behavior unchanged.
- **Manifest equate `LIB_NISTCURVES_SHARED_PRIMITIVES`** added to
  `src/lib_manifest.s` per SPEC §5 + §8.0, OR-composed from the §8.x bit
  constants the library consumes. Currently
  `LIB_SHARED_PRIMITIVES_SQTAB = $0001` only. Lets consumers
  `.assert (LIB_NISTCURVES_SHARED_PRIMITIVES .and LIB_X_SHARED_PRIMITIVES) = 0`
  to catch duplicate ownership at assemble time. Append-only — future §8.x
  primitives get the next free bit.
- **No build-output change.** PRG byte-identical (37302 B); `sqtab_lo`
  still at `$9c00`, `sqtab_hi` still at `$9e00`. Tracking issue
  [JC-000/c64-lib-contract#5](https://github.com/JC-000/c64-lib-contract/issues/5);
  paired with c64-lib-contract PR #6 (SPEC §8 patch) and
  c64-https PR #46 (stub size fix).

### Library packaging (2026-05-20)

- **`c64-lib-contract` SPEC §1 + §3 + §4 + §5 adoption** — landed across
  PRs #43, #45, #46, #48 alongside the §6 work below. The library now
  exposes every contract symbol downstream consumers (c64-https,
  c64-wireguard, future TLS / IPsec clients) need to ingest it without
  patching library sources at integration time:
  - **§1 version equates.** Added the fourth SPEC §1 equate
    `LIB_ABI_VERSION = 0` (matches `LIB_VERSION_MAJOR`; bumps in
    lockstep on breaking exports) to `src/lib_version.s` alongside the
    pre-existing `LIB_VERSION_MAJOR/MINOR/PATCH`. PR #48.
  - **§3 REU symbol contract.** New `src/reu_config.s` exports four
    `.ifndef`-guarded `:abs` equates: `LIB_NISTCURVES_REU_BANK_MUL`
    (`$00`; claims banks MUL and MUL+1 for the 128 KB mul cache),
    `LIB_NISTCURVES_REU_BANK_COMB` (`$02`; Lim-Lee anchors),
    `LIB_NISTCURVES_REU_OFFSET_COMB_P256` (`$0000`),
    `LIB_NISTCURVES_REU_OFFSET_COMB_P384` (`$4000`). Replaces hardcoded
    REU bank/offset literals at every mul-row fetch and comb-table
    stash/fetch site (`main.s`, `mul_8x8.s`, `fp256.s`, `fp384.s`,
    `points256.s`, `points384.s`). Consumer override:
    `ca65 --asm-define LIB_NISTCURVES_REU_BANK_COMB=$05 ...`. PR #43.
  - **§4 segment naming.** Renamed every library `.segment "CODE"` /
    `"RODATA"` / `"DATA"` / `"TABLES"` / `"BSS"` to per-variant
    `LIB_NISTCURVES_*` segments: `LIB_NISTCURVES_P256_CODE` / `_RODATA`,
    `LIB_NISTCURVES_P384_CODE` / `_RODATA` / `_BSS` (for fp384's small
    BSS block), `LIB_NISTCURVES_SHA384_CODE` / `_RODATA` / `_TABLES`,
    `LIB_NISTCURVES_MUL_CODE`, `LIB_NISTCURVES_MAIN_CODE` / `_RODATA`
    (test-driver-only), `LIB_NISTCURVES_TABLES`, `LIB_NISTCURVES_BSS`.
    `src/c64.cfg` gains a SEGMENTS{} alias block so the standalone test
    PRG builds byte-identically. Closes #41. PR #45.
  - **§5 aggregate manifest equates.** New `src/lib_manifest.s` exports
    `LIB_NISTCURVES_REU_BANKS_USED = $07` (bitmask: banks 0+1 mul cache,
    bank 2 comb anchors), `LIB_NISTCURVES_ZP_USAGE_BYTES = 31`,
    `LIB_NISTCURVES_RESIDENT_BYTES = 27000`,
    `LIB_NISTCURVES_COLD_BYTES = 2500`. Consumer cfgs use these for
    assemble-time fit checks against ld65 `__<MEMORY>_SIZE__` symbols
    before kicking off long compile + VICE test cycles. Closes #42.
    PR #46.
  - The PRG and every test pass without change. The adoption is purely
    additive on the public symbol surface (no removals or renames). See
    [c64-lib-contract](https://github.com/JC-000/c64-lib-contract)
    adopters.md for the cross-library status table.
- **Per-curve / per-feature `data.s` split + minimal-archive build
  targets** — implementing `c64-lib-contract` SPEC §6 (closes #40).
  The monolithic `src/data.s` is now split into seven self-describing
  files: `data_shared` (mul scratch + page-aligned DMA pages),
  `data_p256` / `data_p256_limlee` (P-256 core / Lim-Lee anchors),
  `data_p384` / `data_p384_limlee` (P-384 mirror),
  `data_sha` (SHA-384 stream state + digest), and `data_test` (the
  test-driver staging buffers `ecdsa_inputs_*` / `sha384_msg_buf`).
  Each file declares its own `LIB_NISTCURVES_*_BSS` segment so a
  consumer pulling a minimal archive does not link in buffers it
  cannot reach. `src/c64.cfg` gains the new segments with
  `optional = yes` so the standalone PRG and full-library archive
  both link unchanged (PRG remains 37,302 bytes loaded at $0801).
- **`points256.s` / `points384.s` split into `_core.s` + `_comb.s`.**
  The core file hosts `ec_point_double`, `ec_point_add` (mixed
  J+affine), `ec_point_add_jj` (full J+J), `ec_scalar_mul_var`
  (variable-base for ECDSA verify), and `ec_jacobian_to_affine`.
  The comb file hosts `ec_precompute_*` and `ec_scalar_mul`
  (Wave 7a h=8 Lim-Lee fixed-base) plus the `sm256_reu_*` /
  `sm384w_*` REU-table stash/fetch helpers, which are only called
  by the comb code. Verify-only consumers exclude the comb file
  and recover ~10 KB of code + 4-6 KB of Lim-Lee anchors per curve.
- **`ecdsa_verify_with_message_384` factored into
  `src/ecdsa384_msg.s`.** The one-shot SHA-384 + verify wrapper
  pulls in the SHA-384 primitives transitively; consumers driving
  streaming SHA themselves (TLS-style multi-buffer transcripts) link
  the bare `ecdsa_verify_384` without dragging in the wrapper.
- **Five new `make lib*` archive targets** (`lib`, `lib-p256-verify`,
  `lib-p384-verify`, `lib-p384-sha384`, `lib-p384-curve`) published
  under `build/lib/nistcurves-*.a`. Each is composed by name from the
  per-curve / per-feature object sets above; see API.md §8.4 for the
  inventory and intended use cases. The pre-existing `make` (no args)
  standalone test PRG target is unaffected and continues to build a
  byte-identical 37,302-byte PRG. `ar65 t build/lib/nistcurves-*.a`
  confirms object counts: full archive ships 26 objects;
  `p256-verify` and `p384-verify` ship 12 each; `p384-curve` ships
  15; `p384-sha384` is the tightest at 4 (no REU / no multiply
  tables, since SHA-384 is self-contained).

### Added (2026-05-19, second wave)

- **Bench coverage for `ec_point_add_jj{,_384}` and `fp_mod_mul_n{,_384}`** —
  four new primitive bench rows so the J+J point-add (load-bearing at
  the ECDSA verify `u1*G + u2*Q` join since PR #34) and the mod-n
  multiply (called twice per verify for `u1 = h*w` and `u2 = r*w`) are
  finally measurable. Four new trampolines in `src/main.s` with marker
  tokens `$8A`/`$8B` (P-256 J+J), `$8C`/`$8D` (P-384 J+J), `$8E`/`$8F`
  (P-256 mod-n mul), `$90`/`$91` (P-384 mod-n mul). New `BENCH_PLAN`
  rows in `tools/bench_p256.py`, `tools/bench_p384.py`,
  `tools/bench_p256_u64.py`, `tools/bench_p384_u64.py`. PRG remains
  37,302 bytes — the four trampolines absorbed cleanly into the
  existing TABLES alignment pad (no new page needed). J+J operand
  setup lifts `(3G, 5G)` to Jacobian with non-trivial Z values so the
  formula must execute the `Z1*Z2` / `Z1^2` / `Z2^2` multiplies it
  would otherwise skip in the mixed-add path; oracle verifier composes
  `affine(3G) + affine(5G)` via the existing library helpers.
  Motivation: the PR #26 + PR #34 measured-vs-predicted retrospective
  showed primitive-bench extrapolation overshot real ECDSA savings by
  10-20×; making the J+J and mod-n-mul primitives directly measurable
  closes one of the gaps that retrospective identified (audit
  Section 8 / `.research/audit_2026_05_18/a4_call_graph.md` §1.3, §1.9).
  Measured @ VICE 1 MHz (cycles/call, 1-MHz-equivalent):

  | Primitive            | P-256 cyc   | P-384 cyc   |
  |----------------------|------------:|------------:|
  | `fp_mod_mul_n`       |     463,624 |   1,036,336 |
  | `ec_point_add_jj`    |   1,295,420 |   2,454,480 |

  Measured @ U64E NTSC (cycles/call, 1-MHz-equivalent wall-clock — see
  CLAUDE.md "Jiffy-clock / REU-DMA wall-clock non-linearity" known
  issue):

  | Primitive            | P-256 @16 MHz | P-256 @48 MHz | P-384 @16 MHz | P-384 @48 MHz |
  |----------------------|--------------:|--------------:|--------------:|--------------:|
  | `fp_mod_mul_n`       |        33,024 |        14,346 |        70,310 |        28,692 |
  | `ec_point_add_jj`    |       168,958 |       122,866 |       284,438 |       194,833 |

  48-MHz speedup is sub-linear (~2.3× for mod-n-mul, ~1.4× for J+J)
  rather than the naïve 3×, because REU DMA fixed-rate dominates the
  bench surface — consistent with the wall-clock non-linearity bound
  documented in CLAUDE.md. Sweep was co-measured (both speeds in one
  invocation) to immunise against the CIA Timer A drift documented at
  48 MHz cross-run.

### Added (2026-05-19)

- **`tools/bench_sha384.py` — VICE 1 MHz SHA-384 per-block bench.**
  New primitive bench that resolves the per-block `sha_compress` cost
  that the U64E turbo bench (`bench_ecdsa_u64.py`) can only bound from
  above at 17,045 1-MHz-equivalent cycles (one jiffy) for short
  messages. Length sweep `{0, 55, 56, 111, 112, 127, 128, 129, 200,
  1024, 4096}` covers SHA-2 padding boundaries (55/56 and 111/112),
  block-boundary transitions (127/128/129), and multi-block
  amortisation (1024, 4096). Oracle gate is `hashlib.sha384` for each
  length. Trampoline at `$C000` (no `src/main.s` edits — reuses
  `bench_start` / `bench_stop`); PRG byte-identical to master at 37,302
  bytes. Measured per-block compress cost = **~517 kcy / block at
  1 MHz** (~30 jiffies), stable across the L=1024 → L=4096 and
  L=0 → L=1024 differencing rows. Resolves the audit Tier-1 #2
  follow-up from `.research/audit_2026_05_18/perf_audit_2026_05_18.md`
  §10 / §11.
- **Bench coverage for `ecdsa_verify_with_message_384`** — the one-shot
  SHA-384 + ECDSA verify wrapper now has a U64E bench row. Added
  `bench_ecdsa_verify_with_msg_384_tramp` to `src/main.s` (marker
  tokens `$88` / `$89`; the 24-byte trampoline is absorbed into the
  existing TABLES alignment pad, so PRG remains 37,302 bytes — exactly
  byte-neutral). Added `setup_ecdsa_verify_with_msg_384` +
  `verify_ecdsa_verify_with_msg_384` + BENCH_PLAN row to
  `tools/bench_ecdsa_u64.py`. Message = RFC 6979 A.3.1 "sample"
  (6 bytes). Oracle gate (`cryptography.hazmat` ECDSA verify on the
  same vector) passed. Measured @ 16 MHz / 48 MHz:

  | Speed   | `ecdsa_verify_384` | `ecdsa_verify_with_msg_384` | Δ (SHA cost) |
  |---------|-------------------:|----------------------------:|-------------:|
  | 16 MHz  | 111,065,220 cyc    | 111,082,265 cyc             | +17,045 cyc (1 jiffy) |
  | 48 MHz  |  80,605,805 cyc    |  80,605,805 cyc             | 0 cyc (sub-jiffy)     |

  SHA-384 hash overhead for a 6-byte message is bounded above by
  17,045 cyc (1-MHz-equivalent) at both speeds, including `sha384_init`
  + `sha384_update` + `sha384_final` (one compress for the padding
  block). The earlier audit-internal estimate of ~1.2 Mcy per
  `sha_compress` block is revised downward by **~70×**; actual compress
  is sub-jiffy at U64E turbo. Resolving the per-block compress cost
  precisely will need a dedicated SHA-384 bench at canonical TLS
  message lengths {0, 55, 56, 111, 112, 200, 1024, 4096 B}, ideally
  run at VICE 1 MHz where one block lands at ~3-9 jiffies (not
  implemented in this PR).

### Fixed (2026-05-19)

- **`tools/bench_p384.py:331` init-sentinel timeout** raised from 180 s
  → 600 s (matching `tools/bench_p256.py:406`). The h=8 Lim-Lee
  precompute boot path takes ~205-246 s at HEAD; the previous 180 s
  ceiling made the tracked bench script broken-at-HEAD without source
  modification. P-256 already used 600 s for the same sentinel and
  passed. The 600 s budget gives ~2.5×-3× headroom over the observed
  init wall time across both VICE and U64E.

### Measured (post-merge retrospective, 2026-05-18)

- **PR #26 and PR #34 ECDSA verify savings are 10-20× smaller than
  predicted.** Both PRs forecast ~800 kcy P-256 / ~1.7 Mcy P-384
  per-verify savings from eliminating `fp_mod_inv` calls (primitive
  bench: ~750 kcy/call). Three-point U64E bench at fw 3.14d (PR #19
  README baseline at `d53971e` / PR #26 build at `460de8f` /
  PR #34 master at `788adc3`):

  | Stage | Predicted | Measured P-256 @16 MHz | Measured P-384 @16 MHz |
  |---|---|---|---|
  | PR #19 → PR #26 | ~800 kcy / ~1700 kcy | −51 kcy (3 jiffies) | −85 kcy (5 jiffies) |
  | PR #26 → PR #34 | ~800 kcy / ~1700 kcy | −17 kcy (1 jiffy) | −102 kcy (6 jiffies) |
  | Combined | ~1.6 Mcy / ~3.4 Mcy | −68 kcy (≈0.16%) | −187 kcy (≈0.17%) |

  Combined RAM cost: ~2 KB PRG + 192 B DATA. RAM-per-cycle-saved is
  dramatically worse than the predictions implied. Likely root cause:
  `fp_mod_inv` is binary GCD with input-sensitive runtime; the Z
  coordinates emerging from `ec_scalar_mul` consistently hit GCD
  fast paths (byte alignment, low Hamming weight, or small magnitude),
  so the eliminated inversions were already cheap in context.

  No code reverted — PR #34 added the `ec_point_add_jj` primitive as
  a useful building block and the sqtab/mul_dma collision fix is
  independently valuable. But the verify-rewiring portion of PR #34
  buys very little measured benefit for its RAM cost.

  **Process change going forward:** any optimization PR that costs
  PRG or DATA bytes must measure on the integrated bench
  (`bench_ecdsa_u64.py`, `bench_p256/p384_u64.py`) before merge and
  cite measured cycles before/after in the PR description. Primitive-
  cost extrapolation is unreliable when the eliminated primitive has
  data-dependent runtime — sibling to the Wave 8a `beq`-removal
  negative finding in the opposite direction. See CLAUDE.md "Negative
  findings" §PR #26+#34 entry for the full lesson.

### Added

- **`ec_point_add_jj` / `ec_point_add_jj_384`** — full Jacobian + Jacobian
  point addition primitives (Bernstein-Lange add-2007-bl, 11M + 5S +
  ~10 add/sub) in `src/points256.s` and `src/points384.s`. Inputs read
  ec_p1 and ec_p2 as full Jacobian points (both Z values consumed,
  unlike the existing `ec_point_add` mixed-add which treats Z2 as 1).
  Result lands in ec_p3. Handles all degenerate cases natively: P1 or
  P2 = infinity (verbatim copy of the other), same projective point
  (tail-call to `ec_point_double`), P1 = -P2 (zero output), both
  infinity. New scratch slot per curve (`ec_jj_tmp` 32 B and
  `ec384_jj_tmp` 48 B in `src/data.s`); existing `ec_t1..t6` cover the
  rest of the formula. Cycle cost is roughly 2x `ec_point_add` (which
  is 7M + 4S mixed-add) — the extra Z2 work is the price for
  eliminating a final inversion in the verify pipeline below.
  Tested via new `test_point_add_jj` / `test_point_add_jj_384` cases
  in `tools/test_points{256,384}.py`: 5 edge cases (P1∞, P2∞, both∞,
  P+P with different Z lifts → 2P, P+(-P) → ∞) + 3 random pairs each
  with independent random Z lifts; oracle = `loader.affine_add` on the
  affine projections.

### Changed

- **ECDSA verify pipeline** (`src/ecdsa256.s`, `src/ecdsa384.s`) — replace
  the final `u1*G + u2*Q` mixed-add (and its preceding affine conversion
  of u1*G) with the new full Jacobian + Jacobian add. Saves one binary-
  GCD inversion + three mod-p multiplies per verify on top of the PR #26
  cofactor-compare landing (which removed the final-point inversion).
  The `@ev_r_from_u1g` short-circuit branch (handling the rare
  u2*Q = infinity case via affine compare of u1*G.x mod n vs r) is
  deleted; the cofactor compare's `r * R.Z² ≡ R.X (mod p)` gate handles
  both Z = 1 and Z ≠ 1 cases uniformly, so it subsumes the special path.
  Replaces `ecdsa_u1g_x` / `ecdsa_u1g_y` (32 + 32 B P-256, 48 + 48 B
  P-384) with `ecdsa_u1g_jac` / `ecdsa384_u1g_jac` (96 B / 144 B) —
  net DATA delta is +96 B for P-256 and +96 B for P-384 (the affine
  pair was 64 B / 96 B; the Jacobian buffer is 96 B / 144 B). Combined
  with the J+J primitives, total PRG delta is +1440 B (35862 → 37302).

### Fixed

- **`sqtab` memory-map collision** (`src/mul_8x8.s`). The quarter-square
  multiply table at the hard-coded equate `sqtab_lo = $7800` had no
  guard against the linker-managed `mul_dma_lo` / `mul_dma_hi` page-
  aligned slots (`src/data.s` TABLES segment) growing into the same
  address as code expanded. The `ec_point_add_jj` primitive's ~1 KB of
  new code pushed `mul_dma_hi` from `$7500` to `$7800`, silently
  aliasing `sqtab_lo` — which `sqtab_init` then clobbered, leaving
  multiply rows zero and hanging the boot sentinel. Same bug shape as
  the PR #27 / w-NAF re-land hang. Surgical fix: move sqtab equates
  to `$9C00` / `$9E00`, ~1 KB of headroom above the current top of
  DATA (~$988A). The SMC-page-delta math in `mul_8x8` is computed
  from the equates so the page-aligned-base constant-time invariant is
  preserved automatically. See the file header comment for the full
  rationale and the page-bump procedure if future growth threatens
  the new address.

- **SHA-384 streaming hash** (`src/sha384.s`, ~970 lines). FIPS 180-4 §6.4
  compression with SHA-384 IV and 48-byte BE truncated output. Streaming
  ABI: `sha384_init` (clear + IV) / `sha384_update` (absorb sha_len bytes
  from sha_src) / `sha384_final` (pad + finalize → sha384_digest). LE
  storage on-chip with byte reversal at the wire boundaries. Self-contained
  module — no REU DMA, no shared field/point scratch. Test coverage:
  `tools/test_sha384.py`, 25/25 against the `hashlib.sha384` oracle (4
  mandatory FIPS 180-4 KATs + 17 boundary-length random + 4 multi-block
  stress including 4 KB). PRG grew 24322 → 32022 B (~7.7 KB; ~1.7 KB of
  that is a test scratch buffer).

- **`ecdsa_verify_with_message_384`** (`src/ecdsa384.s`). One-shot wrapper
  that hashes a contiguous message via the new SHA-384 module, splices the
  digest into a 240-byte caller-owned BE struct (`r | s | h_unused | Qx |
  Qy`), then tail-calls `ecdsa_verify_384`. C=0 valid / C=1 invalid; same
  return convention as the underlying verify. For TLS-style transcripts
  spanning multiple buffers, callers should drive `sha384_init/update*/final`
  directly and call `ecdsa_verify_384` with the digest pre-spliced. New
  tests in `tools/test_ecdsa_verify.py`: 5 positive (random msgs 1/17/100/500/1023 B
  with fresh `cryptography` keypairs) + 2 negative (tampered msg / wrong
  pubkey).

### Changed

- **`read_bytes_verified` integration in field-arithmetic tests.** The
  four single-byte carry/borrow verifier reads inside `c64_fp_add`
  and `c64_fp_sub` in `tools/test_fp256.py` and `tools/test_fp384.py`
  now use `c64_test_harness.read_bytes_verified` rather than plain
  `read_bytes`. Future flakes at those sites will raise
  `FlakeyReadError` (a distinct exception type) instead of silently
  returning corrupted bytes that masquerade as wrong-answer assertion
  failures. Bulk coordinate reads, wide-result reads, and the
  `$02A7` startup sentinel poll are deliberately NOT converted — the
  helper doubles wire traffic per call and is only worth it at
  verifier sites where a flake would silently look like a test bug.
  Requires c64-test-harness PR #89 (`read_bytes_verified` helper) or
  later; older harness installs will fail on the import. Tests still
  pass cleanly: 471/471 (P-256) and 473/473 (P-384).
- **VICE-contention preflight warning** in all eight VICE-targeting
  scripts under `tools/`: `test_fp256.py`, `test_fp384.py`,
  `test_points256.py`, `test_points384.py`, `test_ecdsa_verify.py`,
  `test_inv_fast.py`, `bench_p256.py`, `bench_p384.py`. Each `main()`
  now calls `_warn_if_vice_running()`, which shells out to
  `pgrep -c x64sc` (2 s timeout, all exceptions swallowed) and prints
  a one-line stderr warning when another `x64sc` is already running
  — surfaces the wall-clock-contention pattern that previously
  manifested as spurious per-call timeouts in concurrent test runs.
  Purely observational; never blocks or fails. U64-hardware bench
  tools (`bench_p256_u64.py`, `bench_p384_u64.py`,
  `bench_ecdsa_u64.py`, `bench_u64_common.py`) deliberately skipped —
  those don't drive VICE.
- **API.md v0.1.x → v0.2.x example refresh.** Five sites refreshed
  in §8.1 / §8.5 / §8.6 to suggest the current release as the
  default pin for new consumers: submodule integration example
  (`git checkout v0.2.0` + commit message), bumping example
  (`v0.2.1` placeholder), version-pinning check
  (`LIB_VERSION_MINOR < 2`, error string `"c64-nist-curves v0.2.0 or
  newer is required"`), PATCH-bump example (`v0.2.0 → v0.2.1`), and
  the `c64-https` / `c64-wireguard` "as of" reference. The historical
  release-ledger line in `README.md` is preserved unchanged. No
  library code or ABI changes; documentation only.
- **Doc staleness sweep, post-PR #23.** Five drift fixes accumulated
  across v0.1.0 → v0.2.0 → SHA-384 work. (1) API.md §2 PRG-size cell
  no longer pins a specific byte count — points readers at
  `build/labels.txt` instead. (2) API.md §7 limitations entry on
  scalar multiplication rewritten — `ec_scalar_mul_var[_384]` exists
  as of v0.2.0 and ECDSA-verify is provided; the actual surviving
  limitation is "both scalar-mul paths are non-constant-time, public-input
  only" (the fixed-base comb also branches on comb index and infinity flag).
  (3) CLAUDE.md ECDSA-verify-API buffer accounting refreshed for the +3 B
  `ecdsa_verify_with_message_384` wrapper additions
  (`ecdsa384_msg_struct_ptr` + `ecdsa_result_msg_384`). (4) README.md
  feature-bullet list rejoined (stray blank line removed). (5) README.md
  `## Status` checklist gains rows for packaged ECDSA verify and SHA-384
  streaming hash.

## [0.2.0] — 2026-05-12

### Security

- **Issue #33-class REU register-residue defence** (ported from
  c64-x25519 commit `817f525`). The per-row REU DMA fetch in `fp_mul`
  / `fp_sqr` (256+384) writes only 3 of 8 REU registers per call,
  trusting `reu_reu_lo` (`$DF04`) and `reu_addr_ctrl` (`$DF0A`) remain
  `$00` from `reu_mul_init`'s tail. A caller that touched those two
  registers after boot (e.g. a sibling REU consumer in a composed
  system like the planned `c64-https` / `c64-wireguard` integrations)
  would have caused row fetches to DMA from the wrong REU offset or
  with hold-C64-address mode, silently producing
  deterministic-but-wrong field results. The x25519 sibling reported
  exactly this composition-bug shape under c64-https TLS handshake
  derivation. Defence: defensive `lda #0 / sta reu_reu_lo / sta
  reu_addr_ctrl` at every public entry point that initiates DMA —
  `fp_mul` / `fp_sqr` (×2 curves), `ec_scalar_mul` / `_var` (×2
  curves), `ecdsa_verify_256` / `_384`. ~80 raw bytes of code across
  10 sites; +6 cycles per call (transparent CT-neutral, unconditional
  stores). PRG grows from 24322 → 24578 bytes; +176 of that is
  page-alignment shift on the TABLES segment, not real code. Same bug
  shape and fix as the x25519 sibling.

### Fixed

- **Issue #18 (`fp_sqr_384` hangs in standalone-link consumer builds)** —
  `fp_sqr_384`'s diagonal loop called `reu_fetch_mul_row`, which was
  defined in `src/main.s`. Per `API.md` §8.2, consumers of the math
  library do NOT link `main.s` into their PRG (it is the library's own
  test/bench driver), so the `jsr reu_fetch_mul_row` site resolved to
  an unresolved / garbage target and squaring hung. `fp_mul_384` was
  unaffected because it inlines the REU DMA sequence; `fp_sqr` (P-256)
  also inlines, so this was a P-384-squaring-only asymmetry. Fix:
  relocated `reu_fetch_mul_row` into `src/mul_8x8.s` (its natural home
  as the REU row-fetch helper for the multiply primitive), refreshed
  `src/exports.inc` to reflect the new home, and cleared the
  pre-existing ca65-migration TODO note on this routine. Zero
  algorithm change; PRG size unchanged at 24322 bytes. Covered by the
  existing P-384 point-ops suite (`test_points384.py`), which drives
  `ec_point_double_384 → fp_mod_sqr_384 → fp_sqr_384` and is the
  canonical gate for this issue.

### Added

- Variable-base scalar multiplication: `ec_scalar_mul_var` (P-256),
  `ec_scalar_mul_var_384` (P-384). Left-to-right binary double-and-add
  over 256 / 384 bits. Non-constant-time (public inputs only). Unlocks
  ECDSA verify's `u2 * Q` limb.
- Packaged ECDSA verify with big-endian ABI: `ecdsa_verify_256`
  (160-byte input struct), `ecdsa_verify_384` (240-byte input struct).
  Input pointer in A/X, return via carry flag (`C=0` valid, `C=1`
  invalid). Non-constant-time (TLS verifier context); a constant-time
  variant is NOT provided because it is unnecessary for verify.
- Byte-reversal helpers: `fp_reverse32`, `fp_reverse48`. Exported for
  callers who want to drive the library's native little-endian
  primitives from big-endian wire-format inputs directly.
- Mod-order multiplication primitives: `fp_mod_mul_n`, `fp_mod_mul_n_384`.
  Needed because `fp_mod_mul` hardcodes Solinas mod-p reduction; the
  group-order mod-n reduction uses bit-serial top-down division.
- U64E ECDSA bench tool (`tools/bench_ecdsa_u64.py`) with optional
  DebugCapture integration via the U64E cycle-accurate debug bus-stream
  (UDP :11002). Four bench trampolines added in `src/main.s` emitting
  `$80`..`$87` markers at `$BFFF`.
- Diagnostic reproducer `tools/diag_verify384_turbo.py` for the
  Task #12 `ecdsa_verify_384` turbo timeout investigation.
- Diagnostic reproducers used during the c64-test-harness issue #88
  investigation (flaky `read_bytes` from the binary-monitor protocol;
  fixed upstream by `c64-test-harness` PR #89):
  `tools/diag_fp_mod_add.py`, `tools/diag_fp_mod_add_after_mul.py`,
  `tools/diag_fp_mul.py`, `tools/diag_read_consistency.py`. Each is a
  standalone, single-purpose reproducer that JSRs one library entry
  point with fixed or randomized inputs and compares against the
  Python oracle. Retained as upstream-regression sentinels.
- **Reproducible release tarball builder** (`tools/build_release.sh`,
  invoked via `make dist VERSION=v0.2.0`). Codifies the canonical
  v0.2.0+ vendoring file list and produces a byte-deterministic
  source tarball from a named git tag. SHA256 is printed and must
  match the value recorded in `docs/RELEASE_NOTES_<tag>.md`. Mirrors
  the c64-x25519 sibling's `tools/build_release.sh` recipe (commit
  `535ea7a`).
- NIST CAVP SigVer KAT bundles for P-256 and P-384 (15 vectors each,
  `tools/vectors/nist_p256_sigver.rsp` + `nist_p384_sigver.rsp`)
  consumed by the new `tools/test_ecdsa_verify.py`. Tests run RFC 6979
  A.2.5 / A.3.1 positive vectors, 8 negatives per curve, and a
  configurable slice of the CAVP vectors; all oracle-gated via the
  `cryptography` Python package.

### Fixed

- **LDA-clobbers-Z bug pattern in 144-byte Jacobian copy loops**
  (`ec_scalar_mul_var_384`, issue #17 Task #4). Extension of the
  `LDY #143 / BPL` infinity-fill bug family already documented in
  CLAUDE.md. The variant was a counter/Y-indexing mismatch where
  `LDA abs,y` clobbered the Z flag that a subsequent `BNE` was trying
  to test against a separate counter. Fixed via the X-counter
  countdown pattern `ldx #144 / ... / iny / dex / bne @l`.
- **CPX-clobbers-C bug in `fp_mod_mul_n`** (draft revision, caught
  pre-landing during Task #10). The bit-serial top-down reduction's
  ROL loop used `CPX #0` as the counter test, which clobbered C
  between the `ROL acc` and the conditional subtract. Fixed by
  switching to `DEC` / `DEX` counters, which preserve C and mirror
  the style already used in `fp_mod_mul_n_384`.

Closes #17.

### Added (earlier in [Unreleased], pre-Task #9)

- **`tools/ct_mul_brute_check.py`** — brute-force correctness check for
  the constant-time `mul_8x8`. Exercises all 65 536 `(a, b)` pairs in
  `[0, 255]²` against Python `a * b` and asserts byte equality of the
  16-bit product. Used as the primary validation for the issue #14
  remediation (see below). Uses the canonical `$02A7` init sentinel
  pattern + a 256-byte inner-loop shim at `$C000` for batched reads,
  so the 65 536-pair sweep completes in ~2.5 s of warp-mode runtime
  after the one-time init.

### Fixed

- **Issue #14 (constant-time bug in `mul_8x8`)** — the quarter-square
  8×8→16 multiply primitive at `src/mul_8x8.s` had two secret-dependent
  branches (`bcs :+` at the |a−b| sign test, `beq @s0` at the sum-page
  dispatch) that would leak the high bit of `a−b` and the carry of
  `a+b` via branch-timing on any caller passing secret operands. Both
  branches removed via a branchless port of `ct_mul_8x8` from
  `c64-ChaCha20-Poly1305` v0.3.0 (`src/lib/poly1305_lib.s`, design memo
  `docs/design/ct_mul_8x8.md`). The new implementation uses a sign-mask
  trick for `|a−b|` (`lda #0 / sbc #0` produces `$00` / `$FF` then
  `eor` + `sec / sbc`) and SMC-patches the high byte of two `lda abs,x`
  loads for the sum-page dispatch. All table loads use page-aligned
  bases (`sqtab_lo` at `$7800`, `sqtab_hi` at `$7a00`) so `abs,x` and
  `abs,y` are always 4-cy with no page-cross penalty. Body is
  straight-line with no conditional branches.

  In this project `mul_8x8` has exactly one caller — `reu_mul_init` at
  boot, which walks `(a, b) ∈ [0, 255]²` once to build the REU DMA
  multiply-table cache — so no runtime field or point op is affected.
  All `fp_*` / `ec_*` cycle counts are flat within measurement noise.
  Boot-time impact: +2.8 M cy (≈ +2.8 s on a real C64, lost in the
  ~120 s warp-mode init noise under VICE).

  Per-call cost: 86 cy body + 6 cy caller-side `jsr` = 92 cy at the
  call site (up from ~46–50 cy for the old branchy body). The
  adaptation from the reference's SMC-baked entry to this project's
  register calling convention keeps `a` live in Y across the sum
  block, so the diff block recovers it with a 2-cy `tya` instead of
  a 3-cy `lda mul_a` round-trip — saving 2 cy versus a naive port.
  Validated by a new brute-force test tool
  (`tools/ct_mul_brute_check.py`) that exercises all 65 536 `(a, b)`
  pairs and asserts byte equality against Python `a * b`. All
  existing tests (fp256, fp384, points256 --full, points384 --full,
  ct_mul_brute_check, test_inv_fast) pass.

- **`tools/test_inv_fast.py`** was failing on both baseline and
  post-fix because it used the stale `wait_for_text("READY.")`
  boot-wait pattern; `src/main.s`'s `start:` ends in an infinite
  `jmp main_loop`, so BASIC never regains control and the `READY.`
  prompt never appears. Ported to the canonical `$02A7` init sentinel
  pattern (per CLAUDE.md "Init sentinel pattern" section, same shape
  as `test_fp384.py` / `test_points384.py`). 10/10 `fp_mod_inv_fast`
  tests now pass.

- **`tools/bench_p256.py`** had the same stale
  `wait_for_text("READY.")` pattern. It was working by luck on
  short-init runs but became unreliable once the issue #14 boot-cost
  increase pushed total init past the 180 s text-wait budget. Ported
  to the sentinel pattern to match `bench_p384.py`. Also dropped the
  post-wait `sqtab_init` / `reu_mul_init` re-invocation — the sentinel
  is written after every table build, so the re-init was both
  redundant and would have doubled boot cost under the slower
  ct_mul_8x8.

## [0.1.0] — 2026-04-13

First audited, tagged release. Establishes a consumable library state for
downstream projects (planned: c64-https, c64-wireguard once migrated to ca65).

### Added

- NIST P-256 and P-384 field arithmetic (add, sub, mul, sqr, mod variants, inv)
- Jacobian point double and mixed Jacobian+affine point addition
- Fixed-base scalar multiplication `k * G` via an h=8 Lim-Lee comb over a
  256-entry REU-resident precompute table (Wave 7a)
- Jacobian-to-affine conversion for result export
- REU DMA multiply-table caching with persistent descriptor state (Wave 7b)
- Dedicated squaring with deferred doubling of cross terms (Wave 4e)
- Carry-propagation INC fusion in fp_mul / fp_sqr accumulator spill (Wave 4b)
- Solinas fast reduction with self-modifying dispatch
- Binary GCD inversion with unrolled shift loops
- VIC-II blanking for CPU headroom during compute-bound operations
  *(originally recorded as "+20–25%"; corrected 2026-08-15 to ~6.3% NTSC /
  ~5.5% PAL on the harness's plain text screen — see issue #116)*
- Ultimate 64 Elite turbo-mode benchmarking via DMA trampoline at 16 / 48 MHz
- Oracle-driven test suite: NIST CAVP KAS-ECC-CDH anchors, `cryptography`
  Python library oracle, unseeded CSPRNG random inputs, correctness-gated
  benchmarks; 1074 total vectors across test_fp256, test_points256 --full,
  test_fp384, test_points384 --full
- Consumer integration reference in API.md §8 (ca65/ld65 target)
- Library version constants exported from src/lib_version.s

### Build and toolchain

- ca65 / ld65 (cc65 toolchain) on 6502; see README.md "Build" section for
  the one-line `make clean && make` invocation
- Multi-object build: 15 modules compiled individually per `src/c64.cfg`

### Notes on scope

- Fixed-base scalar multiplication only. Variable-base `k * P` is not yet
  implemented, which blocks ECDH and ECDSA-verify. Planned for a future
  MINOR bump.
- Not re-entrant. Library calls must be serialized; see API.md §4 for the
  calling contract.
- Consumer programs must accommodate the library's fixed C64 data addresses,
  ZP slots, and REU bank assignments — see API.md §8.3 for the memory map.

### Wave history preceding v0.1.0

- **Wave 4** (landed): width-5 signed wNAF, carry-prop INC fusion (4b),
  deferred-doubling fp_sqr (4e)
- **Wave 4c** (reverted): subtractive Karatsuba at N=32 — see CLAUDE.md
  "Negative findings"
- **Wave 4d** (reverted): CMO98 relative Jacobian doubling for P-256 — see
  CLAUDE.md
- **Wave 5a / 5b** (landed): Lim-Lee h=4 fixed-base comb for P-256 / P-384
- **Wave 5c** (reverted): Meloni / Fay analysis for P-384 — see CLAUDE.md
- **Wave 7a** (landed): Lim-Lee h=8 upgrade (256-entry REU-resident table),
  −48% P-256 / −50% P-384 on scalar_mul vs wNAF-5 baseline
- **Wave 7b** (landed and documented): persistent REU DMA descriptor state,
  <1% per-row DMA overhead inside fp_mul
- **Wave 8a** (reverted): mixed-add audit (moot — already landed),
  fp_add/sub unroll, `beq mul_src2_buf=0` fast-path removal. Reverted after
  A/B diagnostic showed the `beq` was load-bearing for sparse Jacobian
  intermediates. See CLAUDE.md "Negative findings" and .research/wave8a.txt.

### Cumulative scalar_mul performance vs wNAF-5 baseline

| Curve | Baseline (wNAF-5) | v0.1.0 (h=8 comb) | Speedup |
|---|---:|---:|---:|
| P-256 | ~91.9 M cycles | 46.7 M cycles | 1.97× |
| P-384 | ~270.6 M cycles | 131.4 M cycles | 2.06× |

[0.18.0]: https://github.com/JC-000/c64-nist-curves/releases/tag/v0.18.0
[0.17.0]: https://github.com/JC-000/c64-nist-curves/releases/tag/v0.17.0
[0.16.0]: https://github.com/JC-000/c64-nist-curves/releases/tag/v0.16.0
[0.15.0]: https://github.com/JC-000/c64-nist-curves/releases/tag/v0.15.0
[0.14.0]: https://github.com/JC-000/c64-nist-curves/releases/tag/v0.14.0
[0.13.0]: https://github.com/JC-000/c64-nist-curves/releases/tag/v0.13.0
[0.12.0]: https://github.com/JC-000/c64-nist-curves/releases/tag/v0.12.0
[0.11.2]: https://github.com/JC-000/c64-nist-curves/releases/tag/v0.11.2
[0.11.1]: https://github.com/JC-000/c64-nist-curves/releases/tag/v0.11.1
[0.11.0]: https://github.com/JC-000/c64-nist-curves/releases/tag/v0.11.0
[0.10.2]: https://github.com/JC-000/c64-nist-curves/releases/tag/v0.10.2
[0.10.1]: https://github.com/JC-000/c64-nist-curves/releases/tag/v0.10.1
[0.10.0]: https://github.com/JC-000/c64-nist-curves/releases/tag/v0.10.0
[0.9.1]: https://github.com/JC-000/c64-nist-curves/releases/tag/v0.9.1
[0.9.0]: https://github.com/JC-000/c64-nist-curves/releases/tag/v0.9.0
[0.8.0]: https://github.com/JC-000/c64-nist-curves/releases/tag/v0.8.0
[0.7.0]: https://github.com/JC-000/c64-nist-curves/releases/tag/v0.7.0
[0.6.0]: https://github.com/JC-000/c64-nist-curves/releases/tag/v0.6.0
[0.5.0]: https://github.com/JC-000/c64-nist-curves/releases/tag/v0.5.0
[0.4.0]: https://github.com/JC-000/c64-nist-curves/releases/tag/v0.4.0
[0.3.0]: https://github.com/JC-000/c64-nist-curves/releases/tag/v0.3.0
[0.2.0]: https://github.com/JC-000/c64-nist-curves/releases/tag/v0.2.0
[0.1.0]: https://github.com/JC-000/c64-nist-curves/releases/tag/v0.1.0
