# c64-nist-curves v0.18.0

P-256 and P-384 elliptic curve arithmetic for the Commodore 64.

**MINOR.** Faster P-256 and P-384. `LIB_NISTCURVES_ABI_VERSION` stays **6**: no
export was added or removed.

---

## What changed

- **`fp_sqr` (P-256) and `fp_sqr_384` load each multiply row once.** The
  separate diagonal pass is gone. No new RAM. This reaches every archive with
  that curve, in both profiles. Two diagonal REU row-fetch sites went with it,
  leaving 11 DMA execute sites.
- **The P-256 Solinas reduction is smaller** (`fp_mod_reduce256`):
  `LIB_NISTCURVES_P256_CODE` in `mod256.o` goes 4043 → 2958 B. This reaches
  every archive with P-256.
- **The `ECDSA_NO_COMB` verifiers of both curves run one joint (Shamir)
  double-and-add** over {G, Q, G+Q}, in place of two variable-base ladders and a
  J+J add. This reaches the six `*-verify*` and `*-curve*` archives. The comb
  variants are unchanged. No new RAM.
- **Placement knobs are now honoured or rejected** (see "What you need to
  check").
- **New checks:** `make check-knobs`, `make check-reu-probe` and
  `make check-negative`; new adversarial rows for the squaring, the P-256
  reduction and the joint ladder; a baseline/candidate compare mode in
  `tools/bench_ecdsa_u64.py`.

`CHANGELOG.md` has the full list, including build, `make dist`, test-tool and
`API.md` fixes.

## What you need to check

The ABI counter did not move, so an assert on
`LIB_NISTCURVES_ABI_VERSION = 6` stays as it is.

- **Caller-visible, no-comb verify only:** `ec_affine_x` / `_y`
  (`ec384_affine_x` / `_y`) are now preserved, and these variants no longer
  write `ec_scalar_ptr`.
- **A build with one of these knob values passed before and may now stop with
  an error:**
  - `LIB_NISTCURVES_REU_OFFSET_COMB_P256` is now honoured; before, the P-256
    comb table stayed at `$0000` whatever it said.
  - `LIB_NISTCURVES_REU_OFFSET_COMB_P256` / `_P384` must be page-aligned, keep
    the table inside its bank (P-256 at most `$C000`, P-384 at most `$A000`)
    and not overlap each other.
  - A comb bank that overlaps the multiply-table banks fails the link of a
    DMA-profile program that links a comb.
  - `LIB_SHARED_REU_MUL_STAGE_HI` without `_LO`, and staging pages that overlap
    the `sqtab` window, are rejected.
  - `-D zp_tmp1=`, `zp_tmp2=`, `zp_ptr1=`, `zp_ptr2=` are rejected (they were
    ignored). The override names are `nistcurves_zp_*`.
  - Zero-page overrides that leave `$02`-`$FF`, or make two slots of one
    archive overlap, are rejected.
- **`cfg/nistcurves-example.cfg`:** the `ZP` memory area is now `$3D`-`$7F`
  (it was `$02`-`$FF`). If you copied the old file, copy the new area.
- **`nistcurves.inc`** now declares `ec_mulp_384`, `ec_sqrp_384` and
  `fp_chk_one_384`, which the archives already exported.
- **Declared sizes moved**, some of them up; see below if you size a region or
  assert on them.
- **The test PRGs are no longer byte-identical to v0.17.0's.**

## Measured on hardware

Ultimate 64 Elite, firmware 3.15a, at 48 MHz. Baseline is master `141aea2`
(PRGs the size of v0.17.0's), candidate the PRGs of this release's code; each
run is baseline, candidate, baseline in one bench invocation, repeated twice
with agreeing results (every row below FASTER both times, wall deltas within
1.4 points of each other). A calibration run with one PRG (the onchip no-comb
candidate) on both sides read a spread of at most 0.38 % and wall deltas of
−1.47 % to +0.21 %.

**64 MHz on the C64 Ultimate was not measured for this release**, and the REU
settle at 64 MHz remains unbracketed.

Cells are wall seconds, baseline → candidate (wall delta), from the first
repeat; baseline is the mean of its two baseline runs, rounded half up.

| Routine | default | onchip | no-comb | onchip no-comb |
|---|---|---|---|---|
| `ecdsa_verify_256` | 31.52 → 23.76 (−24.62%) | 15.64 → 10.99 (−29.69%) | 55.88 → 25.40 (−54.54%) | 27.68 → 11.67 (−57.83%) |
| `ecdsa_verify_384` | 76.33 → 58.88 (−22.85%) | 51.38 → 35.68 (−30.54%) | 129.86 → 59.47 (−54.20%) | 87.12 → 36.46 (−58.15%) |
| `ec_scalar_mul_var` | 27.69 → 20.74 (−25.10%) | 13.63 → 9.52 (−30.11%) | 27.41 → 20.76 (−24.24%) | 13.60 → 9.55 (−29.75%) |
| `ec_scalar_mul_var_384` | 65.79 → 50.70 (−22.93%) | 44.09 → 30.65 (−30.49%) | 65.75 → 50.60 (−23.04%) | 44.18 → 30.68 (−30.55%) |
| `ecdsa_verify_with_msg_384` | 76.41 → 59.00 (−22.78%) | 51.26 → 35.62 (−30.51%) | 129.74 → 59.65 (−54.02%) | 87.16 → 36.40 (−58.24%) |

## Size per archive

### Declared (`lib_manifest`), v0.17.0 → v0.18.0

| Archive | `RESIDENT_BYTES` | `COLD_BYTES` |
|---|---:|---:|
| `nistcurves.a` | 18250 → 17050 | 1840 → 1850 |
| `nistcurves-onchip.a` | 18250 → 17050 | 1650 → 1650 |
| `nistcurves-app-owned.a` | 18250 → 17050 | 1840 → 1850 |
| `nistcurves-p256-comb.a` | 9300 → 8300 | 1050 → 1060 |
| `nistcurves-p256-comb-onchip.a` | 9300 → 8300 | 870 → 870 |
| `nistcurves-p256-verify.a` | 8800 → 7800 | 430 → 440 |
| `nistcurves-p256-verify-onchip.a` | 8800 → 7800 | 250 → 250 |
| `nistcurves-p384-verify.a` | 8450 → 8500 | 430 → 440 |
| `nistcurves-p384-verify-onchip.a` | 8450 → 8500 | 250 → 250 |
| `nistcurves-p384-curve.a` | 8500 → 8550 | 430 → 440 |
| `nistcurves-p384-curve-onchip.a` | 8500 → 8550 | 250 → 250 |

The P-384 minimal archives' declared `RESIDENT_BYTES` went **up** by 50 B.

### Measured code + rodata (`make check-archives`)

| Archive | v0.17.0 total | v0.18.0 resident | v0.18.0 cold | v0.18.0 total |
|---|---:|---:|---:|---:|
| `nistcurves.a` | 19826 | 16855 | 1844 | 18699 |
| `nistcurves-onchip.a` | 19646 | 17037 | 1566 | 18603 |
| `nistcurves-app-owned.a` | 19388 | 16855 | 1406 | 18261 |
| `nistcurves-p256-comb.a` | 10208 | 8048 | 1054 | 9102 |
| `nistcurves-p256-comb-onchip.a` | 10072 | 8232 | 776 | 9008 |
| `nistcurves-p256-verify.a` | 9075 | 7571 | 438 | 8009 |
| `nistcurves-p256-verify-onchip.a` | 8939 | 7755 | 160 | 7915 |
| `nistcurves-p384-verify.a` | 8735 | 8307 | 438 | 8745 |
| `nistcurves-p384-verify-onchip.a` | 8599 | 8491 | 160 | 8651 |
| `nistcurves-p384-curve.a` | 8784 | 8356 | 438 | 8794 |
| `nistcurves-p384-curve-onchip.a` | 8648 | 8540 | 160 | 8700 |

These are code and rodata only; BSS, the DMA landing pages and `sqtab` are
extra (`API.md` §8.4).

## REU banks per archive

Unchanged from v0.17.0. `REU_BANKS_USED` is a bit mask: `$03` is banks 0-1 (the
multiply tables), `$04` is bank 2 (the comb tables).

| Archive | `REU_BANKS_USED` | Bank-2 comb tables claimed |
|---|---|---|
| `nistcurves.a` | `$07` | P-256 and P-384 |
| `nistcurves-onchip.a` | `$04` | P-256 and P-384 |
| `nistcurves-app-owned.a` | `$07` | P-256 and P-384 |
| `nistcurves-p256-comb.a` | `$07` | P-256 |
| `nistcurves-p256-comb-onchip.a` | `$04` | P-256 |
| `nistcurves-p256-verify.a` | `$03` | none |
| `nistcurves-p256-verify-onchip.a` | `$00` | none |
| `nistcurves-p384-verify.a` | `$03` | none |
| `nistcurves-p384-verify-onchip.a` | `$00` | none |
| `nistcurves-p384-curve.a` | `$03` | none |
| `nistcurves-p384-curve-onchip.a` | `$00` | none |

By default the P-256 comb table (16 KB) is at bank 2 `$0000..$3FFF` and the
P-384 table (24 KB) at `$4000..$9FFF`.

## Verification

Test PRGs built from this release:

| PRG | Size | SHA256 |
|---|---:|---|
| default | 36480 B | `d3bdbed5e35835ae53c2143dff03fe3fbcdf55f5cdf7069460796e7b085965b8` |
| no-comb | 36480 B | `dc4a529396f291537aa2d72f3587e3bb670929c87b41f4f98afb70184eacc7fa` |
| onchip | 36480 B | `193613f42060cbe4b99559e694f17f17a02abeef56f9d8668388e8575f9051f0` |
| onchip no-comb | 36736 B | `2b1e0f17834118bcb3d1a88c22601ece2db1ebb4da3dc0c7f1ce8167c2059daa` |

The version bump changes none of these bytes. v0.17.0's PRGs were 37504 B.

## Tarball

**Tarball:** `c64-nist-curves-v0.18.0.tar.gz`
**Checksum:** published as the `.sha256` release asset and in the GitHub Release
body, not here, because these notes ship inside the tarball (issue #147).
Verify a download with
`shasum -a 256 -c c64-nist-curves-v0.18.0.tar.gz.sha256`.

The tarball does not contain c64-sha2. To build the test PRGs from it, clone
c64-sha2 v0.1.1 into `libs/sha2`.
