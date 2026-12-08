# c64-nist-curves v0.17.0

P-256 and P-384 elliptic curve arithmetic for the Commodore 64.

**MINOR, breaking.** `LIB_NISTCURVES_ABI_VERSION` **5 → 6**.

SHA-384 moved to the sibling library
[c64-sha2](https://github.com/JC-000/c64-sha2). This library no longer contains
a hash. No P-256 or P-384 arithmetic changed.

Conformant through c64-lib-contract SPEC v1.3.1, with no disclosed exceptions.

---

## What you need to change

**If you gate on the ABI counter,** update the assert to 6 (hash-only users: see
below).

```
.assert LIB_NISTCURVES_ABI_VERSION = 6, lderror, "..."
```

**If you do no SHA-384 through this library**, that is all. No SHA library is
needed to link `ecdsa_verify_256` or `ecdsa_verify_384`.

**If you call `ecdsa_verify_with_message_384` or `sha384_*`:**

| Was | Now |
|---|---|
| `nistcurves-p384-sha384.a` | c64-sha2's `sha2-sha512.a` (fast) or `sha2-sha512-compact.a` (small) |
| `nistcurves.a`, `-onchip`, `-app-owned`, `-p384-curve[-onchip]` | the same archive, followed on the link line by `sha2-sha512.a`, `sha2-sha512-compact.a` or `sha2.a` |
| `sha_src`, `sha_len` | `sha2_src`, `sha2_len` |
| `sha384_init` / `_update` / `_final` / `_digest` | same names, exported by c64-sha2 |
| `LIB_NISTCURVES_SHA384_UPDATE_MAX` | `LIB_SHA2_UPDATE_MAX` |
| segments `LIB_NISTCURVES_SHA384_*` | `LIB_SHA2_SHA512_*` |

1. Use c64-sha2 v0.1.1, the version this release is tested with.
2. Take `nistcurves-p384-sha384.a` off your link line. Nothing reliably catches
   it if you forget (see the next section).
3. Run `make clean` in this library after moving your pin. An incremental build
   leaves the old archive in `build/lib/`.
4. Keep zero page `$80`-`$87` free. This is a new claim: v0.16.0 used `$04`-`$0B`.
   To move the slots, pass `sha2_src`, `sha2_len`, `sha2_kptr` and `sha2_wptr` in
   `CONTRACT_ZP_DEFINES` when you build **c64-sha2**. A `-D sha_src=...` still
   passed to this library is ignored without a message.
5. The default slots are in BASIC's area. A program that returns to BASIC after
   hashing must restore them first.
6. If you use `nistcurves.inc`, import the `sha384_*` names and `sha2_src` /
   `sha2_len` yourself. The header no longer declares any SHA name.

**If you linked only `nistcurves-p384-sha384.a`,** you no longer need this
library. Drop `nistcurves.inc`, `-D LIB_SHA384_ONLY` and the `LIB_NISTCURVES_*`
asserts, and gate on `LIB_SHA2_ABI_VERSION` (1 in c64-sha2 v0.1.1) instead.

`CHANGELOG.md` has the complete table. `API.md` §5.4 and §8.4.1 describe the
new link.

## Why it matters if you stay on v0.16.0

v0.16.0 and c64-sha2 both export `sha384_*`. Linking both usually succeeds
without a diagnostic, and the program may then hash the wrong memory, because
the two libraries read their input pointer from different zero-page slots.

v0.17.0's own archives no longer clash. An old `nistcurves-p384-sha384.a` left on
the link line still can, so remove it wherever it is. These cases link without
an error and hash the wrong memory:

- **Your code still sets `sha_src` / `sha_len`,** and the old archive is first on
  the line or after c64-sha2. Without the old archive, the same mistake is an
  `Unresolved external` error.
- **Your code calls `sha384_*` directly,** not through the message wrapper, the
  old archive is ahead of c64-sha2, and your linker config still maps the
  `LIB_NISTCURVES_SHA384_*` segments. This happens even if you renamed the slots.

Only one order is refused: the old archive between this library's archive and
c64-sha2, in a program that calls the message wrapper. That link fails with
`Duplicate external identifier: 'sha384_digest'`.

## Size

| | v0.16.0 | v0.17.0 |
|---|---:|---:|
| Archives shipped | 12 | 11 |
| `RESIDENT_BYTES`, full archives | 27400 | 18250 |
| `RESIDENT_BYTES`, `p384-curve` | 17800 | 8500 |
| Zero page, full archives | 27 B | 19 B |
| Zero page, `p384-curve` | 23 B | 15 B |
| Default test PRG (c64-sha2 linked in) | 37743 B | 37504 B |

The v0.17.0 archive figures exclude c64-sha2, which a program using the message
wrapper links as well. The figures of the other archives are unchanged.

## Also in this release

- **Building the test PRGs needs a submodule.** Run
  `git submodule update --init` before `make`. Every `make lib*` target builds
  without it.
- **Shipped header and example cfg:** stale line citations and a false
  instruction about `LIB_NISTCURVES_REU_BANKS_USED` are corrected (issue #192).
- **Ultimate bench tools:** the default speed sweep no longer crashes partway
  on a speed the device does not have, and `bench_ecdsa_u64.py` and
  `diag_verify384_turbo.py` no longer report per-call times too short by a
  factor of the clock speed. Cycle figures were not affected.
- **Test PRG:** its BASIC stub entered 3 bytes late, so BASIC ROM was never
  banked out. This is in the test driver, which no archive contains.
- **`make check-inc-deps` and `make check-archives`** now test the `make` that
  invoked them, on both GNU Make 3.81 and 4.x.
- **README:** C64 Ultimate results at every CPU speed, and a corrected
  wall-clock column in the U64E ECDSA table.

## Verification

Default PRG, 37504 B:
`27f493b60c05d18aa637ca67be7f5455aad9f7aff4894d7e5de2dfc0c511935d`

The VICE suites ran on these exact PRG bytes before the version bump, which
does not change them:

| Suite | Result |
|---|---|
| `test_ecdsa_verify.py`: default, with a zero-length message | 44/44 |
| `test_ecdsa_verify.py`: nocomb / onchip PRG | 43/43 each |
| `test_ecdsa_adversarial.py --strict` | 92 passed, 0 failed |
| `test_prims_adversarial.py --strict` | 291 passed, 0 failed |
| `test_fp256.py` / `test_points256.py` | 479/479, 41/41 |
| `test_fp384.py` / `test_points384.py` | 481/481, 41/41 |

**Not run for this release:** anything on hardware with c64-sha2 linked in.
64 MHz REU settle timing remains unbracketed.

## Tarball

**Tarball:** `c64-nist-curves-v0.17.0.tar.gz`
**Checksum:** published as the `.sha256` release asset and in the GitHub Release
body, not here, because these notes ship inside the tarball (issue #147).
Verify a download with
`shasum -a 256 -c c64-nist-curves-v0.17.0.tar.gz.sha256`.

The tarball does not contain c64-sha2. To build the test PRGs from it, clone
c64-sha2 v0.1.1 into `libs/sha2`.
