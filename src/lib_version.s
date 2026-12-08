.setcpu "6502"

; =============================================================================
; c64-nist-curves library version constants (c64-lib-contract SPEC §1)
;
; Consumers import these for link-time compatibility checks:
;
;   .import LIB_NISTCURVES_VERSION_MAJOR, LIB_NISTCURVES_VERSION_MINOR
;   .import LIB_NISTCURVES_VERSION_PATCH, LIB_NISTCURVES_ABI_VERSION
;
;   .assert (LIB_NISTCURVES_VERSION_MAJOR > 0) .or (LIB_NISTCURVES_VERSION_MINOR >= 16), lderror, "c64-nist-curves v0.16 or newer is required"
;   .assert LIB_NISTCURVES_ABI_VERSION = 6, lderror, "c64-nist-curves ABI v6 expected; rebuild consumer"
;
; Why `.assert`/`lderror` and not `.if`/`.error`: `.if` requires an
; assembly-time constant, but an `.import`ed symbol has no value until
; link -- ca65 rejects the `.if` form outright with "Error: Constant
; expression expected" rather than silently accepting or skipping it
; (c64-lib-contract issue #73). `.assert ..., lderror, ...` defers the
; check to ld65, which is the first stage that actually knows the
; imported constant's value. The trade: the guard now fires at LINK
; time instead of assemble time -- one step later in the build, but
; still strictly before any generated code runs, so a consumer that
; violates the requirement still finds out with the same immediacy
; a broken build implies, just not until `ld65` runs rather than at
; `ca65` on the guard's own translation unit.
;
; TU isolation (SPEC §1, required as of contract v0.7.0): this file
; exports the four version equates and NOTHING else -- no §5 aggregate
; manifest equates (those live in src/lib_manifest.s), no §8.4 precalc
; table equates (src/precalc_manifest.s), no code. ld65 pulls in whole
; object members, so if the deprecated bare names below shared a member
; with anything a consumer legitimately imports they would enter the link
; uninvited and collide even when the consumer never referenced them.
; Keep this file single-purpose.
;
; Versioning policy: semver 2.0.0 — https://semver.org/
;   MAJOR — incompatible API changes (symbol removals, calling convention)
;   MINOR — additive API changes (new exports, no removals/renames)
;   PATCH — bugfix or perf improvement with no API change
;   ABI   — bumped on any breaking export change. The load-bearing
;           breakage gate for consumers pinning to a specific ABI
;           generation.
;
;           NOTE on the value. SPEC §1/§7 describe this as "matching the
;           MAJOR component", but that reading cannot hold pre-1.0: §7
;           also states breaking changes ride MINOR bumps while the
;           contract is in v0.x, so MAJOR stays 0 across exactly the
;           breakage this gate exists to catch. Every sibling adopter
;           (c64-x25519, c64-ChaCha20-Poly1305, c64-polyval) treats it as
;           an independent generation counter starting at 1, and SPEC §7's
;           own worked example gates on `!= 1`. This library shipped 0
;           from v0.3.0 through v0.8.0 — the outlier — which left the gate
;           silent on the v0.9.0 export removals. Bumped to 1 at v0.9.0.
;
; The library is currently in the v0.x pre-stable series. Per SPEC §7,
; breaking changes ride MINOR bumps while pre-1.0, so a MINOR bump CAN
; remove or rename exported symbols — v0.9.0 removed 17. Watch
; LIB_NISTCURVES_ABI_VERSION rather than assuming MINOR is always safe,
; and pin to a specific git tag rather than tracking the mainline branch.
; =============================================================================

; -----------------------------------------------------------------------------
; Library-prefixed forms (SPEC §1, canonical since contract v0.7.0)
; -----------------------------------------------------------------------------
; `NISTCURVES` is this library's UPPER_SNAKE_CASE `<X>` -- the same prefix
; used by the §5 aggregate equates in src/lib_manifest.s. The prefix is
; what makes these importable alongside a sibling library's manifest.
; -----------------------------------------------------------------------------
LIB_NISTCURVES_VERSION_MAJOR = 0
LIB_NISTCURVES_VERSION_MINOR = 16
LIB_NISTCURVES_VERSION_PATCH = 0
; ABI generation history (each step: what moved it, and why it is not MAJOR):
;
; 2 -> 3 (issue #148). `ec_scalar_mul` / `ec_scalar_mul_384` documented no
; carry and now return one: C=1 with a zeroed output when the evaluation ends
; at infinity having seeded from a table slot. SPEC v1.1.0 §7 -- the counter
; moves "when a consumer conforming to the previously documented contract can
; be broken by the change [...] most often when an existing entry point's
; actual return set gains a value, since exhaustive handling silently becomes
; non-exhaustive". That is exactly this case, and it is the third time the
; fleet has hit the clause. Per the same clause it is NOT thereby MAJOR and
; owes no deprecation cycle: a return set has no side-by-side form.
;
; 3 -> 4 (issue #153). `reu_fetch_mul_row` now takes the row index in A, as
; SPEC §8.2 had always documented; it used to ignore A and fetch whatever
; `nistcurves_mul_cached_a` held. A consumer following the documented contract
; was already broken and is fixed by this, so it is not a §7 "changed calling
; convention" MAJOR; the counter still moves because a consumer that had
; reverse-engineered the cached-byte behaviour DOES break.
;
; 4 -> 5 (v0.16.0). The deprecated bare `sqtab_lo` / `sqtab_hi` exports are
; removed (src/sqtab_aliases.s deleted). SPEC §8.1: they "MUST NOT be exported
; either"; they were a gated §6.5-window item from v0.10.0 through v0.15.0. A
; removed symbol is the textbook counter event (§1: "a removed or renamed
; symbol"), and the export had been documented as present for the window, so
; a consumer importing it conformed to our documented contract and now breaks
; at link. §7's MAJOR bullet makes a removed symbol a MAJOR-class change; at
; 0.y.z we read the MINOR position as the breaking one (the semver pre-1.0
; reading this file's versioning policy states, and which §1's "a library may
; break its surface on a MINOR bump while pre-1.0" describes), and §7's
; one-MINOR deprecation cycle had run since v0.10.0. So it shipped on a MINOR,
; NOT "at the next MAJOR" as this file and the CHANGELOG had promised; the
; CHANGELOG entry owns that change of plan.
; 4 -> 5 removes: sqtab_hi sqtab_lo
;
; 5 -> 6 (c64-sha2 v0.1.0) SHA-384 moved out to the sibling library c64-sha2.
; src/sha384.s, src/data_sha.s and the nistcurves-p384-sha384.a archive are
; gone, and with them the sha384_* / sha_* exports, the sha_* zero-page slots,
; LIB_NISTCURVES_SHA384_UPDATE_MAX and the two sha384 §8.4 rows.
; ecdsa_verify_with_message_384 stays, but its consumer now links a c64-sha2
; archive and passes the message in sha2_src / sha2_len. Breaking, and carried
; on a MINOR because MAJOR is 0 (SPEC §7).
; 5 -> 6 removes: sha384_digest sha384_final sha384_init sha384_update
; 5 -> 6 removes: sha_src sha_len sha_w_ptr sha_w_ptr2
; 5 -> 6 removes: sha_abcdefgh sha_block_buf sha_block_len sha_scratch sha_state
; 5 -> 6 removes: sha_t sha_total_len sha_w
; 5 -> 6 removes: LIB_NISTCURVES_SHA384_UPDATE_MAX
; 5 -> 6 removes: LIB_NISTCURVES_PRECALC_sha384_k_SIZE LIB_PRECALC_sha384_k_SIZE
; 5 -> 6 removes: LIB_NISTCURVES_PRECALC_sha384_k_REGION LIB_PRECALC_sha384_k_REGION
; 5 -> 6 removes: LIB_NISTCURVES_PRECALC_sha384_k_SHARED LIB_PRECALC_sha384_k_SHARED
; 5 -> 6 removes: LIB_NISTCURVES_PRECALC_sha384_rotr_lut_SIZE LIB_PRECALC_sha384_rotr_lut_SIZE
; 5 -> 6 removes: LIB_NISTCURVES_PRECALC_sha384_rotr_lut_REGION LIB_PRECALC_sha384_rotr_lut_REGION
; 5 -> 6 removes: LIB_NISTCURVES_PRECALC_sha384_rotr_lut_SHARED LIB_PRECALC_sha384_rotr_lut_SHARED
; The names below are gone only with the whole nistcurves-p384-sha384.a archive
; (the check counts per archive); every other archive still exports them.
; 5 -> 6 removes: LIB_NISTCURVES_VERSION_MAJOR LIB_NISTCURVES_VERSION_MINOR
; 5 -> 6 removes: LIB_NISTCURVES_VERSION_PATCH LIB_NISTCURVES_ABI_VERSION
; 5 -> 6 removes: LIB_VERSION_MAJOR LIB_VERSION_MINOR LIB_VERSION_PATCH LIB_ABI_VERSION
; 5 -> 6 removes: LIB_NISTCURVES_REU_BANKS_USED LIB_NISTCURVES_ZP_USAGE_BYTES
; 5 -> 6 removes: LIB_NISTCURVES_RESIDENT_BYTES LIB_NISTCURVES_COLD_BYTES
; 5 -> 6 removes: LIB_NISTCURVES_SHARED_PRIMITIVES LIB_NISTCURVES_SHARED_CONSUMES
;
; A `; k -> k+1 removes: <names>` line lists EXACTLY the exported names that
; step takes away. check-archives (abi_surface_check) fails on a name gone
; from the last release's surface that no step between that release's ABI and
; this one lists, and on a listed name that is not actually gone. Without the
; list, the first removal of a cycle moved the counter and every later one
; rode through on it (contract review of #183: deleting `vic_bg` passed).
;
; Bumped in the commit that causes it rather than at the release, so the
; source is never in a state where the surface has changed and the counter
; says otherwise. check-archives enforces that for removals, against the LAST
; RELEASE rather than against this source: abi_surface_check compares the
; built archives (default and LIB_NO_BARE_EXPORTS=1) with
; tools/abi_baseline.json, and a name gone from it fails unless the counter
; moved past the release's value AND a `; k -> k+1 removes:` line above lists
; it; abi_doc_binding_check binds every documented `.assert
; LIB_NISTCURVES_ABI_VERSION = N` to the built value. A §7 behaviour change
; with no removal (2 -> 3, 3 -> 4) is not machine-detectable: nothing fails
; if such a bump is forgotten, so it still rests on review.
LIB_NISTCURVES_ABI_VERSION   = 6

.export LIB_NISTCURVES_VERSION_MAJOR:abs
.export LIB_NISTCURVES_VERSION_MINOR:abs
.export LIB_NISTCURVES_VERSION_PATCH:abs
.export LIB_NISTCURVES_ABI_VERSION:abs


; -----------------------------------------------------------------------------
; Deprecated bare forms (SPEC §1; removal deferred by contract 1.0.0 to a future MAJOR)
; -----------------------------------------------------------------------------
; These names are identical across every adopter of the contract, so a
; consumer that links two sibling libraries and imports both manifests
; gets `ld65: Error: Duplicate external identifier` (lib-contract #43 --
; measured upstream between c64-x25519 v0.8.0 and c64-ChaCha20-Poly1305
; v0.6.0). They stay emitted BY DEFAULT so every existing single-library
; consumer keeps working unchanged; a consumer composing two or more
; libraries suppresses them build-wide with
;
;   ca65 -D LIB_NO_BARE_EXPORTS=1
;
; and imports the prefixed forms above instead -- which additionally lets
; a version guard name WHICH library is out of date rather than reporting
; one anonymous version.
;
; Aliased to the prefixed equates rather than restating the literals, so a
; release bump touches four lines instead of eight and the two forms
; cannot drift.
; -----------------------------------------------------------------------------
.ifndef LIB_NO_BARE_EXPORTS
    LIB_VERSION_MAJOR = LIB_NISTCURVES_VERSION_MAJOR
    LIB_VERSION_MINOR = LIB_NISTCURVES_VERSION_MINOR
    LIB_VERSION_PATCH = LIB_NISTCURVES_VERSION_PATCH
    LIB_ABI_VERSION   = LIB_NISTCURVES_ABI_VERSION

    .export LIB_VERSION_MAJOR:abs
    .export LIB_VERSION_MINOR:abs
    .export LIB_VERSION_PATCH:abs
    .export LIB_ABI_VERSION:abs
.endif
