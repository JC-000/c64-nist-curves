.setcpu "6502"

; =============================================================================
; zp_config.s - zero-page allocation for c64-nist-curves math library.
;
; Consumers integrating this library can edit the addresses below to
; avoid collisions with their host program's ZP usage. The library source
; refers to these locations only by symbolic name, so moving an address
; here is sufficient to relocate a slot.
;
; proc_port ($01, hardware-fixed 6510 I/O port) is NOT a library slot.
; ROM banking around REU access is the driving consumer's responsibility
; (see main.s / API.md §3 step 1); no archived library object references
; it (issue #90).
;
; Movable: everything below. Pick any free zero-page bytes; the slots do
; not need to remain contiguous. Full-library (default-profile) usage is
; 19 bytes across 12 slots; minimal archives use fewer -- see the
; per-variant `.exportzp` block below and API.md §8.4. Slots:
;
;   fp_src1/fp_src2/fp_dst/fp_misc : four 2-byte pointers (8 bytes total)
;   fp_carry/fp_mul_i/fp_mul_j : three 1-byte scratch (3 bytes)
;   ec_scalar_ptr  : 2-byte pointer to the scalar currently being processed
;   nistcurves_zp_tmp1/nistcurves_zp_tmp2  : two 1-byte temps
;   nistcurves_zp_ptr1/nistcurves_zp_ptr2  : two 2-byte general-purpose
;                                            pointers (4 bytes)
;
; The SHA-384 input slots are c64-sha2's `sha2_src` / `sha2_len`, defined in
; that library. This one claims no zero page for hashing.
;
; The deprecated bare `zp_tmp1` / `zp_tmp2` / `zp_ptr1` / `zp_ptr2` aliases
; of the four general-purpose slots do NOT live here: SPEC 1.2.0 §6.1
; (member isolation) forbids a displaceable name sharing a translation unit
; with importable symbols that are not its own prefixed counterparts, and
; the slots below are exactly that. They moved to
; `src/zp_aliases.s` -- still archived, so no §6.5 window is owed -- where
; each is an `.importzp` of its canonical slot re-exported bare, and so
; cannot drift from the address defined here. Issue #154, ruled upstream at
; SPEC v1.2.2 (c64-lib-contract#188).
;
; Layout mirrors c64-x25519's. It OVERLAPS BASIC's zero page, incl. TXTTAB/VARTAB ($2C/$2D):
; before returning to BASIC restore $2B-$2E, or relocate fp_mul_i/_j (API.md §4).
; =============================================================================

.segment "ZEROPAGE"

; --- General-purpose pointers / temps ---
.ifndef nistcurves_zp_tmp1
  nistcurves_zp_tmp1  = $02                        ; temp byte
.endif
.ifndef nistcurves_zp_tmp2
  nistcurves_zp_tmp2  = $03                        ; temp byte
.endif
.ifndef nistcurves_zp_ptr1
  nistcurves_zp_ptr1  = $fb                        ; 2-byte pointer
.endif
.ifndef nistcurves_zp_ptr2
  nistcurves_zp_ptr2  = $fd                        ; 2-byte pointer
.endif

; --- Field arithmetic working variables (shared by P-256 and P-384) ---
.ifndef fp_src1
  fp_src1  = $22                        ; 2-byte pointer to operand 1
.endif
.ifndef fp_src2
  fp_src2  = $24                        ; 2-byte pointer to operand 2
.endif
.ifndef fp_dst
  fp_dst  = $26                         ; 2-byte pointer to destination
.endif
.ifndef fp_misc
  fp_misc  = $28                        ; 2-byte misc pointer (modulus)
.endif
.ifndef fp_carry
  fp_carry  = $2a                       ; carry/borrow byte
.endif
.ifndef fp_mul_i
  fp_mul_i  = $2c                       ; multiply outer index
.endif
.ifndef fp_mul_j
  fp_mul_j  = $2d                       ; multiply inner index
.endif

; --- Scalar multiplication working variables ---
.ifndef ec_scalar_ptr
  ec_scalar_ptr  = $3b                  ; ZP pointer to 32-byte scalar k
.endif

; --- Legacy bare names are not override knobs ---
; `-D zp_tmp1=<addr>` must fail: the slot is nistcurves_zp_tmp1, and a silently
; ignored override leaves the library on the default address. Defining the
; bare name here (NOT exporting it) makes that -D collide:
; "Symbol 'zp_tmp1' is already defined".
zp_tmp1 = nistcurves_zp_tmp1
zp_tmp2 = nistcurves_zp_tmp2
zp_ptr1 = nistcurves_zp_ptr1
zp_ptr2 = nistcurves_zp_ptr2

; --- Claimed slots must stay in zero page and must not overlap ---
; $00/$01 are the 6510 port, and a 2-byte pointer at $FF has its high byte at
; $00.
; Only the slots an arm claims (exports, below) are compared: a slot no object
; in that archive uses is free for the consumer to reuse.
.macro zp_apart n1, s1, n2, s2
  .assert (n1 + s1 <= n2) .or (n2 + s2 <= n1), error, .concat("ZP slots overlap: ", .string(n1), " and ", .string(n2))
.endmacro
; One slot against every slot listed after it.
.macro zp_one n1,s1, n2,s2, n3,s3, n4,s4, n5,s5, n6,s6, n7,s7, n8,s8, n9,s9, n10,s10, n11,s11, n12,s12
  .ifnblank n2
    zp_apart n1,s1, n2,s2
    zp_one n1,s1, n3,s3, n4,s4, n5,s5, n6,s6, n7,s7, n8,s8, n9,s9, n10,s10, n11,s11, n12,s12
  .endif
.endmacro
; Every slot of the list in range, and every pair apart.
.macro zp_disjoint n1,s1, n2,s2, n3,s3, n4,s4, n5,s5, n6,s6, n7,s7, n8,s8, n9,s9, n10,s10, n11,s11, n12,s12
  .ifnblank n1
    .assert (n1 >= $02) .and (n1 + s1 <= $100), error, .concat("ZP slot outside $02..$FF: ", .string(n1))
    zp_one n1,s1, n2,s2, n3,s3, n4,s4, n5,s5, n6,s6, n7,s7, n8,s8, n9,s9, n10,s10, n11,s11, n12,s12
    zp_disjoint n2,s2, n3,s3, n4,s4, n5,s5, n6,s6, n7,s7, n8,s8, n9,s9, n10,s10, n11,s11, n12,s12
  .endif
.endmacro

; --- Exports ---
; Each archive exports only the slots its own objects `.importzp`
; (issues #88 / #90). Over-claiming is NOT harmless on this machine: on a C64
; with BASIC and KERNAL live the genuinely free zero-page bytes number in the
; low tens, so a claim above the real need can make a consumer's collision
; check reject an integration that would have fit. Per variant:
;
;   LIB_P256_VERIFY_ONLY / LIB_P384_VERIFY_ONLY / LIB_P384_CURVE_ONLY --
;     the field/point layer plus the ecdsa*_nocomb verifier: 9 slots, 15
;     bytes. None ships the Lim-Lee comb objects -- which are the only
;     archived users of nistcurves_zp_ptr1 (anchor copy in ec_precompute_*)
;     and nistcurves_zp_tmp1/_tmp2 (sm384w_calc_reu_offset). The three switches stay
;     separate even though they select the same arm today: the variants'
;     ZP need is not guaranteed to stay identical,
;     and splitting a shared switch retroactively would break every
;     consumer that had already adopted it.
;   LIB_P256_COMB_ONLY (issue #117) -- the P-256 verify set plus the
;     Lim-Lee comb objects and the comb-fast ecdsa256.o: those 9 slots
;     plus nistcurves_zp_ptr1 (the anchor-copy pointer in
;     ec_precompute_256): 10 slots, 17 bytes. NOT the two tmp slots --
;     measured via od65 --dump-imports, the only archived user of those
;     two is the P-384 comb's sm384w_calc_reu_offset, which this
;     P-256-only variant does not ship.
;
; None of these depend on FP_ONCHIP_MUL: the profile changes which REU
; registers the field layer touches, not which ZP scratch it uses, so one
; zp_config object per variant serves both that variant's archives.
;
; The slot DEFINITIONS above stay unconditional -- they are inert
; equates, cost nothing, and keep this file single-source. Only the
; export surface narrows, which is what a consumer's collision check
; and the §5 ZP_USAGE_BYTES equate are computed from.
;
; NO BARE `zp_*` NAME IS EXPORTED FROM THIS FILE (issue #154). The bare
; aliases live in `src/zp_aliases.s`, whose arms mirror the ones below
; one-for-one; keep the two in step when adding a variant. `.exportzp`ing
; a bare name here would re-open the §6.1 defect: this member exports
; importable slots, so a consumer importing `fp_src1` would pull
; every bare name along with it.
.if .defined(LIB_P256_VERIFY_ONLY) .or .defined(LIB_P384_VERIFY_ONLY) .or .defined(LIB_P384_CURVE_ONLY)
  .exportzp fp_src1, fp_src2, fp_dst, fp_misc, fp_carry, fp_mul_i, fp_mul_j
  .exportzp ec_scalar_ptr, nistcurves_zp_ptr2
  zp_disjoint fp_src1,2, fp_src2,2, fp_dst,2, fp_misc,2, fp_carry,1, fp_mul_i,1, fp_mul_j,1, ec_scalar_ptr,2, nistcurves_zp_ptr2,2
.elseif .defined(LIB_P256_COMB_ONLY)
  .exportzp fp_src1, fp_src2, fp_dst, fp_misc, fp_carry, fp_mul_i, fp_mul_j
  .exportzp ec_scalar_ptr, nistcurves_zp_ptr1, nistcurves_zp_ptr2
  zp_disjoint fp_src1,2, fp_src2,2, fp_dst,2, fp_misc,2, fp_carry,1, fp_mul_i,1, fp_mul_j,1, ec_scalar_ptr,2, nistcurves_zp_ptr1,2, nistcurves_zp_ptr2,2
.else
  .exportzp nistcurves_zp_tmp1, nistcurves_zp_tmp2
  .exportzp nistcurves_zp_ptr1, nistcurves_zp_ptr2
  .exportzp fp_src1, fp_src2, fp_dst, fp_misc, fp_carry, fp_mul_i, fp_mul_j
  .exportzp ec_scalar_ptr
  zp_disjoint fp_src1,2, fp_src2,2, fp_dst,2, fp_misc,2, fp_carry,1, fp_mul_i,1, fp_mul_j,1, ec_scalar_ptr,2, nistcurves_zp_tmp1,1, nistcurves_zp_tmp2,1, nistcurves_zp_ptr1,2, nistcurves_zp_ptr2,2
.endif
