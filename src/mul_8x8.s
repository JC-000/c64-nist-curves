.setcpu "6502"

; =============================================================================
; mul_8x8.s - Quarter-square 8x8->16 multiply + table init
;
; Quarter-square table: sqtab_lo/hi, 1024 bytes, derived from
;   LIB_SHARED_SQTAB_BASE per c64-lib-contract SPEC §8.1.
; Identity: a*b = floor((a+b)^2/4) - floor((a-b)^2/4)
;
; SPEC §8.1 placement contract: the consumer supplies the base via
;   `ca65 -D LIB_SHARED_SQTAB_BASE=0x<addr>` so multiple
;   sqtab-using libraries linked into the same PRG agree on one base.
;   The standalone library build defaults to $9c00 (page-aligned,
;   below BASIC ROM at $A000 which the library banks out anyway).
;   The .assert guards below catch misconfigurations at assemble
;   time. They cannot see code growth: the 2026-05-17 incident, where
;   code growth silently overlapped the previous $7800 base and
;   corrupted sqtab at boot, is now caught, for this library's own PRG,
;   by the link-time `__MAIN_LAST__ <= LIB_SHARED_SQTAB_BASE` assert in
;   src/main.s.
;
; The mul_8x8 body still uses SMC patching on the `lda sqtab_lo,x` /
;   `lda sqtab_hi,x` opcode hi bytes (the page-delta `$0200` is folded
;   into the SMC math below). ld65 can't rewrite those embedded
;   constants at link time, so the equate-with-default shape (rather
;   than a linker-managed segment) is the only mechanism that works
;   with SMC dispatch -- ratified in SPEC §8.1's "Placement contract".
; =============================================================================

; --- data imports (for reu_fetch_mul_row) ---
.import nistcurves_mul_cached_a

; --- constants imports (for reu_fetch_mul_row) ---
.import reu_reu_hi, reu_reu_bank, reu_command

; --- REU layout contract (SPEC §3) ---
; SPEC §3/§6.2 consumer override (issue #143). CONTRACT_DEFINES reaches
; EVERY TU, so under `-D LIB_NISTCURVES_REU_BANK_MUL=<v>` ca65 defines the symbol here too and an
; unconditional `.import` of the same name is "Symbol ... is already defined"
; -- i.e. the documented override does not assemble at all. Guarding makes
; both arms work: no override -> import reu_config.s's exported default;
; override -> use the -D value, which is the same value reu_config.s exports,
; because the one -D reaches both TUs. Same shape as src/nistcurves_sqtab_base.inc's
; "included, not imported" note.
.ifndef LIB_NISTCURVES_REU_BANK_MUL
.import LIB_NISTCURVES_REU_BANK_MUL
.endif

.segment "LIB_NISTCURVES_MUL_CODE"

; --- Quarter-square table base (SPEC §8.1) ---
; Consumer override via `ca65 -D LIB_SHARED_SQTAB_BASE=0x<addr>`.
; Default $9c00 was chosen on 2026-05-17 (see Known issues note) so the
; standalone library build links cleanly without an override.
.include "nistcurves_sqtab_base.inc"   ; single shared default (SPEC v0.10.2 §6.7 rule)

sqtab_lo        = LIB_SHARED_SQTAB_BASE             ; 512 B: lo bytes of floor(n^2/4)
sqtab_hi        = LIB_SHARED_SQTAB_BASE + $0200     ; 512 B: hi bytes of floor(n^2/4)

; SPEC §8.1 assemble-time guards:
;   - page-aligned base for cycle-stable `abs,x` indexing in CT mul_8x8
;   - exact $0200 lo->hi delta for the SMC dispatch below
.assert (LIB_SHARED_SQTAB_BASE & $00ff) = 0, error, "sqtab base must be page-aligned (SPEC §8.1)"
.assert sqtab_hi = sqtab_lo + $0200,        error, "sqtab_hi must follow sqtab_lo by $0200 (SPEC §8.1)"

; SPEC §8.1: sqtab_lo/sqtab_hi are canonical NAMES, but they "MUST NOT be
; exported either — they are source-level names each consuming TU derives".
; So they are local equates here and exported by NO TU in this library. They
; were exported, gated, from v0.10.0 (here) and from src/sqtab_aliases.s
; (issue #155), riding a §6.5 window until v0.16.0 removed them, ABI 4 -> 5;
; src/lib_version.s records why that was a MINOR. Every §8.1 adopter derives
; the same two names from the same base, so an export is a duplicate-
; identifier collision in any composed link, and no in-tree importer remains:
; src/main.s's sqtab-window guard asserts against LIB_SHARED_SQTAB_BASE.
; make check-archives fails an export of either name twice over:
; forbidden_export_source_scan on the source line, whatever conditional gates
; it, and forbidden_export_check on the built objects of every configuration
; it samples.
; Do not add an .export of either name, here or anywhere.
;
; What IS exported (v0.16.0) is the prefixed OUTPUT counterpart: the base this
; TU's code actually reads. That replaces the one thing the bare export gave a
; consumer, which was a way to learn where the archive put the table. Without
; it, a consumer deriving its own sqtab_lo from a different
; LIB_SHARED_SQTAB_BASE linked clean while its table and the library's reads
; were on different pages. src/nistcurves.inc asserts the consumer's base
; against it. Prefixed, so it collides with nothing. It is the §8.2 precedent
; (LIB_NISTCURVES_SHARED_REU_MUL_*, SPEC.md:389); §8.1 forbids only the
; unprefixed names. Exported exactly where code here reads the table:
;   - the sqtab_init body       (.ifndef SHARED_SQTAB_INIT)
;   - the ct_mul_8x8 body       (.ifndef SHARED_CT_MUL_8X8)
;   - og_common                 (.ifdef FP_ONCHIP_MUL)
; The fully-deferring app-owned arm has none of the three, so it publishes no
; base, rather than a number nothing in the archive reads. src/nistcurves.inc
; repeats this condition on its import; check-archives'
; sqtab_pin_deferral_check builds the deferral x onchip arms and fails if the
; two copies disagree, or if either drops an arm that reads the table. An equate adds no
; segment bytes, so no image or §5 figure moves.
.if (.not .defined(SHARED_SQTAB_INIT)) .or (.not .defined(SHARED_CT_MUL_8X8)) .or .defined(FP_ONCHIP_MUL)
LIB_NISTCURVES_SHARED_SQTAB_BASE = LIB_SHARED_SQTAB_BASE
.export LIB_NISTCURVES_SHARED_SQTAB_BASE: abs
.endif

; =============================================================================
; sqtab_init - Build quarter-square lookup table at sqtab_lo / sqtab_hi
;
; Computes floor(i^2/4) for i = 0..511 using recurrence i^2 = (i-1)^2 + 2i - 1
;
; Clobbers: A, X, Y
;
; SPEC §8.1 migration gate: when a consumer defines SHARED_SQTAB_INIT,
;   this body (and its scratch) is gated out so the consumer's canonical
;   `mul_tables_init` from a shared-primitives module owns the init.
;   Idempotent per SPEC §8.1.
; =============================================================================
.ifndef SHARED_SQTAB_INIT
.export sqtab_init
; SPEC §8.1: `mul_tables_init` is the CANONICAL init entry point, and §8.0's
; owner row requires an owner to export the primitive's init "per its §8.x
; clause". This build owns §8.1 -- lib_manifest.s sets bit $0001 in
; LIB_NISTCURVES_SHARED_PRIMITIVES in every archive built without
; SHARED_SQTAB_INIT (all but nistcurves-app-owned.a) -- but exported
; only the historical `sqtab_init` spelling through v0.12.0, so a co-linked
; sibling deferring its sqtab to us (`-D SHARED_SQTAB_INIT`, then
; `.import mul_tables_init`) got an unresolved external from a library whose
; own manifest said it was the provider. Invisible here: nothing in this tree
; imports the canonical name.
;
; Same shape and same remedy as the `reu_mul_tables_init` alias in src/reu_mul_init.s
; for §8.2; that one was added, this one was missed. Additive, so no ABI
; event -- `sqtab_init` keeps working for every existing caller.
.export mul_tables_init
mul_tables_init = sqtab_init
sqtab_init:
        lda #0
        sta sq_acc              ; accumulator = 0
        sta sq_acc+1
        sta sq_acc+2
        sta sq_i                ; index = 0
        sta sq_i+1

@loop:
        ; Compute f(i) = sq_acc >> 2 (divide by 4)
        lda sq_acc+2
        lsr
        sta sq_sh+2
        lda sq_acc+1
        ror
        sta sq_sh+1
        lda sq_acc
        ror
        sta sq_sh
        lsr sq_sh+2
        ror sq_sh+1
        ror sq_sh

        ; Store in table at index sq_i (0..511)
        ldx sq_i                ; low byte of index
        lda sq_i+1
        beq @pg0
        ; Page 1 (256..511)
        lda sq_sh
        sta sqtab_lo+256,x
        lda sq_sh+1
        sta sqtab_hi+256,x
        jmp @advance
@pg0:
        lda sq_sh
        sta sqtab_lo,x
        lda sq_sh+1
        sta sqtab_hi,x

@advance:
        ; sq_acc += 2*i + 1 (recurrence: (i+1)^2 = i^2 + 2i + 1)
        lda sq_i
        asl
        sta sq_ad
        lda sq_i+1
        rol
        sta sq_ad+1
        inc sq_ad
        bne :+
        inc sq_ad+1
:
        clc
        lda sq_acc
        adc sq_ad
        sta sq_acc
        lda sq_acc+1
        adc sq_ad+1
        sta sq_acc+1
        lda sq_acc+2
        adc #0
        sta sq_acc+2

        inc sq_i
        bne :+
        inc sq_i+1
:       lda sq_i+1
        cmp #2                  ; check if i reached 512 (0x200)
        beq @done
        jmp @loop
@done:  rts

; Temporaries for sqtab_init
sq_acc: .res 3, 0              ; 24-bit accumulator for i^2
sq_sh:  .res 3, 0              ; 24-bit shifted result (i^2 / 4)
sq_ad:  .res 2, 0              ; 16-bit addition term (2i+1)
sq_i:   .res 2, 0              ; 16-bit index counter (0..511)
.endif  ; .ifndef SHARED_SQTAB_INIT

; =============================================================================
; mul_8x8 / ct_mul_8x8 - Constant-time 8-bit x 8-bit -> 16-bit multiply
;
; SPEC §8.3 candidate (c64-lib-contract issue #14): the instruction
;   sequence below is the canonical `ct_mul_8x8` body from
;   c64-ChaCha20-Poly1305 v0.3.0 (src/lib/poly1305_lib.s), adopted
;   VERBATIM so the cross-adopter gate `tools/ct_mul_brute_check.py`
;   sees byte-identical opcodes (from `mul_8x8:` to `rts`) across
;   chacha / nist-curves / x25519. Do NOT locally edit the instruction
;   sequence -- any opcode change breaks the §8.3 byte-identity ratchet.
;   The previous register-entry adaptation (A=a, X=b with a tay/stx mul_b
;   preamble + Y-shuttle diff block) diverged in opcode bytes from chacha
;   on Axis A and has been replaced; `mul_8x8` is retained as a
;   back-compat alias of the canonical `ct_mul_8x8` entry.
;
; Entry: Y = b, and `a` SMC-baked into smc_sum_a_imm+1 / smc_diff_a_imm+1
;        by the caller. In c64-nist-curves `reu_mul_init` (src/reu_mul_init.s)
;        bakes `a` once per outer-a iteration and varies b in Y across the
;        inner b-loop -- exactly chacha's amortized shape. The other caller is
;        og_common (FP_ONCHIP_MUL), which bakes `a` once per generated row.
; Output: poly_prod_lo / poly_prod_hi = a * b (16-bit result).
;
; Uses identity: a*b = sqtab[a+b] - sqtab[|a-b|]
;
; CONSTANT-TIME PROPERTY (Issue #14): no data-dependent branches and no
;   data-dependent memory addresses. The |a-b| sign test is a branchless
;   sign-mask flip-and-negate; the sum-page dispatch is an SMC patch of
;   the two `lda abs,x` hi bytes (page-aligned base => fixed 4-cy `abs,x`
;   timing independent of the patched page). Total body is straight-line.
;
; In c64-nist-curves `mul_8x8` is called by `reu_mul_init` at boot
;   (65 536 calls, once) to build the REU multiply table, and, in the
;   FP_ONCHIP_MUL profile only, at run time by og_common (the diagonal product
;   a*a, once per row). Under the library's public-inputs-only rule no secret
;   reaches it on either path, so it has zero CT exposure here; the
;   canonical CT-clean body is adopted regardless to satisfy §8.3
;   byte-identity. In the default (DMA) profile no post-boot path calls it.
;   Migrating to the SMC-baked
;   convention removes the prior register-entry per-call entry-stash
;   (~8 cy/call vs the canonical body), a small net boot-time win amortized
;   over the outer-a bake -- lost in the warp-mode init noise either way.
;
; SPEC §8.3 migration gate: when a consumer defines SHARED_CT_MUL_8X8,
;   this body (and its scratch) is gated out so the consumer's canonical
;   `ct_mul_8x8` from a shared-primitives module owns the multiply. Mirrors
;   the §8.1 SHARED_SQTAB_INIT pattern.
;
; Clobbers: A, X, Y; ct_diff_raw / ct_sign_mask (local scratch); the four
;   SMC patch sites (smc_sum_a_imm, smc_diff_a_imm, smc_lo_addr, smc_hi_addr).
; =============================================================================
; poly_prod_lo/hi travel WITH the §8.3 gate (issue #123; this reverses the
; earlier "outside the gate" placement). They are the canonical body's
; 16-bit product output -- part of the caller-facing provider surface along
; with the two smc_*_a_imm bake sites -- and a deferring build's runtime
; callers (og_common's diagonal-product read under FP_ONCHIP_MUL) must read
; the cells the PROVIDER's body writes, not a private pair the deferred-out
; body would never touch. Both fleet providers export the pair today
; (c64-x25519 src/mul_8x8.s, c64-ChaCha20-Poly1305 poly1305_lib.s), and
; x25519's deferring arm already imports it; a SPEC PR enumerating the §8.3
; provider surface explicitly is in flight upstream.
;
; fp256.s/fp384.s do not reference the pair (their squaring scratch moved to
; data_p256.s / data_p384.s, issue #155). Sharing the provider's cells is
; harmless on this single-threaded, non-re-entrant library: they are the
; body's OUTPUT interface, not a private staging buffer.
;
; Consequence for the §6.3 APP_OWNED archives: poly_prod_lo/hi become
; documented unresolved externals there (the app's provider exports them,
; as every real provider already does) -- pinned in tools/check_archives.py
; KNOWN_EXTERNAL.
.ifndef SHARED_CT_MUL_8X8

.export poly_prod_lo, poly_prod_hi
poly_prod_lo:   .byte 0
poly_prod_hi:   .byte 0

.export mul_8x8, ct_mul_8x8
; SMC immediate-bake sites: the caller writes `a` to smc_sum_a_imm+1 and
; smc_diff_a_imm+1 before the inner b-loop (see reu_mul_init in reu_mul_init.s).
.export smc_sum_a_imm, smc_diff_a_imm
mul_8x8:
        ; --- Compute sum = a + b and SMC-patch the two abs,x hi bytes ---
        tya                     ; A = b
        clc
smc_sum_a_imm:
        adc #$00                ; SMC imm = a; A = (a+b).lo, C = sum-page bit
        tax                     ; X = (a+b) & $FF
        lda #>sqtab_lo
        adc #0                  ; sum-page carry folded into hi byte
        sta smc_lo_addr+2       ; patch sqtab_lo abs,x hi byte
        adc #(>sqtab_hi - >sqtab_lo)   ; C=0 after prior adc #0, so += 2
        sta smc_hi_addr+2       ; patch sqtab_hi abs,x hi byte

        ; --- Branchless |a-b| -> Y (sign-mask flip-and-negate) ---
        tya                     ; A = b
        sec
smc_diff_a_imm:
        sbc #$00                ; SMC imm = a; A = b-a, C=1 iff b>=a
        sta ct_diff_raw
        lda #$00
        sbc #$00                ; C=1: $00; C=0: $FF (sign mask)
        sta ct_sign_mask
        eor ct_diff_raw         ; raw XOR mask
        sec
        sbc ct_sign_mask        ; + (-mask): +0 if b>=a, +1 if b<a
        tay                     ; Y = |a-b| (in [0,255])

        ; --- Table-lookup subtract: sqtab[a+b] - sqtab[|a-b|] ---
smc_lo_addr:
        lda sqtab_lo,x          ; hi byte SMC-patched above
        sec
        sbc sqtab_lo,y
        sta poly_prod_lo
smc_hi_addr:
        lda sqtab_hi,x          ; hi byte SMC-patched above
        sbc sqtab_hi,y
        sta poly_prod_hi
        rts

ct_mul_8x8 = mul_8x8            ; §8.3 canonical name; mul_8x8 kept as alias

ct_diff_raw:    .byte 0
ct_sign_mask:   .byte 0
.else
; §8.3 deferring build (issue #123): og_common below still calls the
; canonical body at runtime under FP_ONCHIP_MUL -- the diagonal product per
; generated row -- so the deferred provider surface is imported instead of
; defined. Import only what this TU references: without FP_ONCHIP_MUL the
; og_common block is absent and a deferring DMA-profile object needs none
; of these. (The only other TU that touches the §8.3 surface is
; reu_mul_init.s, which imports mul_8x8, poly_prod_lo/hi and smc_* itself;
; fp256.s / fp384.s reference none of it -- their fp_sqr diagonal scratch
; moved off poly_prod_lo/hi into data_p256.s / data_p384.s, issue #155.)
; Cross-TU SMC
; patching of an imported label is fleet-established (c64-x25519
; fe25519.s does exactly this against its own mul TU).
.ifdef FP_ONCHIP_MUL
.import ct_mul_8x8
.import smc_sum_a_imm, smc_diff_a_imm
.import poly_prod_lo, poly_prod_hi
.endif  ; FP_ONCHIP_MUL
.endif  ; .ifndef SHARED_CT_MUL_8X8

; =============================================================================
; reu_fetch_mul_row - DMA a multiplication table row from REU to C64
;
; Input:  A = a, the row index (0-255).           <- SPEC §8.2, issue #153
; Output: 512 bytes of row `a` at nistcurves_mul_dma_lo / _hi (256 each), i.e.
;         at LIB_SHARED_REU_MUL_STAGE_LO / _HI.
; Clobbers: A and all flags; nistcurves_mul_cached_a (see below); and, via
;           `jsr nistcurves_reu_dma_wait`, nistcurves_reu_wait_cnt plus
;           nistcurves_reu_dma_timeout on spin expiry.
; Requires: the persistent REU descriptor state reu_mul_init leaves behind.
;           This body writes only $DF05, $DF06 and $DF01, so $DF02/$DF03,
;           $DF04, $DF07/$DF08 and $DF0A must still hold those values. A caller
;           that has run its own DMA restores them first (API.md §3).
;
; The entry convention is A, and that is a CHANGE. Through v0.13.0 this body
; opened `lda nistcurves_mul_cached_a` and ignored A entirely, so the row index
; arrived through a library-private byte while §8.2 had documented `A = a`
; since the clause existed. A consumer who followed the contract and passed the
; index in A got row `mul_cached_a` — whatever was last cached — for any value
; of A, silently.
;
; Worse for the fleet: the other §8.2 provider (c64-x25519) diverged the same
; way and reads a byte with a DIFFERENT name (`mul_cached_a`, `mul_` being its
; registered §2 prefix). So §8.2 fetch deferral could not work between the two
; adopters at all — a deferring build's callers wrote their byte, the
; provider's fetch read its own, both symbols resolved, the link was clean, and
; the fetch returned whatever row the provider last cached. Raised as
; c64-lib-contract#182 rather than fixed one-sidedly, which would have moved
; which side was wrong instead of fixing the pairing; upstream ruled both
; providers implement A and neither waits for the other.
;
; A is stored into nistcurves_mul_cached_a rather than merely used, so the
; cache and the row actually fetched cannot disagree. The inline fetch in
; fp_mul / fp_sqr sets that byte and does not call here, so this keeps one
; source of truth across both paths. Callers that relied on presetting the byte
; and passing garbage in A must now pass the index in A.
;
; ABI: LIB_NISTCURVES_ABI_VERSION 3 -> 4. Ruled MINOR, not MAJOR: §7's
; "changed calling convention" bullet governs the DOCUMENTED convention, which
; §8.2 states identically before and after — what changed is our conformance to
; it — and no consumer conforming to the documented contract can be broken,
; since one passing A is broken today and this fixes them. The counter still
; moves because a consumer who reverse-engineered the cached-byte behaviour
; does break, and the counter is the gate that tells them to look.
; =============================================================================
; SPEC §8.2 fetch deferral (contract v0.9.1). SHARED_REU_MUL_INIT gates the
; init body only; the per-row fetch was exported unconditionally by both REU
; adopters, so a composed link carried two canonical fetches regardless of init
; deferral. SHARED_REU_MUL_FETCH gates the fetch surface.
;
; Import-never-stub (§8.1, applied by §8.2): a deferring build imports the
; provider's symbol and never exports a stub under the canonical name.
;
; The two switches move together -- see the both-or-neither .assert in
; src/lib_manifest.s. Deferring init while still exporting the canonical fetch
; would make this build an owner of the fetch that is not an owner of the
; primitive, a state §8.0's three-state table has no row for.
; FP_ONCHIP_MUL (issue #155-adjacent, found by adversarial review): the onchip
; profile does not consume §8.2 at all -- lib_manifest_onchip.o publishes
; LIB_NISTCURVES_SHARED_PRIMITIVES = $0005 with no reu_mul bit, and
; LIB_NISTCURVES_REU_BANKS_USED = $04 or $00. But this object still EXPORTED
; the canonical fetch, and §8.0 is explicit that "exporting a primitive's
; canonical body or init counts as consuming it". So the mask disclaimed a
; primitive the archive advertised, and the two disagreed in the direction that
; breaks a composed link: a consumer importing only ct_mul_8x8, plus a sibling
; exporting reu_fetch_mul_row, plus nistcurves-onchip.a gives
;
;   ld65: Error: Duplicate external identifier: 'reu_fetch_mul_row'
;
; while §8.0's own disjointness assert passes first, because our mask says we
; do not own it. The contract's collision check green-lights a link ld65
; rejects. Three of the twelve shipped archives were in that state, which also
; made the §8.2 fetch deferral #153 argues for impossible against them.
;
; Nothing needs the body here: the onchip field layer generates rows via
; og_common/ct_mul_8x8 and never DMAs a multiply row, and no ca65 source in
; this tree calls the fetch at any profile.
.if .defined(SHARED_REU_MUL_FETCH) .or .defined(FP_ONCHIP_MUL)
.ifdef SHARED_REU_MUL_FETCH
.import reu_fetch_mul_row
.endif
.else
.export reu_fetch_mul_row
reu_fetch_mul_row:
        sta nistcurves_mul_cached_a  ; §8.2: A = a on entry; keep the cache in
                                     ; sync so the row fetched and the row the
                                     ; inline path believes is cached agree
        asl                    ; A = multiplier * 2, carry = bit 7
        sta reu_reu_hi
        lda #<LIB_NISTCURVES_REU_BANK_MUL
        adc #0                 ; bank = MUL_BASE + carry from shift
        sta reu_reu_bank
        lda #%10110001         ; execute + autoload + FETCH (REU->C64)
        sta reu_command
        jsr nistcurves_reu_dma_wait ; SPEC v0.13.0 §8.2 (a)+(b): caller's next REU access unknown
        rts
.endif ; SHARED_REU_MUL_FETCH

; nistcurves_reu_dma_wait moved to src/data_reu_wait.s by issue #155.
; It used to live here, and because fp256.o / fp384.o import it, EVERY link
; that called a field operation pulled this member in -- and this member also
; exported (until v0.16.0) the displaceable `sqtab_lo` / `sqtab_hi`, so a sibling library
; exporting the same bare §8.1 names collided with no consumer definition
; involved anywhere (SPEC 1.2.2 §6.1, the library-versus-library direction).
; Demonstrated: a consumer calling only `fp_mul`, linked beside a sibling that
; exports bare sqtab_lo/sqtab_hi, failed with
;   ld65: Error: Duplicate external identifier: 'sqtab_hi'
; while the same consumer calling only `sha384_init` linked clean.
; The routine now lives beside the state it uses, in a TU with no displaceable
; exports, so resolving it can never drag sqtab or the §8.3 body along.
.import nistcurves_reu_dma_wait

.ifdef FP_ONCHIP_MUL
; =============================================================================
; og_common - FP_ONCHIP_MUL shared row-generation loop (issue #69: REU DMA
;   stall is wall-clock-anchored and caps turbo scaling)
;
; Instead of DMA-fetching the full 512 B a-row, compute on-chip the
; nistcurves_mul_dma_lo/hi entries that the fp_mul / fp_sqr code will read
; for the current row:
;   - one product a*v per non-zero byte value v in the window
;     og_src_ld[0..X], by the inline quarter-square below (zero bytes
;     skipped: the inner loops' beq fast-path never reads index 0)
;   - the a*a entry at index nistcurves_mul_cached_a, by ct_mul_8x8
;     (fp_sqr folds it in as a_i^2, nistcurves_mul_cached_a being a src
;     byte there; fp_mul computes it too)
; Entries at all other indices are left stale from previous rows; the
; callers never read them for the current row.
;
; The entry stubs live with their curve objects so no cross-curve import
; leaks into this object (archive linkability, SPEC §6 / check-archives):
; fp256.s `gen_mul_row` and fp384.s `gen_mul_row_384`, used by fp_mul /
; fp_mul_384, SMC-patch the og_src_ld operand to their own staged-src
; buffer (nistcurves_mul_src2_buf / mul_src2_buf_384) and jmp og_common.
; fp_sqr / fp_sqr_384 patch the operand themselves, to the buffer + i + 1,
; and jsr og_common directly. The placeholder operand $FFFF below is ALWAYS
; overwritten before the loop runs.
;
; Input:  X = last index into the staged-src window (fp_mul: 31 / 47 over the
;         whole buffer; fp_sqr: 30-i / 46-i, clamped to 0, over bytes i+1..top)
;         og_src_ld+1/+2 = window base address (patched by a stub, fp_sqr
;         or fp_sqr_384)
;         nistcurves_mul_cached_a = row multiplicand a
; Clobbers: A, X, Y, poly_prod_lo/hi, ct_mul_8x8 scratch + SMC sites.
;   All four call sites (fp256.s two, fp384.s two) reload X and Y after
;   the (former) fetch block, so the wider clobber set vs the DMA path
;   (A only) is safe.
; =============================================================================
.import nistcurves_mul_dma_lo, nistcurves_mul_dma_hi
.export og_common, og_src_ld
og_common:
        stx og_i
        lda nistcurves_mul_cached_a
        sta smc_sum_a_imm+1     ; bake a once per row (canonical SMC entry,
        sta smc_diff_a_imm+1    ;   still used for the diagonal product)
        sta og_sbc_a+1          ; bake a into the inline quarter-square
        sta og_adc_a+1          ;   (issue #71 shape-2 fast path below)
        tay
        jsr ct_mul_8x8          ; a*a for the fp_sqr diagonal read
        ldy nistcurves_mul_cached_a
        lda poly_prod_lo
        sta nistcurves_mul_dma_lo,y
        lda poly_prod_hi
        sta nistcurves_mul_dma_hi,y
og_loop:
        ldx og_i
og_src_ld:
        lda $FFFF,x             ; operand SMC-patched by the entry stubs
        beq og_skip             ; index 0 never read (inner-loop beq fast-path)

        ; --- Inline non-CT quarter-square: a*v = q[a+v] - q[|a-v|] -------
        ; (issue #71 shape 2: ~70 cy/product vs ~134 via jsr ct_mul_8x8.)
        ; NOT constant-time: |a-v| sign branch + sum-page branch. The row
        ; generator only ever runs on the verify path, which is documented
        ; non-CT (public inputs); the canonical CT ct_mul_8x8 body above
        ; is retained, unmodified, for the diag head and §8.3 identity.
        ; a is SMC-baked per row; v arrives in A. q tables are exact for
        ; this identity because (a+v) and (a-v) share parity.
        sta og_v                ; save v (store index, reloaded below)
        sec
og_sbc_a:
        sbc #$00                ; A = v - a, C=1 iff v >= a (SMC imm = a)
        bcs og_dpos
        eor #$FF                ; v < a: negate -> a - v
        adc #$01                ;   (C=0 here, so +1 completes two's comp)
og_dpos:
        tax                     ; X = |a - v|  (diff index, always page 0)
        lda og_v
        clc
og_adc_a:
        adc #$00                ; A = (a+v) & $FF, C = sum-page bit (SMC = a)
        tay                     ; Y = sum.lo
        bcs og_pg1
        lda sqtab_lo,y          ; sum in q page 0
        sec
        sbc sqtab_lo,x
        sta og_plo
        lda sqtab_hi,y
        sbc sqtab_hi,x
        jmp og_store
og_pg1:
        lda sqtab_lo+$100,y     ; sum in q page 1 (256..510)
        sec
        sbc sqtab_lo,x
        sta og_plo
        lda sqtab_hi+$100,y
        sbc sqtab_hi,x
og_store:
        ldy og_v                ; Y = v: row entries are indexed by value
        sta nistcurves_mul_dma_hi,y
        lda og_plo
        sta nistcurves_mul_dma_lo,y
og_skip:
        dec og_i
        bpl og_loop
        rts

og_i:   .byte 0
og_v:   .byte 0
og_plo: .byte 0
.endif  ; FP_ONCHIP_MUL
