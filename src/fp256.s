.setcpu "6502"

.segment "LIB_NISTCURVES_P256_CODE"

; Imports from zp_config
.importzp fp_src1, fp_src2, fp_dst, fp_carry, fp_mul_i, fp_mul_j

; Imports from data
.import fp_wide, nistcurves_mul_src2_buf, nistcurves_mul_dma_lo, nistcurves_mul_dma_hi
.import nistcurves_mul_cached_a, fp_diag_lo, fp_diag_hi

; Imports from constants
.import reu_reu_hi, reu_reu_bank, reu_command
.import reu_reu_lo, reu_addr_ctrl     ; issue #33-class defence

; REU layout contract (SPEC §3)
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

; SPEC v0.13.0 §8.2 DMA completion confirm (issue #130)
.import reu_status, nistcurves_reu_dma_wait
.include "reu_dma_done.inc"

.ifdef FP_ONCHIP_MUL
.import og_common, og_src_ld    ; issue #69 on-chip-mul turbo profile
.endif

; Exports
.export fp_copy, fp_zero, fp_cmp, fp_add, fp_sub
.export fp_is_zero, fp_rshift1, fp_mul, fp_sqr
.export fp_sqr_pairs, fp_sqr_extra

; =============================================================================
; fp_copy - Copy 32 bytes: (fp_dst) = (fp_src1)
; =============================================================================
fp_copy:
        ldy #31
@loop:
        lda (fp_src1),y
        sta (fp_dst),y
        dey
        bpl @loop
        rts

; =============================================================================
; fp_zero - Zero 32 bytes at (fp_dst)
; =============================================================================
fp_zero:
        lda #0
        ldy #31
@loop:
        sta (fp_dst),y
        dey
        bpl @loop
        rts

; =============================================================================
; fp_cmp - Compare (fp_src1) vs (fp_src2), 32 bytes, little-endian
; Carry set if src1 >= src2, clear if src1 < src2. Only C is defined: Z is
; NOT set on equality (the final dey clears it) -- branch on bcc/bcs (issue #135).
; =============================================================================
fp_cmp:
        ldy #31
@loop:
        lda (fp_src1),y
        cmp (fp_src2),y
        bne @done
        dey
        bpl @loop
@done:
        rts

; =============================================================================
; fp_add - (fp_dst) = (fp_src1) + (fp_src2), 32 bytes, little-endian
; =============================================================================
fp_add:
        clc
        ldy #0
        ldx #32
@loop:
        lda (fp_src1),y
        adc (fp_src2),y
        sta (fp_dst),y
        iny
        dex
        bne @loop
        lda #0
        adc #0
        sta fp_carry
        rts

; =============================================================================
; fp_sub - (fp_dst) = (fp_src1) - (fp_src2), 32 bytes, little-endian
; =============================================================================
fp_sub:
        sec
        ldy #0
        ldx #32
@loop:
        lda (fp_src1),y
        sbc (fp_src2),y
        sta (fp_dst),y
        iny
        dex
        bne @loop
        lda #0
        adc #0
        eor #1
        sta fp_carry
        rts

; =============================================================================
; fp_is_zero - Test if (fp_src1) == 0
; =============================================================================
fp_is_zero:
        ldy #0
        lda #0
@loop:
        ora (fp_src1),y
        iny
        cpy #32
        bne @loop
        cmp #0
        rts

; =============================================================================
; fp_rshift1 - Right-shift (fp_src1) by 1 bit in place, little-endian
; =============================================================================
fp_rshift1:
        clc
        ldy #31
        ldx #32
@loop:
        lda (fp_src1),y
        ror
        sta (fp_src1),y
        dey
        dex
        bne @loop
        rts

.ifdef FP_ONCHIP_MUL
; =============================================================================
; gen_mul_row - P-256 entry stub for the shared on-chip row generator
;   (issue #69). Patches og_src_ld to this curve's staged-src buffer and
;   tail-jumps og_common (src/mul_8x8.s). Lives here so mul_8x8.o carries
;   no cross-curve buffer import (archive linkability, SPEC §6).
; Input: X = 31 (last nistcurves_mul_src2_buf index). Clobbers A, X, Y (see og_common).
; =============================================================================
gen_mul_row:
        lda #<nistcurves_mul_src2_buf
        sta og_src_ld+1
        lda #>nistcurves_mul_src2_buf
        sta og_src_ld+2
        jmp og_common
.endif

; =============================================================================
; fp_mul - 256x256 -> 512 bit multiply, little-endian
; =============================================================================
fp_mul:
        ; --- Defensive REU register init (issue #33-class defence;
        ; see c64-x25519 commit 817f525). Per-row DMA below writes only
        ; reu_reu_hi/bank/command, trusting reu_reu_lo ($DF04) and
        ; reu_addr_ctrl ($DF0A) remain 0 from reu_mul_init's tail. A
        ; caller that touched those registers between init and us
        ; would silently route the row fetch to the wrong REU offset
        ; (or hold-C64-address) and we'd accumulate garbage.
        lda #0
        sta reu_reu_lo
        sta reu_addr_ctrl

        ldx #63
        lda #0
@zero_wide:
        sta fp_wide,x
        dex
        bpl @zero_wide

        ldy #31
@copy_src2:
        lda (fp_src2),y
        sta nistcurves_mul_src2_buf,y
        dey
        bpl @copy_src2

        lda #0
        sta fp_mul_i
@mul_outer:
        ldy fp_mul_i
        lda (fp_src1),y
        bne @nonzero_i
        jmp @skip_zero
@nonzero_i:
        sta nistcurves_mul_cached_a

.ifdef FP_ONCHIP_MUL
        ldx #31                 ; issue #69: on-chip row gen, no REU DMA
        jsr gen_mul_row
.else
        asl
        sta reu_reu_hi
        lda #<LIB_NISTCURVES_REU_BANK_MUL
        adc #0
        sta reu_reu_bank
        lda #%10110001
        sta reu_command
        REU_DMA_CONFIRM         ; SPEC v0.13.0 §8.2 (a)
@mul_reu_site:          ; (b) structural: straight-line SMC patch block to @mul_inner,
                        ; then >= one inner iteration, before the next sta reu_reu_hi
        REU_SETTLE_ASSERT_BYTES @mul_inner - @mul_reu_site
.endif

        lda #<fp_wide
        clc
        adc fp_mul_i
        sta @accum_ld1+1
        sta @accum_st1+1
        sta @accum_ld1_b+1
        sta @accum_st1_b+1
        sta @accum_ld1_c+1
        sta @accum_st1_c+1
        sta @accum_ld1_d+1
        sta @accum_st1_d+1
        lda #>fp_wide
        adc #0
        sta @accum_ld1+2
        sta @accum_st1+2
        sta @accum_ld1_b+2
        sta @accum_st1_b+2
        sta @accum_ld1_c+2
        sta @accum_st1_c+2
        sta @accum_ld1_d+2
        sta @accum_st1_d+2

        lda #<(fp_wide+1)
        clc
        adc fp_mul_i
        sta @accum_ld2+1
        sta @accum_st2+1
        sta @accum_ld2_b+1
        sta @accum_st2_b+1
        sta @accum_ld2_c+1
        sta @accum_st2_c+1
        sta @accum_ld2_d+1
        sta @accum_st2_d+1
        lda #>(fp_wide+1)
        adc #0
        sta @accum_ld2+2
        sta @accum_st2+2
        sta @accum_ld2_b+2
        sta @accum_st2_b+2
        sta @accum_ld2_c+2
        sta @accum_st2_c+2
        sta @accum_ld2_d+2
        sta @accum_st2_d+2

        ldx #0

@mul_inner:
        ldy nistcurves_mul_src2_buf,x
        beq @next_j_first
        clc
@accum_ld1:
        lda fp_wide,x
        adc nistcurves_mul_dma_lo,y
@accum_st1:
        sta fp_wide,x
@accum_ld2:
        lda fp_wide+1,x
        adc nistcurves_mul_dma_hi,y
@accum_st2:
        sta fp_wide+1,x
        bcs @do_prop_a
@next_j_first:
        inx

        ldy nistcurves_mul_src2_buf,x
        beq @next_j_second
        clc
@accum_ld1_b:
        lda fp_wide,x
        adc nistcurves_mul_dma_lo,y
@accum_st1_b:
        sta fp_wide,x
@accum_ld2_b:
        lda fp_wide+1,x
        adc nistcurves_mul_dma_hi,y
@accum_st2_b:
        sta fp_wide+1,x
        bcs @do_prop_b
@next_j_second:
        inx

        ldy nistcurves_mul_src2_buf,x
        beq @next_j_third
        clc
@accum_ld1_c:
        lda fp_wide,x
        adc nistcurves_mul_dma_lo,y
@accum_st1_c:
        sta fp_wide,x
@accum_ld2_c:
        lda fp_wide+1,x
        adc nistcurves_mul_dma_hi,y
@accum_st2_c:
        sta fp_wide+1,x
        bcs @do_prop_c
@next_j_third:
        inx

        ldy nistcurves_mul_src2_buf,x
        beq @next_j
        clc
@accum_ld1_d:
        lda fp_wide,x
        adc nistcurves_mul_dma_lo,y
@accum_st1_d:
        sta fp_wide,x
@accum_ld2_d:
        lda fp_wide+1,x
        adc nistcurves_mul_dma_hi,y
@accum_st2_d:
        sta fp_wide+1,x
        bcs @do_prop_d
@next_j:
        inx
        cpx #32
        bcc @mul_inner
        jmp @skip_zero

@do_prop_a:
        stx fp_mul_j
        lda fp_mul_i
        clc
        adc fp_mul_j
        clc
        adc #2
        tax
@prop_carry_a:
        cpx #64
        bcs @carry_done_a
        inc fp_wide,x
        bne @carry_done_a
        inx
        bne @prop_carry_a
@carry_done_a:
        ldx fp_mul_j
        jmp @next_j_first

@do_prop_b:
        stx fp_mul_j
        lda fp_mul_i
        clc
        adc fp_mul_j
        clc
        adc #2
        tax
@prop_carry_b:
        cpx #64
        bcs @carry_done_b
        inc fp_wide,x
        bne @carry_done_b
        inx
        bne @prop_carry_b
@carry_done_b:
        ldx fp_mul_j
        jmp @next_j_second

@do_prop_c:
        stx fp_mul_j
        lda fp_mul_i
        clc
        adc fp_mul_j
        clc
        adc #2
        tax
@prop_carry_c:
        cpx #64
        bcs @carry_done_c
        inc fp_wide,x
        bne @carry_done_c
        inx
        bne @prop_carry_c
@carry_done_c:
        ldx fp_mul_j
        jmp @next_j_third

@do_prop_d:
        stx fp_mul_j
        lda fp_mul_i
        clc
        adc fp_mul_j
        clc
        adc #2
        tax
@prop_carry_d:
        cpx #64
        bcs @carry_done_d
        inc fp_wide,x
        bne @carry_done_d
        inx
        bne @prop_carry_d
@carry_done_d:
        ldx fp_mul_j
        jmp @next_j

@skip_zero:
        inc fp_mul_i
        lda fp_mul_i
        cmp #32
        bcs @mul_done
        jmp @mul_outer
@mul_done:
        rts

; =============================================================================
; fp_sqr - 256-bit squaring with symmetry optimization, little-endian
;
; a^2 = 2*C + D, C = sum of the cross terms a_i*a_j (i<j), D = sum of a_i^2.
; D is even apart from a_0^2's low bit, so
;       a^2 = 2*(C + floor(D/2)) + (a_0 & 1).
; Each row i adds floor(a_i^2 * 2^(16i) / 2) into fp_wide while the row is
; loaded for its cross terms, so no row is fetched/generated twice. For
; i >= 1 the bit shifted out of a_i^2 is worth $80 at byte 2i-1; for i = 0 it
; is the carry-in of the final doubling. floor(a^2/2) < 2^511, so nothing
; carries out of fp_wide. Row 31 has no cross terms and is loaded for its
; square only.
; =============================================================================
fp_sqr:
        ; --- Defensive REU register init (issue #33-class defence;
        ; see fp_mul above and c64-x25519 commit 817f525).
        lda #0
        sta reu_reu_lo
        sta reu_addr_ctrl

        ldx #63
        lda #0
@zero_wide:
        sta fp_wide,x
        dex
        bpl @zero_wide

        ldy #31
@copy_src:
        lda (fp_src1),y
        sta nistcurves_mul_src2_buf,y
        dey
        bpl @copy_src
        lda #0
        sta nistcurves_mul_src2_buf+32
        sta nistcurves_mul_src2_buf+33
        sta nistcurves_mul_src2_buf+34

        lda #0
        sta fp_mul_i
@sqr_outer:
        ldy fp_mul_i
        lda (fp_src1),y
        bne @sqr_nonzero_i
        jmp @sqr_skip_i
@sqr_nonzero_i:
        sta nistcurves_mul_cached_a

.ifdef FP_ONCHIP_MUL
        ; On-chip row gen (issue #69), restricted to what this row reads:
        ; og_common walks X down to 0 over og_src_ld's base, so base =
        ; src2_buf+i+1 and X = 30-i generate the entries for bytes i+1..31
        ; (plus the a*a head). Row 31: X = 0 reads the zero pad at
        ; src2_buf+32, so only the head runs.
        lda #<(nistcurves_mul_src2_buf+1)
        clc
        adc fp_mul_i
        sta og_src_ld+1
        lda #>(nistcurves_mul_src2_buf+1)
        adc #0
        sta og_src_ld+2
        lda #30
        sec
        sbc fp_mul_i
        bcs @sqr_gen_count
        lda #0
@sqr_gen_count:
        tax
        jsr og_common
.else
        asl
        sta reu_reu_hi
        lda #<LIB_NISTCURVES_REU_BANK_MUL
        adc #0
        sta reu_reu_bank
        lda #%10110001
        sta reu_command
        REU_DMA_CONFIRM         ; SPEC v0.13.0 §8.2 (a)
@sqr_reu_site:          ; (b) structural: EVERY row, 31 included, runs the
                        ; straight-line SMC patch block below before it reads
                        ; the landing pages, and rows 0..30 before the next
                        ; sta reu_reu_hi. Row 31's next REU write is in a
                        ; later call, past the 64-iteration doubling loop.
        REU_SETTLE_ASSERT_BYTES @sqr_fold - @sqr_reu_site
.endif

        lda #<fp_wide
        clc
        adc fp_mul_i
        sta @sqr_accum_ld1+1
        sta @sqr_accum_st1+1
        sta @sqr_accum_ld1_b+1
        sta @sqr_accum_st1_b+1
        sta @sqr_accum_ld1_c+1
        sta @sqr_accum_st1_c+1
        sta @sqr_accum_ld1_d+1
        sta @sqr_accum_st1_d+1
        lda #>fp_wide
        adc #0
        sta @sqr_accum_ld1+2
        sta @sqr_accum_st1+2
        sta @sqr_accum_ld1_b+2
        sta @sqr_accum_st1_b+2
        sta @sqr_accum_ld1_c+2
        sta @sqr_accum_st1_c+2
        sta @sqr_accum_ld1_d+2
        sta @sqr_accum_st1_d+2

        lda #<(fp_wide+1)
        clc
        adc fp_mul_i
        sta @sqr_accum_ld2+1
        sta @sqr_accum_st2+1
        sta @sqr_accum_ld2_b+1
        sta @sqr_accum_st2_b+1
        sta @sqr_accum_ld2_c+1
        sta @sqr_accum_st2_c+1
        sta @sqr_accum_ld2_d+1
        sta @sqr_accum_st2_d+1
        lda #>(fp_wide+1)
        adc #0
        sta @sqr_accum_ld2+2
        sta @sqr_accum_st2+2
        sta @sqr_accum_ld2_b+2
        sta @sqr_accum_st2_b+2
        sta @sqr_accum_ld2_c+2
        sta @sqr_accum_st2_c+2
        sta @sqr_accum_ld2_d+2
        sta @sqr_accum_st2_d+2

@sqr_fold:
        ; fp_wide += floor(a_i^2 * 2^(16i) / 2), from row entry a_i.
        lda fp_mul_i
        asl
        tax                     ; X = 2i
        ldy nistcurves_mul_cached_a
        lda nistcurves_mul_dma_hi,y
        lsr
        sta fp_diag_hi
        lda nistcurves_mul_dma_lo,y
        ror
        sta fp_diag_lo
        lda #0
        ror                     ; A = (a_i & 1) << 7, the shifted-out bit
        cpx #0
        clc
        beq @sqr_fold_lo        ; row 0: that bit is the doubling carry-in
        adc fp_wide-1,x
        sta fp_wide-1,x
@sqr_fold_lo:
        lda fp_wide,x
        adc fp_diag_lo
        sta fp_wide,x
        lda fp_wide+1,x
        adc fp_diag_hi
        sta fp_wide+1,x
        bcc @sqr_fold_done
        inx
@sqr_fold_prop:
        inx
        cpx #64
        bcs @sqr_fold_done
        inc fp_wide,x
        beq @sqr_fold_prop
@sqr_fold_done:

        lda fp_mul_i
        cmp #31
        bcc @sqr_cross
        jmp @sqr_cross_done     ; row 31: no cross terms
@sqr_cross:
        ldx fp_mul_i
        inx

        lda #34
        sec
        sbc fp_mul_i
        lsr
        lsr
        sta fp_sqr_pairs

@sqr_inner:
        ldy nistcurves_mul_src2_buf,x
        beq @sqr_next_j_first
        clc
@sqr_accum_ld1:
        lda fp_wide,x
        adc nistcurves_mul_dma_lo,y
@sqr_accum_st1:
        sta fp_wide,x
@sqr_accum_ld2:
        lda fp_wide+1,x
        adc nistcurves_mul_dma_hi,y
@sqr_accum_st2:
        sta fp_wide+1,x
        bcs @sqr_do_prop_a
@sqr_next_j_first:
        inx

        ldy nistcurves_mul_src2_buf,x
        beq @sqr_next_j_second
        clc
@sqr_accum_ld1_b:
        lda fp_wide,x
        adc nistcurves_mul_dma_lo,y
@sqr_accum_st1_b:
        sta fp_wide,x
@sqr_accum_ld2_b:
        lda fp_wide+1,x
        adc nistcurves_mul_dma_hi,y
@sqr_accum_st2_b:
        sta fp_wide+1,x
        bcs @sqr_do_prop_b
@sqr_next_j_second:
        inx

        ldy nistcurves_mul_src2_buf,x
        beq @sqr_next_j_third
        clc
@sqr_accum_ld1_c:
        lda fp_wide,x
        adc nistcurves_mul_dma_lo,y
@sqr_accum_st1_c:
        sta fp_wide,x
@sqr_accum_ld2_c:
        lda fp_wide+1,x
        adc nistcurves_mul_dma_hi,y
@sqr_accum_st2_c:
        sta fp_wide+1,x
        bcs @sqr_do_prop_c
@sqr_next_j_third:
        inx

        ldy nistcurves_mul_src2_buf,x
        beq @sqr_next_j
        clc
@sqr_accum_ld1_d:
        lda fp_wide,x
        adc nistcurves_mul_dma_lo,y
@sqr_accum_st1_d:
        sta fp_wide,x
@sqr_accum_ld2_d:
        lda fp_wide+1,x
        adc nistcurves_mul_dma_hi,y
@sqr_accum_st2_d:
        sta fp_wide+1,x
        bcs @sqr_do_prop_d
@sqr_next_j:
        inx
        dec fp_sqr_pairs
        beq @sqr_skip_i
        jmp @sqr_inner

@sqr_do_prop_a:
        stx fp_mul_j
        lda fp_mul_i
        clc
        adc fp_mul_j
        clc
        adc #2
        tax
@sqr_prop_carry_a:
        cpx #64
        bcs @sqr_carry_done_a
        inc fp_wide,x
        bne @sqr_carry_done_a
        inx
        bne @sqr_prop_carry_a
@sqr_carry_done_a:
        ldx fp_mul_j
        jmp @sqr_next_j_first

@sqr_do_prop_b:
        stx fp_mul_j
        lda fp_mul_i
        clc
        adc fp_mul_j
        clc
        adc #2
        tax
@sqr_prop_carry_b:
        cpx #64
        bcs @sqr_carry_done_b
        inc fp_wide,x
        bne @sqr_carry_done_b
        inx
        bne @sqr_prop_carry_b
@sqr_carry_done_b:
        ldx fp_mul_j
        jmp @sqr_next_j_second

@sqr_do_prop_c:
        stx fp_mul_j
        lda fp_mul_i
        clc
        adc fp_mul_j
        clc
        adc #2
        tax
@sqr_prop_carry_c:
        cpx #64
        bcs @sqr_carry_done_c
        inc fp_wide,x
        bne @sqr_carry_done_c
        inx
        bne @sqr_prop_carry_c
@sqr_carry_done_c:
        ldx fp_mul_j
        jmp @sqr_next_j_third

@sqr_do_prop_d:
        stx fp_mul_j
        lda fp_mul_i
        clc
        adc fp_mul_j
        clc
        adc #2
        tax
@sqr_prop_carry_d:
        cpx #64
        bcs @sqr_carry_done_d
        inc fp_wide,x
        bne @sqr_carry_done_d
        inx
        bne @sqr_prop_carry_d
@sqr_carry_done_d:
        ldx fp_mul_j
        jmp @sqr_next_j

@sqr_skip_i:
        inc fp_mul_i
        lda fp_mul_i
        cmp #32
        bcs @sqr_cross_done
        jmp @sqr_outer
@sqr_cross_done:

        ; fp_wide = 2 * fp_wide + (a_0 & 1)
        lda nistcurves_mul_src2_buf
        lsr                     ; C = a_0 & 1
        ldy #0
        ldx #64
@sqr_double:
        lda fp_wide,y
        rol
        sta fp_wide,y
        iny
        dex
        bne @sqr_double
        rts

fp_sqr_pairs:   .byte 0
fp_sqr_extra:   .byte 0
