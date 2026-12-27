.setcpu "6502"

; =============================================================================
; points256_comb.s - P-256 Lim-Lee fixed-base comb (Wave 7a h=8).
;
; Hosts ec_precompute_256 and ec_scalar_mul (fixed-base k*G) plus the
; sm256_reu_* helpers they use to stash/fetch 64-byte affine table entries
; in REU bank 2. Excluded from lib-p256-verify (its no-comb verify is a joint
; ladder over ec_point_double / ec_point_add, in ecdsa256.s).
;
; Split from src/points256.s as part of #40 (SPEC §6).
;
; All field elements are LITTLE-ENDIAN (byte 0 = LSB).
; Point layout: X = offset 0..31, Y = offset 32..63, Z = offset 64..95
; =============================================================================

.segment "LIB_NISTCURVES_P256_CODE"

; --- Exports ---
.export ec_precompute_256, ec_scalar_mul

; --- ZP imports ---
.importzp ec_scalar_ptr, nistcurves_zp_ptr1

; --- Core point ops (from points256_core.s) ---
.import ec_point_double, ec_point_add, ec_jacobian_to_affine

; --- mod256 imports ---
.import ec_set_modp

; --- curve256 imports ---
.import ec_gx256, ec_gy256

; --- data imports (P-256 core scratch) ---
.import ec_p1, ec_p2, ec_p3
.import ec_affine_x, ec_affine_y
.import ec_sc_byte, ec_sc_mask

; --- data imports (P-256 Lim-Lee anchors) ---
.import ec_aff2g_256_x, ec_aff2g_256_y
.import ec_anchor1_x, ec_anchor2_x, ec_anchor3_x, ec_anchor4_x
.import ec_anchor5_x, ec_anchor6_x, ec_anchor7_x, ec_anchor8_x
.import ec_anchor1_y, ec_anchor2_y, ec_anchor3_y, ec_anchor4_y
.import ec_anchor5_y, ec_anchor6_y, ec_anchor7_y, ec_anchor8_y
.import cm_k
.import nistcurves_mul_dma_lo

; --- constants imports ---
.import reu_c64_lo, reu_c64_hi, reu_reu_lo, reu_reu_hi
.import reu_reu_bank, reu_len_lo, reu_len_hi
.import reu_addr_ctrl, reu_command
.import nistcurves_reu_dma_wait    ; SPEC v0.13.0 §8.2 (issue #130)

; --- REU layout contract (SPEC §3) ---
; Included, not imported: the bank and offset are assemble-time constants
; here, so a consumer `-D` (CONTRACT_DEFINES reaches every TU) moves this
; code and reu_config.s's export together, and the offset add below can be
; omitted when the offset is $0000.
.include "reu_banks.inc"
NISTCURVES_ASSERT_COMB_BANK


; =============================================================================
; ec_scalar_mul: ec_p3 = k * G
; k is a 32-byte scalar pointed to by (ec_scalar_ptr), BIG-ENDIAN byte order.
; Lim-Lee 8-way fixed-base comb (Wave 7a h=8) over the table T[1..255] in
; REU bank 2, each entry a 64-byte AFFINE point (X,Y). T[0] is never fetched
; (index 0 skips the addition). The loop, the table's definition and the cost
; are described at the ec_scalar_mul label below.
; Result in ec_p3 (Jacobian).
; =============================================================================

; --- REU DMA: stash 64 bytes (affine X,Y) to REU table slot ---
; Input: A = table index (1..255)
; Source: ec_affine_x (64 consecutive bytes: ec_affine_x + ec_affine_y)
sm256_reu_stash_affine:
        sta sm256_reu_idx
        jsr sm256_calc_offset_64  ; compute sm256_reu_off_lo/hi = idx * 64
        lda #<ec_affine_x
        sta reu_c64_lo
        lda #>ec_affine_x
        sta reu_c64_hi
        lda sm256_reu_off_lo
        sta reu_reu_lo
        lda sm256_reu_off_hi
        sta reu_reu_hi
        lda #<LIB_NISTCURVES_REU_BANK_COMB
        sta reu_reu_bank
        lda #64
        sta reu_len_lo
        lda #0
        sta reu_len_hi
        sta reu_addr_ctrl
        lda #$B0                ; execute + autoload + STASH
        sta reu_command
        jsr nistcurves_reu_dma_wait ; SPEC v0.13.0 §8.2 (a)+(b): restore rewrites registers next
        jmp sm256_reu_restore

; --- REU DMA: fetch 64 bytes (affine X,Y) from REU table slot to ec_p2 ---
; Input: A = table index (1..255)
sm256_reu_fetch_affine:
        sta sm256_reu_idx
        jsr sm256_calc_offset_64
        lda #<ec_p2
        sta reu_c64_lo
        lda #>ec_p2
        sta reu_c64_hi
        lda sm256_reu_off_lo
        sta reu_reu_lo
        lda sm256_reu_off_hi
        sta reu_reu_hi
        lda #<LIB_NISTCURVES_REU_BANK_COMB
        sta reu_reu_bank
        lda #64
        sta reu_len_lo
        lda #0
        sta reu_len_hi
        sta reu_addr_ctrl
        lda #$B1                ; execute + autoload + FETCH
        sta reu_command
        jsr nistcurves_reu_dma_wait ; SPEC v0.13.0 §8.2 (a)+(b): restore rewrites registers next
        jmp sm256_reu_restore

; --- Calculate offset = idx * 64 (idx in 0..255 -> 16-bit result 0..16320) ---
sm256_calc_offset_64:
        lda sm256_reu_idx
        asl                     ; *2
        asl                     ; *4
        asl                     ; *8
        asl                     ; *16
        asl                     ; *32
        asl                     ; *64 (top two bits of idx discarded here)
        sta sm256_reu_off_lo
        lda sm256_reu_idx
        lsr                     ; high-byte = idx >> 2
        lsr
        ; + P-256 comb-anchor base offset (high byte; page-aligned and in
        ; range per reu_banks.inc, so no carry out). No code at offset $0000.
.if >LIB_NISTCURVES_REU_OFFSET_COMB_P256 <> 0
        clc
        adc #>LIB_NISTCURVES_REU_OFFSET_COMB_P256
.endif
        sta sm256_reu_off_hi
        rts

; --- Restore mul-table REU registers after point DMA ---
sm256_reu_restore:
        lda #<nistcurves_mul_dma_lo
        sta reu_c64_lo
        lda #>nistcurves_mul_dma_lo
        sta reu_c64_hi
        lda #0
        sta reu_reu_lo
        sta reu_len_lo
        sta reu_addr_ctrl
        lda #2
        sta reu_len_hi
        rts

; --- Working variables ---
sm256_reu_idx:    .byte 0
sm256_reu_off_lo: .byte 0
sm256_reu_off_hi: .byte 0
sm256_reu_tmp:    .word 0
sm256_nibble_val: .byte 0         ; current nibble value

; =============================================================================
; ec_precompute_256: Build Lim-Lee 8-way fixed-base comb table for P-256
; (Wave 7a h=8).
;
; Comb parameters: h = 8 sub-scalars, a = 32 bits each (h*a = 256).
; Anchors: A_p = 2^(32*(p-1)) * G for p = 1..8.
;   A1 = G, A2 = 2^32 * G, ..., A8 = 2^224 * G.
; Each non-trivial anchor A_{p+1} is built by 32 doublings of A_p.
; Table T[j] for j in 1..255:
;   T[j] = sum over p=0..7 of ((j>>p) & 1) * A_{p+1}
; Bit p of j corresponds to sub-scalar K_p (matches ec_scalar_mul).
; T[0] is the identity and is never fetched.
;
; Storage: 256 slots * 64-byte affine (X,Y) in REU bank 2 at offset
; $0000..$3FFF (16 KB). Slot 0 is never fetched.
;
; Called once at init. Uses 224 ec_point_doubles (7*32 for anchors A2..A8),
; plus 762 mixed ec_point_adds (sum over j=1..255 of popcount(j)-1), plus
; 255 jacobian_to_affine conversions (T[1..255], one binary-GCD inversion
; each).
;
; Boot cost (issue #121 -- measured via the KERNAL jiffy clock under VICE,
; NTSC, VIC blanked; the "~25 Mcyc" this comment carried from Wave 7a to
; v0.11.0 was ~40x low even for the default profile):
;   default (REU DMA multiply) : ~1038 Mcyc = ~17 min at 1 MHz. Does NOT
;     scale cleanly with host clock -- the REU row fetches inside fp_mul/
;     fp_sqr are wall-clock-anchored at turbo (issue #83).
;   FP_ONCHIP_MUL              : ~2061 Mcyc = ~34 min at 1 MHz, but pure
;     CPU work, so it scales with clock: ~45 s at 48 MHz / ~34 s at
;     64 MHz (consumer-measured on U64E, c64-https boot_check).
;   All measured before v0.18.0's faster fp_sqr and P-256 reduction.
; =============================================================================
ec_precompute_256:
        jsr ec_set_modp

        ; ----- A1 = G affine: store directly into ec_anchor1_x/y. -----
        ldy #31
@cmp_a1x:
        lda ec_gx256,y
        sta ec_anchor1_x,y
        dey
        bpl @cmp_a1x
        ldy #31
@cmp_a1y:
        lda ec_gy256,y
        sta ec_anchor1_y,y
        dey
        bpl @cmp_a1y

        ; ----- Build A2..A8: each via 32 doublings from the previous. -----
        jsr @cmp_load_p1_g              ; ec_p1 = G (Jacobian, Z=1)

        ; A2 = 2^32 * G
        lda #32
        jsr @cmp_double_p1_n
        jsr @cmp_p1_to_p3
        jsr ec_jacobian_to_affine
        ldy #31
@cmp_sa2x:
        lda ec_affine_x,y
        sta ec_anchor2_x,y
        dey
        bpl @cmp_sa2x
        ldy #31
@cmp_sa2y:
        lda ec_affine_y,y
        sta ec_anchor2_y,y
        dey
        bpl @cmp_sa2y

        ; A3 = 2^64 * G
        lda #32
        jsr @cmp_double_p1_n
        jsr @cmp_p1_to_p3
        jsr ec_jacobian_to_affine
        ldy #31
@cmp_sa3x:
        lda ec_affine_x,y
        sta ec_anchor3_x,y
        dey
        bpl @cmp_sa3x
        ldy #31
@cmp_sa3y:
        lda ec_affine_y,y
        sta ec_anchor3_y,y
        dey
        bpl @cmp_sa3y

        ; A4 = 2^96 * G
        lda #32
        jsr @cmp_double_p1_n
        jsr @cmp_p1_to_p3
        jsr ec_jacobian_to_affine
        ldy #31
@cmp_sa4x:
        lda ec_affine_x,y
        sta ec_anchor4_x,y
        dey
        bpl @cmp_sa4x
        ldy #31
@cmp_sa4y:
        lda ec_affine_y,y
        sta ec_anchor4_y,y
        dey
        bpl @cmp_sa4y

        ; A5 = 2^128 * G
        lda #32
        jsr @cmp_double_p1_n
        jsr @cmp_p1_to_p3
        jsr ec_jacobian_to_affine
        ldy #31
@cmp_sa5x:
        lda ec_affine_x,y
        sta ec_anchor5_x,y
        dey
        bpl @cmp_sa5x
        ldy #31
@cmp_sa5y:
        lda ec_affine_y,y
        sta ec_anchor5_y,y
        dey
        bpl @cmp_sa5y

        ; A6 = 2^160 * G
        lda #32
        jsr @cmp_double_p1_n
        jsr @cmp_p1_to_p3
        jsr ec_jacobian_to_affine
        ldy #31
@cmp_sa6x:
        lda ec_affine_x,y
        sta ec_anchor6_x,y
        dey
        bpl @cmp_sa6x
        ldy #31
@cmp_sa6y:
        lda ec_affine_y,y
        sta ec_anchor6_y,y
        dey
        bpl @cmp_sa6y

        ; A7 = 2^192 * G
        lda #32
        jsr @cmp_double_p1_n
        jsr @cmp_p1_to_p3
        jsr ec_jacobian_to_affine
        ldy #31
@cmp_sa7x:
        lda ec_affine_x,y
        sta ec_anchor7_x,y
        dey
        bpl @cmp_sa7x
        ldy #31
@cmp_sa7y:
        lda ec_affine_y,y
        sta ec_anchor7_y,y
        dey
        bpl @cmp_sa7y

        ; A8 = 2^224 * G
        lda #32
        jsr @cmp_double_p1_n
        jsr @cmp_p1_to_p3
        jsr ec_jacobian_to_affine
        ldy #31
@cmp_sa8x:
        lda ec_affine_x,y
        sta ec_anchor8_x,y
        dey
        bpl @cmp_sa8x
        ldy #31
@cmp_sa8y:
        lda ec_affine_y,y
        sta ec_anchor8_y,y
        dey
        bpl @cmp_sa8y

        ; ----- Build T[j] for j = 1..255 by subset-sum over 8 anchors. -----
        lda #1
        sta ec_sc_byte                  ; j counter (wraps to 0 after 255)
@cmp_tloop:
        lda #0
        sta cm_seeded
        lda ec_sc_byte
        and #$01
        beq @cmp_tj_b1
        lda #0
        jsr @cmp_accum_anchor
@cmp_tj_b1:
        lda ec_sc_byte
        and #$02
        beq @cmp_tj_b2
        lda #1
        jsr @cmp_accum_anchor
@cmp_tj_b2:
        lda ec_sc_byte
        and #$04
        beq @cmp_tj_b3
        lda #2
        jsr @cmp_accum_anchor
@cmp_tj_b3:
        lda ec_sc_byte
        and #$08
        beq @cmp_tj_b4
        lda #3
        jsr @cmp_accum_anchor
@cmp_tj_b4:
        lda ec_sc_byte
        and #$10
        beq @cmp_tj_b5
        lda #4
        jsr @cmp_accum_anchor
@cmp_tj_b5:
        lda ec_sc_byte
        and #$20
        beq @cmp_tj_b6
        lda #5
        jsr @cmp_accum_anchor
@cmp_tj_b6:
        lda ec_sc_byte
        and #$40
        beq @cmp_tj_b7
        lda #6
        jsr @cmp_accum_anchor
@cmp_tj_b7:
        lda ec_sc_byte
        and #$80
        beq @cmp_tj_done
        lda #7
        jsr @cmp_accum_anchor
@cmp_tj_done:
        ; ec_p1 holds T[j] in Jacobian. Convert to affine and stash.
        jsr @cmp_p1_to_p3
        jsr ec_jacobian_to_affine
        lda ec_sc_byte
        jsr sm256_reu_stash_affine
        inc ec_sc_byte
        bne @cmp_tloop                  ; loop until ec_sc_byte wraps 255->0
        rts

; --- Internal helper: load ec_p1 = G as Jacobian (Z=1). ---
@cmp_load_p1_g:
        ldy #31
@cmp_lpg_x:
        lda ec_gx256,y
        sta ec_p1,y
        dey
        bpl @cmp_lpg_x
        ldy #31
@cmp_lpg_y:
        lda ec_gy256,y
        sta ec_p1+32,y
        dey
        bpl @cmp_lpg_y
        ldy #31
        lda #0
@cmp_lpg_z:
        sta ec_p1+64,y
        dey
        bpl @cmp_lpg_z
        lda #1
        sta ec_p1+64
        rts

; --- Internal helper: ec_p1 = 2^A * ec_p1 (A successive doublings). ---
; A in 1..255 (uses ec_sc_mask as counter so as not to clobber ec_sc_byte).
@cmp_double_p1_n:
        sta ec_sc_mask
@cmp_dpn_loop:
        jsr ec_point_double
        ldy #95
@cmp_dpn_cp:
        lda ec_p3,y
        sta ec_p1,y
        dey
        bpl @cmp_dpn_cp
        dec ec_sc_mask
        bne @cmp_dpn_loop
        rts

; --- Internal helper: copy ec_p1 -> ec_p3 (96 bytes). ---
@cmp_p1_to_p3:
        ldy #95
@cmp_pp3_cp:
        lda ec_p1,y
        sta ec_p3,y
        dey
        bpl @cmp_pp3_cp
        rts

; --- Internal helper: accumulate anchor[A] into ec_p1 (Jacobian). ---
; If cm_seeded == 0: copy anchor into ec_p1 with Z=1, set cm_seeded=1.
; Else: copy anchor into ec_p2 (affine), call ec_point_add, copy ec_p3->ec_p1.
; A in 0..7 (anchor index).
@cmp_accum_anchor:
        sta cm_anch_idx
        lda cm_seeded
        bne @cmp_acc_add
        ; Seed: ec_p1 = anchor (Z=1)
        lda cm_anch_idx
        jsr @cmp_load_anchor_p1
        lda #1
        sta cm_seeded
        rts
@cmp_acc_add:
        lda cm_anch_idx
        jsr @cmp_load_anchor_p2
        jsr ec_point_add
        ldy #95
@cmp_acc_cp:
        lda ec_p3,y
        sta ec_p1,y
        dey
        bpl @cmp_acc_cp
        rts

; --- Load anchor[A] into ec_p1 (Jacobian, Z=1). A in 0..7. ---
@cmp_load_anchor_p1:
        asl
        tax
        lda @cmp_anchor_tbl,x
        sta nistcurves_zp_ptr1
        lda @cmp_anchor_tbl+1,x
        sta nistcurves_zp_ptr1+1
        ; Copy 32 X bytes from (nistcurves_zp_ptr1) to ec_p1
        ldy #31
@cmp_lap1_x:
        lda (nistcurves_zp_ptr1),y
        sta ec_p1,y
        dey
        bpl @cmp_lap1_x
        ; Advance pointer by 32 to Y coordinate
        lda nistcurves_zp_ptr1
        clc
        adc #32
        sta nistcurves_zp_ptr1
        bcc :+
        inc nistcurves_zp_ptr1+1
:
        ldy #31
@cmp_lap1_y:
        lda (nistcurves_zp_ptr1),y
        sta ec_p1+32,y
        dey
        bpl @cmp_lap1_y
        ldy #31
        lda #0
@cmp_lap1_z:
        sta ec_p1+64,y
        dey
        bpl @cmp_lap1_z
        lda #1
        sta ec_p1+64
        rts

; --- Load anchor[A] into ec_p2 (affine X,Y; Z slot unused). A in 0..7. ---
@cmp_load_anchor_p2:
        asl
        tax
        lda @cmp_anchor_tbl,x
        sta nistcurves_zp_ptr1
        lda @cmp_anchor_tbl+1,x
        sta nistcurves_zp_ptr1+1
        ldy #31
@cmp_lap2_x:
        lda (nistcurves_zp_ptr1),y
        sta ec_p2,y
        dey
        bpl @cmp_lap2_x
        lda nistcurves_zp_ptr1
        clc
        adc #32
        sta nistcurves_zp_ptr1
        bcc :+
        inc nistcurves_zp_ptr1+1
:
        ldy #31
@cmp_lap2_y:
        lda (nistcurves_zp_ptr1),y
        sta ec_p2+32,y
        dey
        bpl @cmp_lap2_y
        rts

; --- Anchor X-base address table (Y is anchor_x + 32, contiguous in data). ---
@cmp_anchor_tbl:
        .word ec_anchor1_x
        .word ec_anchor2_x
        .word ec_anchor3_x
        .word ec_anchor4_x
        .word ec_anchor5_x
        .word ec_anchor6_x
        .word ec_anchor7_x
        .word ec_anchor8_x

; =============================================================================
; ec_scalar_mul: ec_p3 = k * G using an 8-way Lim-Lee fixed-base comb (Wave 7a).
;
; k is a 32-byte scalar pointed to by (ec_scalar_ptr), BIG-ENDIAN byte order.
; The 256-bit scalar is split into K7||K6||...||K0 (each 32 bits = 4 bytes,
; K0 = LSBs). The comb table T[1..255] in REU bank 2 offset $0000 holds
;     T[j] = sum over p=0..7 of ((j>>p) & 1) * A_{p+1}
; where A_p = 2^(32*(p-1)) * G. Bit p of j corresponds to sub-scalar K_p.
;
; For each iteration b = 31 downto 0:
;   - double R
;   - idx = sum over p=0..7 of bit_b(K_p) << p
;   - if idx != 0: R += T[idx] (mixed Jacobian + affine add)
; The first non-zero idx seeds R (was point at infinity); tracked by cm_r_inf.
;
; Cost: 32 doublings + ~32 mixed adds (vs 64 doublings + ~60 adds for h=4).
;
; Result in ec_p3 (Jacobian).
; REQUIRES: ec_precompute_256 must have been called first.
; NOT constant-time: public scalars only (API.md §7). A copy of the scalar is
; left in RAM (cm_k) after the call.
; =============================================================================
ec_scalar_mul:
        ; --- Defensive REU register init (issue #33-class defence;
        ; see c64-x25519 commit 817f525). The per-row DMA in fp_mul/sqr
        ; trusts reu_reu_lo / reu_addr_ctrl remain 0 from reu_mul_init.
        ; Defence-in-depth at the public surface; the inner primitives
        ; are also patched.
        lda #0
        sta reu_reu_lo
        sta reu_addr_ctrl

        ; --- Transpose 32-byte BE scalar -> cm_k little-endian ---
        ; cm_k[i] = scalar[31 - i]; cm_k[0..3] = K0 (LSBs), ..., cm_k[28..31] = K7.
        ldy #31                 ; BE source index
        ldx #0                  ; LE destination index
@cm_xpose:
        lda (ec_scalar_ptr),y
        sta cm_k,x
        inx
        dey
        bpl @cm_xpose

        ; --- Init state ---
        lda #3
        sta cm_byte_off         ; bit 31 of each K_p lives in cm_k[3 + 4*p]
        lda #$80
        sta cm_bit_mask
        lda #32
        sta cm_loop_ctr
        lda #1
        sta cm_r_inf            ; R starts at the point at infinity

        jsr ec_set_modp

@cm_loop:
        ; --- Double R (skip if R is still infinity) ---
        lda cm_r_inf
        bne @cm_skip_double
        jsr ec_point_double
        ldy #95
@cm_dcp:
        lda ec_p3,y
        sta ec_p1,y
        dey
        bpl @cm_dcp
@cm_skip_double:

        ; --- Extract idx (8 bits) from current bit position, K7..K0 -----
        lda #0
        sta cm_idx
        ldx cm_byte_off

        lda cm_k+28,x           ; K7
        and cm_bit_mask
        beq @cm_b7z
        lda #$80
        ora cm_idx
        sta cm_idx
@cm_b7z:
        lda cm_k+24,x           ; K6
        and cm_bit_mask
        beq @cm_b6z
        lda #$40
        ora cm_idx
        sta cm_idx
@cm_b6z:
        lda cm_k+20,x           ; K5
        and cm_bit_mask
        beq @cm_b5z
        lda #$20
        ora cm_idx
        sta cm_idx
@cm_b5z:
        lda cm_k+16,x           ; K4
        and cm_bit_mask
        beq @cm_b4z
        lda #$10
        ora cm_idx
        sta cm_idx
@cm_b4z:
        lda cm_k+12,x           ; K3
        and cm_bit_mask
        beq @cm_b3z
        lda #$08
        ora cm_idx
        sta cm_idx
@cm_b3z:
        lda cm_k+8,x            ; K2
        and cm_bit_mask
        beq @cm_b2z
        lda #$04
        ora cm_idx
        sta cm_idx
@cm_b2z:
        lda cm_k+4,x            ; K1
        and cm_bit_mask
        beq @cm_b1z
        lda #$02
        ora cm_idx
        sta cm_idx
@cm_b1z:
        lda cm_k+0,x            ; K0
        and cm_bit_mask
        beq @cm_b0z
        lda #$01
        ora cm_idx
        sta cm_idx
@cm_b0z:

        ; --- Advance bit position (next-lower bit) ---
        lsr cm_bit_mask
        bne @cm_after_advance
        lda #$80
        sta cm_bit_mask
        dec cm_byte_off
@cm_after_advance:

        ; --- If idx == 0, no addition this iteration ---
        lda cm_idx
        beq @cm_after_add

        ; --- Fetch T[idx] (affine) into ec_p2 ---
        lda cm_idx
        jsr sm256_reu_fetch_affine

        ; --- If R was infinity, seed R = T[idx] (Z=1) and clear flag ---
        lda cm_r_inf
        beq @cm_real_add
        ldy #31
@cm_seed_x:
        lda ec_p2,y
        sta ec_p1,y
        dey
        bpl @cm_seed_x
        ldy #31
@cm_seed_y:
        lda ec_p2+32,y
        sta ec_p1+32,y
        dey
        bpl @cm_seed_y
        ldy #31
        lda #0
@cm_seed_z:
        sta ec_p1+64,y
        dey
        bpl @cm_seed_z
        lda #1
        sta ec_p1+64
        lda #0
        sta cm_r_inf
        jmp @cm_after_add

@cm_real_add:
        jsr ec_point_add
        ldy #95
@cm_acp:
        lda ec_p3,y
        sta ec_p1,y
        dey
        bpl @cm_acp

@cm_after_add:
        dec cm_loop_ctr
        beq @cm_done
        jmp @cm_loop

@cm_bad_slot:
        ; Issue #148. Zero the output so a caller that ignores C cannot read a
        ; stale or half-built point, and report the failure in C. This is the
        ; same 96-byte all-zero Jacobian the k = 0 path returns, so the two are
        ; distinguished by the carry, not by the buffer.
        ldy #95
        lda #0
@cm_bs_zero:
        sta ec_p3,y
        dey
        bpl @cm_bs_zero
        sec                     ; C=1: no usable result (see @cm_check_z)
        rts

@cm_check_z:
        ; --- Issue #148: fail closed when the accumulator collapsed ---
        ; The comb seeded R from at least one anchor slot (cm_r_inf is clear
        ; here), so on a healthy table R is a non-zero multiple of G and its Z
        ; is non-zero. A zero Z at this point means the evaluation reached the
        ; point at infinity anyway, and there is no usable result to return.
        ;
        ; This is the postcondition, not a per-slot sanity check, and that is
        ; deliberate: it closes the whole fail-open class at once rather than
        ; the one entry shape #148 happened to describe. `sm256_reu_fetch_affine`
        ; DMAs 64 bytes out of the REU and validates nothing, and a slot the
        ; table cannot vouch for reaches infinity by several routes --
        ;   * Y = 0        : seeding R = (X, 0, 1) makes the next doubling
        ;                    compute Z3 = 2*Y1*Z1 = 0;
        ;   * Y = p        : the same collapse, since the raw Y is never
        ;                    reduced between the DMA and the seed and the
        ;                    Solinas tail sends p to 0 -- so a byte-wise
        ;                    "is Y zero" test misses it, one representable
        ;                    value wide;
        ;   * T[b] = -R    : `ec_point_add`'s H == 0, R != 0 branch zeroes
        ;                    ec_p3 outright, with every fetched Y non-zero;
        ;   * a stale ec_p2: a timed-out DMA leaves the previous column's slot
        ;                    in place, which can add to infinity the same way.
        ; Every one of them ends here, and none of them can walk past a Z test.
        ;
        ; Left open by design: a corrupt table that yields a WRONG but non-zero
        ; point. That is not a fail-open path -- verify then compares r against
        ; the wrong x and rejects -- so it is out of scope for this guard.
        ;
        ; False positives: on a healthy table this fires only for a scalar that
        ; is a non-zero multiple of n, which has no usable result either
        ; (k*G = O has no affine form -- the same contract
        ; `ec_jacobian_to_affine` adopted for issue #132). `ecdsa_verify_256`
        ; cannot reach even that: it passes u1 = h*w mod n, which is < n, and
        ; u1 = 0 leaves cm_r_inf SET and never arrives here.
        ldy #31
        lda #0
@cm_zscan:
        ora ec_p1+64,y
        dey
        bpl @cm_zscan
        cmp #0
        beq @cm_bad_slot
        jmp @cm_copy_out

@cm_done:
        ; --- If R is still infinity, return all-zero point. ---
        lda cm_r_inf
        beq @cm_check_z
        ldy #95
        lda #0
@cm_zinf:
        sta ec_p3,y
        dey
        bpl @cm_zinf
        clc                     ; C=0: k ≡ 0 mod n is a normal result
        rts

@cm_copy_out:
        ; --- Final result currently lives in ec_p1; copy to ec_p3. ---
        ldy #95
@cm_finc:
        lda ec_p1,y
        sta ec_p3,y
        dey
        bpl @cm_finc
        clc                     ; C=0: success
        rts

; --- Comb scalar-mul state vars ---
cm_byte_off:    .byte 0
cm_bit_mask:    .byte 0
cm_loop_ctr:    .byte 0
cm_idx:         .byte 0
cm_r_inf:       .byte 0
cm_seeded:      .byte 0         ; precompute helper
cm_anch_idx:    .byte 0         ; precompute helper

