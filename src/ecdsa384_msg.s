.setcpu "6502"

; ===========================================================================
; ecdsa384_msg.s -- One-shot hash-then-verify wrapper for P-384 ECDSA.
;
; Factored out of src/ecdsa384.s as part of #40 (SPEC §6) so the
; lib-p384-verify minimal archive can ship the verify primitive without
; needing SHA-384. Consumers that drive sha384_init / update (n times) /
; final themselves (e.g. TLS-style streaming transcripts spanning multiple
; buffers) link against ecdsa_verify_384 directly and never see this file.
; Consumers that want the "give me a struct + message, run the whole
; pipeline" one-shot path pull in this object.
;
; The hash is NOT in this library. It comes from the sibling library c64-sha2:
; link sha2-sha512.a, sha2-sha512-compact.a or sha2.a beside this archive
; (API.md §8.4.1). No archive here bundles it, so a consumer that also uses
; c64-sha2 directly gets one copy. This is the only object that needs it.
;
; Calling contract documented inline at ecdsa_verify_with_message_384; the
; underlying ecdsa_verify_384 routine lives in its own translation unit. The
; test-only trampoline
; (ecdsa_verify_with_msg_384_tramp) lives in src/main.s with the other
; test/bench trampolines (issue #63): keeping it here made this object
; import the test-driver buffers, which are excluded from every consumer
; archive, so the shipping wrapper was unlinkable from any archive.
; ===========================================================================

.segment "LIB_NISTCURVES_P384_CODE"

.export ecdsa_verify_with_message_384

.importzp fp_dst

; --- The base ecdsa verify ABI we wrap ---
.import ecdsa_verify_384

; --- SHA-384, from c64-sha2 ---
.import sha384_init, sha384_update, sha384_final
.import sha384_digest
; The caller's message pointer and length. This file never reads them
; (sha384_update does), so a plain .importzp would be dropped from the object.
; Forced, so a link without c64-sha2 names the slots the caller writes.
;
; That alone does not make the sha384_* names c64-sha2's: its slots live in a
; different member. A v0.16.0 nistcurves-p384-sha384.a left between our archive
; and c64-sha2 on the link line resolved sha384_* from the old code, which reads sha_src,
; and linked clean. sha512_update is forced for that case. It lives in the same
; c64-sha2 member as sha384_* and no release of this library exported it, so
; that member is always pulled and the old archive, in that position, fails the
; link with "Duplicate external identifier: 'sha384_digest'". In other positions
; it is not refused (API.md §8.4.1). Nothing here calls sha512_update.
.forceimport sha2_src: zeropage, sha2_len: zeropage, sha512_update

; --- ecdsa_verify_with_message_384 scratch ---
.import ecdsa384_msg_struct_ptr

; ===========================================================================
; ecdsa_verify_with_message_384 -- one-shot "hash message + verify" wrapper.
;
; Thin shim around sha384_init / sha384_update / sha384_final / ecdsa_verify_384.
; Equivalent to the caller doing:
;
;     jsr sha384_init
;     ; sha2_src / sha2_len pre-set by caller
;     jsr sha384_update
;     jsr sha384_final
;     ; copy sha384_digest into struct[96..143]
;     ; restore A/X to struct pointer
;     jsr ecdsa_verify_384
;
; Calling contract:
;   Entry:
;     A = low byte, X = high byte of a pointer to a 240-byte struct:
;       +0    r       48 B big-endian
;       +48   s       48 B big-endian
;       +96   h_slot  48 B  -- INPUT-IGNORED. Wrapper overwrites it with the
;                              SHA-384 digest of the message before calling
;                              ecdsa_verify_384. The struct must be writable.
;       +144  pub_x   48 B big-endian affine X of public key
;       +192  pub_y   48 B big-endian affine Y of public key
;     sha2_src (ZP, 2 B, c64-sha2's slot) -- pointer to message bytes
;     sha2_len (ZP, 2 B, c64-sha2's slot) -- message length in bytes, 0..65535
;                          (one update call; a longer message has to drive the
;                          SHA ABI directly and call ecdsa_verify_384)
;   Output: C=0 VALID, C=1 INVALID/malformed (matches ecdsa_verify_384).
;   Clobbers: everything -- composes ecdsa_verify_384 + the SHA streaming
;             primitives, both of which clobber freely.
;
; Streaming caveat: this routine issues exactly one sha384_update call. To
; hash a transcript fragmented across multiple buffers (e.g. TLS) call
; sha384_init / sha384_update (multiple) / sha384_final directly, then
; jsr ecdsa_verify_384 with sha384_digest already stored at struct[96..143].
; ===========================================================================
ecdsa_verify_with_message_384:
        ; Save struct pointer across the SHA calls (which clobber A/X/Y).
        sta ecdsa384_msg_struct_ptr+0
        stx ecdsa384_msg_struct_ptr+1

        ; --- Hash the message --------------------------------------------------
        jsr sha384_init
        ; sha2_src / sha2_len already set up by caller; sha384_update consumes
        ; them. For a zero-length message sha384_update returns immediately.
        jsr sha384_update
        jsr sha384_final          ; sha384_digest = SHA-384(message), 48 B BE

        ; --- Splice digest into struct[96..143] -------------------------------
        ; struct + 96 -> fp_dst.
        clc
        lda ecdsa384_msg_struct_ptr+0
        adc #96
        sta fp_dst
        lda ecdsa384_msg_struct_ptr+1
        adc #0
        sta fp_dst+1

        ; Copy 48 BE bytes from sha384_digest into (fp_dst). 47 ($2F) has bit 7
        ; clear so ldy #47 / dey / bpl is safe; the loop body uses Y for both
        ; src and (fp_dst),y dst so no LDA-clobbers-Z hazard against BPL on the
        ; final iteration (BPL tests the N flag set by DEY, not the loaded
        ; byte). Same idiom as fp_reverse48's phase 2.
        ldy #47
@msg_cp:
        lda sha384_digest, y
        sta (fp_dst), y
        dey
        bpl @msg_cp

        ; --- Restore struct pointer to A/X and tail-call ecdsa_verify_384 -----
        ; The verify routine's first action is to save A/X into ecdsa384_in_ptr,
        ; then re-establish the REU defensive state, exactly as needed.
        lda ecdsa384_msg_struct_ptr+0
        ldx ecdsa384_msg_struct_ptr+1
        jmp ecdsa_verify_384      ; tail-call: C return passes through
