CA65 = ca65

# Every ca65 recipe in this file starts with $(ASSEMBLE) -- write new variant
# rules the same way. Besides the fixed flags it carries `--create-dep`, which
# makes ca65 write build/<object>.o.d naming the object's source AND every
# header it `.include`s (issue #178). Those .d files are `-include`d below,
# so editing src/nistcurves_sqtab_base.inc, src/reu_banks.inc, src/precalc_table.inc,
# src/reu_dma_done.inc -- or any header added later -- reassembles exactly the
# objects (every variant) that include it. Before this, no recipe named its
# headers: a header edit left `make` / `make lib-*` answering "Nothing to be
# done" over a stale artifact. The .d also lists each header as an empty
# target, so deleting or renaming one does not wedge make with "No rule to
# make target". Recipe-level, not a hand-written prerequisite list: a new
# variant rule inherits it by copy-paste, and a new `.include` needs no
# Makefile edit. Pinned by `make check-inc-deps` (tools/check_inc_deps.py).
# `$@.d`, not `$(@:.o=.d)`: tools/check_archives.py expands these recipes to
# read each arm's -D set and (deliberately) fails hard on any surviving `$(`.
ASSEMBLE = $(CA65) --cpu 6502 -g --create-dep $@.d

# A killed build (SIGKILL, OOM, power loss) leaves a half-written output that
# is newer than its inputs, so make would accept it. Every recipe that writes
# an object, archive, PRG or packaged file runs $(BEGIN_OUT) first and
# $(END_OUT) last; a marker that survives makes the next run rebuild that
# output (see the end of this file). Write new rules the same way.
BEGIN_OUT = @touch $@.partial
END_OUT   = @rm -f $@.partial
# A failing (or interrupted) recipe does not leave its target behind.
.DELETE_ON_ERROR:

# Consumer-supplied assembler defines, forwarded to EVERY ca65 invocation
# below (c64-lib-contract #76 item A.1). Empty by default, so the default
# build is unaffected.
#
# SPEC §2 states normatively that every ZP slot is `.ifndef`-guarded so a
# consumer "can override the slot via `ca65 -D <slot>=$<addr>`", and SPEC §6
# tells that consumer to obtain the library by running `make lib-<variant>`.
# Before this variable those two clauses did not meet: the recipes hard-coded
# their flag list, so an override passed to make was SILENTLY DISCARDED --
# no error, just the default address, discovered later as a ZP collision.
#
#   make lib-p256-verify CONTRACT_DEFINES='-D fp_src1=0x50 -D fp_src2=0x54'
#   make lib CONTRACT_DEFINES='-D LIB_SHARED_SQTAB_BASE=0x8800'
#   make lib CONTRACT_DEFINES='-D LIB_NO_BARE_EXPORTS=1'
#
# USE C-STYLE HEX (0x50), NOT ca65's `$50`, in this variable. A `$` here
# passes through make AND the recipe shell, and every escaping of it is
# either wrong or fragile -- measured on GNU make + /bin/sh:
#
#   CONTRACT_DEFINES='-D fp_src1=$50'      -> make eats `$5`      -> fp_src1 = 0
#   CONTRACT_DEFINES='-D fp_src1=$$50'     -> shell eats `$5`     -> fp_src1 = 0
#   CONTRACT_DEFINES='-D fp_src1=$$$$50'   -> shell `$$` = its PID -> fp_src1 = 7456950
#   CONTRACT_DEFINES='-D fp_src1=\$$50'    -> correct             -> fp_src1 = $50
#   CONTRACT_DEFINES='-D fp_src1=0x50'     -> correct             -> fp_src1 = $50
#
# The third is the dangerous one: it silently yields a plausible-looking
# address that varies per invocation, with no error from make, the shell,
# ca65 or ld65. ca65 accepts 0x-prefixed hex natively, so preferring it
# sidesteps the whole class.
#
# A consumer cannot silently displace a variant's defining switch: ca65
# rejects a second -D of the same symbol ("'FP_ONCHIP_MUL' is already
# defined"), so repeating a switch a lib-* target already sets FAILS that
# build. One define set reused across several lib-* targets must therefore
# leave out each target's own switches.
CONTRACT_DEFINES ?=

# Zero-page slot overrides, forwarded ONLY to the src/zp_config.s recipes.
# These CANNOT go in CONTRACT_DEFINES: every other TU reaches a slot with
# `.importzp`, and a command-line `-D` of an imported name is a hard error --
#
#   ca65 ... -D fp_src1=0x50 src/fp256.s
#   src/fp256.s(6): Error: Symbol 'fp_src1' is already defined
#
# so forwarding a ZP override everywhere fails the build rather than
# relocating the slot. zp_config.s is the only TU that DEFINES the slots
# (`.ifndef`-guarded, then `.exportzp`), so the override belongs there alone
# and every importer picks the new address up through the export.
#
#   make lib-p256-verify CONTRACT_ZP_DEFINES='-D fp_src1=0x50 -D fp_src2=0x54'
#
# Same 0x-hex rule as CONTRACT_DEFINES above -- do not write ca65's `$50` here.
CONTRACT_ZP_DEFINES ?=
LD65 = ld65

SRC_DIR = src
BUILD_DIR = build
# make splits every target and prerequisite list on spaces, and `clean` would
# then delete the wrong paths. (A checkout directory with spaces is fine.)
ifneq ($(words $(BUILD_DIR)),1)
$(error BUILD_DIR must not contain spaces (got '$(BUILD_DIR)'))
endif

PRG = $(BUILD_DIR)/nist-curves.prg
LABELS = $(BUILD_DIR)/labels.txt
LABELS_RAW = $(BUILD_DIR)/labels_raw.txt
DBG = $(BUILD_DIR)/nist-curves.dbg
CFG = $(SRC_DIR)/c64.cfg

# Source modules (order matters for linking — matches original !source chain).
# data.s was split per-curve / per-feature for issue #40 / SPEC §6 so the
# minimal-archive build targets below can exclude buffers their use case
# doesn't touch (Lim-Lee anchors, the other curve's state, test-driver
# scratch). SHA-384 is not here: the PRGs link it from c64-sha2 (below).
MODULES = main constants zp_config zp_aliases lib_version reu_config lib_manifest \
          precalc_manifest mul_8x8 reu_mul_init \
          fp256 mod256 curve256 points256_core points256_comb inv256 ecdsa256 \
          fp384 mod384 curve384 points384_core points384_comb ecdsa384 ecdsa384_msg \
          data_shared data_reu_wait data_mul_stage mul_aliases data_p256 data_p256_invref data_p256_limlee \
          data_p384 data_p384_limlee data_test

CA65_SRCS = $(addprefix $(SRC_DIR)/,$(addsuffix .s,$(MODULES)))
OBJECTS   = $(addprefix $(BUILD_DIR)/,$(addsuffix .o,$(MODULES)))

LIB_DIR = $(BUILD_DIR)/lib

# --- knob-staleness guard (was SPEC §6.3, RETIRED at contract 1.0.0) ---------
# §6.3 and §6.7 are cited by their tag below and resolve at
# `git show v0.17.1:SPEC.md`; RETIRED.md asks adopters not to rewrite such
# citations, and these are history, not live obligations. What survives is
# §6.2's define-scoping rule -- and the artifact-flipped property itself, which
# is now ours to keep rather than something the contract asks for.
# CONTRACT_DEFINES / CONTRACT_ZP_DEFINES reach every TU's assembly flags, but
# make cannot see a knob-VALUE change: a re-invocation with different defines
# would reuse every stale object and exit 0 with an artifact other than the
# one requested -- the v0.10.5 shape-3 "silent no-op" (measured here during
# the issue #123 repro: `make lib-p256-verify-onchip CONTRACT_DEFINES=...`
# answered "Nothing to be done"). Pinned by the defines-staleness leg in
# tools/check_archives.py and by tools/check_inc_deps.py.
#
# Design (issues #178 / #180). Parse time only COMPARES: a pure read of the
# stamp, no writes, no deletes. When the knobs differ, every knob-dependent
# output -- every object, archive and PRG, see the end of this file -- gets
# the phony prerequisite `knobs-changed`, whose RECIPE deletes the old
# objects, archives, PRGs, labels and dbg and then records the new knobs.
# Because the actions live in a recipe, make itself decides whether they
# run, whatever route its flags arrived by (command line, environment,
# `make -e`, MAKEFLAGS set inside a makefile, sub-makes, 4.x formats):
#   -n   prints the wipe and the full rebuild, executes nothing;
#   -q   answers "stale" (a phony prerequisite is always out of date);
#   -t   touches the outputs but never runs the recipe, so the stamp keeps
#        the OLD knobs and the next real build still rebuilds everything;
#   goals that do not depend on an output (clean, dist, check-release-*,
#   check-harness-routing, check-inc-deps, check-bench-tools) never run it.
# Every object depends on `knobs-changed` directly, so even under -j its
# rm finishes before any recipe that writes an object.
# The delete precedes the stamp write, so a build that fails part-way can
# never leave stamp == new beside an object built with the old knobs.
# Issue #144: the LINKED artifacts are forced too, not only the objects --
# GNU make 3.81 compares mtimes at whole-second granularity, so a
# same-second reassembly could otherwise leave make judging an existing
# .prg up to date and exit 0 carrying the PREVIOUS knob's artifact.
CONTRACT_STAMP := $(BUILD_DIR)/.contract-defines.stamp
CURRENT_KNOBS := $(strip $(CONTRACT_DEFINES) @ $(CONTRACT_ZP_DEFINES))
STORED_KNOBS  := $(strip $(shell cat $(CONTRACT_STAMP) 2>/dev/null))
ifneq ($(CURRENT_KNOBS),$(STORED_KNOBS))
KNOB_FORCE := knobs-changed
endif

# Goals that build nothing. Used ONLY to skip the `.d` include below, so that
# `make clean` still parses (and so recovers) when a .d file is corrupt.
NON_BUILD_GOALS := clean dist check-harness-routing check-release-notes \
                   check-release-state check-inc-deps check-bench-tools
NON_BUILD_ONLY := $(if $(MAKECMDGOALS),$(if $(filter-out $(NON_BUILD_GOALS),$(MAKECMDGOALS)),,yes))

.PHONY: all clean bench-u64 dist knobs-changed \
        lib lib-p256-verify lib-p384-verify lib-p384-curve \
        lib-app-owned lib-onchip lib-p256-verify-onchip lib-p384-verify-onchip \
        lib-p384-curve-onchip lib-p256-comb lib-p256-comb-onchip \
        check-archives check-docs

all: $(PRG)

knobs-changed:
	@mkdir -p $(BUILD_DIR)
	rm -f $(BUILD_DIR)/*.o $(LIB_DIR)/*.a $(BUILD_DIR)/*.prg $(BUILD_DIR)/labels*.txt $(BUILD_DIR)/*.dbg
	@printf '%s' "$(CURRENT_KNOBS)" > $(CONTRACT_STAMP)

# Every object also depends on this Makefile: the recipe flags live here, so
# a flag edit (or a checkout that touches only the Makefile) must reassemble
# rather than leave objects built with the old flags. Errs toward rebuilding
# -- a comment-only edit reassembles too, which costs seconds. Objects that do
# not exist yet are built regardless, so the wildcard needs no completeness.
$(wildcard $(BUILD_DIR)/*.o): Makefile

# Header dependencies written by ca65 --create-dep (see ASSEMBLE, issue #178).
# Not read for goals that build nothing: a corrupt .d is a parse error
# ("missing separator. Stop."), and `make clean` is the recovery for it.
ifeq ($(NON_BUILD_ONLY),)
-include $(filter-out $(patsubst %.partial,%.d,$(wildcard $(BUILD_DIR)/*.partial)),$(wildcard $(BUILD_DIR)/*.d))
endif

# --- c64-sha2 (SHA-384 for the test PRGs) ------------------------------------
# ecdsa_verify_with_message_384 hashes through the sibling library c64-sha2,
# a git submodule at libs/sha2. Only the four standalone PRGs link it. The
# lib* archives never bundle it (a consumer linking both would get every name
# twice) and build without the submodule.
#
# Its own Makefile builds it, into our BUILD_DIR so the submodule's tree stays
# clean, and outside $(LIB_DIR) because it is not one of our archives. Our
# CONTRACT_* knobs are NOT forwarded: they name this library's slots and
# switches, so the sha2 archive is knob-independent and stays out of the
# knobs-changed list at the end of this file. MAKEFLAGS is cleared for the
# same reason (command-line CONTRACT_* values travel in it).
#
# SHA2_MAKE, not $(MAKE), in the recipe: a recipe line containing $(MAKE) runs
# even under -n / -t / -q (see CHECK_MAKE), and -t would hand the sub-make a
# touch that leaves 0-byte objects behind (the issue #180 class).
SHA2_DIR   = libs/sha2
SHA2_BUILD = $(BUILD_DIR)/sha2
SHA2_LIB   = $(SHA2_BUILD)/lib/sha2-sha512.a
SHA2_DEPS  = $(wildcard $(SHA2_DIR)/Makefile $(SHA2_DIR)/src/*.s $(SHA2_DIR)/src/*.inc)
SHA2_MAKE := $(MAKE)
# Absolute, except when the checkout path has a space: the sub-make uses it in
# target names, which cannot hold one. It is then relative to SHA2_DIR, and
# `../../` is right only if SHA2_DIR is physically two levels below this tree
# (`make -C` through a symlink lands elsewhere, and its sub-make would delete
# and write files there), so the recipe checks that before doing anything.
SHA2_OUT = $(if $(filter /%,$(BUILD_DIR)),$(SHA2_BUILD),$(if $(filter 1,$(words $(CURDIR))),$(abspath $(SHA2_BUILD)),../../$(SHA2_BUILD)))

# `touch`: the sub-make leaves the archive alone when none of ITS inputs
# changed, and an untouched archive would relink the PRGs on every run.
$(SHA2_LIB): $(SHA2_DEPS) Makefile
	@case '$(SHA2_OUT)' in ../*) \
	  [ "$$(cd -P $(SHA2_DIR) && cd -P ../.. && pwd -P)" = "$$(pwd -P)" ] || { \
	    echo "error: this checkout's path contains a space, so SHA2_DIR ($(SHA2_DIR)) must be a real directory two levels below it, not a symlink or a path elsewhere" >&2; \
	    exit 1; };; \
	esac
	@mkdir -p $(BUILD_DIR)
	@if [ -e $(BUILD_DIR)/sha2.partial ]; then rm -rf $(SHA2_BUILD); fi
	@touch $(BUILD_DIR)/sha2.partial
	MAKEFLAGS= MFLAGS= $(SHA2_MAKE) -C $(SHA2_DIR) BUILD_DIR='$(SHA2_OUT)' CONTRACT_DEFINES= CONTRACT_ZP_DEFINES= lib-sha512
	touch $@
	@rm -f $(BUILD_DIR)/sha2.partial

# Phony, so a PRG build without the submodule always stops here, even when an
# archive from an earlier checkout is still in BUILD_DIR.
.PHONY: sha2-missing
sha2-missing:
	@echo "error: $(SHA2_DIR) is not checked out. The test PRGs link SHA-384 from c64-sha2; run: git submodule update --init" >&2
	@echo "       (make lib and every lib-* target build without it)" >&2
	@exit 1
ifeq ($(wildcard $(SHA2_DIR)/Makefile),)
$(SHA2_LIB): sha2-missing
endif

# --- ca65 + ld65 multi-object build (default) ---
# -g on ca65 embeds source-line debug info in each .o; --dbgfile on ld65
# aggregates that into a single VICE/c64-debugger-loadable debug file.
# The .prg is byte-identical with or without -g; debug data lives in .o
# metadata only and the .dbg is a separate output.
$(PRG): $(SHA2_LIB) $(OBJECTS) $(CFG) | $(BUILD_DIR)
	$(BEGIN_OUT)
	$(LD65) -o $(PRG) -C $(CFG) -Ln $(LABELS_RAW) --dbgfile $(DBG) $(OBJECTS) $(SHA2_LIB)
	sed 's/^al \([0-9a-fA-F]\{2\}\)\([0-9a-fA-F]\{4\}\) /al C:\2 /' $(LABELS_RAW) > $(LABELS)
	$(END_OUT)

# Pattern rule: assemble each .s to .o
$(BUILD_DIR)/%.o: $(SRC_DIR)/%.s | $(BUILD_DIR)
	$(BEGIN_OUT)
	$(ASSEMBLE) -I $(SRC_DIR) $(CONTRACT_DEFINES) -o $@ $<
	$(END_OUT)

# No-comb ECDSA verify variants (issue #61): same sources, -D ECDSA_NO_COMB.
# P-256 computes u1*G + u2*Q in one joint ladder over {G, Q, G+Q}; P-384
# routes u1*G through ec_scalar_mul_var_384 seeded at G. Both drop the link
# dependency on points256_comb.o / points384_comb.o. Consumed by the verify
# archives and the nocomb test PRG below; the default build never uses them.
$(BUILD_DIR)/ecdsa256_nocomb.o: $(SRC_DIR)/ecdsa256.s | $(BUILD_DIR)
	$(BEGIN_OUT)
	$(ASSEMBLE) -D ECDSA_NO_COMB -I $(SRC_DIR) $(CONTRACT_DEFINES) -o $@ $<
	$(END_OUT)
$(BUILD_DIR)/ecdsa384_nocomb.o: $(SRC_DIR)/ecdsa384.s | $(BUILD_DIR)
	$(BEGIN_OUT)
	$(ASSEMBLE) -D ECDSA_NO_COMB -I $(SRC_DIR) $(CONTRACT_DEFINES) -o $@ $<
	$(END_OUT)

# Nocomb test PRG (issue #61): the standalone test PRG with the two nocomb
# verify objects substituted, so the full oracle test suite can exercise the
# no-comb paths end-to-end:
#   make nocomb-prg
#   C64_PRG_NAME=nist-curves-nocomb.prg C64_LABELS_NAME=labels_nocomb.txt \
#     C64_SKIP_BUILD=1 python3 tools/test_ecdsa_verify.py
# Everything else (boot init, trampolines, comb precompute) is unchanged; the
# comb tables still populate at boot but the verify routines never call them.
PRG_NOCOMB = $(BUILD_DIR)/nist-curves-nocomb.prg
NOCOMB_OBJECTS = $(subst $(BUILD_DIR)/ecdsa256.o,$(BUILD_DIR)/ecdsa256_nocomb.o,$(subst $(BUILD_DIR)/ecdsa384.o,$(BUILD_DIR)/ecdsa384_nocomb.o,$(OBJECTS)))

.PHONY: nocomb-prg
nocomb-prg: $(PRG_NOCOMB)

$(PRG_NOCOMB): $(SHA2_LIB) $(NOCOMB_OBJECTS) $(CFG) | $(BUILD_DIR)
	$(BEGIN_OUT)
	$(LD65) -o $@ -C $(CFG) -Ln $(BUILD_DIR)/labels_nocomb_raw.txt $(NOCOMB_OBJECTS) $(SHA2_LIB)
	sed 's/^al \([0-9a-fA-F]\{2\}\)\([0-9a-fA-F]\{4\}\) /al C:\2 /' $(BUILD_DIR)/labels_nocomb_raw.txt > $(BUILD_DIR)/labels_nocomb.txt
	$(END_OUT)

# On-chip-mul turbo-profile variant (issue #69): -D FP_ONCHIP_MUL replaces
# the REU DMA row fetch in fp_mul/fp_sqr (both curves) with sparse on-chip
# row generation via ct_mul_8x8 (gen_mul_row / gen_mul_row_384 in mul_8x8.s).
# Trades CPU cycles (which scale with turbo clock) for zero wall-clock-
# anchored DMA stall. Test with:
#   make onchip-prg
#   C64_PRG_NAME=nist-curves-onchip.prg C64_LABELS_NAME=labels_onchip.txt \
#     C64_SKIP_BUILD=1 python3 tools/test_ecdsa_verify.py
# Boot init (REU mul-table population, comb precompute) is unchanged; the
# mul table still populates at boot but fp_mul/fp_sqr never DMA from it.
$(BUILD_DIR)/fp256_onchip.o: $(SRC_DIR)/fp256.s | $(BUILD_DIR)
	$(BEGIN_OUT)
	$(ASSEMBLE) -D FP_ONCHIP_MUL -I $(SRC_DIR) $(CONTRACT_DEFINES) -o $@ $<
	$(END_OUT)
$(BUILD_DIR)/fp384_onchip.o: $(SRC_DIR)/fp384.s | $(BUILD_DIR)
	$(BEGIN_OUT)
	$(ASSEMBLE) -D FP_ONCHIP_MUL -I $(SRC_DIR) $(CONTRACT_DEFINES) -o $@ $<
	$(END_OUT)
$(BUILD_DIR)/mul_8x8_onchip.o: $(SRC_DIR)/mul_8x8.s | $(BUILD_DIR)
	$(BEGIN_OUT)
	$(ASSEMBLE) -D FP_ONCHIP_MUL -I $(SRC_DIR) $(CONTRACT_DEFINES) -o $@ $<
	$(END_OUT)

PRG_ONCHIP = $(BUILD_DIR)/nist-curves-onchip.prg
ONCHIP_OBJECTS = $(subst $(BUILD_DIR)/precalc_manifest.o,$(BUILD_DIR)/precalc_manifest_onchip.o,$(subst $(BUILD_DIR)/lib_manifest.o,$(BUILD_DIR)/lib_manifest_onchip.o,$(subst $(BUILD_DIR)/fp256.o,$(BUILD_DIR)/fp256_onchip.o,$(subst $(BUILD_DIR)/fp384.o,$(BUILD_DIR)/fp384_onchip.o,$(subst $(BUILD_DIR)/mul_8x8.o,$(BUILD_DIR)/mul_8x8_onchip.o,$(OBJECTS))))))

.PHONY: onchip-prg
onchip-prg: $(PRG_ONCHIP)

# Onchip + no-comb test PRG (issue #71): both -D flags — the zero-REU
# configuration. fp_mul/fp_sqr compute rows on-chip AND the verifiers take the
# no-comb paths, so the verify path issues no REU DMA at all.
# Validate on a stock (REU-less) machine with:
#   make onchip-nocomb-prg
#   C64_PRG_NAME=nist-curves-onchip-nocomb.prg \
#   C64_LABELS_NAME=labels_onchip_nocomb.txt \
#   C64_SKIP_BUILD=1 C64_INIT_TIMEOUT=1800 C64_NO_REU=1 \
#     python3 tools/test_ecdsa_verify.py
# Boot still runs reu_mul_init + ec_precompute_* (writes vanish into open
# bus without an REU; comb tables are never read by the nocomb verifiers).
PRG_ONCHIP_NOCOMB = $(BUILD_DIR)/nist-curves-onchip-nocomb.prg
ONCHIP_NOCOMB_OBJECTS = $(subst $(BUILD_DIR)/ecdsa256.o,$(BUILD_DIR)/ecdsa256_nocomb.o,$(subst $(BUILD_DIR)/ecdsa384.o,$(BUILD_DIR)/ecdsa384_nocomb.o,$(ONCHIP_OBJECTS)))

.PHONY: onchip-nocomb-prg
onchip-nocomb-prg: $(PRG_ONCHIP_NOCOMB)

$(PRG_ONCHIP_NOCOMB): $(SHA2_LIB) $(ONCHIP_NOCOMB_OBJECTS) $(CFG) | $(BUILD_DIR)
	$(BEGIN_OUT)
	$(LD65) -o $@ -C $(CFG) -Ln $(BUILD_DIR)/labels_onchip_nocomb_raw.txt $(ONCHIP_NOCOMB_OBJECTS) $(SHA2_LIB)
	sed 's/^al \([0-9a-fA-F]\{2\}\)\([0-9a-fA-F]\{4\}\) /al C:\2 /' $(BUILD_DIR)/labels_onchip_nocomb_raw.txt > $(BUILD_DIR)/labels_onchip_nocomb.txt
	$(END_OUT)

$(PRG_ONCHIP): $(SHA2_LIB) $(ONCHIP_OBJECTS) $(CFG) | $(BUILD_DIR)
	$(BEGIN_OUT)
	$(LD65) -o $@ -C $(CFG) -Ln $(BUILD_DIR)/labels_onchip_raw.txt $(ONCHIP_OBJECTS) $(SHA2_LIB)
	sed 's/^al \([0-9a-fA-F]\{2\}\)\([0-9a-fA-F]\{4\}\) /al C:\2 /' $(BUILD_DIR)/labels_onchip_raw.txt > $(BUILD_DIR)/labels_onchip.txt
	$(END_OUT)

# --- U64E ECDSA / scalar_mul_var bench (requires live Ultimate 64 hardware) ---
# The `bench_*_tramp` wrappers in src/main.s emit $BFFF markers for the
# optional --debug-stream cross-check. Set U64_HOST=<ip> and optionally
# U64_PASSWORD=<pw>. Set BENCH_DEBUG_STREAM=1 to turn on the bus-trace
# cross-check (requires stream destination configured on the U64E).
bench-u64: $(PRG)
	python3 tools/bench_ecdsa_u64.py

# --- Library archives (c64-lib-contract SPEC §6) -----------------------------
#
# Consumers fetch one of these `.a` files and link directly; no source patching
# or sed staging required (the pre-PR-#40 approach in c64-https). Each archive
# contains exactly the symbols a specific consumer use-case needs:
#
#   nistcurves.a               -- full library minus the test PRG driver.
#                                 Reasonable default for whole-library
#                                 consumers.
#   nistcurves-p256-verify.a   -- P-256 ECDSA verify only. Excludes the
#                                 Lim-Lee fixed-base comb (points256_comb,
#                                 data_p256_limlee), all P-384,
#                                 inv256.o + data_p256_invref.o (Fermat-based
#                                 modular inverse reference and its scratch --
#                                 production uses the binary-GCD path in
#                                 mod256.o), and the test driver.
#                                 Ships ecdsa256_nocomb.o (issue #61): the
#                                 packaged ecdsa_verify_256 links standalone,
#                                 with u1*G + u2*Q in one joint ladder
#                                 (slower than the comb; comb-speed verify
#                                 needs nistcurves-p256-comb.a or
#                                 nistcurves.a). See API.md §8.4.1.
#   nistcurves-p384-verify.a   -- P-384 ECDSA verify only. Mirror of p256-
#                                 verify for the P-384 side. Excludes the
#                                 hash-then-verify wrapper ecdsa384_msg.o
#                                 (consumers drive streaming SHA themselves).
#                                 Ships ecdsa384_nocomb.o (issue #61):
#                                 ecdsa_verify_384 links standalone; u1*G via
#                                 variable-base ladder. See API.md §8.4.1.
#   nistcurves-p384-curve.a    -- p384-verify plus the one-shot
#                                 ecdsa_verify_with_message_384 wrapper, for
#                                 the TLS 1.3 secp384r1+SHA-384 path. A
#                                 consumer of the wrapper also links a
#                                 c64-sha2 archive with SHA-384 (API.md
#                                 §8.4.1); ecdsa_verify_384 alone needs none.
#                                 Ships ecdsa384_nocomb.o (issue #61): u1*G
#                                 via variable-base ladder.
#
# No archive contains a hash. SHA-384 comes from the sibling library c64-sha2,
# and the wrapper's references to it are the one documented gap.
#
# Object-set composition is computed below as Make variables so the inventory
# stays self-describing. `make check-archives` ratchets this contract (the
# documented gaps above must match reality exactly -- tools/check_archives.py).

# Shared objects every archive includes: version + manifest + zp config.
# Consumers .import LIB_VERSION_* (semver), LIB_NISTCURVES_REU_BANKS_USED /
# ZP_USAGE_BYTES / RESIDENT_BYTES / COLD_BYTES (manifest, SPEC §5), and need
# our ZP slots reserved when they don't pre-define them. The library's own
# REU bank/offset equates (LIB_NISTCURVES_REU_BANK_*, SPEC §3) live in
# reu_config.o and are pulled in by LIB_MUL_OBJS below.
LIB_CORE_OBJS = $(BUILD_DIR)/lib_version.o $(BUILD_DIR)/lib_manifest.o \
                $(BUILD_DIR)/precalc_manifest.o \
                $(BUILD_DIR)/zp_config.o \
                $(BUILD_DIR)/zp_aliases.o

# Default-arm zp_config needs its own rule so CONTRACT_ZP_DEFINES reaches it; the generic
# %.o pattern rule below would build it without them (c64-lib-contract #76 A.1).
$(BUILD_DIR)/zp_config.o: $(SRC_DIR)/zp_config.s | $(BUILD_DIR)
	$(BEGIN_OUT)
	$(ASSEMBLE) -I $(SRC_DIR) $(CONTRACT_DEFINES) $(CONTRACT_ZP_DEFINES) -o $@ $<
	$(END_OUT)

# --- §6.1 bare-alias TU (issue #154) -----------------------------------------
# src/zp_aliases.s carries the deprecated bare zp_tmp1/zp_tmp2/zp_ptr1/zp_ptr2
# and nothing else, so a consumer importing fp_src1 no longer drags four
# displaceable names in with the member. It ships in EVERY archive that ships
# the matching zp_config*.o -- see the LIB_CORE_* lists below -- because a
# name that vanished from an archive would owe a §6.5 deprecation window,
# which a same-archive move does not.
#
# NOTE THE FLAG ASYMMETRY, and do not "fix" it: these recipes take
# CONTRACT_DEFINES but NOT CONTRACT_ZP_DEFINES. zp_aliases.s DEFINES no slot;
# it `.importzp`s each canonical nistcurves_zp_* name and re-exports it bare,
# so a command-line `-D nistcurves_zp_ptr1=0x50` here would be
# `Symbol 'nistcurves_zp_ptr1' is already defined` -- the same hard error the
# CONTRACT_ZP_DEFINES comment at the top of this file documents for every
# other importing TU. The override reaches zp_config.o alone and the alias
# follows it through the link, which is what makes the two spellings
# undriftable. The `zp-alias link identity` leg of tools/check_archives.py
# drives an override through a real link to prove it.
#
# The default-arm object is built by the generic %.o pattern rule (which
# already passes CONTRACT_DEFINES and not CONTRACT_ZP_DEFINES) -- exactly
# right here, so it needs no rule of its own.
$(BUILD_DIR)/zp_aliases_p256verify.o: $(SRC_DIR)/zp_aliases.s | $(BUILD_DIR)
	$(BEGIN_OUT)
	$(ASSEMBLE) -D LIB_P256_VERIFY_ONLY -I $(SRC_DIR) $(CONTRACT_DEFINES) -o $@ $<
	$(END_OUT)
$(BUILD_DIR)/zp_aliases_p384verify.o: $(SRC_DIR)/zp_aliases.s | $(BUILD_DIR)
	$(BEGIN_OUT)
	$(ASSEMBLE) -D LIB_P384_VERIFY_ONLY -I $(SRC_DIR) $(CONTRACT_DEFINES) -o $@ $<
	$(END_OUT)
$(BUILD_DIR)/zp_aliases_p384curve.o: $(SRC_DIR)/zp_aliases.s | $(BUILD_DIR)
	$(BEGIN_OUT)
	$(ASSEMBLE) -D LIB_P384_CURVE_ONLY -I $(SRC_DIR) $(CONTRACT_DEFINES) -o $@ $<
	$(END_OUT)
$(BUILD_DIR)/zp_aliases_p256comb.o: $(SRC_DIR)/zp_aliases.s | $(BUILD_DIR)
	$(BEGIN_OUT)
	$(ASSEMBLE) -D LIB_P256_COMB_ONLY -I $(SRC_DIR) $(CONTRACT_DEFINES) -o $@ $<
	$(END_OUT)

# Per-variant manifest triples (issue #90). The three minimal curve
# archives previously inherited the whole-library ZP_USAGE_BYTES /
# REU_BANKS_USED / RESIDENT_BYTES / COLD_BYTES and precalc row set from
# lib_manifest.o / precalc_manifest.o / zp_config.o, over-claiming in the
# fail-closed direction (ZP 32 vs a real 15/23 at the time, banks $07 vs $03,
# four precalc rows for tables the archive lacks).
#
# zp_config needs ONE object per variant, shared between that variant's
# onchip and non-onchip archives, because ZP truth does not depend on
# FP_ONCHIP_MUL (measured: each variant's two archives have byte-identical
# ZP import sets). lib_manifest / precalc_manifest need TWO per variant,
# because REU banks, COLD_BYTES, and the reu_mul precalc row all do depend
# on it. Same asymmetry as the un-suffixed zp_config.o already shared
# between nistcurves.a and nistcurves-onchip.a today.
$(BUILD_DIR)/zp_config_p256verify.o: $(SRC_DIR)/zp_config.s | $(BUILD_DIR)
	$(BEGIN_OUT)
	$(ASSEMBLE) -D LIB_P256_VERIFY_ONLY -I $(SRC_DIR) $(CONTRACT_DEFINES) $(CONTRACT_ZP_DEFINES) -o $@ $<
	$(END_OUT)
$(BUILD_DIR)/zp_config_p384verify.o: $(SRC_DIR)/zp_config.s | $(BUILD_DIR)
	$(BEGIN_OUT)
	$(ASSEMBLE) -D LIB_P384_VERIFY_ONLY -I $(SRC_DIR) $(CONTRACT_DEFINES) $(CONTRACT_ZP_DEFINES) -o $@ $<
	$(END_OUT)
$(BUILD_DIR)/zp_config_p384curve.o: $(SRC_DIR)/zp_config.s | $(BUILD_DIR)
	$(BEGIN_OUT)
	$(ASSEMBLE) -D LIB_P384_CURVE_ONLY -I $(SRC_DIR) $(CONTRACT_DEFINES) $(CONTRACT_ZP_DEFINES) -o $@ $<
	$(END_OUT)
$(BUILD_DIR)/zp_config_p256comb.o: $(SRC_DIR)/zp_config.s | $(BUILD_DIR)
	$(BEGIN_OUT)
	$(ASSEMBLE) -D LIB_P256_COMB_ONLY -I $(SRC_DIR) $(CONTRACT_DEFINES) $(CONTRACT_ZP_DEFINES) -o $@ $<
	$(END_OUT)

$(BUILD_DIR)/lib_manifest_p256verify.o: $(SRC_DIR)/lib_manifest.s | $(BUILD_DIR)
	$(BEGIN_OUT)
	$(ASSEMBLE) -D LIB_P256_VERIFY_ONLY -I $(SRC_DIR) $(CONTRACT_DEFINES) -o $@ $<
	$(END_OUT)
$(BUILD_DIR)/lib_manifest_p256verify_onchip.o: $(SRC_DIR)/lib_manifest.s | $(BUILD_DIR)
	$(BEGIN_OUT)
	$(ASSEMBLE) -D LIB_P256_VERIFY_ONLY -D FP_ONCHIP_MUL -I $(SRC_DIR) $(CONTRACT_DEFINES) -o $@ $<
	$(END_OUT)
$(BUILD_DIR)/lib_manifest_p384verify.o: $(SRC_DIR)/lib_manifest.s | $(BUILD_DIR)
	$(BEGIN_OUT)
	$(ASSEMBLE) -D LIB_P384_VERIFY_ONLY -I $(SRC_DIR) $(CONTRACT_DEFINES) -o $@ $<
	$(END_OUT)
$(BUILD_DIR)/lib_manifest_p384verify_onchip.o: $(SRC_DIR)/lib_manifest.s | $(BUILD_DIR)
	$(BEGIN_OUT)
	$(ASSEMBLE) -D LIB_P384_VERIFY_ONLY -D FP_ONCHIP_MUL -I $(SRC_DIR) $(CONTRACT_DEFINES) -o $@ $<
	$(END_OUT)
$(BUILD_DIR)/lib_manifest_p384curve.o: $(SRC_DIR)/lib_manifest.s | $(BUILD_DIR)
	$(BEGIN_OUT)
	$(ASSEMBLE) -D LIB_P384_CURVE_ONLY -I $(SRC_DIR) $(CONTRACT_DEFINES) -o $@ $<
	$(END_OUT)
$(BUILD_DIR)/lib_manifest_p384curve_onchip.o: $(SRC_DIR)/lib_manifest.s | $(BUILD_DIR)
	$(BEGIN_OUT)
	$(ASSEMBLE) -D LIB_P384_CURVE_ONLY -D FP_ONCHIP_MUL -I $(SRC_DIR) $(CONTRACT_DEFINES) -o $@ $<
	$(END_OUT)
$(BUILD_DIR)/lib_manifest_p256comb.o: $(SRC_DIR)/lib_manifest.s | $(BUILD_DIR)
	$(BEGIN_OUT)
	$(ASSEMBLE) -D LIB_P256_COMB_ONLY -I $(SRC_DIR) $(CONTRACT_DEFINES) -o $@ $<
	$(END_OUT)
$(BUILD_DIR)/lib_manifest_p256comb_onchip.o: $(SRC_DIR)/lib_manifest.s | $(BUILD_DIR)
	$(BEGIN_OUT)
	$(ASSEMBLE) -D LIB_P256_COMB_ONLY -D FP_ONCHIP_MUL -I $(SRC_DIR) $(CONTRACT_DEFINES) -o $@ $<
	$(END_OUT)

$(BUILD_DIR)/precalc_manifest_p256verify.o: $(SRC_DIR)/precalc_manifest.s | $(BUILD_DIR)
	$(BEGIN_OUT)
	$(ASSEMBLE) -D LIB_P256_VERIFY_ONLY -I $(SRC_DIR) $(CONTRACT_DEFINES) -o $@ $<
	$(END_OUT)
$(BUILD_DIR)/precalc_manifest_p256verify_onchip.o: $(SRC_DIR)/precalc_manifest.s | $(BUILD_DIR)
	$(BEGIN_OUT)
	$(ASSEMBLE) -D LIB_P256_VERIFY_ONLY -D FP_ONCHIP_MUL -I $(SRC_DIR) $(CONTRACT_DEFINES) -o $@ $<
	$(END_OUT)
$(BUILD_DIR)/precalc_manifest_p384verify.o: $(SRC_DIR)/precalc_manifest.s | $(BUILD_DIR)
	$(BEGIN_OUT)
	$(ASSEMBLE) -D LIB_P384_VERIFY_ONLY -I $(SRC_DIR) $(CONTRACT_DEFINES) -o $@ $<
	$(END_OUT)
$(BUILD_DIR)/precalc_manifest_p384verify_onchip.o: $(SRC_DIR)/precalc_manifest.s | $(BUILD_DIR)
	$(BEGIN_OUT)
	$(ASSEMBLE) -D LIB_P384_VERIFY_ONLY -D FP_ONCHIP_MUL -I $(SRC_DIR) $(CONTRACT_DEFINES) -o $@ $<
	$(END_OUT)
$(BUILD_DIR)/precalc_manifest_p384curve.o: $(SRC_DIR)/precalc_manifest.s | $(BUILD_DIR)
	$(BEGIN_OUT)
	$(ASSEMBLE) -D LIB_P384_CURVE_ONLY -I $(SRC_DIR) $(CONTRACT_DEFINES) -o $@ $<
	$(END_OUT)
$(BUILD_DIR)/precalc_manifest_p384curve_onchip.o: $(SRC_DIR)/precalc_manifest.s | $(BUILD_DIR)
	$(BEGIN_OUT)
	$(ASSEMBLE) -D LIB_P384_CURVE_ONLY -D FP_ONCHIP_MUL -I $(SRC_DIR) $(CONTRACT_DEFINES) -o $@ $<
	$(END_OUT)
$(BUILD_DIR)/precalc_manifest_p256comb.o: $(SRC_DIR)/precalc_manifest.s | $(BUILD_DIR)
	$(BEGIN_OUT)
	$(ASSEMBLE) -D LIB_P256_COMB_ONLY -I $(SRC_DIR) $(CONTRACT_DEFINES) -o $@ $<
	$(END_OUT)
$(BUILD_DIR)/precalc_manifest_p256comb_onchip.o: $(SRC_DIR)/precalc_manifest.s | $(BUILD_DIR)
	$(BEGIN_OUT)
	$(ASSEMBLE) -D LIB_P256_COMB_ONLY -D FP_ONCHIP_MUL -I $(SRC_DIR) $(CONTRACT_DEFINES) -o $@ $<
	$(END_OUT)

LIB_CORE_P256VERIFY_OBJS = $(BUILD_DIR)/lib_version.o \
                $(BUILD_DIR)/lib_manifest_p256verify.o \
                $(BUILD_DIR)/precalc_manifest_p256verify.o \
                $(BUILD_DIR)/zp_config_p256verify.o \
                $(BUILD_DIR)/zp_aliases_p256verify.o
LIB_CORE_P256VERIFY_ONCHIP_OBJS = $(BUILD_DIR)/lib_version.o \
                $(BUILD_DIR)/lib_manifest_p256verify_onchip.o \
                $(BUILD_DIR)/precalc_manifest_p256verify_onchip.o \
                $(BUILD_DIR)/zp_config_p256verify.o \
                $(BUILD_DIR)/zp_aliases_p256verify.o

LIB_CORE_P384VERIFY_OBJS = $(BUILD_DIR)/lib_version.o \
                $(BUILD_DIR)/lib_manifest_p384verify.o \
                $(BUILD_DIR)/precalc_manifest_p384verify.o \
                $(BUILD_DIR)/zp_config_p384verify.o \
                $(BUILD_DIR)/zp_aliases_p384verify.o
LIB_CORE_P384VERIFY_ONCHIP_OBJS = $(BUILD_DIR)/lib_version.o \
                $(BUILD_DIR)/lib_manifest_p384verify_onchip.o \
                $(BUILD_DIR)/precalc_manifest_p384verify_onchip.o \
                $(BUILD_DIR)/zp_config_p384verify.o \
                $(BUILD_DIR)/zp_aliases_p384verify.o

LIB_CORE_P256COMB_OBJS = $(BUILD_DIR)/lib_version.o \
                $(BUILD_DIR)/lib_manifest_p256comb.o \
                $(BUILD_DIR)/precalc_manifest_p256comb.o \
                $(BUILD_DIR)/zp_config_p256comb.o \
                $(BUILD_DIR)/zp_aliases_p256comb.o
LIB_CORE_P256COMB_ONCHIP_OBJS = $(BUILD_DIR)/lib_version.o \
                $(BUILD_DIR)/lib_manifest_p256comb_onchip.o \
                $(BUILD_DIR)/precalc_manifest_p256comb_onchip.o \
                $(BUILD_DIR)/zp_config_p256comb.o \
                $(BUILD_DIR)/zp_aliases_p256comb.o

LIB_CORE_P384CURVE_OBJS = $(BUILD_DIR)/lib_version.o \
                $(BUILD_DIR)/lib_manifest_p384curve.o \
                $(BUILD_DIR)/precalc_manifest_p384curve.o \
                $(BUILD_DIR)/zp_config_p384curve.o \
                $(BUILD_DIR)/zp_aliases_p384curve.o
LIB_CORE_P384CURVE_ONCHIP_OBJS = $(BUILD_DIR)/lib_version.o \
                $(BUILD_DIR)/lib_manifest_p384curve_onchip.o \
                $(BUILD_DIR)/precalc_manifest_p384curve_onchip.o \
                $(BUILD_DIR)/zp_config_p384curve.o \
                $(BUILD_DIR)/zp_aliases_p384curve.o

# Field / multiply machinery (shared by every curve-using archive).
# reu_mul_init.o is the SPEC §8.2 reu_mul provider (issue #81): default-
# profile archive consumers must be able to `jsr reu_mul_init` at boot
# (API.md §3), and shipping the provider makes lib_manifest.o's §8.0
# ownership claim ($0002) truthful. Deliberately absent from
# LIB_MUL_ONCHIP_OBJS below — the onchip profile never builds or reads
# the REU multiply table (issues #69/#78; verify-onchip archives contain
# zero REU DMA code, API.md §8.4.2).
LIB_MUL_OBJS  = $(BUILD_DIR)/constants.o $(BUILD_DIR)/reu_config.o \
                $(BUILD_DIR)/mul_8x8.o \
                $(BUILD_DIR)/reu_mul_init.o \
                $(BUILD_DIR)/data_shared.o \
                $(BUILD_DIR)/data_reu_wait.o \
                $(BUILD_DIR)/data_mul_stage.o \
                $(BUILD_DIR)/mul_aliases.o

# Per-curve verify object sets (core point ops only -- no comb).
# The verify ARCHIVES take the ecdsa*_nocomb.o variants (-D ECDSA_NO_COMB,
# issue #61): P-256 runs one joint u1*G + u2*Q ladder, P-384 routes u1*G
# through the variable-base ladder seeded at G, so the packaged verifiers
# link standalone without the comb objects. The full
# archive and the standalone PRG keep the comb-calling ecdsa*.o variants.
LIB_P256_VERIFY_BASE_OBJS = $(BUILD_DIR)/fp256.o $(BUILD_DIR)/mod256.o \
                      $(BUILD_DIR)/curve256.o $(BUILD_DIR)/points256_core.o \
                      $(BUILD_DIR)/data_p256.o
LIB_P256_VERIFY_OBJS = $(LIB_P256_VERIFY_BASE_OBJS) $(BUILD_DIR)/ecdsa256_nocomb.o
LIB_P384_VERIFY_BASE_OBJS = $(BUILD_DIR)/fp384.o $(BUILD_DIR)/mod384.o \
                      $(BUILD_DIR)/curve384.o $(BUILD_DIR)/points384_core.o \
                      $(BUILD_DIR)/data_p384.o
LIB_P384_VERIFY_OBJS = $(LIB_P384_VERIFY_BASE_OBJS) $(BUILD_DIR)/ecdsa384_nocomb.o

# Lim-Lee fixed-base comb objects (the full archives and, for P-256, the
# issue #117 comb archives).
LIB_P256_COMB_OBJS = $(BUILD_DIR)/points256_comb.o \
                    $(BUILD_DIR)/data_p256_limlee.o
LIB_P384_COMB_OBJS = $(BUILD_DIR)/points384_comb.o \
                    $(BUILD_DIR)/data_p384_limlee.o

# --- P-256 comb archives (issue #117) -----------------------------------------
# The comb-accelerated P-256 verify set without the P-384 members: the fastest verify configuration the library offers (Lim-Lee
# fixed-base u1*G via the comb-calling ecdsa256.o), previously reachable
# only by building the full archive and deleting members by hand -- which
# SPEC §6.1 makes non-conformant (an edited member set is outside every
# §5/§8.0 manifest claim) and which forced c64-https to exclude the comb
# profile from its §6.6 asserts. Written out explicitly (not $(subst)) so
# the check-archives ratchet can parse the real member set.
LIB_P256_COMB_ARCHIVE_OBJS = $(LIB_P256_VERIFY_BASE_OBJS) \
                $(BUILD_DIR)/ecdsa256.o $(LIB_P256_COMB_OBJS)
LIB_P256_COMB_ONCHIP_ARCHIVE_OBJS = $(BUILD_DIR)/fp256_onchip.o \
                $(BUILD_DIR)/mod256.o $(BUILD_DIR)/curve256.o \
                $(BUILD_DIR)/points256_core.o $(BUILD_DIR)/data_p256.o \
                $(BUILD_DIR)/ecdsa256.o $(LIB_P256_COMB_OBJS)

# The full archive bundles every shipping object. The test-driver translation
# units (main.o + data_test.o) are deliberately excluded -- consumers provide
# their own main and never use ecdsa_inputs_* / sha384_msg_buf. inv256.o
# stays in `lib.a` for whole-library consumers that may want the Fermat
# inverse reference path; it is excluded from minimal archives.
LIB_FULL_OBJS = $(LIB_CORE_OBJS) $(LIB_MUL_OBJS) \
                $(LIB_P256_VERIFY_BASE_OBJS) $(BUILD_DIR)/ecdsa256.o \
                $(LIB_P256_COMB_OBJS) \
                $(LIB_P384_VERIFY_BASE_OBJS) $(BUILD_DIR)/ecdsa384.o \
                $(LIB_P384_COMB_OBJS) \
                $(BUILD_DIR)/inv256.o $(BUILD_DIR)/data_p256_invref.o \
                $(BUILD_DIR)/ecdsa384_msg.o

# --- SPEC §6.3 required target: lib-app-owned ---------------------------------
# The `lib` member set assembled with ALL of this library's applicable §8.x
# deferral switches defined, so a consumer can request §8.0's APP_OWNED shape
# without knowing which switches this library happens to have. Per §8.0's
# conditional-mask rule the manifest attests the deferral:
# SHARED_PRIMITIVES drops every deferred bit ($0000) while SHARED_CONSUMES
# keeps them ($0007) -- the library still reads all three primitives, the app
# now provides them.
#
# Only three TUs gate on the switches, so only those get variant objects:
#   lib_manifest.s   the §8.0 mask
#   mul_8x8.s        sqtab_init + ct_mul_8x8 bodies + the §8.2 fetch surface
#   reu_mul_init.s   the §8.2 init body -- gated out ENTIRELY, so the object
#                    ships nothing and is excluded from the archive rather
#                    than added as an empty member
APP_OWNED_DEFINES = -D SHARED_SQTAB_INIT -D SHARED_REU_MUL_INIT \
                    -D SHARED_REU_MUL_FETCH -D SHARED_CT_MUL_8X8

$(BUILD_DIR)/lib_manifest_appowned.o: $(SRC_DIR)/lib_manifest.s | $(BUILD_DIR)
	$(BEGIN_OUT)
	$(ASSEMBLE) $(APP_OWNED_DEFINES) -I $(SRC_DIR) $(CONTRACT_DEFINES) -o $@ $<
	$(END_OUT)
$(BUILD_DIR)/mul_8x8_appowned.o: $(SRC_DIR)/mul_8x8.s | $(BUILD_DIR)
	$(BEGIN_OUT)
	$(ASSEMBLE) $(APP_OWNED_DEFINES) -I $(SRC_DIR) $(CONTRACT_DEFINES) -o $@ $<
	$(END_OUT)

# Explicit member list rather than $(subst ...) over LIB_FULL_OBJS: the
# check-archives ratchet parses these assignments to learn each archive's real
# member set, and it cannot expand a subst chain -- it would silently read the
# DEFAULT objects and pass an archive it had never actually inspected. Same
# reason the onchip lists are written out.
LIB_CORE_APP_OWNED_OBJS = $(BUILD_DIR)/lib_version.o \
                $(BUILD_DIR)/lib_manifest_appowned.o \
                $(BUILD_DIR)/precalc_manifest.o \
                $(BUILD_DIR)/zp_config.o \
                $(BUILD_DIR)/zp_aliases.o
# reu_mul_init.o is absent, not substituted: under SHARED_REU_MUL_INIT its
# whole body is gated out, so the object would ship nothing.
LIB_MUL_APP_OWNED_OBJS = $(BUILD_DIR)/constants.o $(BUILD_DIR)/reu_config.o \
                $(BUILD_DIR)/mul_8x8_appowned.o \
                $(BUILD_DIR)/data_shared.o \
                $(BUILD_DIR)/data_reu_wait.o \
                $(BUILD_DIR)/data_mul_stage.o \
                $(BUILD_DIR)/mul_aliases.o

LIB_APP_OWNED_OBJS = $(LIB_CORE_APP_OWNED_OBJS) $(LIB_MUL_APP_OWNED_OBJS) \
                $(LIB_P256_VERIFY_BASE_OBJS) $(BUILD_DIR)/ecdsa256.o \
                $(LIB_P256_COMB_OBJS) \
                $(LIB_P384_VERIFY_BASE_OBJS) $(BUILD_DIR)/ecdsa384.o \
                $(LIB_P384_COMB_OBJS) \
                $(BUILD_DIR)/inv256.o $(BUILD_DIR)/data_p256_invref.o \
                $(BUILD_DIR)/ecdsa384_msg.o


# --- FP_ONCHIP_MUL turbo-profile archives (issue #69) ------------------------
# Same archives with the on-chip-multiply field layer substituted: fp_mul /
# fp_sqr (both curves) compute rows via ct_mul_8x8 instead of REU DMA row
# fetches. Above ~30 MHz (P-256) / ~55 MHz (P-384) this is faster (the DMA
# stall is wall-clock-anchored); at stock 1 MHz the DMA-table profile wins
# ~2x. Verify-onchip archives issue no REU DMA at all (comb also excluded);
# consumer boot obligation shrinks to sqtab_init only (no SPEC §8.2 reu_mul
# provider needed). Manifest equates are profile-aware via
# lib_manifest_onchip.o (REU banks $04, §8.0 mask $0005 -- no §8.2 reu_mul
# ownership bit, issue #78) and precalc_manifest_onchip.o (no reu_mul
# precalc row; the lim_lee_comb_* rows stay -- onchip full/curve archives
# still use REU bank $02).
$(BUILD_DIR)/lib_manifest_onchip.o: $(SRC_DIR)/lib_manifest.s | $(BUILD_DIR)
	$(BEGIN_OUT)
	$(ASSEMBLE) -D FP_ONCHIP_MUL -I $(SRC_DIR) $(CONTRACT_DEFINES) -o $@ $<
	$(END_OUT)
$(BUILD_DIR)/precalc_manifest_onchip.o: $(SRC_DIR)/precalc_manifest.s | $(BUILD_DIR)
	$(BEGIN_OUT)
	$(ASSEMBLE) -D FP_ONCHIP_MUL -I $(SRC_DIR) $(CONTRACT_DEFINES) -o $@ $<
	$(END_OUT)

LIB_CORE_ONCHIP_OBJS = $(BUILD_DIR)/lib_version.o \
                $(BUILD_DIR)/lib_manifest_onchip.o \
                $(BUILD_DIR)/precalc_manifest_onchip.o \
                $(BUILD_DIR)/zp_config.o \
                $(BUILD_DIR)/zp_aliases.o
LIB_MUL_ONCHIP_OBJS = $(BUILD_DIR)/constants.o $(BUILD_DIR)/reu_config.o \
                $(BUILD_DIR)/mul_8x8_onchip.o \
                $(BUILD_DIR)/data_shared.o \
                $(BUILD_DIR)/data_reu_wait.o \
                $(BUILD_DIR)/data_mul_stage.o \
                $(BUILD_DIR)/mul_aliases.o
LIB_P256_VERIFY_ONCHIP_OBJS = $(BUILD_DIR)/fp256_onchip.o $(BUILD_DIR)/mod256.o \
                $(BUILD_DIR)/curve256.o $(BUILD_DIR)/points256_core.o \
                $(BUILD_DIR)/data_p256.o $(BUILD_DIR)/ecdsa256_nocomb.o
LIB_P384_VERIFY_ONCHIP_OBJS = $(BUILD_DIR)/fp384_onchip.o $(BUILD_DIR)/mod384.o \
                $(BUILD_DIR)/curve384.o $(BUILD_DIR)/points384_core.o \
                $(BUILD_DIR)/data_p384.o $(BUILD_DIR)/ecdsa384_nocomb.o
LIB_FULL_ONCHIP_OBJS = $(LIB_CORE_ONCHIP_OBJS) $(LIB_MUL_ONCHIP_OBJS) \
                $(BUILD_DIR)/fp256_onchip.o $(BUILD_DIR)/mod256.o \
                $(BUILD_DIR)/curve256.o $(BUILD_DIR)/points256_core.o \
                $(BUILD_DIR)/data_p256.o $(BUILD_DIR)/ecdsa256.o \
                $(LIB_P256_COMB_OBJS) \
                $(BUILD_DIR)/fp384_onchip.o $(BUILD_DIR)/mod384.o \
                $(BUILD_DIR)/curve384.o $(BUILD_DIR)/points384_core.o \
                $(BUILD_DIR)/data_p384.o $(BUILD_DIR)/ecdsa384.o \
                $(LIB_P384_COMB_OBJS) \
                $(BUILD_DIR)/inv256.o $(BUILD_DIR)/data_p256_invref.o \
                $(BUILD_DIR)/ecdsa384_msg.o

# --- Consumer packaging: a LOCAL CHOICE, not a contract requirement ----------
# c64-lib-contract 1.0.0 briefly made §6.1 require `make lib` to produce the
# archive PLUS a consumer-facing `.inc` header and an example `.cfg`. **v1.1.1
# WITHDREW that** (contract#178) as an unannounced tightening the 1.0.0 text
# cut had carried: it named neither a path nor a filename and failed §0's
# scope rule on both prongs. Nobody owes these files, here or anywhere.
#
# We ship them anyway, as a local choice, because consumers were otherwise
# transcribing imports and a SEGMENTS{} block out of API.md prose. What DOES
# still bind is §3's header-import rule, which governs any header that exists
# -- see src/nistcurves.inc.
#
# All three are checked-in sources copied verbatim into build/lib/ -- not generated,
# so there is exactly one canonical copy of each and no chance of the shipped
# artifact drifting from the one in the tree:
#
#   build/lib/nistcurves.a                    the archive (per-variant name)
#   build/lib/nistcurves.inc                  <- src/nistcurves.inc
#   build/lib/nistcurves_sqtab_base.inc       <- src/nistcurves_sqtab_base.inc
#   build/lib/cfg/nistcurves-example.cfg      <- cfg/nistcurves-example.cfg
#
# Every shipped file is named `nistcurves*`: a consumer vendoring several
# libraries puts every build/lib on one -I path, and a name a sibling also
# ships (c64-mlkem ships its own `sqtab_base.inc`) resolves to whichever comes
# first, silently. check-archives' packaging leg fails an unprefixed one.
#
# nistcurves_sqtab_base.inc ships from v0.16.0, when the bare sqtab_lo/sqtab_hi exports
# were removed (SPEC §8.1 forbids them). A consumer now has to derive the two
# names in its own TU, and the header tells it to do so with this include --
# which, until it shipped, existed only in the library's src/. Without it the
# consumer would transcribe the $9C00 default out of prose: one more copy of
# the default to drift from the one the archive was built with.
#
# EVERY `lib*` target carries $(LIB_PACKAGING), not just `lib`: a consumer who
# runs `make lib-p256-verify` gets an archive whose header and cfg they need
# just as much, and the header's own variant switches (see src/nistcurves.inc
# §1) are what make it usable against the minimal archives at all.
#
# `build/lib/cfg` gets its OWN order-only prerequisite rather than riding on
# $(LIB_DIR): `mkdir -p $(LIB_DIR)` does not create the subdirectory, so a
# rule that depends only on $(LIB_DIR) existing would die in `cp` the first
# time it ran into a build/lib created by some other path.
LIB_INC         = $(LIB_DIR)/nistcurves.inc
LIB_CFG_DIR     = $(LIB_DIR)/cfg
LIB_EXAMPLE_CFG = $(LIB_CFG_DIR)/nistcurves-example.cfg
LIB_SQTAB_INC   = $(LIB_DIR)/nistcurves_sqtab_base.inc
LIB_PACKAGING   = $(LIB_INC) $(LIB_SQTAB_INC) $(LIB_EXAMPLE_CFG)

lib:             $(LIB_DIR)/nistcurves.a $(LIB_PACKAGING)
lib-p256-comb:   $(LIB_DIR)/nistcurves-p256-comb.a $(LIB_PACKAGING)
lib-p256-comb-onchip: $(LIB_DIR)/nistcurves-p256-comb-onchip.a $(LIB_PACKAGING)
lib-p256-verify: $(LIB_DIR)/nistcurves-p256-verify.a $(LIB_PACKAGING)
lib-p384-verify: $(LIB_DIR)/nistcurves-p384-verify.a $(LIB_PACKAGING)
lib-p384-curve:  $(LIB_DIR)/nistcurves-p384-curve.a $(LIB_PACKAGING)
lib-app-owned:           $(LIB_DIR)/nistcurves-app-owned.a $(LIB_PACKAGING)
lib-onchip:              $(LIB_DIR)/nistcurves-onchip.a $(LIB_PACKAGING)
lib-p256-verify-onchip:  $(LIB_DIR)/nistcurves-p256-verify-onchip.a $(LIB_PACKAGING)
lib-p384-verify-onchip:  $(LIB_DIR)/nistcurves-p384-verify-onchip.a $(LIB_PACKAGING)
lib-p384-curve-onchip:   $(LIB_DIR)/nistcurves-p384-curve-onchip.a $(LIB_PACKAGING)

$(LIB_DIR):
	mkdir -p $(LIB_DIR)

$(LIB_CFG_DIR):
	mkdir -p $(LIB_CFG_DIR)

$(LIB_INC): $(SRC_DIR)/nistcurves.inc | $(LIB_DIR)
	$(BEGIN_OUT)
	cp $< $@
	$(END_OUT)

$(LIB_SQTAB_INC): $(SRC_DIR)/nistcurves_sqtab_base.inc | $(LIB_DIR)
	$(BEGIN_OUT)
	cp $< $@
	$(END_OUT)

$(LIB_EXAMPLE_CFG): cfg/nistcurves-example.cfg | $(LIB_CFG_DIR)
	$(BEGIN_OUT)
	cp $< $@
	$(END_OUT)

# ar65 a <archive> <objs>... creates / appends; we rm -f first so each rebuild
# starts from an empty archive (ar65 has no replace-all flag).
$(LIB_DIR)/nistcurves-app-owned.a: $(LIB_APP_OWNED_OBJS) | $(LIB_DIR)
	$(BEGIN_OUT)
	rm -f $@
	ar65 a $@ $(LIB_APP_OWNED_OBJS)
	$(END_OUT)

$(LIB_DIR)/nistcurves.a: $(LIB_FULL_OBJS) | $(LIB_DIR)
	$(BEGIN_OUT)
	rm -f $@
	ar65 a $@ $(LIB_FULL_OBJS)
	$(END_OUT)

$(LIB_DIR)/nistcurves-p256-comb.a: $(LIB_CORE_P256COMB_OBJS) $(LIB_MUL_OBJS) $(LIB_P256_COMB_ARCHIVE_OBJS) | $(LIB_DIR)
	$(BEGIN_OUT)
	rm -f $@
	ar65 a $@ $(LIB_CORE_P256COMB_OBJS) $(LIB_MUL_OBJS) $(LIB_P256_COMB_ARCHIVE_OBJS)
	$(END_OUT)

$(LIB_DIR)/nistcurves-p256-comb-onchip.a: $(LIB_CORE_P256COMB_ONCHIP_OBJS) $(LIB_MUL_ONCHIP_OBJS) $(LIB_P256_COMB_ONCHIP_ARCHIVE_OBJS) | $(LIB_DIR)
	$(BEGIN_OUT)
	rm -f $@
	ar65 a $@ $(LIB_CORE_P256COMB_ONCHIP_OBJS) $(LIB_MUL_ONCHIP_OBJS) $(LIB_P256_COMB_ONCHIP_ARCHIVE_OBJS)
	$(END_OUT)

$(LIB_DIR)/nistcurves-p256-verify.a: $(LIB_CORE_P256VERIFY_OBJS) $(LIB_MUL_OBJS) $(LIB_P256_VERIFY_OBJS) | $(LIB_DIR)
	$(BEGIN_OUT)
	rm -f $@
	ar65 a $@ $(LIB_CORE_P256VERIFY_OBJS) $(LIB_MUL_OBJS) $(LIB_P256_VERIFY_OBJS)
	$(END_OUT)

$(LIB_DIR)/nistcurves-p384-verify.a: $(LIB_CORE_P384VERIFY_OBJS) $(LIB_MUL_OBJS) $(LIB_P384_VERIFY_OBJS) | $(LIB_DIR)
	$(BEGIN_OUT)
	rm -f $@
	ar65 a $@ $(LIB_CORE_P384VERIFY_OBJS) $(LIB_MUL_OBJS) $(LIB_P384_VERIFY_OBJS)
	$(END_OUT)

$(LIB_DIR)/nistcurves-p384-curve.a: $(LIB_CORE_P384CURVE_OBJS) $(LIB_MUL_OBJS) $(LIB_P384_VERIFY_OBJS) $(BUILD_DIR)/ecdsa384_msg.o | $(LIB_DIR)
	$(BEGIN_OUT)
	rm -f $@
	ar65 a $@ $(LIB_CORE_P384CURVE_OBJS) $(LIB_MUL_OBJS) $(LIB_P384_VERIFY_OBJS) $(BUILD_DIR)/ecdsa384_msg.o
	$(END_OUT)

$(LIB_DIR)/nistcurves-onchip.a: $(LIB_FULL_ONCHIP_OBJS) | $(LIB_DIR)
	$(BEGIN_OUT)
	rm -f $@
	ar65 a $@ $(LIB_FULL_ONCHIP_OBJS)
	$(END_OUT)

$(LIB_DIR)/nistcurves-p256-verify-onchip.a: $(LIB_CORE_P256VERIFY_ONCHIP_OBJS) $(LIB_MUL_ONCHIP_OBJS) $(LIB_P256_VERIFY_ONCHIP_OBJS) | $(LIB_DIR)
	$(BEGIN_OUT)
	rm -f $@
	ar65 a $@ $(LIB_CORE_P256VERIFY_ONCHIP_OBJS) $(LIB_MUL_ONCHIP_OBJS) $(LIB_P256_VERIFY_ONCHIP_OBJS)
	$(END_OUT)

$(LIB_DIR)/nistcurves-p384-verify-onchip.a: $(LIB_CORE_P384VERIFY_ONCHIP_OBJS) $(LIB_MUL_ONCHIP_OBJS) $(LIB_P384_VERIFY_ONCHIP_OBJS) | $(LIB_DIR)
	$(BEGIN_OUT)
	rm -f $@
	ar65 a $@ $(LIB_CORE_P384VERIFY_ONCHIP_OBJS) $(LIB_MUL_ONCHIP_OBJS) $(LIB_P384_VERIFY_ONCHIP_OBJS)
	$(END_OUT)

$(LIB_DIR)/nistcurves-p384-curve-onchip.a: $(LIB_CORE_P384CURVE_ONCHIP_OBJS) $(LIB_MUL_ONCHIP_OBJS) $(LIB_P384_VERIFY_ONCHIP_OBJS) $(BUILD_DIR)/ecdsa384_msg.o | $(LIB_DIR)
	$(BEGIN_OUT)
	rm -f $@
	ar65 a $@ $(LIB_CORE_P384CURVE_ONCHIP_OBJS) $(LIB_MUL_ONCHIP_OBJS) $(LIB_P384_VERIFY_ONCHIP_OBJS) $(BUILD_DIR)/ecdsa384_msg.o
	$(END_OUT)

# --- Archive linkability contract ratchet (issue #60) ------------------------
# Builds all five archives, then runs tools/check_archives.py, which pins the
# documented per-archive symbol contract (API.md §8.4.1): the trimmed verify
# archives deliberately exclude the Lim-Lee comb, so the packaged verifiers
# ecdsa_verify_256 / ecdsa_verify_384 are NOT linkable from those archives
# alone. The ratchet fails if reality drifts looser OR tighter than the docs.
# The checks drive the make that runs them. Captured at parse time because a
# recipe line containing $(MAKE) runs even under -n/-t/-q, so
# `make -n check-inc-deps` would run the whole check.
CHECK_MAKE := $(MAKE)
check-archives: lib lib-app-owned lib-p256-verify lib-p384-verify lib-p384-curve lib-onchip lib-p256-verify-onchip lib-p384-verify-onchip lib-p384-curve-onchip lib-p256-comb lib-p256-comb-onchip
	python3 tools/check_archives.py --make '$(CHECK_MAKE)'

# Assemble the copy-pasteable snippets in the LIVE docs (API.md, README.md,
# CLAUDE.md) and resolve their imports against the symbols the library really
# exports. Three defects of this class have shipped and been fixed reactively
# -- `--asm-define` vs `-D`, `.if` on an imported symbol, an unresolved
# APP_OWNED external -- each having survived many readings. Only executing a
# snippet catches it. Opt-in like check-archives; deliberately NOT a
# prerequisite of `all`, so a doc edit can never change the PRG build.
# Imports resolve against the members of the shipped archive, not build/*.o (an
# object orphaned by a removed TU must not satisfy a snippet; c8-build-2, pinned
# by block 13 of tools/negative/doc_fixture.md). No $(PRG): linking it would need
# the c64-sha2 submodule, which the doc check does not use.
check-docs: lib
	python3 tools/check_doc_snippets.py
	python3 tools/check_release_notes.py
	python3 tools/check_shipped_citations.py $(LIB_DIR)

# Device traffic in tools/ must enter at the harness's managed layer and
# never below it, so the harness stays the single place that can apply
# device policy -- PUT/POST selection, chunking, /Temp hygiene, and any
# future traffic filtering. The rule is altitude, not mechanism: tools
# call transport.write_memory and let the harness decide.
# Static scan: no device, no VICE, no network, no build prerequisite.
.PHONY: check-harness-routing
check-harness-routing:
	python3 tools/check_harness_routing.py

# Offline self-test of the Ultimate bench tools' speed handling: drives the
# real main() of bench_p256/p384/ecdsa_u64, test_reu_mul_u64 and the two diag
# tools against fake C64U / U64E / flaky-probe clients and fails if a generation-foreign
# speed reaches a reboot or upload. No device, no VICE; needs the harness
# importable by $(PYTHON) -- pass PYTHON=<harness venv python> when the
# default python3 lacks it. Opt-in, like the other check-* targets.
PYTHON ?= python3
.PHONY: check-bench-tools
check-bench-tools:
	$(PYTHON) tools/bench_u64_common.py --self-test

# The REU DMA probe's offline self-test (tools/test_reu_mul_u64.py): no
# device, no VICE; needs the harness importable by $(PYTHON). It builds $(PRG)
# first because several rows read build/nist-curves.prg and labels.txt, and
# --require-prg makes their absence a failure instead of a SKIP (the tool reads
# build/, whatever BUILD_DIR says). Opt-in.
.PHONY: check-reu-probe
check-reu-probe: $(PRG)
	$(PYTHON) tools/test_reu_mul_u64.py --self-test --require-prg

# The checked-in negative fixtures, with asserted outcomes (tools/negative/).
# `check` is the fixture legs; `check-od65` is two full check-archives runs that
# must each go red (slow). NEGATIVE_GOALS=check runs only the fast half. The
# fixtures are written against the default knobs, so command-line knobs are not
# forwarded (MAKEFLAGS cleared). CHECK_MAKE, not $(MAKE): see check-archives.
# Opt-in.
NEGATIVE_GOALS ?= check check-od65
.PHONY: check-negative
check-negative:
	MAKEFLAGS= MFLAGS= $(CHECK_MAKE) -C tools/negative PYTHON='$(PYTHON)' $(NEGATIVE_GOALS)

# Issue #147: the release notes ship inside the tarball, so any hash they
# claim about it is self-referential. Kept out by check-release-notes; the
# real hash comes from the <tarball>.sha256 sidecar `make dist` writes.
# Issue #178: every object must be reassembled when a header it `.include`s
# changes, `make clean` must leave no build artefact, and a dry run must not
# mutate build/. Works in a throwaway copy of the tree (never this build/).
# Discovers the include set and object set rather than listing them. No VICE,
# no device, no network. Opt-in; deliberately NOT a prerequisite of `all`.
# Placement knobs are honoured by the code that reads the table, or rejected:
# linked-PRG execution of the comb address routines, rejected REU / staging /
# ZP layouts, and a consumer link through cfg/nistcurves-example.cfg. No VICE.
.PHONY: check-knobs
check-knobs:
	$(PYTHON) tools/check_knobs.py

.PHONY: check-inc-deps
check-inc-deps:
	python3 tools/check_inc_deps.py --make '$(CHECK_MAKE)'

.PHONY: check-release-notes
check-release-notes:
	python3 tools/check_release_notes.py

# Unreleased work must never pile on top of a fully-prepared but UNTAGGED
# release. v0.15.0 was prepared -- VERSION, the lib_version.s equates, the
# release notes and the CHANGELOG section all bumped -- and then never PR'd
# or tagged; a branch cut from it by mistake carried the release commit to
# master, and `[Unreleased]` then accumulated tooling work on top of it.
# Every artifact was self-consistent, so nothing caught it: the defect is in
# the relationship between the tree and the TAG namespace.
# Leg 5 also fails while tools/abi_baseline.json (check-archives' ABI pin) was
# generated from an older tag than the newest release: after tagging vX.Y.Z,
# run `python3 tools/gen_abi_baseline.py vX.Y.Z` and commit the result.
# The second line runs `make dist`'s file list and completeness check against
# HEAD, so a file the tarball would lack is found before the tag is cut.
# Static: no VICE, no device, no network, no build prerequisite. Opt-in like
# check-docs / check-harness-routing; deliberately NOT wired into `all`.
.PHONY: check-release-state
check-release-state:
	python3 tools/check_release_state.py
	bash tools/build_release.sh --check

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

# Same globs the knob stamp invalidates, so the variant test PRGs
# (nocomb / onchip / onchip-nocomb) and their labels_* / labels_*_raw files
# go too -- the old explicit list left them behind (issue #178). The knob
# stamp is KEPT on purpose: it records the knobs, not an artifact, and
# deleting it made `make clean all` leave no stamp, so the following `make
# all` saw a "knob change" and reassembled every TU.
clean:
	rm -f $(BUILD_DIR)/*.o $(BUILD_DIR)/*.d $(BUILD_DIR)/*.prg $(BUILD_DIR)/labels*.txt $(BUILD_DIR)/*.dbg $(BUILD_DIR)/*.partial
	rm -rf $(LIB_DIR) $(SHA2_BUILD)

# `clean` has no ordering against the other goals of the same command, so
# under -j it would delete what they are building (or just decided is up to
# date). Such a command runs serially.
ifneq ($(filter clean,$(MAKECMDGOALS)),)
ifneq ($(filter-out clean,$(MAKECMDGOALS)),)
.NOTPARALLEL:
endif
endif

# --- Reproducible release tarball --------------------------------------------
#
# `make dist VERSION=v0.2.0` builds c64-nist-curves-<VERSION>.tar.gz from the
# named git tag, with the canonical v0.2.0+ vendoring file set, and prints
# byte size + SHA256. Deterministic: same VERSION always produces a
# byte-identical tarball (git archive is content-deterministic; gzip -n
# drops the gzip timestamp). An older tag is built by its own copy of the
# script; a failed run leaves an existing tarball and sidecar alone. The recorded SHA256 in
# docs/RELEASE_NOTES_<VERSION>.md must match this script's output for
# that VERSION.
#
# Used at release time to produce the artifact uploaded to the GitHub
# Release page. See tools/build_release.sh for the full recipe.
dist:
	@if [ -z "$(VERSION)" ]; then \
	  echo "usage: make dist VERSION=v0.2.0" >&2; \
	  exit 1; \
	fi
	@tools/build_release.sh $(VERSION)

# --- knob-dependent outputs (see the knob-staleness guard near the top) ------
# Must stay at the END of the file: a rule's target list is expanded when it
# is read, so every *_OBJS / *_OBJECTS list must already be defined. The
# object set is DERIVED from those lists (every variable whose name ends in
# _OBJS or _OBJECTS), so a new variant object that ships in any list is
# covered without editing this block. Empty when the knobs are unchanged.
KNOB_OBJECTS  := $(sort $(filter $(BUILD_DIR)/%.o,$(foreach v,$(filter %_OBJS %_OBJECTS,$(.VARIABLES)),$($(v)))))
LIB_ARCHIVES  := $(addprefix $(LIB_DIR)/,nistcurves.a nistcurves-app-owned.a \
                 nistcurves-p256-comb.a nistcurves-p256-comb-onchip.a \
                 nistcurves-p256-verify.a nistcurves-p384-verify.a \
                 nistcurves-p384-curve.a \
                 nistcurves-onchip.a nistcurves-p256-verify-onchip.a \
                 nistcurves-p384-verify-onchip.a nistcurves-p384-curve-onchip.a)
ifdef KNOB_FORCE
$(KNOB_OBJECTS) $(LIB_ARCHIVES) $(PRG) $(PRG_NOCOMB) $(PRG_ONCHIP) $(PRG_ONCHIP_NOCOMB): $(KNOB_FORCE)
endif

# --- outputs that are missing or unfinished (also at the END) ----------------
# Parse time only reads; the rebuild happens in the normal recipes.
# A link also writes labels and (default PRG) the .dbg: relink if one is gone.
.PHONY: outputs-missing unfinished
outputs-missing unfinished:

relink-if-missing = $(if $(filter-out $(wildcard $(2)),$(2)),$(eval $(1): outputs-missing))
$(call relink-if-missing,$(PRG),$(LABELS) $(LABELS_RAW) $(DBG))
$(call relink-if-missing,$(PRG_NOCOMB),$(BUILD_DIR)/labels_nocomb.txt $(BUILD_DIR)/labels_nocomb_raw.txt)
$(call relink-if-missing,$(PRG_ONCHIP),$(BUILD_DIR)/labels_onchip.txt $(BUILD_DIR)/labels_onchip_raw.txt)
$(call relink-if-missing,$(PRG_ONCHIP_NOCOMB),$(BUILD_DIR)/labels_onchip_nocomb.txt $(BUILD_DIR)/labels_onchip_nocomb_raw.txt)

# A marker left by $(BEGIN_OUT) means that output may be half written.
PARTIAL_OUTPUTS := $(patsubst %.partial,%,$(wildcard $(BUILD_DIR)/*.partial $(LIB_DIR)/*.partial $(LIB_CFG_DIR)/*.partial))
ifneq ($(PARTIAL_OUTPUTS),)
$(PARTIAL_OUTPUTS): unfinished
endif
ifneq ($(wildcard $(BUILD_DIR)/sha2.partial),)
$(SHA2_LIB): unfinished
endif
