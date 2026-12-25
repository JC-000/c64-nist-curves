#!/bin/bash
# tools/build_release.sh -- build a reproducible source tarball for a tagged release.
#
# Usage:
#   tools/build_release.sh <tag>
#   e.g. tools/build_release.sh v0.2.0
#   tools/build_release.sh --check
#       Run this file list and its completeness check against HEAD and publish
#       nothing, so a missing file is found before the tag is cut
#       (`make check-release-state` runs it). Fails if this script has
#       uncommitted changes. SKIPs outside the git tree.
#
# Output: c64-nist-curves-<tag>.tar.gz in the repo root, plus the byte
# size and SHA256 printed to stdout. The script is location-aware and
# can be invoked from anywhere.
#
# Determinism: git archive is byte-deterministic for a given commit,
# and `gzip -n` drops the gzip timestamp/filename header. The same tag
# therefore always produces a byte-identical tarball. Re-running this
# script must therefore reproduce the same SHA256 for the same tag.
#
# The hash is written to <tarball>.sha256 and NOT recorded in
# docs/RELEASE_NOTES_<tag>.md. Those notes ship INSIDE the tarball, so
# any hash they claim is self-referential and can never be correct --
# v0.12.0 shipped a stale pair for exactly that reason (issue #147),
# and the only value in the document whose wrongness is invisible to
# inspection was the one that survived four rounds of review. The
# sidecar is the artifact to publish in the GitHub Release body and to
# hand anyone verifying a download; `make check-release-notes` keeps
# the claim out of the notes so the fill-in step cannot be dropped
# again, because there is no longer a step to drop.
#
# File list: the canonical v0.3.0+ vendoring set. `src/*.s` (the only
# sources there are; the legacy `.asm` ACME variants were deleted, see
# the archive/acme-legacy-build branch), the
# linker config, the exports header, and the top-level docs that
# consumers reference. The Makefile is included so consumers can
# `make` from the extracted tarball without re-deriving the build
# rules. `src/main.s` is included; per API.md §8.2 consumers should
# omit it from their own link list because it is the library's own
# test/bench driver, but it ships in the tarball so the upstream's
# bench/test driver is reproducible from the artifact.
#
# v0.3.0 file-list refresh: source tree split per c64-lib-contract
# SPEC §4/§6 adoption (PRs #45/#47). The `src/data.s`/`src/points*.s`
# entries from the v0.2.0 list are split into per-curve/per-feature
# files, and SPEC §1/§3/§5/§8.1 + SHA-384 land new source modules
# (`reu_config.s`, `lib_manifest.s`, `ecdsa384_msg.s`, and a `sha384.s` that
# has since moved to the c64-sha2 library).
# Older tags (v0.2.0 onwards) are built by the copy of this script AT that
# tag, in a throwaway clone: the file list below matches this tree only.
# Nothing is written to c64-nist-curves-<tag>.tar.gz or its sidecar until the
# whole build has succeeded, so a failed run leaves earlier files alone.
# A build from this list also fails if the tarball lacks any file the tag
# tracks under src/ or cfg/, a root doc or VERSION, a tools/docs/cfg file that
# its Makefile, API.md or README.md names, any file under a tools/ directory
# they name, or a tools/ module a shipped script imports or names in a string
# literal (with or without the .py).
#
# The MODULES list in the Makefile is the authoritative source — if
# you add a new src/*.s file, add it both to MODULES (Makefile:19)
# AND to the git-archive call below.
#
# SPEC v1.1.0 §6.1 file-list refresh: src/nistcurves.inc (the consumer-facing
# header) and cfg/nistcurves-example.cfg (the example consumer linker config).
# `make lib` copies both into build/lib/ alongside the archive, so an extracted
# tarball that cannot see them produces a §6.1-nonconformant `make lib` --
# and, unlike a missing .s, the failure is a `cp: No such file` at package
# time, not a build error. Neither belongs in Makefile MODULES: MODULES is the
# ca65 compilation-unit list, and these two are not translation units.
#
# Issue #81 file-list refresh: src/reu_mul_init.s (SPEC §8.2 reu_mul
# provider moved out of src/main.s so the default-profile archives ship it).
# Issue #130 file-list refresh: src/reu_dma_done.inc (SPEC v0.13.0 §8.2
# REU_DMA_CONFIRM macro, .include'd by fp256.s / fp384.s).
# v0.5.0 file-list refresh: src/precalc_manifest.s + src/precalc_table.inc
# (present in the tree and in Makefile MODULES but missing from this list —
# caught by the step-0 preflight diff at v0.5.0 release time; without the
# fix the source tarball would silently exclude them and not build).
# v0.4.0 file-list refresh: src/data_p256_invref.s (issue #54 BSS
# split, PR #59) and the two tools that back Makefile targets shipped
# in the tarball — tools/check_archives.py (make check-archives, PR #62)
# and tools/bench_reu_mult.py (PR #58) — are now vendored so an
# extracted tarball can run those targets without re-fetching the repo.
#
# c64-sha2 is NOT in the tarball: `git archive` does not descend into
# submodules. `make lib*` does not need it. The test PRGs (`make` with no
# target) and the parts of `make check-archives` that link it do; clone it into
# libs/sha2 at the tag README.md names to run those from an extracted tarball.
#
# Make convenience target: `make dist VERSION=v0.4.0`.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

TAG="${1:-}"
if [[ -z "$TAG" ]]; then
  echo "usage: $0 <tag> | --check" >&2
  exit 1
fi

CHECK_ONLY=""
if [[ "$TAG" == "--check" ]]; then
  # In an extracted tarball there is no tag to build from (and any enclosing
  # repository is somebody else's).
  # Known limits: this is a string compare, so a differently-cased path on
  # macOS SKIPs; and in --check mode the missing-release-notes message below
  # names tag 'HEAD'.
  if [[ "$(git rev-parse --show-toplevel 2>/dev/null)" != "$(pwd -P)" ]]; then
    echo "SKIP: tarball completeness needs the git tree"
    exit 0
  fi
  CHECK_ONLY=1
  TAG=HEAD
  # The file list is this script, the contents are HEAD's: the two must be the
  # same commit or the verdict is about neither.
  if ! git show HEAD:tools/build_release.sh | cmp -s - tools/build_release.sh; then
    echo "tools/build_release.sh differs from HEAD's copy, so --check cannot" \
      "judge HEAD's file list; commit it first" >&2
    exit 1
  fi
fi

if ! git rev-parse "$TAG" >/dev/null 2>&1; then
  echo "tag '$TAG' not found (run 'git fetch --tags' to refresh)" >&2
  exit 1
fi

NOTES="docs/RELEASE_NOTES_${TAG}.md"
if [[ -n "$CHECK_ONLY" ]]; then
  NOTES="docs/RELEASE_NOTES_v$(git show HEAD:VERSION | tr -d '[:space:]').md"
fi
if ! git cat-file -e "${TAG}:${NOTES}" 2>/dev/null; then
  echo "release notes '${NOTES}' not present at tag '${TAG}'" >&2
  exit 1
fi

OUT="c64-nist-curves-${TAG}.tar.gz"
PREFIX="c64-nist-curves-${TAG}/"

# Same filesystem as $OUT, so the final mv is a rename.
TMP="$(mktemp -d "$REPO_ROOT/.dist.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

# $1 is a finished tarball. Publish it and its sidecar, in the standard
# `shasum -a 256 -c` format so a consumer can verify with
# `shasum -a 256 -c <file>.sha256` rather than eyeballing.
publish() {
  SIZE=$(wc -c < "$1" | tr -d ' ')
  SHA=$(shasum -a 256 "$1" | cut -d' ' -f1)
  printf '%s  %s\n' "$SHA" "$OUT" > "$TMP/sidecar"
  mv -f "$1" "$OUT"
  mv -f "$TMP/sidecar" "${OUT}.sha256"
  echo "Built ${OUT}"
  echo "  Size:   ${SIZE} bytes"
  echo "  SHA256: ${SHA}"
  echo "  Sidecar: ${OUT}.sha256  (publish as a release asset; paste into the Release body)"
}

# A tag whose script differs from this one has a different file list: run its
# own, so the bytes match what that release published.
if [[ -z "$CHECK_ONLY" ]] &&
   git cat-file -e "${TAG}:tools/build_release.sh" 2>/dev/null &&
   ! git show "${TAG}:tools/build_release.sh" | cmp -s - "$REPO_ROOT/tools/build_release.sh"; then
  git clone --quiet --shared --no-checkout "$REPO_ROOT" "$TMP/repo"
  git -C "$TMP/repo" checkout --quiet --detach "$TAG"
  bash "$TMP/repo/tools/build_release.sh" "$TAG" >/dev/null
  publish "$TMP/repo/$OUT"
  exit 0
fi

git archive \
  --prefix="$PREFIX" \
  --format=tar \
  "$TAG" \
  src/c64.cfg src/exports.inc \
  src/nistcurves.inc cfg/nistcurves-example.cfg \
  src/constants.s src/zp_config.s src/zp_aliases.s \
  src/lib_version.s src/lib_manifest.s src/reu_config.s \
  src/precalc_manifest.s src/precalc_table.inc src/nistcurves_sqtab_base.inc \
  src/reu_dma_done.inc \
  src/main.s src/mul_8x8.s src/reu_mul_init.s \
  src/fp256.s src/mod256.s src/curve256.s src/inv256.s \
  src/points256_core.s src/points256_comb.s src/ecdsa256.s \
  src/fp384.s src/mod384.s src/curve384.s \
  src/points384_core.s src/points384_comb.s \
  src/ecdsa384.s src/ecdsa384_msg.s \
  src/data_shared.s \
  src/data_reu_wait.s \
  src/data_mul_stage.s \
  src/mul_aliases.s \
  src/reu_banks.inc \
  src/data_p256.s src/data_p256_invref.s src/data_p256_limlee.s \
  src/data_p384.s src/data_p384_limlee.s \
  src/data_test.s \
  Makefile tools/build_release.sh \
  tools/check_archives.py tools/abi_baseline.json tools/gen_abi_baseline.py \
  tools/check_doc_snippets.py tools/check_shipped_citations.py \
  tools/check_release_notes.py tools/check_harness_routing.py \
  tools/check_release_state.py tools/check_inc_deps.py \
  tools/bench_reu_mult.py \
  tools/bench_u64_common.py tools/bench_ecdsa_u64.py \
  tools/bench_p256_u64.py tools/bench_p384_u64.py tools/test_reu_mul_u64.py \
  tools/test_ecdsa_verify.py tools/diag_verify384_turbo.py tools/vectors \
  tools/audit_common.py tools/bench_selftest_fakes.py tools/check_knobs.py \
  tools/negative tools/debug_u64_hang.py \
  tools/bench_p256.py tools/bench_p384.py \
  README.md API.md docs/precalc-tables.md CHANGELOG.md CLAUDE.md VERSION \
  'docs/RELEASE_NOTES_v*.md' \
  tools/test_fp256.py tools/test_fp384.py \
  tools/test_points256.py tools/test_points384.py \
  tools/test_ecdsa_adversarial.py tools/test_prims_adversarial.py \
  tools/adv_helpers.py \
  | gzip -n -9 > "$TMP/$OUT"

# Completeness: the sources and root files, everything the shipped Makefile,
# API.md and README.md name, and every tools/ module a shipped script imports,
# must be in the
# tarball (a named file only if the tag has it at all -- prose also names files
# of other repositories).
mkdir "$TMP/x"
tar -xzf "$TMP/$OUT" -C "$TMP/x"
ROOT="$TMP/x/$PREFIX"
REFS=$(cat "${ROOT}Makefile" "${ROOT}API.md" "${ROOT}README.md" |
  grep -oE '(tools|docs|cfg)/[A-Za-z0-9_./-]+\.(py|sh|md|json|cfg)' | sort -u)
MODS=$(grep -rhE --include='*.py' '^[[:space:]]*(from|import) +[A-Za-z_]' "${ROOT}tools" |
  awk '{print $2}' | tr -d ',' | sed 's/^tools\.//' | tr . / | sort -u)
MISSING=""
# Sources are named without a path or extension (MODULES, .include, the
# linker's -C), so take them from the tag: everything tracked under src/ and
# cfg/, plus the root files the shipped checks read.
for f in $(git ls-tree -r --name-only "$TAG" -- src cfg) \
    Makefile README.md API.md CLAUDE.md CHANGELOG.md VERSION "$NOTES"; do
  if [[ ! -e "$ROOT$f" ]]; then
    MISSING="$MISSING $f"
  fi
done
for f in $REFS; do
  if git cat-file -e "${TAG}:$f" 2>/dev/null && [[ ! -e "$ROOT$f" ]]; then
    MISSING="$MISSING $f"
  fi
done
# `make -C tools/negative` names a directory, not its files.
for d in $(cat "${ROOT}Makefile" "${ROOT}API.md" "${ROOT}README.md" |
    grep -oE 'tools/[A-Za-z0-9_]+' | sort -u); do
  for f in $(git ls-tree -r --name-only "$TAG" -- "$d/"); do
    if [[ ! -e "$ROOT$f" ]]; then
      MISSING="$MISSING $f"
    fi
  done
done
# importlib.import_module takes its module name from a variable, so a quoted
# tool name counts as a use too; so does a quoted file name, which is how a
# tool is launched as a script.
MODS="$MODS $(grep -rhoE --include='*.py' "[\"'][a-z][a-z0-9_]*(\.py)?[\"']" "${ROOT}tools" |
  tr -d "\"'" | sed 's/\.py$//' | sort -u)"
for m in $MODS; do
  for f in "tools/$m.py" "tools/$m/__init__.py"; do
    if git cat-file -e "${TAG}:$f" 2>/dev/null && [[ ! -e "$ROOT$f" ]]; then
      MISSING="$MISSING $f"
    fi
  done
done
if [[ -n "$MISSING" ]]; then
  echo "tarball for '${TAG}' would lack files it uses:${MISSING}" >&2
  echo "add them to the git-archive list in tools/build_release.sh" >&2
  exit 1
fi

if [[ -n "$CHECK_ONLY" ]]; then
  echo "tarball file list is complete for HEAD (HEAD's files, HEAD's list)"
  exit 0
fi

publish "$TMP/$OUT"
