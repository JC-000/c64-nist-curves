# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

# c64-nist-curves

## Project overview
P-256 and P-384 elliptic curve arithmetic optimized for the Commodore 64 (6502 CPU at 1 MHz). Optimizations ported from the c64-x25519 project.

Fully adopts the [c64-lib-contract](https://github.com/JC-000/c64-lib-contract)
— conformant through **SPEC v1.3.1** (which only registers c64-sha2's `sha2_` prefix; nothing owed under 1.3.0 either: its §7 makes v0.16.0's ABI-moving removal on a pre-1.0 MINOR explicitly conformant), verified clause-by-clause from built
objects rather than from source comments (the alignment baseline lives in the
session memory's lib-contract-alignment-monitor note).

**No disclosed exceptions remain** (as of v0.16.0). There used to be two, and
they are recorded so "conformant" is read with its history.
First, `zp_config.o` failed §6.1 member isolation: its bare `zp_*` aliases share
a TU with the importable `fp_*`/`ec_*`/`sha_*` slots. contract#188 raised it and
**SPEC v1.2.2 ruled** that §2 never required the aliases to live there (§2
governs *claimed slots*, and a bare alias carries no registered prefix, so it is
not one) — they may move to a separate archived TU, which is not a §6.5 event.
**Fixed in v0.14.0** by issue #154 (`src/zp_aliases.s`) — it was deferred out of
v0.13.0 because it changes no name, value, archive or ABI and owes no §6.5
window, whereas #148 and #149 were live. Upstream measured that of five adopters
only this one was affected. Second, §8.1
says `sqtab_lo` / `sqtab_hi` MUST NOT be exported, and from v0.10.0 through
v0.15.0 the default archive exported them anyway, gated under
`LIB_NO_BARE_EXPORTS` as a §6.5-window item. **Removed in v0.16.0**
(`src/sqtab_aliases.s` deleted, `LIB_NISTCURVES_ABI_VERSION` 4 → 5) — as a
MINOR, not "at the next MAJOR" as this file used to promise. The reading:
§7's MAJOR bullet (SPEC.md:246) makes a removed symbol a MAJOR-class change,
and at 0.y.z the MINOR position is the breaking one (semver's pre-1.0 rule,
our documented policy since v0.9.0). §1:39 *describes* that ("a library may
break its surface on a MINOR bump while pre-1.0") but is an aside, not a
grant. v1.2.2 §7's one-MINOR deprecation cycle (deleted in v1.3.0, whose §7
makes MINOR the breaking position while MAJOR is 0) had been satisfied since v0.10.0, and
v0.10.0's removal of the §8.2 `LIB_SHARED_REU_MUL_*` exports is the
precedent. The window existed only
because `main.s` imported `sqtab_lo`; it no longer does. `make check-archives`'
two legs keep either name (or any other §8.0/§8.1/§8.2 consumer-input equate)
from coming back: `forbidden_export_source_scan` fails any `.export` /
`.exportzp` / `.global` of one in the TEXT of every archived source and
`src/*.s` / `*.inc` plus their whole `.include` closure (any path, any
extension; an include it cannot open fails), whatever `.if` gates it, with
one-line `.define`s and macro-parameter exports expanded, and
`forbidden_export_check` scans the BUILT objects of a sample of
configurations (every shipped arm, ungated and under `LIB_NO_BARE_EXPORTS`,
two derived-knob passes and a list of presence-switch builds). The built
sweep alone missed an export keyed on an unbuilt switch combination or knob
value. Forms the source scan cannot read (a parameterised `.define` that
exports, an `.ident` outside the modelled macro shape, `.linecont`) fail
rather than pass. Consumers derive the pair from `build/lib/nistcurves_sqtab_base.inc`, which
`make lib` ships for exactly that reason.

**The contract was cut by seven eighths at 1.0.0** — 40,737 words to ~5,300 —
and that changes how to read this file. Sections §9, §12, §13, §14, §15 and
sub-clauses §6.3, §6.6, §6.7 are **retired**. Surviving sections kept their
numbers, so citations to them still resolve; citations to a retired one resolve
at `git show v0.17.1:SPEC.md` and, per upstream's `RETIRED.md`, **stay valid at
the tag they cite and do not need restating**. Do not rewrite older citations in
this tree — that is churn with no reader benefit. The rule the document is now
held to: a clause belongs in the contract only if it governs (1) a name, value
or placement two independently-built artifacts must agree on, where (2) a
violation is invisible from inside any single repository's own build. Both
prongs. That test is worth applying before proposing anything upstream.

What the cut cost us in practice — the 1.0.0 note that "a library conformant at
v0.17.1 is conformant here without edits" is true of the text removal but not
of the whole release, which also carried corrections. The v0.13.0 re-audit found
and closed: §8.2's base-bank bound (`< $FE` → `< 31`; `1 .shl 32` exports 0, so
the old bound let a consumer's bank-collision assert pass **falsely**), §8.1's
canonical init (`mul_tables_init` was never exported although every non-SHA
archive claimed §8.1 ownership), §8.2's staging-buffer knobs (now honoured for
real — a consumer's `LIB_SHARED_REU_MUL_STAGE_LO/_HI` moves the buffers the code
reads, not just an exported number), §8.4's enumeration (3072 B of SHA-384
rotate LUTs were unlisted), and §5's published-bound SHOULD
(`LIB_NISTCURVES_SHA384_UPDATE_MAX`). The last two left with the hash when
SHA-384 moved to c64-sha2.

Three later releases matter here:
- **1.1.0 §7** — the ABI counter moves on *what the code does*, not on whether
  the export list changed: it moves when an entry point's return set gains a
  value, holds when undocumented behaviour becomes documented. Such a change is
  **not** thereby MAJOR and owes no deprecation cycle. `LIB_NISTCURVES_ABI_VERSION`
  is **6**: 2 → 3 when issue #148 gave `ec_scalar_mul[_384]` a defined carry
  where none was documented, 3 → 4 when issue #153 made `reu_fetch_mul_row`
  honour `A`, 4 → 5 when v0.16.0 removed the `sqtab_lo`/`sqtab_hi` exports, 5 → 6
  when SHA-384 moved to c64-sha2
  (`src/lib_version.s` carries each rationale). Bump the counter in the commit that causes it. Until the v0.16.0 review this
  file claimed `check-archives` "pins it against the source", and nothing did:
  no leg read the counter's value. Two legs now do.
  - `abi_surface_check` compares the built archives with
    `tools/abi_baseline.json`, the last **tag's** exported surface and ABI,
    in **both** the default and the `LIB_NO_BARE_EXPORTS=1` build (the
    nobare archives are rebuilt in a throwaway `BUILD_DIR`). It fails a
    removed name without a counter move, a decrease, a step with no
    `; k -> k+1 (issue #NNN or vX.Y.Z) <4+ words>` reason line in
    `src/lib_version.s` (a bare arrow does not count), and any removed name
    that no `; k -> k+1 removes: <names>` line lists (or a listed name that
    is still exported). An unscoped line means gone from every baseline row
    that had the name; a partial removal is written `removes: <names>
    [from <x.a> ... (default|nobare)]`. Without that list the first removal of a cycle
    moved the counter and every later one rode through on it. A dropped
    archive is declared by a `; k -> k+1 removes-archive: <x.a>` line; of
    its names, only those no remaining archive exports belong in `removes:`.
  - What is **not** pinned: a §7 behaviour change with no removal (2 → 3,
    3 → 4 were both of that kind). Nothing fails if such a bump is
    forgotten; that rests on review. Other `CONTRACT_DEFINES` (deferral
    switches, knob values) are not baselined either.
  - `abi_doc_binding_check` makes every documented
    `.assert LIB_NISTCURVES_ABI_VERSION = N, lderror` in API.md,
    `src/nistcurves.inc` and `src/lib_version.s` equal the built value.

  **Release checklist, with the version bump:** in API.md §8.6 and the header
  comment of `src/lib_version.s`, raise the version floor in the example
  assert if this release moved the ABI, so that the floor is the first release
  at that ABI, and update the §8.6 paragraph below it, which names that
  release. Nothing checks either.

  **Release checklist, after tagging:** right after tagging `vX.Y.Z`, run
  `python3 tools/gen_abi_baseline.py vX.Y.Z` and commit the result. The
  generator builds the tag in a throwaway worktree, not this tree, and
  records the tag name and its commit. **`make check-release-state` enforces
  this** (leg 5):
  - it fails while the baseline's tag is older than the newest `vX.Y.Z` tag
    reachable from HEAD (a newer tag on another line of history is ignored),
    and the message names the command to run;
  - it fails closed on a baseline that is missing, unreadable, or records no
    tag, no commit, or a commit its tag no longer resolves to, and on rows
    that no longer match the `rows_sha256` digest the generator stores
    (check-archives verifies the same digest);
  - in the pre-tag state (VERSION bumped, tag not cut) it passes and prints
    which tag the baseline reflects, because the previous release's baseline
    is the right comparand until the new tag exists;
  - AT the tagged release commit itself (HEAD carries `vX.Y.Z`) it compares
    against the newest release reachable from HEAD other than the tags on
    HEAD itself (any parent, not just `HEAD^`), i.e. the previous one, and
    passes: that commit's baseline was necessarily generated before
    its own tag existed. It prints the regen command to run next;
  - from the first commit after the tag it fails until the regen commit
    lands, so the post-tag regen stays mandatory.
  It runs in the git tree only; in a release tarball, which has no tag
  namespace, it SKIPs.
- **1.1.1** — withdrew the §6.1 requirement that `make lib` also ship a `.inc`
  header and an example `.cfg`. We ship both anyway (`src/nistcurves.inc`,
  `cfg/nistcurves-example.cfg`) because consumers were otherwise transcribing
  symbols out of API.md prose. Not owed — but §3's header-import rule binds any
  header that exists, so every guarded `.import` carries an `.else` assert
  against the library's exported value, both directions pinned by
  `check-archives`.
- **1.2.0 §6.1 member isolation** (as corrected by **1.2.1**) — a symbol a consumer may displace (gated
  under `LIB_NO_BARE_EXPORTS`, or defined by the consumer under `APP_OWNED`)
  must not share a translation unit with anything else a consumer may import or
  the library's own code references. This library is recorded upstream as
  already conformant: it is our issue #179, filed after the same defect cost
  c64-https every shipped configuration on v0.12.0, and `src/data_reu_wait.s`
  exists precisely to keep the §8.2 settle state out of the TU holding the
  APP_OWNED multiply buffers, and `src/data_mul_stage.s` keeps the multiply
  operand cache out of it too — the settle split alone was half a fix, since
  `fp256.o`/`fp384.o`/`mul_8x8.o` import that cache, so a consumer owning the
  buffers *and* calling a field op still collided. **Do not merge any of the
  three back.** 1.2.1 then carved out the over-literal reading: a displaceable
  name MAY sit beside its own prefixed counterparts (which is what §1's own
  `lib_version.s` block and §8.4's macro both require), and nothing else.
  **1.2.2** ruled the one §6.1 case v0.13.0 shipped open (our issue #154,
  upstream contract#188): `zp_config.o` exported the four bare `zp_*` aliases
  beside sixteen importable slots. §2's dedicated-file requirement governs
  *claimed slots* and a bare alias is not one, so the aliases moved to
  `src/zp_aliases.s` — **archived**, which is what makes it a relocation
  rather than a removed export owing a §6.5 window. **Do not move them to a
  never-archived TU.**

§13 (network ABI) was never adopted and is now retired outright. The remaining
core is §1–§7 plus §8.0–§8.4 crypto: prefixed version equates with gated bare
aliases, the §2 ZP prefix registry as `nistcurves_zp_*`, the §3 REU symbol
contract, §4 load-bearing cfg attribute declarations, per-archive §5 manifests,
the §6 build-and-consume chapter (`CONTRACT_DEFINES`/`CONTRACT_ZP_DEFINES`
forwarding, eleven `make lib*` targets, the §6.5 name surface gated under
`-D LIB_NO_BARE_EXPORTS=1`), and the §8 shared primitives (conditional ownership
and consumes masks, deferral switches including the paired
`SHARED_REU_MUL_INIT`/`_FETCH`, the precalc catch-loop, shared sqtab / reu_mul /
ct_mul_8x8). Consumer integration is a single `make lib-<variant>` + link; no
source patching. See `API.md` §8.2–§8.4 for the archive contract.

Standing gates keep this true: `make check-archives` (contract ratchet — §1
version identity, §4 placement, the §5 footprint **measured** against each
archive's real segment bytes, gated surface, §3 header guards, §6.1 member
isolation, knob staleness asserting the *artifact* flipped), `make check-docs`
(every doc snippet assembles, plus the release-notes self-reference check), and
PRG byte-identity when nothing should move.

`make check-archives` does not write to `build/`. The knob-staleness and §6.2
override legs drive `make BUILD_DIR=<tmp>` in throwaway directories (before
#167 a passing run left `build/` with 2 objects and no archive). Every leg runs
under a crash guard. The run ends with `legs: N of N ran to completion`: the
per-archive population comes from the Makefile, and leg functions are
discovered by shape and must all be registered. **The #144 PRG-staleness
negative test must remove BOTH forcing mechanisms:** the stamp recipe's
`rm $(BUILD_DIR)/*.prg` and `$(PRG)` on the `$(KNOB_FORCE)` line. Dropping
only the rm is correctly green, because the phony prerequisite still forces
the relink. With both removed the artifact leg goes red deterministically,
since it future-dates the PRG.

Companion docs (read alongside this file):
- `README.md` — user-facing overview, full benchmark tables, ECDSA ABI walkthrough.
- `API.md` — library API reference; §4 (re-entrancy contract) and §8 (consumer integration / submodule pinning) are load-bearing.
- `CHANGELOG.md` — release history with wave-by-wave optimization log.
- `tools/vectors/README.md` — oracle invariant + KAT refresh procedure.

## Working practice (repo standard — applies to every feature and issue)

Two gates are **mandatory** on any change to `src/`, `tools/`, the Makefile,
or a check: a **red/green test** and an **adversarial review**. They are not
optional for "small" changes — every defect in the Known-issues section below
looked small.

### 1. Red/green before the fix

Write the test that fails **first**, watch it fail, and record *how* it
failed — **the mutation and the exact failure text belong in the commit or
PR body**, not just in the session. Only then write the fix. A test authored after a passing fix has
never been observed to fail, and this tree has shipped several checks that
examined nothing. The rule that generalises it: **a check you have not
watched fail is not a check.**

The seven shapes a green check can take while examining nothing, enumerated
in full in `.claude/agents/adversarial-reviewer.md` lane 4: self-comparison
(a value validated against itself), unlinked config (a `.cfg` or knob the
build never reads), empty-population absence (a "zero X found" gate over an
empty list), an invariant a refactor silently ate, a claim nothing depends
on, a gate whose fixture encodes the defect it should catch (our issue #149
probe stood in for a consumer that links nothing), and a failure branch that
cannot propagate (`cmd || (echo FAIL; exit 1)` mid-`;`-chain exits 0 — the
checks here use a Python `failures` accumulator, so re-flag any shell-side
leg that does not).

- **Red rows are carried, not deleted.** `tools/test_prims_adversarial.py`
  and `tools/test_ecdsa_adversarial.py` keep known-red rows in the suite and
  gate them with `--strict`, so a fix flips a row green in place and a
  regression turns it red again. Add new adversarial cases there rather than
  in a throwaway script.
- **Red for the right reason.** Confirm the failure is the one you intend.
  Issue #139's `jmp`→`nop` mutation re-exposed the hang (right reason); the
  weaker `sec`→`clc` mutation only reddened the row (wrong reason, weaker
  evidence).
- **Red in the right configuration.** A demonstration that a check can fail
  is scoped to the configuration it ran in. State which of the eleven
  archives / which profile (`FP_ONCHIP_MUL`, `ECDSA_NO_COMB`, the `SHARED_*`
  deferral arms, `APP_OWNED`) carried the red.
- **New checks owe a negative test, per leg.** When adding a leg to
  `make check-archives` or `make check-docs`, mutate the artifact and prove
  that leg — not a neighbouring one — fires. A negative test that fails on
  the wrong leg proves nothing. Issue #142 tracks the legs that still have
  no negative test; do not add to that backlog.
- **Negative tests are destructive.** Copy the file aside before mutating and
  restore from the copy — `git checkout <file>` has destroyed uncommitted
  work here twice. Any test that perturbs image size trips the
  `__MAIN_LAST__ <= LIB_SHARED_SQTAB_BASE` link guard first (slack is in
  "Build" above); pass
  `-D LIB_SHARED_SQTAB_BASE=0xA000` for headroom or you are re-testing that
  guard. After a `git stash` round-trip, always `make clean` — same-second
  mtimes leave stale objects and produce misleading "unresolved" lists.
- **VICE cannot redden everything.** It sets REU `$DF00` bit 6 immediately
  and has no post-transfer restore window, so the §8.2 confirm/settle clause
  has no VICE-visible red. Say so explicitly rather than claiming coverage.

### 2. Adversarial review before the PR

Run the project's `adversarial-reviewer` subagent
(`.claude/agents/adversarial-reviewer.md`) against the branch diff before
opening a PR, and again on any new check or gate. It attacks the change —
the input the guard misses by one, the configuration nothing was proven in,
the assertion that passes because it reads nothing — and reports without
fixing.

- Its findings are **triaged, not auto-applied**: fix, or record why not.
- Fix and review stay separate (issue #148's guard was reviewed into its
  correct post-condition shape only because the review was a distinct step).
- Read its **tables**, not its conclusions; verify claims from built objects
  (`od65`, `ld65`, the linked PRG), never from source comments.
- **Citation duty**: grep every quote and every `file:line` an agent hands
  you. Fabricated verbatim quotes have been produced across this fleet,
  attached to otherwise-sound substance — the surrounding argument being
  correct is not evidence the citation is.
- After fixing a defect the review found, **re-run the check that found it**.

`/code-review` is a complement, not a substitute: it looks for defects in the
code as written, while the adversarial reviewer looks for the case the code
was never asked about.

### 3. Measurement is an input to merge, not a prediction

Any change costing PRG or DATA bytes, or claiming a speedup, must cite
**measured** cycles/jiffies before and after on the compound caller
(`bench_ecdsa_u64.py`, `bench_p256/p384_u64.py`), in one bench invocation.
Primitive benchmarks have misled this repo in both directions — see the
Wave 8a `beq` and PR #26/#34 entries under "Negative findings" below.

## Build
```sh
git submodule update --init  # libs/sha2 (c64-sha2); only the test PRGs need it
make clean && make           # ca65/ld65 build → build/nist-curves.prg
make bench-u64               # alias for tools/bench_ecdsa_u64.py (needs U64_HOST)
```
Assembler: ca65/ld65 (cc65 toolchain). Multi-object build: each .s file compiles
to a separate .o, linked by ld65 with `src/c64.cfg`. Outputs:
- `build/nist-curves.prg` — loadable PRG (loaded at $0801).
- `build/labels.txt` — VICE symbol table, post-processed from ld65 `-Ln` format.
- `build/nist-curves.dbg` — aggregated source-line debug info (cc65 .dbg format)
  produced by ca65 `-g` + ld65 `--dbgfile`. Loadable by VICE binary monitor
  (`monitor> dbgfile build/nist-curves.dbg`) and other cc65-aware debuggers for
  source-level stepping / breakpoints / span lookup. `.dbg` is a separate
  artifact; the .prg is byte-identical with or without `-g` (verified by
  sha256 round-trip).

**Incremental builds track headers (issue #178).** Every ca65 recipe goes
through the single `$(ASSEMBLE)` variable, which writes
`--create-dep build/<obj>.o.d`; the `.d` files are `-include`d, and every
object also depends on the Makefile. **A new ca65 recipe must use
`$(ASSEMBLE)`**, not a raw `$(CA65)` line — a raw line silently drops that
object's header edges (`make check-inc-deps` catches it). **A new rule that
writes an object, archive, PRG or packaged file runs `$(BEGIN_OUT)` first and
`$(END_OUT)` last**, so a killed build's half-written output is rebuilt. Before #178 no
recipe named its `.include`d headers, so editing one left `make` / `make lib-*`
saying "Nothing to be done" over a stale artifact. **The `CONTRACT_DEFINES`
knob stamp is compared at parse time and never written there**: on a
mismatch, every object, archive and PRG gets the phony prerequisite
`knobs-changed`, whose recipe wipes the old outputs and then writes the new
stamp. make therefore decides whether the wipe runs, whatever route its flags
took: `-n` prints it, `-q` answers stale, `-t` touches but leaves the stamp
old, and non-build goals never run it. **Do not move the wipe or the stamp
write back to parse time, and do not try to detect -n/-q/-t from MAKEFLAGS or
MFLAGS.** Every such classifier was defeated by another route: env MAKEFLAGS
under `-e`, a command-line `MAKEFLAGS=`, or `MAKEFLAGS += -t` inside a
makefile. Each one shipped a 0-byte archive (issue #180). The forced set is
derived from every `*_OBJS` / `*_OBJECTS` variable plus `LIB_ARCHIVES` and the
four PRGs, in a block at the **end** of the Makefile. **A new object list must
match that naming and be defined above the block, and a new archive or PRG
must join the forced list.** The prerequisite must be normal, not order-only;
otherwise the archive or PRG is not relinked (#144). `force-direct` in
`make check-inc-deps` fails on any of these. `make clean` removes
the variant PRGs, labels and `.d` files but keeps the knob stamp on purpose.
**Hash note:** `od65 --dump-all` prints no segment bytes, so an od65-based
hash of an archive cannot see a code-byte change; compare raw member bytes
with the Options/Files sections zeroed (they hold the assembly datetime).

Current PRG size: 36480 bytes (default, onchip and no-comb test PRGs; 36736 for onchip no-comb), measured. 37504 at v0.17.0, since SHA-384 moved to c64-sha2; 37743 at v0.15.0 and v0.16.0; 37739 at issue #148's comb post-condition guard; 37483 through v0.12.0 — the guard adds ~64 B of code but the page-aligned LIB_NISTCURVES_TABLES segment rounds that up to +256 B of image. Earlier: 37480 at v0.10.0's issue #98 P384_BSS fix, 37683 through v0.9.1, then −384 B RFC-vector deletion (#91) and +53 B image-shortfall restoration (#102)), loaded at $0801. **Any negative test that perturbs image size trips this guard first** — it has intercepted three such tests aimed at other asserts. Pass `-D LIB_SHARED_SQTAB_BASE=0xA000` for headroom, or you are re-testing the guard you already have. **Slack under the §4 `__MAIN_LAST__ <= LIB_SHARED_SQTAB_BASE` link guard is now 1409 bytes** (`__MAIN_LAST__` = `$967F` vs `$9C00`) for the default, onchip and no-comb PRGs and **1153 bytes** for onchip no-comb (`$977F`), up from 385 at v0.17.0 and 146 before; anything that grows MAIN much further needs the buffers moved first, not a bigger guard.

**c64-sha2 (`libs/sha2`, pinned to v0.1.1) is linked into the four test PRGs
and nothing else.** The `$(SHA2_LIB)` rule builds its fast SHA-512 archive
through its own Makefile into `$(BUILD_DIR)/sha2`, never in the submodule's
tree. Three rules:
- **No archive of ours may bundle its objects.** A consumer that links both
  would get every name twice. `make check-archives` pins this.
- **`make lib*` must build with the submodule absent.** The PRG targets then
  stop with the `git submodule update --init` instruction, and
  `make check-archives` / `make check-inc-deps` fail as not examined.
- **The recipe uses `SHA2_MAKE`, not `$(MAKE)`**, because a recipe line
  containing `$(MAKE)` runs even under `-n` / `-t` / `-q`. Our `CONTRACT_*`
  knobs are not forwarded to it.

`make check-inc-deps` tests that rule (legs `sha2-deps`, `sha2-dry`,
`sha2-knobs`). When moving the pin, also update the tag in README.md
"Requirements" and in this section.

`src/*.s` (ca65) is the only source set. The legacy ACME `src/*.asm`
files and the `make build-acme` target were **deleted** — the toolchain
migration finished long ago, the diff path had not been used in months,
and issue #155 caught it silently diverging (the ACME diagonal passes
still referenced `poly_prod_lo/hi` after the ca65 sources moved off
them). A dead build path that no one runs does not catch drift; it
manufactures it. Preserved verbatim on the **`archive/acme-legacy-build`**
branch if they are ever wanted again — do not resurrect them into
`master`.

## Test

Requires Python >= 3.10 with `c64-test-harness` and `cryptography`
installed on whichever `python3` runs these — not necessarily the default `python3` on PATH.

```sh
python3 tools/test_fp256.py          # P-256 field arithmetic tests (field KAT + random)
python3 tools/test_points256.py      # P-256 point operation tests (add --full for 10x samples)
python3 tools/test_fp384.py          # P-384 field arithmetic tests (field KAT + random)
python3 tools/test_points384.py      # P-384 point operation tests (add --full for 10x samples)
python3 tools/bench_p256.py          # P-256 primitive benchmarks (oracle-gated)
python3 tools/bench_p384.py          # P-384 primitive benchmarks (oracle-gated)
python3 tools/bench_p256_u64.py      # P-256 on Ultimate 64 Elite (every speed the device reports, by default)
python3 tools/bench_p384_u64.py      # P-384 on Ultimate 64 Elite (every speed the device reports, by default)
python3 tools/test_ecdsa_verify.py   # ECDSA verify (both curves, RFC 6979 + CAVP SigVer)
python3 tools/test_ecdsa_adversarial.py  # adversarial ECDSA verify: Q-gate h=0 construction, range/h>=n/u1=0/R=inf/cofactor/malleability, on-curve gate, planted comb slots, REU register residue, struct page crossing, CAVP reason codes asserted (hazmat oracle; --strict fails red-known rows)
python3 tools/test_prims_adversarial.py  # adversarial field/point/SHA-384: fp_cmp/is_zero flags, point-add degeneracies, comb + var-base k edges, planted comb slots, REU register residue, SHA chaining (against the linked c64-sha2); fp_mod_inv(0/modulus) + j2a(Z=0/p) assert the issue #132 C=1/zero-output guard (--strict fails any red-known row)
python3 tools/bench_ecdsa_u64.py     # ECDSA verify + variable-base scalar_mul on U64E
                                     #   compare mode: all four of --baseline-prg/--baseline-labels/
                                     #   --candidate-prg/--candidate-labels run baseline, candidate, baseline
                                     #   in one DeviceLock hold; --allow-identical-prgs for noise calibration
python3 tools/test_reu_mul_u64.py    # SPEC v0.13.0 §8.2 REU DMA settle probe on U64 hardware
                                     #   (issue #130, c64-lib-contract#144). Needs U64_HOST and
                                     #   takes the DeviceLock; reboots the device and rewrites its
                                     #   REU enable/size + turbo, restoring the values observed at
                                     #   startup in a finally block (exit 6 if it cannot; the
                                     #   docstring lists every exit status). Settle lengths are POKED into
                                     #   nistcurves_reu_dma_wait (12..84 cy) rather than rebuilt --
                                     #   the LIB_NISTCURVES_REU_SETTLE_ITER knob only reaches
                                     #   43..106 cy (34 + 9*ITER) and may not straddle the floor.
                                     #   --self-test and --dry-run need no device; --verify-builds
                                     #   rebuilds the knob variants (no device, no VICE).
python3 tools/bench_reu_mult.py      # REU multiply-table cost decomposition (row-fetch DMA vs mul_8x8 vs fp_mul; VICE, ~4 min; not CI-gating)
make check-archives                  # archive linkability contract ratchet (no VICE; pins API.md §8.4.1)
make check-docs                      # assemble the copy-pasteable snippets in API.md / README.md /
                                     #   CLAUDE.md, resolve their imports against the members of
                                     #   nistcurves.a and link them against it,
                                     #   and fail on any line-number citation in the files `make lib`
                                     #   ships (build/lib: cite by file + label; issue #192)
                                     #   (no VICE; opt-in, never a prerequisite of `all`)
make check-release-state             # VERSION / CHANGELOG / release notes / equates agree with the
                                     #   tag namespace, and tools/abi_baseline.json reflects the newest
                                     #   release tag (run after tagging; no VICE, no build). Also
                                     #   fails if `make dist` would leave a used file out at HEAD
make check-harness-routing           # every device write in tools/ routes through the harness's
                                     #   managed layer (`transport.write_memory`) and never below it —
                                     #   see "Device traffic: the harness is the only route" below
                                     #   (no VICE, no device, no network)
make check-bench-tools               # drives the real main() of bench_p256/p384/ecdsa_u64,
                                     #   test_reu_mul_u64, diag_verify384_turbo and debug_u64_hang
                                     #   against fake C64U / U64E / flaky-probe
                                     #   clients; fails if a device-foreign speed can reach a reboot
                                     #   or upload (no VICE, no device; opt-in; pass
                                     #   PYTHON=<harness venv python> if python3 lacks the harness)
make check-reu-probe                 # test_reu_mul_u64.py --self-test against a freshly built PRG
                                     #   (no device, no VICE; needs PYTHON=<harness venv python>)
make check-negative                  # tools/negative/: fixtures that must fail, with asserted outcomes;
                                     #   includes two full check-archives runs that must go red (slow;
                                     #   NEGATIVE_GOALS=check for the fixtures alone). No VICE; opt-in
make check-knobs                     # every placement knob is honoured by the built artifact or
                                     #   rejected, at non-default values (REU comb offsets and banks,
                                     #   staging pages, ZP overrides, the example cfg; needs libs/sha2;
                                     #   no VICE; opt-in)
make check-inc-deps                  # every object reassembles when an .include'd header or the Makefile changes; clean/dry-run side effects; knob invalidation down every flag route (issues #178/#180; no VICE, temp copy, opt-in)
                                     #   tests the make named by $(MAKE) only: run it under both make 3.81 and gmake 4.x
make nocomb-prg                      # ECDSA_NO_COMB variant test PRG (issue #61); test with:
                                     #   C64_PRG_NAME=nist-curves-nocomb.prg C64_LABELS_NAME=labels_nocomb.txt \
                                     #   C64_SKIP_BUILD=1 python3 tools/test_ecdsa_verify.py
make onchip-prg                      # FP_ONCHIP_MUL turbo-profile test PRG (issue #69); test with:
                                     #   C64_PRG_NAME=nist-curves-onchip.prg C64_LABELS_NAME=labels_onchip.txt \
                                     #   C64_SKIP_BUILD=1 C64_INIT_TIMEOUT=1800 python3 tools/test_ecdsa_verify.py
                                     # (onchip precompute boots ~3x slower under VICE warp; 1800 s window)
```
Tests use the c64-test-harness package (ViceInstanceManager). VICE must NOT be launched directly.

Each test/bench is a single Python entrypoint — there is no pytest
runner. To narrow scope: `--seed N` reproduces a specific failure
(default unseeded via `secrets`); `--full` on the point tests expands
3→10 random samples per routine and exercises all 25 CAVP KATs;
`--verbose` is supported by most. An unknown argument exits 2, and a
skipped group or a run with no tests exits non-zero. The VICE suites and
benches test the PRG named by `C64_PRG_NAME` / `C64_LABELS_NAME` (under
`build/`) and print it. To run a single routine in
isolation, edit the test file's `main()` selection or run the
matching standalone diag tool (e.g. `tools/diag_verify384_turbo.py`,
`tools/test_inv_fast.py`, `tools/ct_mul_brute_check.py`).

U64E benches and diag tools require `U64_HOST=<ip>` env var (and optionally
`U64_PASSWORD=<pw>`). Set `BENCH_DEBUG_STREAM=1` on `bench_ecdsa_u64.py`
to enable the cycle-accurate UDP :11002 bus-trace cross-check
(stream destination must be configured on the U64E). Hardware benches
serialize on `DeviceLock` for cross-process safety — one stuck job
blocks every other on the device.

### Oracle-driven testing model
All test suites use an **external oracle** -- the `cryptography`
Python package plus NIST KAT files shipped under `tools/vectors/` --
to produce expected outputs. Test code never hard-codes values from
a previous implementation run. Benchmarks run a one-shot correctness
gate against the oracle before recording cycle counts for each
routine; a routine that fails the gate is marked UNVERIFIED and its
cycles are dropped. Random scalars are unseeded by default
(`secrets.token_bytes` / `secrets.randbelow`); `--seed N` reproduces
a failure. `--full` on the point tests expands sample counts from 3
per routine to 10 and runs all 25 NIST CAVP KATs. See
`tools/vectors/README.md` for the full invariant and refresh
procedure.

The invariant enforced across `tools/vectors/`:

1. **Shared constants.** P-256 and P-384 curve parameters live in
   `tools/vectors/constants.py` (FIPS 186-5 D.1.2.3 / D.1.2.4) and
   are imported by every test. They are never redefined inside the
   test files. The module self-checks at load time that
   `Gy^2 == Gx^3 + a*Gx + b mod p`. Both short names (`P256`,
   `GX256`, ...) and prefixed names (`P256_P`, `P256_GX`, ...,
   `CURVES`) are exported; they alias the same Python ints.
2. **Oracles are external.** Scalar multiplication goes through
   `loader.scalar_mul_oracle` which wraps the `cryptography` library.
   Field-op expected values come from Python `int` `+ - * %` and
   `pow(a, p-2, p)` -- interpreter primitives, not editable helpers.
   The only hand-rolled helpers are the affine group law (needed
   because `cryptography` does not expose affine add); `self_check`
   cross-validates them against the oracle at startup.
3. **Unseeded random inputs by default.** Field and scalar inputs
   come from the OS CSPRNG. Each run exercises a fresh sample.
4. **Two flavours of NIST-derived KATs** are checked in:
   - `nist_p{256,384}_ecdh.rsp` -- 25 NIST CAVP KAS ECC CDH vectors
     per curve. Consumed by the point tests and bench gates; each
     vector pins a `(scalar, scalar * G)` pair to the P-256 / P-384
     specification.
   - `nist_p{256,384}_kat.rsp` -- field-arithmetic KAT bundles
     (FIPS 186-5 curve params + `[KG k=N]` + `[EcPoint tcId=N]`
     from Wycheproof "valid" records). Consumed by the field tests
     via a `test_nist_kat_curve_equation` that composes the C64
     `fp_mod_mul`, `fp_mod_add`, and `fp_mod_sub` routines to verify
     `y^2 == x^3 - 3x + b mod p` for every KAT point -- a stub that
     returns 0 cannot pass this.

### Init sentinel pattern (replaces wait_for_text race)
The program writes `$42` to `$02A7` as the very last step of `start:` after all
init (sqtab, REU multiply tables, precompute tables via `ec_precompute_256` and
`ec_precompute_384`, etc.) completes. Tests poll this sentinel
byte via `peek(0x02A7)` instead of racing with `wait_for_text("READY.")` + a
`jsr()` re-init (which would cost ~2 minutes to repopulate REU tables). Boot
is dominated by the two `ec_precompute_*` passes (~51 min of emulated 1 MHz
time combined in the default profile, more onchip — issue #121), so even
under warp the sentinel takes **minutes of wall time** (~222 s default /
~490 s onchip at the ~15× warp measured on this host — NOT the "~2 seconds"
this note claimed through v0.11.0; budget `C64_INIT_TIMEOUT` accordingly).
These boot figures predate v0.18.0's faster squaring and P-256 reduction, so
current ones are lower; not re-measured.
See `tools/test_fp384.py` and `tools/test_points384.py` for the canonical
pattern — note the `transport.resume()` after each poll: binmon reads pause
emulation, and a poll loop without the resume freezes the machine forever.

## Device traffic: the harness is the only route

**Every byte that reaches an Ultimate device enters at the harness's
managed layer, and the harness decides what happens to it.** The rule is
about *altitude*, not about chunking: enter at
`transport.write_memory` / `client.run_prg` and let the harness apply
policy, rather than making the policy decision here.
`make check-harness-routing` enforces it — but like
`check-docs` it is **opt-in and never a prerequisite of `all`**, so a
new bypass ships green unless someone runs it. Run it with the other
checks before a PR. This is one rule with one reason: the harness is the single
place that can filter traffic to the device, so a mitigation added there
covers every tool at once, while a per-caller fix has to be repeated at
every call site and rots the moment a new one appears.

What that buys, concretely. Firmware below
[GideonZ/1541ultimate#686](https://github.com/GideonZ/1541ultimate/pull/686)
never collects the managed `/Temp` attachments that body-carrying REST
calls leave behind; once `/Temp` fills, REST and the UCI bridge wedge
together and **only a physical power-cycle recovers the device**. The
C64 Ultimate at fw 1.1.0 is unfixed and the CBM line has no fixed
release at all; the Ultimate line is fixed from 3.15. So:

- **Writes** — call `transport.write_memory(addr, data)` and let the
  harness decide. It already consults the device-capability table to pick
  `PUT ?data=` over the leaking POST. **Do not pre-chunk at the call
  site.** The only helper that offers chunking, `memory.write_bytes`,
  splits at 84 B because that is where *VICE's text monitor* truncates
  (`memory.py:14-16`) — a VICE constant that falls under the Ultimate's
  128 B ceiling by coincidence. Using it here would move a device policy
  decision into our call sites, cost a round trip per chunk, and have to
  be unpicked when the harness lands device-aware chunking in
  `write_memory`. That chunking is the harness's to own.
  **Known gap while that is outstanding:** a single write above the
  device threshold still takes one POST. The bench ECDSA setups (160 B
  and 240 B structs) and `test_reu_mul_u64.py`'s 256 B buffer writes are
  the ones that do. Until the harness chunks, treat those tools as
  unsafe to point at unfixed firmware.
- **Uploads and hygiene** — the harness accounts for `/Temp` at the
  **request layer**: any `POST` carrying a body spends budget, so both
  `client.run_prg` and every oversize `write_memory` are counted, not
  just uploads. It **arms itself from device capability** —
  `runner_wedge_possible is not False`, so leak-prone *and* unknown
  firmware arm, and a device carrying the upstream collector (U64E 3.15+)
  disarms. **Do not set `U64_AUTO_TEMP_GC` in tool code.** It forces the
  pass on for *any* device and overrides the harness's own decision,
  which is the call-site policy ownership this section exists to prevent.
  An operator may still set it for a one-off.
- **One harness** — no `sys.path` shim may shadow the installed copy.
  Which copy is imported decides the capability table, and the
  capability table decides PUT vs POST. `print_harness_provenance()`
  prints the resolved path and the hygiene switches at lock-acquire, so
  it is in the run log rather than assumed.
- **`--speeds` defaults to every speed the connected device reports** on
  `bench_p256_u64.py` / `bench_p384_u64.py`, i.e. one reboot + `run_prg`
  cycle of a ~36.5 KB PRG per reported speed per bare invocation — 16 on
  the C64U fw 1.1.0 (no 5, observed 2026-10-21), and 16 on the U64E
  fw 3.14 per the harness docstring (no 64, not measured here). Pass an
  explicit `--speeds` when pointing at unfixed firmware.
  `resolve_sweep_speeds` (`bench_u64_common.py`) asks the harness's own
  CPU Speed probe — the private `_cpu_speed_presets`, the one
  `set_turbo_mhz` validates with — after connect and **before any
  reboot**, and all three bench tools (`bench_ecdsa_u64.py` too, whose
  default is `16,48`) plus `test_reu_mul_u64.py` (its `--speeds` and
  `--boot-mhz`) route their speeds through it, as do
  `diag_verify384_turbo.py` and `debug_u64_hang.py`, so a generation-foreign
  entry fails up front, not mid-sweep. Before this, the 17-entry schema
  superset `ALL_SPEEDS` was the default: on the C64U it crashed at 5
  after five reboots and five uploads (observed); on the U64E it would
  crash at 64 only after the full 16-speed sweep (predicted). An
  inconclusive probe is retried 3 times and then **refused**, bare run
  or explicit list alike: the harness does not cache an inconclusive
  answer, so a pass-through could still crash late once a later GET
  succeeds. Re-run once the device answers. Offline test:
  `make check-bench-tools`.

  **Those 16 accumulate. This is measured, not inferred.** `/Temp` is a
  firmware RAM disk (`software/filesystem/ramdisk.cc`) that only a
  firmware **power-on** clears. `machine:reboot` is a C64-level reset:
  config in firmware RAM survives it, and so do the attachments.
  Upstream measured it on the C64U — one POST leaves `temp0008`, and
  `reboot()` plus a 6 s settle leaves `temp0008` still there
  (`docs/u64_recovery.md`). **Do not treat a reboot as cross-run `/Temp`
  protection.**
  An earlier version of this file said the opposite, on the strength of a
  sentence upstream has since retracted *as wrong on both halves*. If you
  find a source claiming a reboot empties `/Temp`, check its date — the
  harness carried that error for a while and corrected it by measurement.

The "~15 uploads" figure everyone quotes is **not a measured threshold** —
upstream states it was taken on one device with n unrecorded and that
whether the firmware bounds a file count or a byte total is unestablished.
Treat it as a bounded unknown, not a budget.

## Architecture
All field elements are **little-endian** (byte 0 = LSB). This matches 6502 carry propagation.

### Source files (src/)

The file layout splits per c64-lib-contract SPEC §4 (segment naming) and §6
(minimal-archive build targets) so consumers can link archives that include
exactly the symbols their use case needs. See `API.md` §8.2-§8.4 for the
archive contract.

| File | Purpose |
|------|---------|
| main.s | Entry point, VIC blanking, boot-init call sequence, benchmarking. Test/bench driver for the library's own PRG — NOT linked into consumer projects (see API.md §8.2). |
| reu_mul_init.s | SPEC §8.2 reu_mul provider: `reu_mul_init` / `reu_mul_tables_init` (128 KB REU multiply-table init). Moved out of main.s by issue #81 so the default-profile archives ship it (via Makefile `LIB_MUL_OBJS`; all but `nistcurves-app-owned.a`, which defers it); excluded from the FP_ONCHIP_MUL archives, which never build or read the table. Body gated on `.ifndef SHARED_REU_MUL_INIT`. |
| constants.s | Hardware addresses, REU registers |
| zp_aliases.s | **The deprecated bare `zp_tmp1` / `zp_tmp2` / `zp_ptr1` / `zp_ptr2` aliases, and nothing else** (issue #154, ruled upstream at SPEC v1.2.2 / contract#188). They used to sit in `zp_config.s` beside sixteen importable slots, so a consumer importing `fp_src1` pulled the whole member and four displaceable names with it — the §6.1 defect, in the library-versus-library direction. v1.2.2 ruled that §2's dedicated-file requirement governs *claimed slots* and a bare alias is not one (§2's registry demands a registered prefix, which no bare `zp_` name has), so the alias may live in its own TU **provided it stays archived** — a same-archive move changes no name, value or archive and owes no §6.5 window, whereas moving to a never-archived TU (as c64-x25519 did, into `main.s`) would be a removed export and owe one. Built the same five ways as `zp_config.s` and added wherever the matching `zp_config*.o` appears, so every archive keeps the aliases of the slots it has. **Values are derived, never restated:** each alias is an `.importzp` of its canonical `nistcurves_zp_*` name re-exported bare, so it has no address of its own and cannot drift. Consequence for §6.2: this TU defines no slot, so its recipes take `CONTRACT_DEFINES` but **NOT `CONTRACT_ZP_DEFINES`** — a `-D` of an imported name is `Symbol already defined`; the override reaches `zp_config.o` alone and the alias follows through the link. Pinned by three legs of `make check-archives`: the R2 audit (partition reconciliation + exact per-variant alias set), the bare-alias link-identity leg (every alias link-resolved from every archive to its canonical slot's address), and the §6.2 override leg (a real `CONTRACT_ZP_DEFINES` driven through the make recipes and out of a link). |
| zp_config.s | Zero-page allocations (consumer-tunable, `.exportzp` per SPEC §2). Exports **no bare `zp_` name** since issue #154 — see `zp_aliases.s` above; keep the two files' variant arms in step. 19 bytes claimed by default (27 until SHA-384's four pointers left for c64-sha2; 32 through v0.8.0, when issue #90 dropped slots no archived object referenced and found `ec_scalar_ptr` to be a 2-byte pointer). `proc_port` moved to `main.s` as a local equate; it is no longer a library-exported slot in any archive. Built five ways: default (19 B), `-D LIB_P256_VERIFY_ONLY` / `-D LIB_P384_VERIFY_ONLY` (`zp_config_p256verify.o` / `zp_config_p384verify.o`, 15 B each — identical slot sets, kept as separate objects for future divergence), `-D LIB_P384_CURVE_ONLY` (`zp_config_p384curve.o`, 15 B, the same slots), and `-D LIB_P256_COMB_ONLY` (`zp_config_p256comb.o`, 17 B — the verify 9 slots plus `nistcurves_zp_ptr1`, issue #117). ZP truth does not depend on `FP_ONCHIP_MUL`: each variant's onchip and DMA-profile archives share the same `zp_config_<variant>.o`. General-purpose scratch is canonically `nistcurves_zp_{tmp1,tmp2,ptr1,ptr2}` per the §2 ZP registry (lib-contract #83); the bare `zp_*` aliases are export-gated, live in `zp_aliases.s`, and are removed at next MAJOR. |
| reu_config.s | REU bank/offset equates per SPEC §3 (`LIB_NISTCURVES_REU_BANK_MUL` / `_COMB`, `_OFFSET_COMB_P256` / `_P384`) plus the SPEC v0.13.0 §8.2 settle knob `LIB_NISTCURVES_REU_SETTLE_ITER` (default 8, exported `:abs` as the code-read value), all consumer-overridable via `ca65 -D` |
| lib_version.s | Semver + ABI version equates per SPEC §1: canonical prefixed `LIB_NISTCURVES_VERSION_MAJOR` / `_MINOR` / `_PATCH` / `LIB_NISTCURVES_ABI_VERSION`, plus the deprecated bare `LIB_VERSION_*` / `LIB_ABI_VERSION` aliases (emitted by default, suppressed by `-D LIB_NO_BARE_EXPORTS=1`; contract 1.0.0 deferred their once-scheduled v1.0 removal to a future contract MAJOR, SPEC §1). **TU isolation is load-bearing** — this file must export the version equates and nothing else, or the bare names ride into a consumer's link uninvited via ld65's whole-member pull and collide with a sibling library (issue #86). |
| lib_manifest.s | Aggregate manifest equates per SPEC §5 (`LIB_NISTCURVES_REU_BANKS_USED` / `_ZP_USAGE_BYTES` / `_RESIDENT_BYTES` / `_COLD_BYTES`) plus the §8.0 mask pair `LIB_NISTCURVES_SHARED_PRIMITIVES` (owned) and `LIB_NISTCURVES_SHARED_CONSUMES` (consumed). The two masks differ by design: profile gates (`FP_ONCHIP_MUL`) drop a bit from **both**, `SHARED_*` deferral switches drop it from **ownership only** — that gap is what distinguishes "deferring consumer, needs a provider in the link" from "non-consumer, needs none". Subset invariant `.assert`ed in-file. Built eleven ways: default, `-D FP_ONCHIP_MUL`, `-D LIB_P256_VERIFY_ONLY` [`± FP_ONCHIP_MUL`], `-D LIB_P384_VERIFY_ONLY` [`± FP_ONCHIP_MUL`], `-D LIB_P384_CURVE_ONLY` [`± FP_ONCHIP_MUL`], and `-D LIB_P256_COMB_ONLY` [`± FP_ONCHIP_MUL`] (issue #117), plus `APP_OWNED_DEFINES` (`lib_manifest_appowned.o`, for `nistcurves-app-owned.a`) — one object per archive, `lib_manifest_<variant>[_onchip].o`, each reporting figures true to that archive's actual contents, except the app-owned one: it carries the default archive's figures, so its `COLD_BYTES` (1850) over-declares (`make check-archives` measures 1406 B cold for that archive). `RESIDENT_BYTES` keys off variant alone (shared across a variant's onchip/DMA pair); `REU_BANKS_USED`/`COLD_BYTES`/precalc-row enumeration key off variant **and** profile. Full per-archive table: API.md §8.4. Before issue #90 every archive but one inherited whole-library figures from one shared manifest object regardless of what it actually contained — six of nine archives had a wrong `REU_BANKS_USED`, and the default ZP claim of 32 was itself off by one (`ec_scalar_ptr` mis-documented as a 1-byte index when it is a 2-byte pointer) on top of six dead-slot bytes now removed. |
| precalc_manifest.s | Precalc-table enumeration per SPEC §8.4: one `LIB_PRECALC_TABLE` invocation per qualifying table (sqtab, reu_mul, lim_lee_comb_p256/p384), gated by row-presence flags computed from the same variant switches as `lib_manifest.s` (issue #90; the two `lim_lee_comb_*` rows gate separately per curve since issue #117, so the P-256 comb archive enumerates its own 16 KB table without advertising the 24 KB P-384 one) so each archive enumerates only the tables it actually contains — a P-256-only verify archive no longer advertises the 24 KB P-384 comb table, for instance. Each row passes `"NISTCURVES"` as the §1 library prefix so the emitted equates are collision-free. Exports both `LIB_NISTCURVES_PRECALC_<name>_{SIZE,REGION,SHARED}` and the deprecated bare `LIB_PRECALC_<name>_*` triple. Doc twin (with rationale + Profiles column): `docs/precalc-tables.md` — the two must stay in lock-step. Linked into every archive; ten build variants, `precalc_manifest_<variant>[_onchip].o`, enumerating 1 to 4 rows depending on which of sqtab/reu_mul/lim_lee_comb_p256/lim_lee_comb_p384 that archive's linked objects actually build or read. |
| reu_dma_done.inc | `REU_DMA_CONFIRM` macro (SPEC v0.13.0 §8.2, issue #130): inline `bit reu_status / bvs` end-of-block confirm for the four hot `fp_mul`/`fp_sqr` row-fetch sites, falling into `nistcurves_reu_dma_wait` only if bit 6 is clear. The header comment is the per-site rationale (which sites settle structurally, which `jsr` the full wait). Included by fp256.s / fp384.s. |
| precalc_table.inc | Canonical `LIB_PRECALC_TABLE` macro + region/shared constants, copied byte-for-byte from `c64-lib-contract/precalc_table.inc` (currently at upstream `9da3aca`, SPEC v0.7.4). Do not edit locally; updates land via coordinated cross-repo PR. |
| mul_8x8.s | Quarter-square 8x8->16 multiply table init + constant-time `mul_8x8` primitive (issue #14, ported from c64-ChaCha20-Poly1305 v0.3.0 `ct_mul_8x8`). Also hosts `reu_fetch_mul_row`, an exported public helper for the REU multiply-table row-fetch DMA sequence (moved here from main.s by issue #18 fix so standalone-link consumers resolve it) — offered to consumers that want to drive the row-fetch themselves, but **not called anywhere in the library's own code**: `fp_mul`/`fp_sqr`/`fp_mul_384`/`fp_sqr_384` each inline their own three-register-write fetch directly. Classified `COLD` in the §5 footprint accounting for exactly that reason. Hosted `nistcurves_reu_dma_wait` from issue #130 until issue #155 moved it to `data_reu_wait.s`; it is **not** here any more. It derives `sqtab_lo`/`sqtab_hi` locally from `nistcurves_sqtab_base.inc` (the body indexes them and the SMC page-delta math is computed from them) and exports **neither** — SPEC §8.1 forbids it. It does export the prefixed output `LIB_NISTCURVES_SHARED_SQTAB_BASE` (v0.16.0), gated to the arms where this TU reads the table; `nistcurves.inc` repeats that gate on its import and, in those arms only, pins a consumer's `LIB_SHARED_SQTAB_BASE` against it — an assemble-time-constant comparison that is active only if the base is defined before the header is read, and that never sees the consumer's actual `sqtab_lo` (API.md §8.6.1 documents the consumer-side `.assert sqtab_lo = LIB_NISTCURVES_SHARED_SQTAB_BASE, lderror` that does). `sqtab_pin_deferral_check` keeps the two gate copies in agreement across the deferral × onchip arms. Issue #155 moved the then-gated exports out to `sqtab_aliases.s` so the mandatory `sqtab_init` boot call stopped dragging displaceable names into a consumer's link, and v0.16.0 deleted that file outright (ABI 4 → 5). Do not re-add an export of either name, here or in a new TU: `forbidden_export_source_scan` in `make check-archives` fails the source line whatever gates it, and `forbidden_export_check` fails it in every built configuration it samples. |
| data_mul_stage.s | The SPEC §8.2 staging buffers `nistcurves_mul_dma_lo` / `_hi` (page-aligned, `LIB_NISTCURVES_TABLES`) and their `LIB_NISTCURVES_SHARED_REU_MUL_STAGE_LO` / `_HI` output equates, alone in their TU (issue #149, §6.1). A consumer's `LIB_SHARED_REU_MUL_STAGE_LO` / `_HI` replaces the allocation with those addresses. In all eleven archives and the standalone PRG. |
| mul_aliases.s | The deprecated bare `mul_dma_lo` / `_hi` same-address aliases and nothing else (§6.1). Suppressed by `-D LIB_NO_BARE_EXPORTS=1`, removed at next MAJOR. In all eleven archives and the standalone PRG. |
| reu_banks.inc | The guarded SPEC §3 bank and comb-offset defaults, the assemble-time guards on them (bank bounds; comb offsets page-aligned, non-negative and inside their bank), the `NISTCURVES_ASSERT_COMB_BANK` macro (comb bank against the multiply-table banks, decided at link) and the derived §5 bank masks. Included by reu_config.s, lib_manifest.s, reu_mul_init.s and both comb TUs; not an archive member. |
| nistcurves_sqtab_base.inc | The single guarded default of `LIB_SHARED_SQTAB_BASE` (`$9c00`, SPEC §8.1). Included by mul_8x8.s, data_mul_stage.s and main.s. The consumer header nistcurves.inc does not include it; it tells a consumer to. Every `make lib*` target copies it to `build/lib/`. |
| fp256.s | 32-byte field arithmetic (add/sub/mul/sqr) with X25519 optimizations |
| mod256.s | P-256 Solinas reduction, modular ops, binary GCD inverse, P-256 prime |
| curve256.s | P-256 curve parameters (little-endian). A duplicate copy of the RFC 6979 self-test vectors used to live here; issue #91 deleted it — nothing referenced it, and ld65's whole-member pull shipped 288 B of dead data into every P-256 archive. The vectors the test suite uses are unaffected: they live in `tools/test_ecdsa_verify.py`, transcribed from the RFC (an on-chip copy could not serve as an oracle anyway — see the testing-model note below). |
| points256_core.s | P-256 `ec_point_double` / `ec_point_add` / `ec_point_add_jj` / `ec_scalar_mul_var` / `ec_jacobian_to_affine`. Verify-path code — present in every P-256 archive. |
| points256_comb.s | P-256 fixed-base Lim-Lee h=8 comb: `ec_precompute_256` + `ec_scalar_mul` + `sm256_reu_*` helpers. Excluded from `lib-p256-verify` (its verify uses the no-comb joint ladder). |
| inv256.s | P-256 Fermat inversion via addition chain (reference only; 41x slower than binary GCD as measured before v0.18.0 made squaring and the P-256 reduction faster) |
| fp384.s | 48-byte field arithmetic (add/sub/mul/sqr) for P-384 |
| mod384.s | P-384 Solinas reduction, modular ops, binary GCD inverse, P-384 prime |
| curve384.s | P-384 curve parameters (little-endian). Duplicate on-chip test vectors deleted by issue #91, same reasoning as `curve256.s` (96 B); the RFC-sourced Python copies are retained. |
| points384_core.s | P-384 mirror of `points256_core.s` (double/add/add_jj/scalar_mul_var/jacobian_to_affine). |
| points384_comb.s | P-384 mirror of `points256_comb.s` (`ec_precompute_384` + `ec_scalar_mul_384` + `sm384w_*` helpers). Excluded from `lib-p384-verify`. |
| ecdsa256.s | P-256 ECDSA verify (`ecdsa_verify_256`) + BE<->LE helper `fp_reverse32`. Non-constant-time (public-input-only) |
| ecdsa384.s | P-384 ECDSA verify (`ecdsa_verify_384`) + BE<->LE helper `fp_reverse48`. Non-constant-time (public-input-only). |
| ecdsa384_msg.s | `ecdsa_verify_with_message_384` — one-shot SHA-384-then-verify wrapper. The only object that needs c64-sha2, and it needs exactly seven names: `sha384_init` / `_update` / `_final` / `_digest`, ZP `sha2_src` / `sha2_len`, and `sha512_update` (API.md §8.4.1). It never calls the last one. **Do not drop that import as unused:** it is what makes a stale `nistcurves-p384-sha384.a` between our archive and c64-sha2 on the link line fail instead of hashing from the wrong slots. Keep it in its own TU: `ecdsa_verify_384` must link with no SHA library. |
| data_reu_wait.s | The SPEC §8.2 DMA completion-confirm **mechanism**: `nistcurves_reu_wait_cnt` (2 B spin/settle counter), sticky `nistcurves_reu_dma_timeout`, and — since issue #155 — the `nistcurves_reu_dma_wait` entry point itself, in `LIB_NISTCURVES_MUL_CODE`. It held the state *alone* between #149 and #155; the routine joined it because leaving it in `mul_8x8.s` made every field-op link pull that member. Split out of data_shared.s by issue #149 and kept out by SPEC 1.2.0 §6.1 member isolation — this is library-private plumbing, the mul buffers next door are an APP_OWNED surface, and sharing one TU meant referencing the settle state pulled the member in and duplicated the consumer's own buffer definitions. That cost c64-https every shipped configuration on v0.12.0 (`ld65: Duplicate external identifier: 'nistcurves_mul_dma_hi'`). **Do not merge them back**; `make check-archives` links an APP_OWNED stand-in against three archives to keep it that way. |
| data_shared.s | Cross-curve RW state: `nistcurves_mul_cached_a`, `nistcurves_mul_src2_buf`. The page-aligned `nistcurves_mul_dma_lo` / `_hi` DMA targets moved to `data_mul_stage.s` (issue #149) and their bare aliases to `mul_aliases.s` (§6.1) — which are also the §8.2 staging buffers, so a consumer's `LIB_SHARED_REU_MUL_STAGE_LO`/`_HI` relocates them here rather than merely renaming an exported number (§6.5 rename window — `mul_` is registered to c64-x25519 in the §2 registry; bare `mul_*` names remain as same-address aliases, export-gated under `-D LIB_NO_BARE_EXPORTS=1`, removed at next MAJOR). |
| data_p256.s | P-256 field / point / ECDSA scratch (fp_*, ec_*, ecdsa_*) actually referenced on the verify path — trimmed to 1312 B by issue #54; 1314 B since `fp_diag_lo/hi`. |
| data_p256_invref.s | `fp_tmp1`, the inv256.s (Fermat-reference) scratch. Rides with inv256.o: full archive + standalone PRG only, excluded from `lib-p256-verify`. |
| data_p256_limlee.s | P-256 Lim-Lee anchor RAM (`ec_aff2g_256_x/y`, `ec_anchor{1..8}_x/y`, `cm_k`). Excluded from `lib-p256-verify`. |
| data_p384.s | P-384 field / point / ECDSA scratch (fp384_*, ec384_*, ecdsa384_*). |
| data_p384_limlee.s | P-384 Lim-Lee anchor RAM. Excluded from `lib-p384-verify`. |
| data_test.s | Test-only buffers (`ecdsa_inputs_*`, `ecdsa_result_*`, `sha384_msg_buf`, and the `fp_tmp2..4` harness staging slots — no .s code references those; the Python tools poke operands there). Linked into the standalone PRG; excluded from every consumer archive. |
| c64.cfg | ld65 linker configuration with SEGMENTS{} alias block mapping `LIB_NISTCURVES_*` segments to MEMORY regions. Note `define = yes` on MAIN is load-bearing, not cosmetic: `src/main.s` imports `__MAIN_LAST__` and asserts with `lderror` that the image ends at or below `LIB_SHARED_SQTAB_BASE`, the sqtab window's base (it compared against the imported `sqtab_lo` until v0.16.0 removed that export). Do not make that import conditional — an `lderror` assert whose operands are unresolvable degrades to a `Cannot evaluate assertion` warning, so the guard survives only because a missing external is itself a hard link error. Also carries the SPEC §4 **load-bearing cfg attribute declarations**: inline comments stating which placement attributes the library's correctness or timing depends on, and what breaks without them (`align = $100` on the two table segments; `type = rw`, i.e. never `bss`, on the self-modifying code segments and the REU DMA landing pages; plus the `$9C00..$9FFF` sqtab window that is an equate rather than a segment and so is invisible to ld65). Consumers author their own SEGMENTS{} block, so these are the contract — measured on ld65 V2.18, a dropped `align` and a zero-filled `rw`→`bss` flip both link with **no diagnostic at all**. |
| nistcurves.inc | **Consumer-facing header.** Not contract-required — 1.0.0 briefly demanded it of `make lib`, 1.1.1 withdrew that as a tightening the text cut had carried unannounced; shipped anyway because consumers were otherwise transcribing symbols out of API.md prose, and §3 binds any header that exists. Not included by any library TU — `make lib*` copies it to `build/lib/nistcurves.inc` for downstream projects to `.include`. Since v0.16.0 `make lib*` also copies `src/nistcurves_sqtab_base.inc` to `build/lib/nistcurves_sqtab_base.inc`: with the `sqtab_lo`/`sqtab_hi` exports gone, a consumer derives them in its own TU from that shipped default (the header says how), and the packaging leg of `make check-archives` assembles that derivation with `-I build/lib` alone — so `nistcurves_sqtab_base.inc` must stay self-contained. Publishes the §1 version equates, §5 manifest equates, §3 REU placement equates, §8.2 prefixed placement outputs, §8.4 precalc triples and the public entry points, gated by the same variant switches (`LIB_P256_VERIFY_ONLY`, `FP_ONCHIP_MUL`, the `SHARED_*` deferral set, …) that `lib_manifest.s` / `precalc_manifest.s` use, and `make check-archives` links it against all eleven archives with each one's switch set. It declares no c64-sha2 name; the packaging leg fails if it does. **The §3 guard rule is per-symbol and load-bearing:** an import is `.ifndef`-guarded iff its defining TU guards the definition, and every such guard carries an `.else` asserting the consumer's `-D` against the archive's exported value — a bare guard alone turns a compile error into silent divergence. The `.else` imports the same-named export into a private `.scope` and compares across the boundary (`NISTCURVES_PIN_OVERRIDE`), so no duplicate "output alias" export exists to keep in sync. Symbols whose defining TU assigns unconditionally keep a **bare** import on purpose, so a `-D` on them collides loudly. Pinned by the `§6.1 consumer packaging + §3 header guards` leg of `make check-archives`, which drives every guarded symbol at the archive's real value and at value XOR 1. |
| *(repo root)* `cfg/nistcurves-example.cfg` | **Example consumer linker config** (SPEC §4's standalone-build clause; §6.1 no longer asks for it). Copied by `make lib*` to `build/lib/cfg/`. Maps all sixteen `LIB_NISTCURVES_*` segments, plus the four optional `LIB_SHA2_SHA512_*` ones a message-wrapper consumer needs, and restates the load-bearing placement attributes from `src/c64.cfg` with their consequences, because that is the file consumers actually copy. Not the library's own build — `src/c64.cfg` stays canonical for `make`. |

### Benchmarks
VICE: `tools/bench_p256.py` and `tools/bench_p384.py` (use `jsr()`, VICE-only).
Ultimate 64 Elite: `tools/bench_p256_u64.py` and `tools/bench_p384_u64.py`
(DMA trampoline at $C000, atomic single-byte hijack via shim at $0800,
`DeviceLock` for cross-process safety). Shared helpers in `tools/bench_u64_common.py`.
Results in README.md.

U64 bench architecture: boot at 48 MHz for init (about 205 s to the sentinel
for the v0.18.0 default PRG on a U64E, fw 3.15a), poll $02A7
sentinel, switch to target speed, install trampoline, single-byte hijack
($0836: $35→$00 turns `JMP $0835` into `JMP $0800`→shim→$C000). Done
sentinel at $02A8. Full reboot between speed changes (REU DMA state
gets stale otherwise).

### Key optimizations
- REU DMA multiply row caching (128KB lookup in REU; ~542 cy per row
  fetch = ~20 cy register setup + ~512 cy DMA cycle-steal stall; DMA is
  ~23% of fp_mul / ~18% of fp_mul_384 — measured 2026-05-21, see
  `.research/reu_mult_audit_2026_05_21/report.md`; still a ~2× win vs
  the no-table alternative. The ~542 cy figure is the VICE / real-1750
  model; on Ultimate hardware the per-row stall is a wall-clock-anchored
  firmware/generation-dependent constant — ~160 wall-ticks C64U fw 1.1.0
  vs ~189 U64E fw 3.14 per 512 B row — see issue #83)
- Persistent REU DMA descriptor state: `reu_mul_init` pre-configures the
  C64 base ($DF02/03 = mul_dma_lo), REU offset low ($DF04 = 0),
  length ($DF07/08 = 512), and address-control ($DF0A = 0) ONCE at boot.
  The per-row fetch inside fp_mul / fp_sqr (and the `_384` variants)
  writes only three bytes per row: reu_reu_hi ($DF05), reu_reu_bank
  ($DF06), reu_command ($DF01) — 20 cycles of register setup per row
  fetch, plus the 7-cycle SPEC v0.13.0 §8.2 end-of-block confirm
  (`REU_DMA_CONFIRM`, issue #130). (The full fetch still costs ~542 cy because the 512-byte DMA
  cycle-steals ~1 cy/byte while the 6510 is halted; only the setup head
  is compressible.) Point-level DMA routines
  (`sm256_reu_restore` / `sm384w_restore_reu`) restore this invariant
  state on exit so the mul-fetch path never has to re-initialize it.
  **Caller residue defence**: each public entry point that initiates
  REU DMA (`fp_mul`, `fp_sqr`, `fp_mul_384`, `fp_sqr_384`,
  `ec_scalar_mul[_var][_384]`, `ecdsa_verify_256/384`) re-establishes
  `$DF04 = 0` and `$DF0A = 0` defensively before touching DMA, so a
  caller that polluted those two registers between boot and a library
  call cannot silently route the row fetch to the wrong REU offset.
  Issue #33-class defence; ported from c64-x25519 commit 817f525.
- Self-modifying code for multiply accumulation addresses
- 4x unrolled inner multiply loop with inlined REU DMA
- Dedicated squaring with deferred doubling of cross terms (Wave 4e) and no
  separate diagonal pass: each row folds `floor(a_i^2 / 2)` into the product
  while it is loaded for its cross terms, so each multiply row is loaded once
- Carry-propagation INC fusion in fp_mul / fp_sqr accumulator spill (Wave 4b)
- Solinas fast reduction with self-modifying dispatch and register-resident accumulator
- h=8 Lim-Lee fixed-base comb for P-256 and P-384 scalar_mul with 256-entry REU-resident anchor table (Wave 7a; h=4 landed in Wave 5a/5b)
- Joint (Shamir) double-and-add over {G, Q, G+Q} in the `ECDSA_NO_COMB`
  verifiers of both curves
- **FP_ONCHIP_MUL turbo profile** (issue #69, v0.5.0): `-D FP_ONCHIP_MUL`
  swaps the four REU row-fetch sites in fp_mul/fp_sqr (both curves) for
  sparse on-chip row generation (`gen_mul_row[_384]` stubs in
  fp256/fp384.s + shared `og_common` loop in mul_8x8.s; row products via an
  inline non-CT quarter-square there (issue #71), with the canonical
  ct_mul_8x8 computing only the per-row diagonal product — §8.3 body
  untouched). Rationale: REU DMA is
  wall-clock-anchored, so at turbo it caps scaling — measured on C64U
  fw 1.1.0, verify_256 has a 22.2 s speed-invariant floor (87% of wall
  @64 MHz). Onchip verify_256 @64 MHz: 25.5→11.8 s (2.16×, issue #71
  inline quarter-square in og_common — non-CT, ~70 cy/product; the
  canonical §8.3 ct_mul_8x8 body stays untouched and serves the diag
  product); crossover ~22 MHz P-256 / ~33 MHz P-384; ~2.5× SLOWER at
  stock 1 MHz (profile, not replacement — default PRG byte-identical).
  Floor/crossover figures are C64U fw 1.1.0-specific: the per-row stall
  is firmware-generation-dependent, so they shift per device; see
  issue #83. They were also measured before v0.18.0 made squaring and the
  P-256 reduction faster, and have not been re-measured.
  Ships as five `make lib-*-onchip` archives (incl. `lib-p256-comb-onchip`,
  issue #117) with a profile-aware
  manifest (REU banks $04; verify-onchip archives issue no REU DMA at
  all and need only sqtab_init at boot — runtime-validated 48/48 (fast mode) on
  v0.18.0 in an REU-less VICE via `make onchip-nocomb-prg` + `C64_NO_REU=1`). See
  API.md §8.4.2, issues #69/#71, and
  `.research/issue71_shape2_2026_07_20/report.md`.
- Unrolled binary GCD shift loops for modular inversion
- VIC-II screen blanking (~6.3% NTSC / ~5.5% PAL on the plain text screen the
  harness runs — the recovered fraction is a property of the caller's display
  and only reaches 20%+ with sprites or bitmap fetch load; issue #116,
  measured in c64-x25519#103)

### Negative findings (do not re-attempt without a new angle)
- **One-level subtractive Karatsuba at N=32** (Wave 4c, reverted). Three N=16
  leaves plus combine cost more than one monolithic N=32 multiply on this
  codebase. The dominant cost is NOT REU DMA *setup* — Wave 7b verified
  per-row register setup is only 20 cycles — but note the full row fetch
  is ~542 cy including the DMA cycle-steal stall (~23% of fp_mul; the
  2026-05-21 REU audit corrected the earlier "<1%" framing here), so
  extra row-fetches from sub-multiplies add real DMA cost on top of the
  combine overhead below. The real bottleneck is the
  4x-unrolled inner-loop accumulator body itself (the `ldy mul_src2_buf,x /
  adc mul_dma_lo,y / adc mul_dma_hi,y / sta` chain per byte). Three N=16
  sub-multiplies do 3*16*16 = 768 byte-muls plus ~N*3 combine adds; one
  N=32 does 32*32 = 1024. Naively 25% fewer, but the combine chain (three
  add-with-carry passes across 32-64 bytes) plus the sub-multiply call
  overhead, extra zeroing, and loss of the outer-loop-zero fast-skip that
  saves ~20% of monolithic N=32 time on sparse inputs together erase the
  byte-mul savings. Pending re-attempts would need a materially different
  approach (Toom-3, fused combine, or a DMA-batched fetch that amortizes
  across multiple rows).
- **CMO98 / Fay relative Jacobian doubling** (Wave 4d reverted for P-256;
  Wave 5c analysis confirmed unprofitable for P-384; that analysis file was
  never committed). CMO98's advertised "4M + 4S" J^m doubling
  is measured against plain Jacobian doubling at 4M + 6S. But both
  ec_point_double (P-256) and ec_point_double_384 (P-384) already use
  the a=-3 short-Weierstrass trick ((X-Z^2)(X+Z^2) = X^2 - Z^4), which
  gets standalone Jacobian doubling to exactly 4M + 4S on its own. CMO98
  is tied in operation count, and worse in constants because it still
  needs an aZ^4 carry update (+1M) which the a=-3 trick avoids entirely.
  No headroom to exploit regardless of S/M ratio — the 2S saving the
  paper quotes is versus non-a=-3 Jacobian, not versus the trick form
  already in use here. Fay 2014 relative/co-Z is a scalar_mul-level
  fused DoubleAdd restructure (not a drop-in doubling replacement) and
  is only applicable to window schemes where each step is exactly one
  double followed by one add; the Wave 5a/5b Lim-Lee comb runs
  back-to-back doubling chains of length h=4 with a single add per
  chain, where Meloni reuse is unavailable for most doublings. A
  plausible future angle only if the comb loop is ever restructured
  around a fused DoubleAdd primitive. (That description is of the earlier
  h=4 comb. The current comb is h=8: one doubling and at most one mixed add
  per column. The analysis has not been redone for that shape.)
- **Removal of the `beq mul_src2_buf=0` fast-path in fp_mul/fp_sqr inner
  loops** (Wave 8a, reverted). The 4x-unrolled mul inner loop has a
  `beq @next_j_*` immediately after `ldy mul_src2_buf,x` which skips the
  ~25-cycle accumulator body when the multiplier byte is zero. A
  random-dense input analysis says the `beq` is net-negative (2-cycle
  fall-through tax × 255/256 beats 25-cycle save × 1/256). Wave 8a removed
  it accordingly, tests passed (1074/1074), and the primitive bench confirmed
  the expected ~2% fp_mul / fp_mod_mul speedup. **But `ec_point_double`
  regressed +5-6% and `ec_point_add` regressed +10-15% on both curves.**
  Root cause: point-op fp_mul callers feed sparse intermediate Jacobian
  coordinates (Z starts at 1 so Z^2/Z^3 carry many zero high bytes; the
  a=-3 trick `(X-Z^2)(X+Z^2)` produces bytes that often cancel to zero;
  Lim-Lee comb precompute entries have non-uniform entropy). The `beq` was
  skipping ~5-30 real accumulator cycles per fp_mul call on point ops, not
  the <0.1 expected from random dense input. The original fast-path was
  load-bearing for the compound-caller workload; the random-input primitive
  audit was blind to that. Task #16 A/B confirmed: reverting just Part 1
  does not restore point ops; Part 2 alone accounts for the full regression.
  (The full A/B data file was never committed.) Do not re-remove the
  `beq` without a refined fast-path (e.g. a mini-body that only advances
  the loop counter) that preserves the sparse-input skip, and only after
  A/B-benching compound callers in addition to primitives.
- **PR #26 cofactor-compare and PR #34 cofactor approach (a) ECDSA verify
  optimizations** (both merged; measured 2026-05-18). Both PRs predicted
  ~800 kcy P-256 / ~1.7 Mcy P-384 verify savings from "eliminating 1
  `fp_mod_inv` call (~750 kcy from primitive bench) + 3 `ec_mulp` calls
  per verify". Three-point U64E bench comparison (PR #19 README baseline
  / PR #26 build at `460de8f` / PR #34 master at `788adc3`):

  | Stage | Predicted | Measured P-256 @16 MHz | Measured P-384 @16 MHz |
  |---|---|---|---|
  | PR #19 → PR #26 | ~800 kcy / ~1700 kcy | **−51 kcy (3 jiffies)** | **−85 kcy (5 jiffies)** |
  | PR #26 → PR #34 | ~800 kcy / ~1700 kcy | **−17 kcy (1 jiffy)** | **−102 kcy (6 jiffies)** |
  | Combined | ~1.6 Mcy / ~3.4 Mcy | **−68 kcy (~0.16%)** | **−187 kcy (~0.17%)** |

  10-20× short. RAM cost: PR #26 +512 B PRG; PR #34 +1440 B PRG +192 B
  DATA (96 B per curve for `ecdsa_u1g_jac`). Combined ~2 KB PRG + 192 B
  DATA for ~70 kcy / ~190 kcy verify savings — roughly an order of
  magnitude worse than the prediction implied.

  Root-cause hypothesis: `fp_mod_inv` is binary GCD with input-sensitive
  runtime. The primitive bench averages random-input cost (~750 kcy);
  the Z coordinates emerging from `ec_scalar_mul` likely hit GCD fast
  paths (byte alignment, low Hamming weight, or small magnitude),
  making the actual inversions consistently cheap and their elimination
  near-pointless. Symmetric to the Wave 8a `beq`-removal case above:
  primitive benchmarks can mislead about compound-caller behaviour in
  BOTH directions (Wave 8a primitive-fast / compound-slow; PR #26+#34
  primitive-says-big-savings / compound-shows-tiny-savings). Lesson:
  **for any optimization costing PRG or DATA bytes, measure on the
  integrated bench (`bench_ecdsa_u64.py`, `bench_p256/p384_u64.py`)
  before merge, not just predict from primitive costs.** PR descriptions
  must cite measured cycles before/after, not extrapolated savings.
  Do not re-attempt similar inversion-elimination opts without first
  measuring the actual `fp_mod_inv` cost on the specific inputs the
  callsite receives (instrumentation of `ec_jacobian_to_affine` against
  the bench fixture would suffice).

### Jacobian addition naming

The library provides **two** point-add primitives per curve, with
different operand contracts and different consumers:

- **`ec_point_add` / `ec_point_add_384`** (src/points256_core.s, src/points384_core.s):
  **mixed Jacobian + affine addition** (7M + 4S). P1 (ec_p1/ec384_p1) is
  read as full Jacobian; P2 (ec_p2/ec384_p2) is treated as affine with Z2
  implicitly 1 — the function body never reads a Z2 byte. The Lim-Lee
  comb evaluate loop relies on this: table entries are stored X,Y only
  in REU bank 2, fetched into P2, and folded via the mixed add without a
  Z=1 fill step. Z=1 is written where an affine point becomes a Jacobian
  one: the comb *seeding* branch (first non-zero column when the accumulator
  is still ∞, in src/points256_comb.s and src/points384_comb.s), the
  P1-infinity branch of `ec_point_add[_384]` itself (which the
  `ECDSA_NO_COMB` joint ladder relies on), and the seeding in
  `ec_scalar_mul_var[_384]`.

- **`ec_point_add_jj` / `ec_point_add_jj_384`** (Bernstein-Lange
  add-2007-bl, 11M + 5S + ~10 add/sub): **full Jacobian + Jacobian
  addition**. Both ec_p1 and ec_p2 are read as Jacobian points
  (including Z). Handles P1∞, P2∞, both∞, same projective point
  (tail-calls `ec_point_double`), and P1=-P2 (zeros ec_p3) natively.
  One added scratch slot per curve (`ec_jj_tmp` 32 B / `ec384_jj_tmp`
  48 B in src/data_p256.s / src/data_p384.s); the rest of the formula
  maps onto the existing `ec_t1..t6` slots.

The comb `ecdsa_verify_256` / `ecdsa_verify_384` use `ec_point_add_jj` at the
`u1*G + u2*Q` join (the no-comb verifiers of both curves are one joint ladder
with mixed adds and have no join): u1*G is held in a
persistent Jacobian buffer (`ecdsa_u1g_jac` 96 B / `ecdsa384_u1g_jac`
144 B in src/data_p256.s / src/data_p384.s) across the u2*Q scalar_mul, copied into ec_p2
just before the J+J call. This eliminates the affine conversion that
PR #26's cofactor compare landing had left in place (one binary-GCD
inversion + 3 mod-p multiplies per verify). The `@ev_r_from_u1g`
short-circuit branch from PR #26 is no longer needed: the J+J
primitive's native P2-infinity handling plus the cofactor compare's
`r * R.Z² ≡ R.X (mod p)` gate cover the u2*Q=infinity case uniformly
for both Z=1 and Z≠1 result lifts.

The mixed `ec_point_add` is still load-bearing for the Lim-Lee comb
evaluate loop — its affine-only fast path saves the 2 Z² multiplies the
J+J version pays. Both primitives stay in the library; consumers pick by
operand-shape need.

### ECDSA verify API

`ecdsa_verify_256` (src/ecdsa256.s) and `ecdsa_verify_384` (src/ecdsa384.s)
are packaged ECDSA verifiers with a big-endian ABI sized for direct
consumption by TLS callers (planned `c64-https` integration path).

- **Input:** pointer in A (low) / X (high) to a flat BE struct.
  P-256 struct is 160 B laid out as `r(32) | s(32) | h(32) | Qx(32) | Qy(32)`.
  P-384 struct is 240 B laid out as `r(48) | s(48) | h(48) | Qx(48) | Qy(48)`.
  All five fields are big-endian (wire order for X.509 / ASN.1 and SHA-2).
  Internally the verifier byte-reverses into the library's native LE via
  `fp_reverse32` / `fp_reverse48`.
- **Output:** carry flag. `C=0` VALID, `C=1` INVALID or malformed. No
  register-returned status byte; callers branch on `bcc` / `bcs`.
- **NOT constant-time.** Branches on bits of `r`, `s`, `h`, `Qx`, `Qy`,
  all of which are public inputs in the verify context (signature +
  peer certificate). A constant-time verify would be correct but strictly
  slower and is unnecessary for TLS. The library does NOT provide one;
  do not repurpose these routines for ECDSA *signing*.
- **Building blocks:** verify composes `ec_scalar_mul` (fixed-base
  `u1 * G`), `ec_scalar_mul_var` (variable-base `u2 * Q`), `ec_point_add_jj`,
  `fp_mod_inv` (mod n for `w = s^-1`), and `fp_mod_mul_n` (mod-n multiply
  for `u1 = h*w`, `u2 = r*w`). The `ECDSA_NO_COMB` verifiers of both curves
  replace the two scalar multiplies and the J+J join with one joint ladder
  over {G, Q, G+Q} (`ec_point_double[_384]` / mixed `ec_point_add[_384]`; G+Q
  is converted to affine once and skipped if it is infinity, and the caller's
  `ec_affine_x/y` (`ec384_affine_x/y`) is preserved via `ec_base_x/y`
  (`ec_base384_x/y`)). All of those primitives remain callable directly for
  consumers who want to drive the LE primitives without the BE wrapper.
- **Buffers:** ~448 B P-256 scratch (`ecdsa_r/s/h/qx/qy`, `ecdsa_w/u1/u2`,
  `ecdsa_u1_be/u2_be`, `ecdsa_u1g_jac` 96 B, `fp_rev_buf`) declared in
  src/data_p256.s, plus ~675 B P-384 equivalents (includes
  `ecdsa384_u1g_jac` 144 B, `ecdsa384_msg_struct_ptr` 2 B) declared in
  src/data_p384.s. `ecdsa_result_msg_384` (1 B test harness signal) lives
  in src/data_test.s. The `_u1g_jac` buffers replace the previous
  `ecdsa_u1g_x/y` affine pair (eliminated when the join switched from
  mixed `ec_point_add` to `ec_point_add_jj`; see "Jacobian addition
  naming" above).
- **`ecdsa_verify_with_message_384` (src/ecdsa384_msg.s):** one-shot
  hash-then-verify wrapper. Same A/X-pointer ABI and 240 B BE struct
  layout as `ecdsa_verify_384` (the `h` slot is overwritten with the
  computed digest, so callers may leave it zero). Caller pre-sets ZP
  `sha2_src` / `sha2_len` (c64-sha2's slots) to point at the message and
  links a c64-sha2 archive; the wrapper runs
  `sha384_init / sha384_update / sha384_final`, splices `sha384_digest`
  into struct[96..143], then tail-calls `ecdsa_verify_384`. C=0 valid /
  C=1 invalid (matches the underlying verify). **Streaming caveat:** the
  wrapper issues exactly one `sha384_update`; for TLS-style transcripts
  spanning multiple buffers, callers should drive
  `sha384_init / update (n times) / final` directly and then jsr
  `ecdsa_verify_384` with the digest already spliced into the h slot.
  No P-256/SHA-384 wrapper is provided: TLS 1.3 cipher-suite pairings
  are `secp256r1+SHA-256` and `secp384r1+SHA-384`.

### SHA-384

There is no hash in this library. It moved to the sibling library
[c64-sha2](https://github.com/JC-000/c64-sha2), which owns the code, its tests
and its benchmarks. Hash defects get fixed there, then the `libs/sha2` pin
moves. API.md §5.4 and §8.4.1 say when a consumer needs it and which archive to
link. Its zero-page slots (`$80`-`$87`) overlap BASIC's, so a program that
returns to BASIC after hashing must restore them.

### Conventions
- Scalars (private keys, nonces) are big-endian for compatibility with standards
- Field elements, curve parameters, and coordinates are little-endian
- P-256 point layout: X at offset 0, Y at offset 32, Z at offset 64 (96 bytes Jacobian)
- P-384 point layout: X at offset 0, Y at offset 48, Z at offset 96 (144 bytes Jacobian)
- ca65 assembler syntax (cc65 toolchain), 6502 CPU
- Multi-object build: each module is a separate compilation unit with explicit .import/.export
- Linker config: src/c64.cfg (segment placement, page alignment, PRG header)

### Calling contract / re-entrancy
Library routines are NOT re-entrant. The multiply DMA buffers
(`mul_dma_lo`/`mul_dma_hi` at $7600/$7700 in the current default PRG, one
page higher in the onchip no-comb PRG; see `build/labels.txt`), the
`mul_cached_a` scratch, and the
`fp_src1`/`fp_src2`/`fp_dst`/`fp_misc` zero-page slots are all clobbered by
every field operation and are shared between the P-256 and P-384 code
paths. (The second-operand cache is per curve: `mul_src2_buf` for P-256,
`mul_src2_buf_384` for P-384.) Sequential cross-curve
use is fine, but the host program must serialize all library calls:
do not invoke a field op (or anything that calls one, including
point-op and scalar-mul routines) from an IRQ handler while another
field op is running in mainline, or state will be corrupted. The
simplest safe pattern is to mask IRQs around a crypto operation, or
keep all library calls on a single thread of control.

### REU precompute table layout (Wave 7a h=8)
- P-256: bank 2, offset $0000..$3FFF, 256 entries x 64 bytes (X,Y only) = 16 KB
- P-384: bank 2, offset $4000..$9FFF, 256 entries x 96 bytes (X,Y only) = 24 KB
- Bank and offsets are defaults, consumer-overridable (src/reu_banks.inc)
- Total used in bank 2: 40 KB of 64 KB (banks 0-1 hold multiply tables; bank 2 scratch $A000-$FFFF = 24 KB free)
- Tables are computed once at boot by `ec_precompute_256` and `ec_precompute_384`
- Boot cost at h=8 (issue #121, measured via jiffy clock — the old "~100s"
  here was VICE-warp wall time presented as if it were real time):
  `ec_precompute_256` ~1038 Mcyc ≈ 17 min at 1 MHz, `ec_precompute_384`
  ~2108 Mcyc ≈ 34 min (default profile; onchip measures ~2061/~4782 Mcyc
  at 1 MHz but scales with clock — ~45 s @48 MHz consumer-measured).
  All of these predate v0.18.0's faster squaring and P-256 reduction, so
  current figures are lower; not re-measured
- Windowed scalar_mul fetches table entries via REU DMA during the multiply loop

### Known issues
- **Lim-Lee comb accepted an unusable anchor slot — verify failed OPEN
  (issue #148, reported by c64-https — FIXED).** `sm256_reu_fetch_affine` /
  `sm384w_fetch_to_p2` DMA 64/96 B out of the REU and validate nothing, so a
  corrupt or never-written comb slot was consumed as a point. If the
  accumulator collapsed to infinity, `ecdsa_verify_*` took
  `ec_point_add_jj`'s P1-infinity branch, `R := u2·Q`, and the check no longer
  involved `G` or the message — the textbook `u1·G = O` forgery, satisfiable
  by anyone holding `Q`. **Both curves were affected; the report covered
  P-256 only.**
  The guard is a **post-condition, not a per-slot test**: having seeded from
  at least one anchor, the result must not be infinity, checked once on `Z`,
  returning **C=1 with the output zeroed**. That choice is load-bearing — the
  first attempt here tested each fetched `Y` for zero bytes and was **wrong**:
  the collapse condition is `Y ≡ 0 (mod p)`, and `Y = p` is representable and
  is never reduced between the DMA and the seed, so a byte test missed it by
  exactly one value; a slot equal to the negation of the accumulator collapses
  through `ec_point_add`'s `H = 0` branch with every `Y` non-zero; and a
  timed-out DMA leaves the previous slot in `ec_p2`. A *persisting* collapse
  from any of those routes lands on the same terminal test, which a per-slot
  test could not do. **Do not "simplify" it back into a per-slot check.**
  (`Z` cannot repeat the `Y = p` trap: unlike `Y` it never carries raw DMA
  bytes — every path that writes it is a literal 1 or a reduced field op
  landing in `[0,p)`.)
  **Scope, precisely — the docs overclaimed this twice before review caught
  it.** The guard covers collapse-to-infinity *that persists to the last
  column*, which is what accidental corruption produces. It is not, and cannot
  be, a defence against an adversary who writes the comb bank: a mid-loop
  collapse is erased by `ec_point_add`'s P1-infinity re-seed (`Z := 1`), and an
  attacker who picks the planted point needs no collapse at all — given `Q`
  they can plant `T[1] = R' − (r·h⁻¹)·Q`, set `r = x(R') mod n`, `s = h`, and
  reach `R'` with `Z ≠ 0` throughout. Anyone able to write bank 2 can write the
  code that reads it, so that is outside the threat model; closing it would
  need table *integrity*, not a result check. Do not restate this guard as
  "verify fails closed on a corrupt table" — it fails closed on a *collapsed*
  one.
  `ecdsa_verify_256/384` reject on C=1; `u1 = 0` still returns the infinity
  encoding with C=0, which is correct (so C=0 does **not** imply an
  affine-convertible point — callers still need `ec_jacobian_to_affine`'s
  issue #132 carry). The `ECDSA_NO_COMB` variants never reach this path:
  both curves compute `u1·G + u2·Q` in one joint ladder, with no REU table.
  Giving these entry points a
  defined carry where none was documented is a SPEC v1.1.0 §7 ABI-counter
  event — `LIB_NISTCURVES_ABI_VERSION` went to 3 at this change (4 at issue #153,
  5 at v0.16.0's sqtab export removal), bumped in the commit that caused it.
  Since v0.16.0, check-archives' `abi_surface_check` really does pin the
  counter, against the last tag's exported surface; before that, the "pins
  against the source" claim made here was untrue.
  Contract: API.md §5.3 and the comb-table-integrity note below it.
- **`fp_mod_inv` residue-class-0 guard / `ec_jacobian_to_affine` Z=0
  guard (issue #132, adversarial audit F-1 — FIXED).** The binary
  extended GCD in `fp_mod_inv[_384]` only exits through `u == 1` /
  `v == 1`, so input 0 halved forever and input == modulus reached 0 after
  one subtraction; `ec_jacobian_to_affine[_384]` inverted Z with no Z=0
  test, so converting the library's own infinity encoding (emitted by
  `ec_scalar_mul` for k ≡ 0, `ec_point_add[_jj]` for P + (−P)) locked the
  machine. Both now return **C=1 with the output zeroed** (`fp_r0` /
  `fp384_r0`, `ec_affine_x/y` / `ec384_affine_x/y`) and **C=0** on every
  normal path; the guard compares against `(fp_misc)`, so the mod-n case
  is covered. Hot-path cost is a top-down byte scan that leaves at the
  first non-zero / mismatching byte. In `ecdsa_verify_256/384` the comb
  arm reaches neither guard — `s = 0` is rejected before the inversion,
  Z ≠ 0 is tested before the cofactor compare. The `ECDSA_NO_COMB` arm
  never reaches the `fp_mod_inv` guard, but does reach the
  `ec_jacobian_to_affine` Z=0 guard: it converts G+Q to affine, which is
  infinity when Q = −G, and uses the C=1 to set `jt_gq_inf` so the joint
  ladder skips that table entry. No caller relied on the previously
  undefined C. Pinned by the `hang-*/10-F1`
  rows of `tools/test_prims_adversarial.py --strict`. PRG size unchanged
  (37480 B; the code lands in MAIN's alignment slack). Contract:
  API.md §4 Outputs, §5.2, §5.3.
- **U64E CIA Timer A jiffy-rate drift between runs at 48 MHz** (observed
  2026-05-19, fw 3.14d). Two back-to-back ECDSA bench runs against
  the same `master` HEAD, on the same U64E (cold power-cycled between
  runs), produced 48-MHz jiffy counts ~3.8 % apart on every routine
  (`ec_scalar_mul_var`, `ec_scalar_mul_var_384`, `ecdsa_verify_256`,
  `ecdsa_verify_384` all drifted in lock-step), while Python-side
  `time.time()` wall-clock measurements matched within ±0.3 s. The
  CIA Timer A IRQ that ticks the C64 jiffy clock at $A0-$A2 is running
  ~3.8 % faster in some boot configurations than in others, despite
  identical fw, identical source, and identical bench tool. **16 MHz
  measurements are unaffected — today matches yesterday within
  ±1 jiffy across all routines.** Within-run deltas (e.g., comparing
  two routines in the same sweep) are unaffected because both
  measurements share the same wrong-by-3.8 % clock. Cross-day absolute
  comparison at 48 MHz needs a ±4 % tolerance band; for tighter
  cross-day comparison, either re-measure both endpoints in one run
  or compute the within-run delta against a reference primitive in
  the same sweep. Possibly related to U64E PAL/NTSC mode switching
  side effects across reboots; not fully diagnosed. Future bench
  tools that report "% improvement" across builds should measure
  baseline and target in the same bench invocation to immunise
  against this.
- **`sqtab` memory-map equate (the `sqtab_lo` / `sqtab_hi` equates in `src/mul_8x8.s`, SPEC §8.1)**. The
  quarter-square multiply tables `sqtab_lo` and `sqtab_hi` (1 KB total)
  now derive from `LIB_SHARED_SQTAB_BASE` per c64-lib-contract SPEC §8.1
  — `.ifndef`-guarded with a `$9c00` default for standalone builds, and
  overridable by consumers via `ca65 -D LIB_SHARED_SQTAB_BASE=0x<addr>` (`0x`, never `$` — SPEC v0.14.2)
  so multiple sqtab-using libraries linked into the same PRG agree on
  one placement. The previous failure mode that motivated the 2026-05-17
  move from `$7800` to `$9C00` (code growth from J+J primitives +
  SHA-384 LUTs + h=8 Lim-Lee anchors pushed the linker-managed
  `mul_dma_lo`/`mul_dma_hi` slots into the prior `sqtab_lo` address,
  silently corrupting the multiply table at `sqtab_init` time and
  hanging the `$02A7` boot sentinel — same bug shape as the PR #27 /
  w-NAF re-land hang in MEMORY.md) is now caught at assemble time by
  the SPEC §8.1 `.assert` guards: `LIB_SHARED_SQTAB_BASE & $00ff = 0`
  (page-aligned base for cycle-stable `abs,x`) and
  `sqtab_hi = sqtab_lo + $0200` (SMC dispatch's lo→hi delta).
  `sqtab_init` is additionally gated on `.ifndef SHARED_SQTAB_INIT` so
  a future consumer can replace it with the canonical `mul_tables_init`
  from a shared-primitives module without source patching. `mul_8x8`
  body is unchanged — the SMC page-delta math is computed from the
  equates, so any consumer-supplied page-aligned base preserves the CT
  invariant automatically.

  **Now enforced at link time, not merely documented** (SPEC §4 adoption).
  The §8.1 `.assert`s above check the base is *well-formed*; nothing checked
  that the image doesn't *grow into* it. It can't be checked by ld65 on its
  own: `sqtab_lo`/`sqtab_hi` are an absolute equate, not a segment, so the
  linker does not know the window exists and will place a segment straight
  over it with **no overlap diagnostic** — exactly the 2026-05-17 failure.
  `src/c64.cfg` now gives MAIN `define = yes`, and `src/main.s` asserts
  `__MAIN_LAST__ <= LIB_SHARED_SQTAB_BASE` with `lderror`, turning that silent corruption
  into a named link failure. Measured slack at adoption: **409 bytes** —
  409 B of added BSS still links, 410 B trips it, boundary verified exact.
  The guard lives in `main.s` because `main.o` is in no consumer archive;
  putting it in `mul_8x8.s` would force `define = yes` — or an unresolved
  external — on every consumer. It also cannot rot silently: remove
  `define = yes` and `main.o` stops linking. Consumers author their own
  memory map and get no protection from this, so they should add the
  equivalent assert against their own area's `__*_LAST__`.
- **Issue #33-class REU register-residue defence (ported from
  c64-x25519 commit 817f525, 2026-05-10)**. The library's per-row REU
  DMA fetch in `fp_mul`/`fp_sqr` (256+384) writes only 3 of 8 REU
  registers per call, trusting `reu_reu_lo` (`$DF04`) and
  `reu_addr_ctrl` (`$DF0A`) remain `$00` from `reu_mul_init`'s tail.
  A caller that touched those two registers after boot (e.g. a sibling
  REU consumer) would have caused the row fetch to DMA from the wrong
  REU offset, silently producing a deterministic-but-wrong field
  result. Defence: defensive `lda #0 / sta reu_reu_lo / sta
  reu_addr_ctrl` at every public entry point that initiates DMA --
  `fp_mul`/`fp_sqr` (×2 curves), `ec_scalar_mul`/`_var` (×2 curves),
  `ecdsa_verify_256/384`. ~80 raw bytes of code, transparent runtime
  cost (10 cy per call). Same bug shape and fix as the x25519 sibling.
- **SPEC v0.13.0 §8.2 REU DMA completion confirm + post-execute settle
  (issue #130, 2026-08-28; upstream c64-lib-contract#144/#146).** Every
  adopter's REU path — ours included — was `sta $DF01` → immediate use
  of the row or the next register write, trusting the REU's DMA line to
  halt the CPU for the whole transfer. On U64E fw 3.15 at 48 MHz the
  transfer IS complete when the CPU resumes (bit 6 already set on the
  first read, 0 spins in 19 416 calls upstream), but the REU's
  post-transfer autoload/restore outlasts the turbo CPU, so the very
  next REU register write lands on a busy controller: wrong row, wrong
  products, silent wrong crypto (every REU-backed c64-wireguard
  handshake failed its AEAD; same build passed at 1 MHz and on 3.14d). A
  ~49-cycle delay-only variant also passes there, so the mechanism is a
  settle, and the status read is insurance (a device that does not hold
  the CPU has not been observed). Now all 11 execute sites honour both
  obligations: four hot `fp_mul`/`fp_sqr` sites via the inline 7-cycle
  `REU_DMA_CONFIRM` (settle structural — next REU write ≥ ~80 cycles
  away), seven tight sites (init stashes, comb stash/fetch, exported
  `reu_fetch_mul_row`) via `nistcurves_reu_dma_wait` (bounded 16-bit
  spin + `LIB_NISTCURVES_REU_SETTLE_ITER` × 9 cycles, default ~106 cy
  total). Expiry sets sticky `nistcurves_reu_dma_timeout`. **64 MHz is
  unbracketed** (C64U unreachable upstream at the time); the knob exists
  so a bracket raises the floor without code change. Not a VICE-visible
  bug: VICE sets bit 6 immediately and has no restore window, so the
  oracle suites cannot catch a regression here — only hardware at turbo
  can. Do not "optimise away" the confirm/settle on the strength of a
  VICE pass.
- Issue #14 (constant-time bug in `mul_8x8`) was
  remediated via Option B: the quarter-square primitive in `src/mul_8x8.s`
  was replaced with a branchless, SMC-dispatched implementation ported
  from `c64-ChaCha20-Poly1305` v0.3.0 `ct_mul_8x8`. The old body had two
  secret-dependent branches (`bcs :+` at |a-b|, `beq @s0` at sum-page
  dispatch); both were removed. At the time of that fix `mul_8x8` had a
  single caller — `reu_mul_init` at boot — which walks `(a,b)` over the
  full `[0,255]^2` enumeration once, so the CT bug was theoretical only
  (no secret inputs ever reach the routine). The fix was taken anyway
  to prevent downstream confusion if a future consumer hot-paths it.
  Per-call cost: 86 cy body + 6 cy jsr = 92 cy at the call site, ~+42 cy
  vs the old ~46-50 cy average. Runtime impact then: zero. (Since issue #69
  the `FP_ONCHIP_MUL` profile's `og_common` does call it at runtime, once per
  generated row, for the diagonal product.) Boot-time impact: +2.8 M cy ≈ +2.8 s on
  a real C64 (lost in the ~120 s warp-mode init noise under VICE).
  `tools/test_inv_fast.py` and `tools/bench_p256.py` were ported from
  the stale `wait_for_text("READY.")` boot-wait pattern to the `$02A7`
  init sentinel pattern as collateral cleanup — both were broken on
  baseline because `main.s` ends in an infinite `jmp main_loop` and
  BASIC never regains control. See CHANGELOG.md "[Unreleased]".
  **Update (2026-06-19, c64-lib-contract issue #14 / §8.3): the
  register-entry adaptation above (A=a, X=b with a `tay`/`stx mul_b`
  preamble + Y-shuttle diff block) was replaced with chacha's canonical
  `ct_mul_8x8` body adopted VERBATIM, so the cross-adopter byte-identity
  gate (`c64-lib-contract/tools/ct_mul_brute_check.py`) sees identical
  opcodes from `mul_8x8:` to `rts` across all three adopters (nist-curves
  body is now 59 B, hash `3ed9025b…`, matching chacha).** The new entry
  convention is SMC-baked: `a` is written into `smc_sum_a_imm+1` /
  `smc_diff_a_imm+1` and `b` passed in Y; `reu_mul_init` (src/reu_mul_init.s
  since issue #81; src/main.s at the time of this note)
  bakes `a` once per outer-a iteration and varies b in Y across the inner
  loop. `mul_8x8` is kept as a back-compat alias of `ct_mul_8x8`; the body
  is gated by `.ifndef SHARED_CT_MUL_8X8` (mirrors §8.1 `SHARED_SQTAB_INIT`).
  Since issue #123 the gate's else-arm **imports** the five-symbol §8.3
  provider surface (`ct_mul_8x8`, `smc_sum_a_imm`/`smc_diff_a_imm`,
  `poly_prod_lo/hi`) when `FP_ONCHIP_MUL` is defined — `og_common` calls the
  canonical body at runtime for the per-row diagonal product, so APP_OWNED ×
  onchip was unreachable (§6.3) until the imports existed. The product cells
  travel WITH the body (reversing the earlier outside-the-gate placement):
  a deferring runtime caller must read the cells the provider's body writes.
  App-owned archive consequently documents `poly_prod_lo/hi` as unresolved
  externals; check-archives pins the surface both directions and assembles
  APP_OWNED × both profiles as a standing reachability leg.
  Boot-only / zero CT exposure is unchanged; PRG stays 37302 B; all 471
  P-256 field tests pass. The shape-strict (no carve-out) decision and
  rationale are in c64-lib-contract issue #14. **Update (2026-07-15,
  c64-lib-contract v0.4.0 / SPEC PR #22 merged):** the §8.3 clause
  allocated bit `$0004` (`LIB_SHARED_PRIMITIVES_CT_MUL_8X8`) and §8.0 now
  mandates the conditional mask form (issue #21). `src/lib_manifest.s`
  builds `LIB_NISTCURVES_SHARED_PRIMITIVES` from per-primitive
  `.ifdef`-gated ownership terms: standalone = `$0007`; each defined
  deferral switch (`SHARED_SQTAB_INIT` / `SHARED_REU_MUL_INIT` /
  `SHARED_CT_MUL_8X8`) drops its bit so co-linked adopters' masks stay
  disjoint for the consumer `.assert`.
- The `LDY #143 / BPL` infinity-fill bug family (BPL
  never branches on the first iteration because `$8F` bit 7 is set, so
  only one byte got written) was fixed in Wave 5 across all sites in
  `ec_point_double_384` and `ec_point_add_384`. The fix pattern is
  `LDY #144 / DEY / STA ec384_p3,Y / BNE loop` (count down through $00
  via BNE). `ec_point_add_384` and `ec_jacobian_to_affine_384` no longer
  require the Python-side pre-zero workaround.
- **LDA-clobbers-Z extension of the BPL bug family** (issue #17 Task #4).
  Hit again in `ec_scalar_mul_var_384`'s 144-byte Jacobian copy loops:
  the intuitive rewrite `ldy #0 / @l: lda src,y / sta dst,y / iny / cpy
  #144 / bne @l` is fine, but `ldy #0 / @l: lda src,y / sta dst,y / iny
  / bne @l` is NOT — with the terminator test elided, the loop relies on
  Y wrapping from $FF to $00, which only works for 256-byte blocks.
  The actual variant caught on src/points384.s was `ldx #144 / @l: ... /
  dex / bne @l` paired with a countdown: correct. The hazard worth
  remembering is that `LDA abs,y` always updates Z on the loaded byte,
  so any `BNE` intended to test a separate counter must either re-load
  the counter into a register that wasn't clobbered by the body (use
  `DEX / BNE` with X holding the counter and the body using Y for
  indexing), or explicitly re-test via `CPY` / `CPX` before the branch.
  Same remediation shape as the original BPL bug: prefer decrementing
  X and `BNE` against the known-preserved counter register. See
  Task #4 notes for the full site list.
- **CPY-clobbers-C between ADC iterations (`sha_total_len` in the former
  sha384.s, now c64-sha2's)**. Third pattern in the same forward-looking
  hazard family as the BPL infinity-fill bug and the LDA-clobbers-Z
  extension above. The 16-byte little-endian increment of
  `sha_total_len` (after each absorbed byte/block) was originally
  written as `ldy #0 / clc / @l: lda sha_total_len,y / adc #0 /
  sta sha_total_len,y / iny / cpy #16 / bne @l` to chain the carry
  across all 16 bytes. The bug: `CPY #16` updates the carry flag
  based on the comparison, destroying the ADC carry-out between
  iterations — so any byte that overflowed past the first one
  silently dropped its carry. Fix: fully unroll the 15-byte
  carry-propagation chain (no `CPY` between ADC steps); the
  unrolled form keeps C live across the chain. Forward-looking
  rule for arithmetic loops: any multi-precision ADC / SBC chain
  must use a counter register that does NOT itself touch C
  between steps, or the loop must be unrolled. `DEY / BNE` and
  `DEX / BNE` are safe (DEC* updates N/Z but preserves C);
  `CPY` / `CPX` / `CMP` are not.
- **Jiffy-clock / REU-DMA wall-clock non-linearity at U64E turbo**
  (issue #17 Task #12). `tools/bench_ecdsa_u64.py`'s "cycles" column
  is 1-MHz-equivalent wall-clock µs (jiffies × 17045), NOT machine
  cycles at turbo. The NTSC jiffy clock ticks at 60 Hz regardless of
  CPU turbo, and REU DMA runs at ~1 MHz regardless of CPU speed.
  Real wall-clock at 48 MHz is ~0.7× of 16 MHz wall (not 16/48 = 0.33×)
  across all four Task #9 primitives: a pure CPU-cycle extrapolation
  will overestimate the 48 MHz speedup by ~3×. Future bench tools MUST
  leave 3× headroom on per-call timeouts at turbo, or measure
  wall-clock directly via `time.monotonic()` rather than inferring it
  from jiffy-cycles. The original `max(60.0, base_timeout / mhz)`
  formula at `base_timeout=3600` yielded only 75 s at 48 MHz, which
  landed ~1 s short of `ecdsa_verify_384`'s intrinsic ~76 s wall time
  and misfired as a spurious per-call timeout. Current formula
  `max(180.0, 3 * base_timeout / mhz)` gives 225 s of headroom. Not
  a C64 bug; a bench-tool design rule.
- **Packaged-verifier archive linkability (issues #60/#61/#63 —
  RESOLVED)**. Historical: the verify archives excluded the Lim-Lee
  comb, so the packaged verifiers were unlinkable from them (and a
  test-trampoline leak in `ecdsa384_msg.o` made
  `ecdsa_verify_with_message_384` unlinkable from ANY archive). Fixed
  in two steps: #63 moved the trampoline to `main.s`; #61 added
  `-D ECDSA_NO_COMB` variants (`ecdsa256_nocomb.o` /
  `ecdsa384_nocomb.o`) that need no comb (both curves compute
  `u1·G + u2·Q` in one joint ladder over {G, Q, G+Q}) — the verify/curve
  archives ship those, so every archive is now link-complete. The default
  build and full archive keep the comb-fast variants. Trade-off and
  variant table: **API.md §8.4.1**. Contract pinned by
  `make check-archives`; the no-comb functional path is exercised
  end-to-end by the oracle suite against `make nocomb-prg` (see Test
  section). When touching `ecdsa256.s`/`ecdsa384.s`, remember both
  variants assemble from the same source — keep the `.ifdef
  ECDSA_NO_COMB` blocks in sync with any step-7 changes.
