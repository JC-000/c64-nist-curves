#!/usr/bin/env python3
"""Gate: unreleased work must never pile on top of an untagged release.

Why this exists
---------------
This actually happened, and it is invisible from inside any single file.

`v0.15.0` was fully prepared on a branch — `VERSION` bumped to `0.15.0`,
the `src/lib_version.s` equates bumped, `docs/RELEASE_NOTES_v0.15.0.md`
written, the CHANGELOG `## [0.15.0]` section written — and that branch was
then never PR'd and never tagged.  A later tooling branch was cut from it
by mistake, so an unrelated PR carried the release commit onto `master`.
Master now *declares* `VERSION=0.15.0` while no `v0.15.0` tag exists, and
`[Unreleased]` has since accumulated tooling work sitting **on top of** a
release that was never cut.

Every individual artifact is self-consistent, which is why nothing caught
it: `VERSION`, the equates, the notes and the CHANGELOG section all agree
with each other.  The defect lives in the relationship between the working
tree and the *tag namespace*, and only a check that looks at both sees it.

The consequence is not cosmetic.  Once `[Unreleased]` holds work, cutting
`v0.15.0` from the current tree ships that work under a version whose
release notes do not describe it, and the notes are what a consumer reads
to decide whether to pin.  The alternative — renumbering to `0.16.0` —
silently retires a version number that the CHANGELOG, the notes file and
four version equates all claim exists.  Both outcomes are worse the later
they are discovered.

The invariant
-------------
Let ``X`` be the contents of ``VERSION``.

* The release metadata for ``X`` must be complete or absent as a unit: a
  ``## [X]`` CHANGELOG section **and** ``docs/RELEASE_NOTES_vX.md``.  Half
  of it is a release that was started and abandoned, so the check names
  which half is missing.  The section must also have entries, and every
  other ``## [V]`` heading must name an existing tag ``vV``.
* If tag ``vX`` **exists**, ``X`` has shipped and the tree is in normal
  development.  ``[Unreleased]`` may hold anything.  Pass.
* If tag ``vX`` does **not** exist, a release is in flight.
  ``[Unreleased]`` MUST be empty — anything in it is work that landed on
  top of an uncut release.  FAIL, naming what is in there.

What "empty" means here: no content lines between ``## [Unreleased]`` and
the next ``## [`` heading.  Bare ``### Added`` / ``### Changed`` skeleton
subheadings with no entries under them do not count as content — a
scaffold is not unreleased work.  A single bullet does.

Legs
----
0. self-test  -- the section parser, the version parser and the tag probe,
                 each against positive AND negative controls
1. version    -- VERSION exists and parses as MAJOR.MINOR.PATCH
2. metadata   -- CHANGELOG `## [X]` section and RELEASE_NOTES_vX.md, as a unit;
                 the section is not empty (`###` subheadings are not
                 entries here); every `## ` heading is a `## [label]` one; no
                 release heading without a tag (that half is skipped without
                 git)
3. inflight   -- if tag vX is absent, `[Unreleased]` must be empty
4. equates    -- src/lib_version.s VERSION_MAJOR/_MINOR/_PATCH match VERSION
5. baseline   -- tools/abi_baseline.json was generated from the NEWEST release
                 tag. `make check-archives`' abi_surface_check compares the
                 tree's exported surface against it, so a baseline left at an
                 older tag silently compares against the wrong release: a
                 name removed and re-added across two releases, or a counter
                 bump that the newest release already made, both escape.
                 Refreshing it is a release-checklist step
                 (`python3 tools/gen_abi_baseline.py <tag>` right after
                 tagging); this leg is what makes forgetting it visible. In
                 the pre-tag state (VERSION bumped, its tag not yet cut) the
                 previous tag's baseline is the correct one, and the leg says
                 which tag it reflects.
6. superseded -- VERSION must not be older than the newest release tag
                 reachable from HEAD (a tag cut without the bump, or a merge
                 that reverted VERSION and the equates together).

The tag namespace read is THIS tree's own: when git's toplevel is not the
directory this file's tools/ sits in (a tarball unpacked inside a consumer's
repository), the tag legs are skipped rather than judged by the outer tags.

Leg 4 is a **fast pre-check, not the source of truth.**  ``make
check-archives`` pins the same three equates from the *built objects* (via
``od65``), which is the authoritative gate: it sees the value the linker
will actually hand a consumer, whereas this leg only reads the source
text.  Leg 4 exists so a mismatch is caught in under a second without a
build, and it should never be cited as evidence on its own.

Every leg carries a control so a green result cannot mean "the detector
found nothing because it examines nothing" (see the seven green-but-empty
shapes in .claude/agents/adversarial-reviewer.md lane 4).  The shape most
dangerous here is the second one: a CHANGELOG heading-regex that stops
matching makes leg 3 conclude "`[Unreleased]` is empty" and pass, which is
exactly backwards.  Hence the parser controls in leg 0 and the
population assertions (a CHANGELOG with sections, a non-empty tag list).

Exit 0 on pass, 1 on any failure.  No device, no VICE, no network, no
build.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
REPO = TOOLS.parent

CHANGELOG = REPO / "CHANGELOG.md"
VERSION_FILE = REPO / "VERSION"
LIB_VERSION = REPO / "src" / "lib_version.s"
ABI_BASELINE = REPO / "tools" / "abi_baseline.json"

#: A CHANGELOG release heading. Anchored at `## ` so a `### ` subheading
#: and a trailing `[0.15.0]: https://...` link reference are both excluded
#: -- either would silently truncate a section body and turn leg 3 green.
#: `re.M` is load-bearing for the population control, which `findall`s over
#: the whole document -- without it the anchor binds to the start of the
#: text and the control reported "0 sections parsed" on a healthy CHANGELOG.
#: `section_body` matches line by line and is unaffected either way.
RE_SECTION = re.compile(r"^##\s+\[([^\]]+)\]", re.M)

#: A bare subsection scaffold: `### Added` and nothing else on the line.
#: Dropped from a section body before deciding emptiness.
#:
#: The vocabulary and the `$` anchor are both load-bearing. This was
#: `^#{3,}\s*\S`, which dropped ANY line starting with `###` -- so an entry
#: written as a heading rather than a bullet made `[Unreleased]` read as
#: empty. That is not hypothetical: the v0.15.0 fold itself used
#: `### Tooling — device-traffic altitude (no library change)` as a
#: content heading, so the gate was blind to exactly the idiom this repo
#: writes. Restricting to the Keep-a-Changelog headings, with nothing
#: after them, makes "scaffold" mean scaffold.
RE_SUBHEAD = re.compile(
    r"^#{3,}\s*(?:Added|Changed|Deprecated|Removed|Fixed|Security|Notes)\s*$"
)

#: Any `###`-or-deeper heading: never an entry of a release section (leg 2).
#: Stricter than RE_SUBHEAD, which leg 3 needs narrow.
RE_ANY_SUBHEAD = re.compile(r"^\s*###")

#: A level-2 heading of any shape; each must also match RE_SECTION.
RE_LEVEL2 = re.compile(r"^ {0,3}##(?!#)")

#: The three source equates. `.s` comments start with `;`, and the file's
#: own header quotes these names inside comments (a worked `.assert`
#: example), so the pattern requires the assignment form at line start.
#: The WHOLE right-hand side is captured (up to a comment): capturing only
#: its leading digits read `PATCH = 0 + 1` as 0 while ca65 exported 1.
RE_EQUATE = re.compile(
    r"^[ \t]*LIB_NISTCURVES_VERSION_(MAJOR|MINOR|PATCH)[ \t]*:?=[ \t]*"
    r"([^;\n]*?)[ \t]*(?:;.*)?$", re.M
)

RE_VERSION = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")

#: A release tag. Anything else (`archive/...`, `v1.0.0-rc1`) is not a release
#: and must not count as "the newest release".
RE_RELEASE_TAG = re.compile(r"^v(\d+)\.(\d+)\.(\d+)$")


def newest_release_tag(tags: list[str]) -> str | None:
    """Highest `vX.Y.Z` by numeric comparison (never lexical: v0.9.0 < v0.10.0)."""
    rel = [(tuple(map(int, m.groups())), t)
           for t in tags if (m := RE_RELEASE_TAG.match(t))]
    return max(rel)[1] if rel else None


def baseline_verdict(newest: str | None, base_tag: str | None,
                     version: str, version_tagged: bool) -> tuple[bool, str]:
    """Leg 5's decision, kept pure so leg 0 can drive every branch.

    Returns (ok, message). `newest` is the newest release tag reachable from
    HEAD (merged_tags), `base_tag` the tag tools/abi_baseline.json records.
    """
    if base_tag is None or not RE_RELEASE_TAG.match(base_tag):
        return False, (f"[baseline] tools/abi_baseline.json records no release "
                       f"tag (got {base_tag!r}) -- regenerate it with "
                       f"`python3 tools/gen_abi_baseline.py <tag>`")
    if newest is None:
        return False, ("[baseline] no `vX.Y.Z` release tag in the repository -- "
                       "cannot tell which release the baseline should reflect")
    key = lambda t: tuple(map(int, RE_RELEASE_TAG.match(t).groups()))
    if key(base_tag) < key(newest):
        return False, (f"[baseline] tools/abi_baseline.json reflects {base_tag}, "
                       f"but {newest} is the newest release tag reachable from HEAD. "
                       f"check-archives' ABI pin is comparing against an older "
                       f"release. Run `python3 tools/gen_abi_baseline.py "
                       f"{newest}` and commit the result.")
    if key(base_tag) > key(newest):
        return False, (f"[baseline] tools/abi_baseline.json claims {base_tag}, "
                       f"newer than every release tag reachable from HEAD ({newest} is newest) -- "
                       f"it was not generated from a real tag")
    if not version_tagged:
        return True, (f"baseline reflects {base_tag}, the newest release; "
                      f"correct while v{version} is in flight (refresh after "
                      f"tagging v{version})")
    return True, f"baseline reflects {base_tag}, the newest release tag"


def version_verdict(version: str, newest: str | None) -> str | None:
    """Leg 6's decision: a finding, or None. Numeric comparison, like leg 5."""
    if newest is None:
        return None
    have = tuple(map(int, RE_VERSION.match(version).groups()))
    want = tuple(map(int, RE_RELEASE_TAG.match(newest).groups()))
    if have < want:
        return (f"[superseded] VERSION says {version}, but {newest} is already "
                f"released and reachable from HEAD -- the tree declares a "
                f"superseded version (a tag cut without the bump, or a merge "
                f"that reverted VERSION and the equates)")
    return None


# --------------------------------------------------------------------------
# Parsers (exercised by leg 0 before they are trusted by legs 2-4)
# --------------------------------------------------------------------------

def section_body(text: str, label: str) -> list[str] | None:
    """Lines under `## [label]`, up to the next `## [` heading.

    Returns None if no such section exists -- distinct from an existing but
    empty section, which returns []. Conflating the two is what would let a
    renamed heading read as "nothing unreleased".
    """
    lines = text.splitlines()
    start = None
    for n, line in enumerate(lines):
        m = RE_SECTION.match(line)
        if m is None:
            continue
        if start is None and m.group(1) == label:
            start = n
        elif start is not None:
            return lines[start + 1 : n]
    if start is None:
        return None
    return lines[start + 1 :]


def content_lines(body: list[str]) -> list[str]:
    """Real entries in a section body: blanks and bare scaffolds dropped."""
    return [l for l in body if l.strip() and not RE_SUBHEAD.match(l)]


def emptied_section_finding(text: str, version: str) -> str | None:
    """Leg 2: the section for VERSION must say something, not just exist."""
    body = section_body(text, version)
    if body is None or any(l.strip() and not RE_ANY_SUBHEAD.match(l)
                           for l in body):
        return None
    return (f"[metadata] the CHANGELOG `## [{version}]` section is empty -- the "
            f"release has no entries under its own heading (moved under "
            f"another one?)")


def malformed_heading_findings(text: str) -> list[str]:
    """Leg 2: a `## ` heading that is not `## [label]` ends no section here, so
    entries under it are read as the section above's."""
    return [f"[metadata] CHANGELOG heading `{line.strip()}` is not a "
            f"`## [label]` release heading -- entries under it are counted "
            f"under the heading above"
            for line in text.splitlines()
            if RE_LEVEL2.match(line) and not RE_SECTION.match(line)]


def orphan_section_findings(text: str, version: str,
                            tags: list[str]) -> list[str]:
    """Leg 2: every release heading names a tag, or the VERSION in flight."""
    return [f"[metadata] CHANGELOG section `## [{label}]` has no tag v{label} "
            f"and is not VERSION ({version}) -- entries filed under it belong "
            f"to no release"
            for label in RE_SECTION.findall(text)
            if label not in ("Unreleased", version) and f"v{label}" not in tags]


def equate_findings(text: str, version: str, where: str) -> list[str]:
    """Leg 4: each of the three equates is assigned once, as the plain decimal
    literal VERSION names. An expression is refused rather than evaluated."""
    found: dict[str, list[str]] = {}
    for part, rhs in RE_EQUATE.findall(text):
        found.setdefault(part, []).append(rhs)
    bad = []
    want = dict(zip(("MAJOR", "MINOR", "PATCH"),
                    RE_VERSION.match(version).groups()))
    for part, expected in want.items():
        got = found.get(part, [])
        if not got:
            bad.append(f"[equates] LIB_NISTCURVES_VERSION_{part} not found in "
                       f"{where} -- the pattern may have rotted")
        elif got != [expected]:
            bad.append(f"[equates] LIB_NISTCURVES_VERSION_{part} = "
                       f"{' / '.join(got)}, but VERSION says {expected} "
                       f"(VERSION={version}); it must be assigned once, as that "
                       f"literal. `make check-archives` is the authoritative "
                       f"gate here (it reads the built object); this is the "
                       f"same mismatch seen a build earlier.")
    return bad


class NoGitRepo(Exception):
    """Raised when the tag namespace cannot be read at all.

    This file ships inside the release tarball, which is an extracted
    directory with no ``.git`` and no tags. Leg 3's whole question is
    "does tag vX exist", so outside a repository it has no answer —
    and answering "no" would be the worst of the three options: it
    would report a shipped, tagged release as "in flight". The check
    says so and skips the leg, rather than raising CalledProcessError
    and printing a traceback where it is otherwise careful to produce
    a diagnostic.
    """


def _require_own_repo() -> None:
    """git walks UP from REPO: inside a consumer's repository an unpacked
    tarball would be judged by the consumer's tags."""
    out = subprocess.run(["git", "-C", str(REPO), "rev-parse", "--show-toplevel"],
                         capture_output=True, text=True)
    if out.returncode != 0:
        raise NoGitRepo(out.stderr.strip() or "git rev-parse failed")
    top = Path(out.stdout.strip())
    if top.resolve() != REPO.resolve():
        raise NoGitRepo(f"the enclosing git repository is {top}, not this tree "
                        f"({REPO}); its tags are not this library's releases")


def _git_tags(pattern: str | None = None, merged: bool | str = False,
              points_at: str | None = None) -> list[str]:
    _require_own_repo()
    cmd = ["git", "-C", str(REPO), "tag", "--list"]
    if merged:
        cmd += ["--merged", "HEAD" if merged is True else merged]
    if points_at:
        cmd += ["--points-at", points_at]
    if pattern is not None:
        cmd.append(pattern)
    out = subprocess.run(cmd, capture_output=True, text=True)
    if out.returncode != 0:
        raise NoGitRepo(out.stderr.strip() or "git tag --list failed")
    return [t for t in out.stdout.split() if t]


def tag_exists(tag: str) -> bool:
    return bool(_git_tags(tag))


def all_tags() -> list[str]:
    return _git_tags()


def merged_tags() -> list[str]:
    """Tags reachable from HEAD. Leg 5's comparand: a release tag on another
    line of history (a newer tag cut from a side branch, or every later
    release when an OLDER tag is checked out) is not a release this tree's
    baseline could or should reflect. Using every tag made a checkout of
    v0.15.0 fail forever once v0.16.0 existed (review F8 of #183)."""
    return _git_tags(merged=True)


def baseline_comparand() -> tuple[str | None, str | None]:
    """(newest release tag leg 5 compares the baseline against, the release
    tag HEAD itself carries or None).

    Normally the newest release tag reachable from HEAD. But AT a release
    commit -- HEAD itself tagged vX.Y.Z -- the baseline cannot reflect that
    tag: it was committed before the tag existed, and regenerating it needs
    the tag. So there the comparand is the newest release reachable from
    HEAD that does not point at HEAD itself, i.e. the previous release
    along ANY parent, and the
    tag's own tree passes (review R3 of #183: it was red at its own tag).
    The post-tag regen commit is still required: it is not tagged, so from
    it on the comparand is the new tag again."""
    at_head = [t for t in _git_tags(points_at="HEAD") if RE_RELEASE_TAG.match(t)]
    if not at_head:
        return newest_release_tag(merged_tags()), None
    own = newest_release_tag(at_head)
    # Every release reachable from HEAD except the ones ON HEAD -- not
    # `--merged HEAD^`, which follows the first parent only: at a tagged
    # merge whose previous release came in through the second parent, HEAD^
    # missed it and compared against an older one (review L6).
    prev = [t for t in merged_tags() if t not in at_head]
    return newest_release_tag(prev), own


# --------------------------------------------------------------------------
# Leg 0 controls
# --------------------------------------------------------------------------

_CL_WITH_WORK = """\
# Changelog

## [Unreleased]

### Added
- a thing that has not shipped

## [0.14.0] — 2026-09-06
- shipped
"""

_CL_EMPTY = """\
# Changelog

## [Unreleased]

## [0.14.0] — 2026-09-06
- shipped
"""

_CL_SCAFFOLD = """\
# Changelog

## [Unreleased]

### Added
### Changed

## [0.14.0] — 2026-09-06
- shipped
"""

_CL_LAST_SECTION = """\
# Changelog

## [0.14.0] — 2026-09-06
- shipped

## [Unreleased]
- trailing work
"""

_CL_DECOYS = """\
# Changelog

## [Unreleased]

### [Unreleased] not a release heading
Some prose mentioning ## [Unreleased] inline.

## [0.14.0] — 2026-09-06
- shipped

[Unreleased]: https://example.invalid/compare/v0.14.0...HEAD
[0.14.0]: https://example.invalid/releases/tag/v0.14.0
"""


def _self_test() -> list[str]:
    """Positive AND negative controls for every parser a leg depends on."""
    bad: list[str] = []

    def check(name: str, got, want) -> None:
        if got != want:
            bad.append(
                f"parser self-test FAILED: {name} returned {got!r}, "
                f"expected {want!r} -- every leg using it is now vacuous"
            )

    def body(text: str, label: str) -> list[str]:
        """section_body, but a rotted heading regex reports rather than raises.

        Negative-testing this file by breaking RE_SECTION produced a
        TypeError out of content_lines(None) instead of the diagnostic that
        says what broke. A check that crashes does exit non-zero, but it
        tells the reader nothing about which detector rotted -- and the
        rotted-regex case is precisely the one where leg 3 would otherwise
        conclude "nothing unreleased" and pass.
        """
        b = section_body(text, label)
        if b is None:
            bad.append(
                f"parser self-test FAILED: section_body(..., {label!r}) found "
                f"no such section in a control document that definitely "
                f"contains one -- RE_SECTION has rotted, and leg 3 would read "
                f"every CHANGELOG as having nothing unreleased"
            )
            return []
        return b

    # The section parser must distinguish absent / empty / non-empty.
    check("section_body(missing label)",
          section_body(_CL_EMPTY, "9.9.9"), None)
    check("content_lines(unreleased with work)",
          content_lines(body(_CL_WITH_WORK, "Unreleased")),
          ["- a thing that has not shipped"])
    check("content_lines(empty unreleased)",
          content_lines(body(_CL_EMPTY, "Unreleased")), [])
    check("content_lines(scaffold-only unreleased)",
          content_lines(body(_CL_SCAFFOLD, "Unreleased")), [])
    # Unreleased as the final section must not read as empty just because
    # no later `## [` heading terminates it.
    check("content_lines(unreleased last in file)",
          content_lines(body(_CL_LAST_SECTION, "Unreleased")),
          ["- trailing work"])
    # Neither a `###` subheading, inline prose, nor a link reference may
    # open or close a section -- each would truncate the body and turn
    # leg 3 falsely green. The `###` decoy carries prose, so it is CONTENT
    # and must survive: only a bare Keep-a-Changelog heading is scaffold.
    # (This expectation previously dropped it, which is how a permissive
    # RE_SUBHEAD hid a real bypass -- an entry written as a heading read as
    # an empty section.) The prose line surviving proves the section was
    # NOT truncated at it, and the absence of the `[0.14.0]: https://...`
    # link reference proves the body stopped at the real `## [0.14.0]`
    # heading rather than running to end of file.
    check("content_lines(decoy headings and link refs)",
          content_lines(body(_CL_DECOYS, "Unreleased")),
          ["### [Unreleased] not a release heading",
           "Some prose mentioning ## [Unreleased] inline."])
    # The bypass this gate shipped with, pinned: an entry written as a
    # `###` heading rather than a bullet is CONTENT, not scaffold. The
    # v0.15.0 fold used exactly this idiom ("### Tooling — ..."), so a
    # permissive rule was blind to the repo's own writing style.
    check("content_lines(prose-bearing ### is content)",
          content_lines(body(
              "## [Unreleased]\n\n### Added: a real entry, ABI-affecting\n\n"
              "## [0.1.0] — 2020-01-01\n- old\n", "Unreleased")),
          ["### Added: a real entry, ABI-affecting"])
    # ...and the converse, so the fix cannot be "count everything".
    check("content_lines(bare scaffold is still dropped)",
          content_lines(body(
              "## [Unreleased]\n\n### Added\n### Fixed\n\n"
              "## [0.1.0] — 2020-01-01\n- old\n", "Unreleased")),
          [])
    # Known and deliberate limitation, asserted so it cannot drift: trailing
    # `[x]: https://...` link references fall inside the body of whichever
    # section is LAST in the file. Harmless here -- `[Unreleased]` is first
    # in this repo's CHANGELOG, so leg 3 never sees them -- but if the file
    # is ever reordered so `[Unreleased]` is last, leg 3 would read those
    # link refs as unreleased work and fail loudly rather than quietly.
    check("content_lines(last section absorbs trailing link refs)",
          content_lines(body(_CL_DECOYS, "0.14.0")),
          ["- shipped",
           "[Unreleased]: https://example.invalid/compare/v0.14.0...HEAD",
           "[0.14.0]: https://example.invalid/releases/tag/v0.14.0"])
    # A released section is still found by label.
    check("section_body(release label)",
          content_lines(body(_CL_WITH_WORK, "0.14.0")), ["- shipped"])

    # The equate parser, against the real assignment form and against the
    # commented `.assert` example in the same file that must NOT match.
    check("RE_EQUATE(assignment)",
          RE_EQUATE.findall("LIB_NISTCURVES_VERSION_MINOR = 15\n"),
          [("MINOR", "15")])
    check("RE_EQUATE(comment)",
          RE_EQUATE.findall(
              ";   .assert LIB_NISTCURVES_VERSION_MAJOR = 0, lderror\n"), [])
    eq = ("LIB_NISTCURVES_VERSION_MAJOR = 0\n"
          "LIB_NISTCURVES_VERSION_MINOR = 15  ; note\n"
          "LIB_NISTCURVES_VERSION_PATCH = 0\n")
    check("equate_findings(literals)", equate_findings(eq, "0.15.0", "x"), [])
    check("equate_findings(expression with the right leading digits)",
          len(equate_findings(eq.replace("PATCH = 0", "PATCH = 0 + 1"),
                              "0.15.0", "x")), 1)
    check("equate_findings(assigned twice)",
          len(equate_findings(eq + "LIB_NISTCURVES_VERSION_PATCH = 0\n",
                              "0.15.0", "x")), 1)

    # Leg 2's content controls: a heading kept and its body moved.
    moved = _CL_WITH_WORK.replace(
        "## [0.14.0] — 2026-09-06\n",
        "## [0.14.0] — 2026-09-06\n\n## [0.13.9] — 2026-09-05\n")
    check("emptied_section_finding(body present)",
          emptied_section_finding(_CL_WITH_WORK, "0.14.0"), None)
    check("emptied_section_finding(body moved)",
          emptied_section_finding(moved, "0.14.0") is not None, True)
    for sub in ("Added", "Documentation"):
        check(f"emptied_section_finding(only ### {sub})",
              emptied_section_finding(
                  f"## [0.14.0]\n\n### {sub}\n\n## [0.13.0]\n- old\n",
                  "0.14.0") is not None, True)
    check("malformed_heading_findings(release and sub headings)",
          malformed_heading_findings(_CL_DECOYS), [])
    check("malformed_heading_findings(unbracketed)",
          len(malformed_heading_findings(_CL_WITH_WORK.replace(
              "- shipped", "## 0.13.9\n- shipped"))), 1)
    check("orphan_section_findings(all tagged)",
          orphan_section_findings(_CL_WITH_WORK, "0.15.0", ["v0.14.0"]), [])
    check("orphan_section_findings(untagged heading)",
          len(orphan_section_findings(moved, "0.14.0", ["v0.14.0"])), 1)
    check("orphan_section_findings(VERSION in flight is exempt)",
          orphan_section_findings(_CL_WITH_WORK, "0.14.0", []), [])

    # The version parser.
    check("RE_VERSION(good)",
          bool(RE_VERSION.match("0.15.0")), True)
    check("RE_VERSION(tag-shaped)",
          bool(RE_VERSION.match("v0.15.0")), False)

    # Leg 5's decision, every branch. Numeric, not lexical, ordering is the
    # trap worth pinning: "v0.9.0" > "v0.10.0" as strings.
    check("newest_release_tag(numeric order, non-release tags ignored)",
          newest_release_tag(["v0.9.0", "v0.10.0", "archive/x", "v0.10.0-rc1"]),
          "v0.10.0")
    check("newest_release_tag(no release tags)",
          newest_release_tag(["archive/acme-legacy-build"]), None)
    check("baseline_verdict(lagging tag)",
          baseline_verdict("v0.16.0", "v0.15.0", "0.16.0", True)[0], False)
    check("baseline_verdict(lag message names the command)",
          "gen_abi_baseline.py v0.16.0" in
          baseline_verdict("v0.16.0", "v0.15.0", "0.16.0", True)[1], True)
    check("baseline_verdict(equal)",
          baseline_verdict("v0.16.0", "v0.16.0", "0.16.0", True)[0], True)
    check("baseline_verdict(pre-tag bump)",
          baseline_verdict("v0.15.0", "v0.15.0", "0.16.0", False),
          (True, "baseline reflects v0.15.0, the newest release; correct while "
                 "v0.16.0 is in flight (refresh after tagging v0.16.0)"))
    check("baseline_verdict(no recorded tag)",
          baseline_verdict("v0.15.0", None, "0.15.0", True)[0], False)
    check("baseline_verdict(baseline ahead of every tag)",
          baseline_verdict("v0.15.0", "v0.17.0", "0.15.0", True)[0], False)
    check("baseline_verdict(numeric compare v0.9.0 vs v0.10.0)",
          baseline_verdict("v0.10.0", "v0.9.0", "0.10.0", True)[0], False)

    # Leg 6's decision, both sides and the numeric-order trap.
    check("version_verdict(older than newest)",
          version_verdict("0.16.0", "v0.17.0") is not None, True)
    check("version_verdict(numeric compare 0.9.0 vs v0.10.0)",
          version_verdict("0.9.0", "v0.10.0") is not None, True)
    check("version_verdict(equal)", version_verdict("0.17.0", "v0.17.0"), None)
    check("version_verdict(bumped, untagged)",
          version_verdict("0.18.0", "v0.17.0"), None)

    # The tag probe, round-tripped against a tag that really exists and one
    # that cannot. Without this, leg 3's "tag absent" branch could be the
    # verdict of a probe that answers False to everything.
    try:
        tags = all_tags()
    except NoGitRepo:
        # Not a repository (the release tarball is one). Only the tag-probe
        # controls are skipped -- main() reports that, and says which legs it
        # skipped. Every parser control ABOVE has already run, and its
        # failures are returned, not discarded: through v0.15.0 this branch
        # returned a "SKIP: ..." entry that main() then threw away together
        # with every real control failure, and exited 0.
        return bad
    if not tags:
        bad.append(
            "population is EMPTY: `git tag --list` returned no tags -- leg 3 "
            "would report every release as untagged for a reason that has "
            "nothing to do with the release state (shallow clone? no fetch?)"
        )
    else:
        if not tag_exists(tags[0]):
            bad.append(
                f"tag probe self-test FAILED: tag_exists({tags[0]!r}) is False "
                f"for a tag `git tag --list` just reported -- leg 3 is vacuous"
            )
        if tag_exists("v0.0.0-control-tag-that-must-not-exist"):
            bad.append(
                "tag probe self-test FAILED: tag_exists() returned True for a "
                "tag that cannot exist -- leg 3 would never fire"
            )
        merged = merged_tags()
        if not set(merged) <= set(tags):
            bad.append(
                f"tag probe self-test FAILED: merged_tags() reported "
                f"{sorted(set(merged) - set(tags))}, which `git tag --list` "
                f"does not -- leg 5's comparand is not a subset of the tags"
            )
    return bad


# --------------------------------------------------------------------------

def main() -> int:
    failures: list[str] = []
    print("=== release-state check (no VICE, no device, no build) ===")

    # --- Leg 0: the parsers themselves ----------------------------------
    controls = _self_test()
    failures.extend(controls)

    # --- Leg 1: VERSION ---------------------------------------------------
    if not VERSION_FILE.exists():
        failures.append("VERSION is missing -- nothing else can be checked")
        print("\nFAIL:")
        for f in failures:
            print(f"  {f}")
        return 1
    version = VERSION_FILE.read_text().strip()
    if not RE_VERSION.match(version):
        failures.append(
            f"VERSION is {version!r}, not MAJOR.MINOR.PATCH -- the tag name "
            f"and the release-notes filename are derived from it"
        )
        print("\nFAIL:")
        for f in failures:
            print(f"  {f}")
        return 1

    tag = f"v{version}"
    notes = REPO / "docs" / f"RELEASE_NOTES_{tag}.md"
    text = CHANGELOG.read_text()

    # Population control: a CHANGELOG with no release sections at all would
    # make legs 2 and 3 report on nothing.
    sections = RE_SECTION.findall(text)
    if not sections:
        failures.append(
            f"population is EMPTY: no `## [...]` sections parsed from "
            f"{CHANGELOG.relative_to(REPO)} -- legs 2 and 3 examined nothing"
        )

    # No tag namespace (an extracted release tarball) is NOT an early exit:
    # legs 2 and 4 and the baseline-file checks need no git and still run,
    # and leg 0's failures still count. Only leg 3 and leg 5's tag comparison
    # are skipped, and the verdict says exactly that. Through v0.15.0 this
    # path returned 0 before legs 2/4 ran, discarded every leg-0 failure, and
    # printed "Legs 1, 2 and 4 ran and passed".
    git_ok = True
    try:
        tagged = tag_exists(tag)
    except NoGitRepo as exc:
        git_ok, tagged = False, None
        print(f"  git tag {tag} : UNREADABLE -- {exc}")
    print(f"  VERSION        : {version}")
    if git_ok:
        print(f"  git tag {tag:<8}: {'present' if tagged else 'ABSENT (release in flight)'}")
    print(f"  changelog      : {len(sections)} section(s) parsed")
    print(f"  self-test      : {len(controls)} control failure(s) "
          f"across parser, equate, version"
          f"{' and tag probes' if git_ok else ' probes (tag-probe controls skipped: no git)'}")

    # --- Leg 2: release metadata, complete or absent as a unit -----------
    section = section_body(text, version)
    have_section = section is not None
    have_notes = notes.exists()
    if have_section != have_notes:
        missing = (
            f"CHANGELOG has no `## [{version}]` section"
            if not have_section
            else f"{notes.relative_to(REPO)} does not exist"
        )
        present = (
            f"{notes.relative_to(REPO)} exists"
            if have_notes
            else f"CHANGELOG has a `## [{version}]` section"
        )
        failures.append(
            f"[metadata] release metadata for {version} is half-written: "
            f"{present}, but {missing}. Write the other half or roll VERSION "
            f"back -- a half-prepared release is how an uncut one hides."
        )
    elif not have_section:
        failures.append(
            f"[metadata] VERSION says {version} but there is no `## [{version}]` "
            f"CHANGELOG section and no {notes.relative_to(REPO)}. Either the "
            f"bump landed without its release metadata, or VERSION is ahead of "
            f"the work."
        )

    finding = emptied_section_finding(text, version)
    if finding:
        failures.append(finding)
    failures.extend(malformed_heading_findings(text))
    if git_ok:
        failures.extend(orphan_section_findings(text, version, all_tags()))

    # --- Leg 3: the invariant --------------------------------------------
    unreleased = section_body(text, "Unreleased")
    if unreleased is None:
        failures.append(
            f"[inflight] {CHANGELOG.relative_to(REPO)} has no `## [Unreleased]` "
            f"section -- this check cannot tell whether work has piled up, so "
            f"treat its silence as unknown, not as a pass"
        )
    elif tagged is False:          # None = no tag namespace: leg 3 skipped
        entries = content_lines(unreleased)
        if entries:
            preview = "\n".join(f"      {l.strip()}" for l in entries[:12])
            more = "" if len(entries) <= 12 else \
                f"\n      ... and {len(entries) - 12} more line(s)"
            failures.append(
                f"[inflight] {version} is fully prepared (CHANGELOG section + "
                f"release notes) but tag {tag} does NOT exist, and "
                f"`[Unreleased]` holds {len(entries)} line(s) of work:\n"
                f"{preview}{more}\n"
                f"    That work landed ON TOP of an uncut release. Tagging "
                f"{tag} now would ship it under notes that do not describe it. "
                f"Either cut and tag {tag} from the commit that prepared it, or "
                f"roll the release forward (move the `## [{version}]` section's "
                f"content and `[Unreleased]` into a new version, renaming "
                f"{notes.relative_to(REPO)} and re-bumping VERSION and "
                f"src/lib_version.s)."
            )

    # --- Leg 4: source equates (fast pre-check; check-archives is truth) --
    failures.extend(equate_findings(LIB_VERSION.read_text(), version,
                                    str(LIB_VERSION.relative_to(REPO))))

    # --- Leg 6: VERSION is not behind the newest release -------------------
    if git_ok:
        try:
            finding = version_verdict(version, newest_release_tag(merged_tags()))
        except NoGitRepo as exc:
            git_ok, finding = False, None
            print(f"  superseded     : SKIPPED -- {exc}")
        if finding:
            failures.append(finding)

    # --- Leg 5: ABI baseline reflects the newest release tag ---------------
    # Fails closed: a missing or unparseable baseline, or one that does not
    # record both its tag and that tag's commit, is a finding, never a skip.
    import json
    try:
        base = json.loads(ABI_BASELINE.read_text())
        base_tag, base_commit = base.get("tag"), base.get("commit")
    except FileNotFoundError:
        base = base_tag = base_commit = None
        failures.append(f"[baseline] {ABI_BASELINE.relative_to(REPO)} is missing "
                        f"-- check-archives' ABI pin has nothing to compare "
                        f"against; run `python3 tools/gen_abi_baseline.py "
                        f"<newest tag>`")
    except (ValueError, AttributeError) as exc:
        base = base_tag = base_commit = None
        failures.append(f"[baseline] {ABI_BASELINE.relative_to(REPO)} is "
                        f"unreadable ({exc!r})")
    if base is not None:
        sys.path.insert(0, str(TOOLS))
        from gen_abi_baseline import rows_digest
        try:
            digest_ok = base.get("rows_sha256") == rows_digest(
                base.get("abi"), base.get("archives") or {},
                base.get("archives_nobare") or {})
        except (TypeError, ValueError, AttributeError):
            digest_ok = False
        if not digest_ok:
            failures.append(
                f"[baseline] {ABI_BASELINE.relative_to(REPO)} content does not "
                f"match its rows_sha256 -- a row or the ABI value was edited "
                f"after generation; regenerate with "
                f"`python3 tools/gen_abi_baseline.py <tag>`")
            base = None
    if base is not None and not git_ok:
        print("  abi baseline   : tag comparison SKIPPED (no git)")
    elif base is not None:
        try:
            newest, own = baseline_comparand()
        except NoGitRepo as exc:      # e.g. a repository with no commit yet
            git_ok, newest, own = False, None, None
            print(f"  abi baseline   : tag comparison SKIPPED -- {exc}")
    if base is not None and git_ok:
        ok, msg = baseline_verdict(newest, base_tag, version, tagged)
        if ok and own:
            msg = (f"HEAD is release {own}; baseline reflects {base_tag}, the "
                   f"previous release, as it must at the tag -- commit "
                   f"`python3 tools/gen_abi_baseline.py {own}` next")
        if not ok:
            failures.append(msg)
        elif not base_commit:
            failures.append(f"[baseline] {ABI_BASELINE.relative_to(REPO)} records "
                            f"tag {base_tag} but no commit -- regenerate it")
        else:
            real = subprocess.run(
                ["git", "-C", str(REPO), "rev-parse", f"{base_tag}^{{commit}}"],
                capture_output=True, text=True).stdout.strip()
            if real != base_commit:
                failures.append(
                    f"[baseline] {ABI_BASELINE.relative_to(REPO)} says {base_tag} "
                    f"is {base_commit[:12]}, but the tag resolves to "
                    f"{real[:12] or '(nothing)'} -- the tag moved or the file "
                    f"was edited; regenerate it")
            else:
                print(f"  abi baseline   : {msg} ({base_commit[:12]})")

    if failures:
        print(f"\nFAIL — {len(failures)} finding(s):\n")
        for f in failures:
            print(f"  {f}")
        return 1

    if not git_ok:
        print(f"\nPASS (partial) — legs 0 (parser controls), 1, 2 (without its "
              f"tag half) and 4 and the baseline-file checks ran and passed.\n"
              f"SKIPPED, not passed: leg 2's tag half (release headings without "
              f"a tag), leg 3 (in-flight), leg 6 (superseded version), leg 5's "
              f"tag comparison and the tag-probe "
              f"controls -- this tree is not its own git repository (an "
              f"extracted release tarball, most likely), so the tag namespace they "
              f"examine does not exist here.")
    elif tagged:
        print(f"\nPASS — {version} is tagged; `[Unreleased]` is free to accumulate.")
    else:
        print(f"\nPASS — {version} is in flight and `[Unreleased]` is empty.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
