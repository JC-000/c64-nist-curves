#!/usr/bin/env python3
"""check_doc_snippets.py -- assemble the code blocks in the live docs.

Motivation
----------
Three defects of the same class have shipped and been fixed reactively:
`ca65 --asm-define` where ca65 wants `-D` (c64-lib-contract #50), `.if` on
an imported symbol (#73), and an `APP_OWNED` unresolved external (#100).
All three were copy-pasteable consumer instructions that had been read and
reviewed many times. Reading does not catch this class -- only running the
snippet does. This tool runs them.

Scope
-----
LIVE docs only: API.md, README.md, CLAUDE.md. CHANGELOG.md and
docs/RELEASE_NOTES_*.md are deliberately excluded -- they are frozen history,
and a snippet that was correct for v0.4.0 must not be rewritten to satisfy
today's toolchain.

What gets run
-------------
A fenced block (``` or ~~~) whose info string starts with `asm` / `ca65` /
`6502` is assembled with ca65, VERBATIM. If it assembles, every symbol it
imports is resolved against the exports of the members of
<build>/lib/nistcurves.a (or, instead, the archive its `link` marker names) --
what a consumer can actually link. Test-only objects (main.o, data_test.o) are in no
archive, so their labels do not resolve. Every block that declares no
`external` symbols is then linked against that archive.

The build directory is --build-dir, else $BUILD_DIR (which make exports to the
recipe when it is overridden), else build/.

Nothing is wrapped. The snippet is written to a .s file exactly as it appears
in the doc and handed to `ca65 --cpu 6502 -I src`. No `.setcpu`, no
`.segment`, no imports are supplied on its behalf. A snippet that does not
assemble on its own is the defect -- "the snippet did not declare what it
needs" is precisely the class above. (Measured when this policy was chosen:
of the 11 asm-tagged blocks then in the docs, 0 would have been rescued by a
scaffolding wrapper, so the wrapper bought nothing but hid the requirement.
ca65 supplies a default segment and takes the CPU from --cpu.)

Nothing is silently dropped
---------------------------
Every block lands in exactly one reported bucket:

  * assembled OK;
  * FAILED;
  * not assembly (sh, bash, make, text, ...) -- counted, listed by language;
  * untagged -- FAILS. An untagged block is precisely how an assembly snippet
    escapes checking, so these are reported individually rather than guessed
    at. The fix is a one-word info string;
  * opted out -- only via an explicit marker on the line before the fence,
    carrying a mandatory reason, and printed with that reason on every run.

A fence that is never closed fails, and so does a run that examines no
assembly block at all (for the live set: none in API.md or in README.md).

Markers (must sit within the two lines above the opening fence):

    <!-- check-docs: skip reason="why this cannot be standalone" -->
    <!-- check-docs: external="app_sym_one, app_sym_two" -->
    <!-- check-docs: link="nistcurves.a" -->

`link` names the archive to resolve and link against instead of nistcurves.a.
Linking is with cfg/nistcurves-example.cfg; a link error or ld65 warning fails.
`link` and `external` on one block is a bad marker, in either order.

`external` declares imports the CONSUMER owns (an integration example naming
the caller's own symbols), so they are exempt from export resolution while a
mistyped library symbol still fails. A `check-docs:` comment that parses as
neither is itself an error -- a typo'd marker must not decay into "no marker".

Usage:  python3 tools/check_doc_snippets.py [--verbose]
        make check-docs
"""

import argparse
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ARCHIVE = "nistcurves.a"
#: Live docs that are known to carry assembly snippets.
EXPECT_ASM = ("API.md", "README.md")

# Live, maintained docs. NOT CHANGELOG.md / docs/RELEASE_NOTES_*.md -- those
# are frozen history and their snippets describe past releases.
LIVE_DOCS = ["API.md", "README.md", "CLAUDE.md"]

ASM_LANGS = {"asm", "ca65", "6502"}

FENCE_RE = re.compile(r"^(?P<fence>```+|~~~+)(?P<info>[^\n]*)$")
MARKER_RE = re.compile(r"<!--\s*check-docs:(?P<rest>.*?)-->")
SKIP_RE = re.compile(r"^\s*skip\s+reason=\"(?P<reason>[^\"]+)\"\s*$")
EXTERNAL_RE = re.compile(r"^\s*external=\"(?P<syms>[^\"]+)\"\s*$")
# `link="<archive>.a"`: after assembling, LINK the block's object against
# build/lib/<archive> with the shipped example cfg (cfg/nistcurves-example.cfg,
# which the check-archives packaging leg pins byte-identical to the shipped
# copy). For a snippet whose whole point is a link-time check: assembling
# alone cannot show that it links, or that its lderror can fire. Review R5 of
# #183: the documented sqtab_lo check was only assembled, while the example
# cfg's two `define = yes` on SQTAB made a label-placed table fail to link
# (`Duplicate external identifier: '__SQTAB_SIZE__'`).
LINK_RE = re.compile(r"^\s*link=\"(?P<archive>[A-Za-z0-9_.-]+\.a)\"\s*$")
EXAMPLE_CFG = ROOT / "cfg" / "nistcurves-example.cfg"


class Block:
    def __init__(self, doc, line, info, body):
        self.doc = doc
        self.line = line
        self.info = info
        self.lang = info.split()[0].lower() if info.split() else ""
        self.body = body
        self.skip_reason = None
        self.external = set()
        self.link = None
        self.bad_marker = None
        self.unterminated = False

    @property
    def where(self):
        return f"{self.doc}:{self.line}"


def parse_markers(block, lines, fence_idx):
    """Attach check-docs markers found just above the fence."""
    for back in (1, 2):
        idx = fence_idx - back
        if idx < 0:
            break
        line = lines[idx]
        m = MARKER_RE.search(line)
        if m:
            rest = m.group("rest")
            sm = SKIP_RE.match(rest)
            em = EXTERNAL_RE.match(rest)
            lm = LINK_RE.match(rest)
            if (lm and block.external) or (em and block.link):
                # A block with externals is not linked, so the `link=` would
                # be dropped without a word.
                block.bad_marker = (f"{line.strip()}  (link= and external= "
                                    "cannot be combined)")
            elif sm:
                block.skip_reason = sm.group("reason")
            elif em:
                block.external = {s.strip() for s in em.group("syms").split(",") if s.strip()}
            elif lm:
                block.link = lm.group("archive")
            else:
                block.bad_marker = line.strip()
            continue
        if line.strip():
            break


def extract(doc_path, doc_name):
    lines = doc_path.read_text().splitlines()
    blocks = []
    i = 0
    while i < len(lines):
        m = FENCE_RE.match(lines[i].strip())
        if not m:
            i += 1
            continue
        info = m.group("info").strip()
        fence = m.group("fence")
        fence_idx = i
        start = i + 1
        body = []
        closed = False
        i += 1
        while i < len(lines):
            m2 = FENCE_RE.match(lines[i].strip())
            if (m2 and not m2.group("info").strip()
                    and m2.group("fence")[0] == fence[0]
                    and len(m2.group("fence")) >= len(fence)):
                closed = True
                break
            body.append(lines[i])
            i += 1
        i += 1
        b = Block(doc_name, start + 1, info, body)
        b.unterminated = not closed
        parse_markers(b, lines, fence_idx)
        blocks.append(b)
    return blocks


def sh(cmd):
    p = subprocess.run(cmd, capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr


def archive_exports(archive):
    """Every symbol exported by the members of one shipped archive, or None if
    the archive is missing or yields nothing."""
    if not archive.is_file():
        return None
    rc, out = sh(["ar65", "t", str(archive)])
    members = out.split()
    if rc != 0 or not members:
        return None
    names = set()
    with tempfile.TemporaryDirectory() as xd:
        for m in members:
            p = subprocess.run(["ar65", "x", str(archive.resolve()), m], cwd=xd,
                               capture_output=True, text=True)
            rc, out = sh(["od65", "--dump-exports", str(Path(xd) / m)])
            if p.returncode != 0 or rc != 0:
                return None
            names |= set(re.findall(r'Name:\s*"([^"]+)"', out))
    return names or None


def assemble(block, tmpdir):
    """Assemble the block verbatim. No wrapper, by policy (see module docstring)."""
    # Issue #168: the stem used to be the doc path with only '.' replaced, so
    # a --doc path with a directory component pointed into a subdirectory of
    # tmpdir that did not exist (FileNotFoundError), and an ABSOLUTE --doc path
    # made `Path(tmpdir) / stem` discard tmpdir altogether -- the tool wrote,
    # and could overwrite, <stem>.s / <stem>.o beside the user's document.
    # Every non-alphanumeric character is flattened, so the stem is a single
    # path component; the assert keeps it that way.
    stem = re.sub(r"[^A-Za-z0-9]+", "_", f"{block.doc}_{block.line}").strip("_")
    spath = Path(tmpdir) / f"{stem}.s"
    opath = Path(tmpdir) / f"{stem}.o"
    assert spath.parent == Path(tmpdir) and opath.parent == Path(tmpdir), stem
    spath.write_text("\n".join(block.body) + "\n")
    rc, out = sh(["ca65", "--cpu", "6502", "-I", str(ROOT / "src"),
                  "-o", str(opath), str(spath)])
    # Strip the tmp path so output is stable and readable.
    out = out.replace(str(spath), block.where)
    return rc, out, opath


IMPORT_RE = re.compile(r"^\s*\.import(?:zp)?\s+(?P<syms>.+)$", re.IGNORECASE)


def imports_of(obj, body):
    """Symbols the snippet imports.

    Two sources, unioned, because neither alone is complete:

      * od65 on the assembled object -- authoritative for what the code
        actually references;
      * the snippet text -- because ca65 DROPS an import that is never
        referenced, so a stale `.import` line naming a symbol the library no
        longer exports would otherwise assemble clean and slip through. That
        stale line is exactly the kind of rot this tool exists to catch.
    """
    _, out = sh(["od65", "--dump-imports", str(obj)])
    names = set(re.findall(r'Name:\s*"([^"]+)"', out))
    for raw in body:
        line = raw.split(";")[0]
        m = IMPORT_RE.match(line)
        if m:
            names |= {s.strip() for s in m.group("syms").split(",") if s.strip()}
    return names


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--verbose", action="store_true",
                    help="print every block's disposition, not just failures")
    ap.add_argument("--doc", action="append", metavar="PATH",
                    help="check this doc instead of the live set "
                         "(repeatable; for testing the checker itself)")
    ap.add_argument("--build-dir", metavar="DIR",
                    default=os.environ.get("BUILD_DIR") or "build",
                    help="build tree to resolve against (default: $BUILD_DIR or build)")
    args = ap.parse_args()
    libdir = ROOT / args.build_dir / "lib"

    docs = args.doc if args.doc else LIVE_DOCS

    exports = archive_exports(libdir / DEFAULT_ARCHIVE)
    if exports is None:
        print(f"ERROR: no {libdir / DEFAULT_ARCHIVE} -- run `make lib` first "
              "(check-docs resolves snippet imports against the shipped archive)")
        return 2
    by_archive = {DEFAULT_ARCHIVE: exports}
    print(f"check_doc_snippets: resolving against {libdir}")

    blocks = []
    for name in docs:
        # The live set is repo-relative; a --doc path is the operator's, so it
        # resolves against the cwd like any other CLI path (issue #168 review
        # item 9: `cd docs && ... --doc x.md` used to look for ROOT/x.md).
        p = Path(name) if args.doc else ROOT / name
        if not p.exists():
            kind = "--doc" if args.doc else "live doc"
            print(f"ERROR: {kind} {name} not found (looked at {p.resolve()})")
            return 2
        blocks += extract(p, name)

    failures, opted_out, untagged, checked, linked = [], [], [], [], []
    bad_markers = []
    non_asm = {}
    asm_docs = set()

    with tempfile.TemporaryDirectory() as tmp:
        for b in blocks:
            if b.unterminated:
                failures.append((b, "fence is never closed",
                                 "  everything after it was read as this block's body"))
                continue
            if b.bad_marker:
                bad_markers.append(b)
                continue
            if b.skip_reason is not None:
                opted_out.append(b)
                continue
            if not b.info:
                untagged.append(b)
                continue
            if b.lang not in ASM_LANGS:
                non_asm.setdefault(b.lang, []).append(b)
                continue

            asm_docs.add(b.doc)
            rc, out, obj = assemble(b, tmp)
            if rc != 0:
                failures.append((b, "does not assemble", out.strip()))
                continue

            target = b.link or DEFAULT_ARCHIVE
            if target not in by_archive:
                by_archive[target] = archive_exports(libdir / target)
            if by_archive[target] is None:
                failures.append((b, f"link target {target} not built",
                                 f"  {libdir / target} does not exist -- run `make lib*`"))
                continue
            # Against the link target ALONE: a `link=` snippet is documented
            # for that archive, so another archive's export does not count.
            known = by_archive[target]
            unknown = sorted(i for i in imports_of(obj, b.body)
                             if i not in known and i not in b.external)
            if unknown:
                failures.append(
                    (b, "imports symbols the library does not export",
                     "\n".join(f"  {u}" for u in unknown)
                     + "\n  (if these are the consumer's own symbols, declare them:"
                       "\n   <!-- check-docs: external=\"...\" -->)"))
                continue
            # A block with consumer-owned externals cannot be linked here.
            if not b.external:
                lrc, lout = sh(["ld65", "-C", str(EXAMPLE_CFG), "-o",
                                str(Path(tmp) / "link.prg"), str(obj),
                                str(libdir / target)])
                warn = [l for l in lout.splitlines() if "Warning" in l]
                if lrc != 0 or warn:
                    failures.append((b, f"does not link against {target} with "
                                        "cfg/nistcurves-example.cfg",
                                     lout.strip().replace(str(obj), b.where)))
                    continue
                linked.append(b)
            checked.append(b)

    missing_pop = [d for d in (docs if args.doc else EXPECT_ASM) if d not in asm_docs]
    if args.doc:
        missing_pop = docs if not asm_docs else []

    print(f"check_doc_snippets: {len(blocks)} fenced blocks across "
          f"{', '.join(docs)}")
    print(f"  assembled OK    : {len(checked)}  (of which linked: {len(linked)})")
    print(f"  FAILED          : {len(failures)}")
    print(f"  untagged (FAIL) : {len(untagged)}")
    print(f"  bad marker(FAIL): {len(bad_markers)}")
    print(f"  opted out       : {len(opted_out)}")
    print(f"  not assembly    : {sum(len(v) for v in non_asm.values())}"
          + (f"  ({', '.join(f'{k}={len(v)}' for k, v in sorted(non_asm.items()))})"
             if non_asm else ""))

    if opted_out:
        print("\nOpted out (explicit marker; listed every run so a skip stays visible):")
        for b in opted_out:
            print(f"  {b.where}  reason: {b.skip_reason}")

    if args.verbose:
        if checked:
            print("\nAssembled OK:")
            for b in checked:
                extra = f"  [external: {', '.join(sorted(b.external))}]" if b.external else ""
                print(f"  {b.where}  ({b.lang}){extra}")
        for lang, bs in sorted(non_asm.items()):
            print(f"\nNot assembly ({lang}):")
            for b in bs:
                print(f"  {b.where}")

    if bad_markers:
        print("\nMALFORMED check-docs MARKERS -- a typo'd marker must not "
              "decay into 'no marker':")
        for b in bad_markers:
            print(f"  {b.where}  {b.bad_marker}")

    if untagged:
        print("\nUNTAGGED BLOCKS -- add an info string (```sh / ```asm / ```text).")
        print("An untagged block is how an assembly snippet escapes checking,")
        print("so these fail rather than being guessed at:")
        for b in untagged:
            first = next((l for l in b.body if l.strip()), "")
            print(f"  {b.where}  first line: {first.strip()[:64]!r}")

    if failures:
        print("\nFAILURES:")
        for b, why, detail in failures:
            print(f"\n  {b.where} ({b.lang}) -- {why}")
            for line in detail.splitlines():
                print(f"    {line}")

    if missing_pop:
        print(f"\nNO ASSEMBLY BLOCK EXAMINED in: {', '.join(missing_pop)} -- an empty "
              "population passes nothing")

    ok = not failures and not untagged and not bad_markers and not missing_pop
    print("\nDOC SNIPPET CHECK: " + ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
