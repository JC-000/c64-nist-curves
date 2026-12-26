#!/usr/bin/env python3
"""Run the checked-in negative fixtures and assert each expected outcome.

A checker that stops failing its fixture, or a fixture that drifts from the
checker, turns this red. `make -C tools/negative check` builds the library
archive first.

Legs
----
docs   -- check_doc_snippets.py over doc_fixture.md: exit 1, the exact reason
          per failing block, and the summary counts. The leg first puts an
          object that is in no archive into build/, so block 13 can tell
          resolving against archive members from resolving against build/*.o.
empty  -- over empty_fixture.md: fails for having no assembly block.
shim   -- shimbin/od65 drops one export name from the object it is aimed at,
          logs that it did, and leaves every other object alone.
names  -- the object names run_od65_fault.sh documents are the ones
          check_archives.py assembles.
survivors -- defects that once passed a checker, replanted in copies.
driver -- run_od65_fault.sh over a stub check-archives: exit 0 only when a
          fault was injected and the check went red with the message the
          gated-surface leg prints for that arm and mode.
archmut -- planted defects fed to the check_archives.py leg that owns each:
          an excluded archive member, an export the source scan cannot read,
          and a version equate gated on a consumer switch.
coldreach -- transfers planted into copies of the nistcurves.a objects, fed
          to check_archives.py measured_cold: each way resident code can reach
          the cold set is reported with its exact message, and data bytes that
          spell a call to another member's cheap local are not, unless a non-@
          label shares the address.
"""
import contextlib
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent

#: (fixture block number, reason the checker must give), in report order.
EXPECT_FAILED = [
    (2, "does not assemble"),
    (3, "imports symbols the library does not export"),
    (8, "imports symbols the library does not export"),
    (9, "link target nistcurves-nonexistent.a not built"),
    (10, "does not link against nistcurves.a"),
    (12, "does not link against nistcurves.a"),
    (13, "imports symbols the library does not export"),
    (14, "does not assemble"),
    (15, "imports symbols the library does not export"),
    (17, "fence is never closed"),
]
EXPECT_COUNTS = {"assembled OK": 3, "FAILED": len(EXPECT_FAILED),
                 "untagged (FAIL)": 1, "bad marker(FAIL)": 2, "opted out": 1}
EXPECT_LINKED = 2            # blocks 1 and 11; 7 declares an external

failures: list[str] = []


def fail(leg, msg):
    failures.append(f"[{leg}] {msg}")


#: The label block 13 of doc_fixture.md imports; no archive member exports it.
ORPHAN_LABEL = "fp_tmp2"


def snippets(doc):
    return subprocess.run(
        [sys.executable, str(ROOT / "tools" / "check_doc_snippets.py"),
         "--doc", str(doc), "--build-dir", "build"],
        capture_output=True, text=True, cwd=ROOT)


@contextlib.contextmanager
def orphan_object():
    """An object in build/ that exports ORPHAN_LABEL and that no archive
    holds. A clean build of the archives leaves none behind, and without one
    block 13 fails whatever the checker resolves against."""
    obj = ROOT / "build" / "negative_orphan.o"
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "orphan.s"
        src.write_text(f".export {ORPHAN_LABEL}\n{ORPHAN_LABEL}:\n")
        subprocess.run(["ca65", "--cpu", "6502", "-o", str(obj), str(src)],
                       check=True)
    try:
        dump = subprocess.run(["od65", "--dump-exports", str(obj)], check=True,
                              capture_output=True, text=True).stdout
        if f'"{ORPHAN_LABEL}"' not in dump:
            fail("docs", f"{obj.name} does not export {ORPHAN_LABEL}: "
                         "block 13 would examine nothing")
        yield
    finally:
        obj.unlink()


def block_lines(doc):
    """line of each block's first body line -> its `Block N` number."""
    out, pending = {}, None
    for n, line in enumerate(doc.read_text().splitlines(), 1):
        m = re.match(r"Block (\d+) ", line)
        if m:
            pending = int(m.group(1))
        elif pending and re.match(r"(```|~~~)", line):
            out[n + 1] = pending
            pending = None
    return out


def docs_leg():
    n0 = len(failures)
    doc = HERE / "doc_fixture.md"
    with orphan_object():
        r = snippets(doc)
    where = block_lines(doc)
    got = [(where.get(int(line)), why) for line, why in re.findall(
        r"^  \S+:(\d+) \(\w+\) -- (.*)$", r.stdout, re.M)]
    if r.returncode != 1:
        fail("docs", f"exit {r.returncode}, want 1: {r.stdout[-400:]}{r.stderr[-400:]}")
    if [b for b, _ in got] != [b for b, _ in EXPECT_FAILED] or not all(
            why.startswith(want) for (_, why), (_, want) in zip(got, EXPECT_FAILED)):
        fail("docs", f"failing blocks/reasons differ:\n  got  {got}\n  want {EXPECT_FAILED}")
    for label, want in EXPECT_COUNTS.items():
        m = re.search(r"^  " + re.escape(label) + r"\s*: (\d+)", r.stdout, re.M)
        if not m or int(m.group(1)) != want:
            fail("docs", f"`{label}` is {m.group(1) if m else 'absent'}, want {want}")
    m = re.search(r"of which linked: (\d+)", r.stdout)
    if not m or int(m.group(1)) != EXPECT_LINKED:
        fail("docs", f"linked is {m.group(1) if m else 'absent'}, want {EXPECT_LINKED}")
    if len(failures) == n0:
        print(f"[docs] PASS: {len(EXPECT_FAILED)} fixture block(s) fail for the expected reasons")


def empty_leg():
    n0 = len(failures)
    r = snippets(HERE / "empty_fixture.md")
    if r.returncode != 1 or "NO ASSEMBLY BLOCK EXAMINED" not in r.stdout:
        fail("empty", f"exit {r.returncode}, want 1 with the empty-population message")
    if len(failures) == n0:
        print("[empty] PASS: a doc with no assembly block fails")


def shim_leg():
    n0 = len(failures)
    real = subprocess.run(["sh", "-c", "command -v od65"], capture_output=True,
                          text=True).stdout.strip()
    if not real:
        fail("shim", "od65 not on PATH")
        return
    with tempfile.TemporaryDirectory() as td:
        obj = Path(td) / "lib_version_gated.o"
        subprocess.run(["ca65", "--cpu", "6502", "-I", str(ROOT / "src"), "-o", str(obj),
                        str(ROOT / "src" / "lib_version.s")], check=True)
        log = Path(td) / "injected.log"

        def names(target):
            log.write_text("")
            env = dict(os.environ, OD65_REAL=real, OD65_TARGET=target,
                       OD65_MODE="count", OD65_LOG=str(log))
            r = subprocess.run([sys.executable, str(HERE / "shimbin" / "od65"),
                                "--dump-exports", str(obj)], env=env,
                               capture_output=True, text=True, check=True)
            return r.stdout.count("Name:"), len(log.read_text().splitlines())

        hit, miss = names(obj.name), names("no_such_object.o")
    if miss[0] < 1 or miss[1] != 0:
        fail("shim", f"untargeted object: {miss[0]} names, {miss[1]} log line(s); want >0, 0")
    if hit != (miss[0] - 1, 1):
        fail("shim", f"targeted object: (names, log lines) = {hit}, want {(miss[0] - 1, 1)}")
    if len(failures) == n0:
        print(f"[shim] PASS: one of {miss[0]} export names dropped and logged")


def names_leg():
    n0 = len(failures)
    driver = (HERE / "run_od65_fault.sh").read_text()
    checker = (ROOT / "tools" / "check_archives.py").read_text()
    named = set(re.findall(r"\blib_version\w*\.o\b", driver))
    built = {"lib_version" + s for s in re.findall(r'obj \+ "(_\w+\.o)"', checker)}
    want = {"lib_version_gated.o", "lib_version_ungated.o"}
    if not want <= built:
        fail("names", f"check_archives.py no longer assembles {sorted(want - built)}")
    if not want <= named:
        fail("names", f"run_od65_fault.sh does not document {sorted(want - named)}")
    if len(failures) == n0:
        print(f"[names] PASS: driver documents {sorted(want)}")


#: A stand-in `check-archives`: dumps one object through whatever od65 is on
#: PATH. STUB_LINE is what it prints, and it goes red, when a name is missing
#: or the dump fails; STUB_GREEN keeps it green; STUB_OTHER turns it red with
#: that line whatever the dump said.
STUB_MAKEFILE = """check-archives:
\t@if od65 --dump-exports lib_version_gated.o > dump && \\
\t   test `grep -c 'Name:' dump` -eq `awk '/Count:/ {print $$2}' dump`; \\
\tthen :; elif test -z "$(STUB_GREEN)"; then echo "$(STUB_LINE)"; exit 1; fi
\t@if test -n "$(STUB_OTHER)"; then echo "$(STUB_OTHER)"; exit 1; fi
"""

#: What check_archives.py prints for each (mode, arm) of the gated-surface leg.
_GATE = "  GATE FAIL [lib_version]: "
SHORT_GATED = _GATE + "gated extraction dropped names vs Count"
SHORT_UNGATED = _GATE + "extraction dropped names vs Count"
UNREAD_GATED = _GATE + "gated dump unreadable"
UNREAD_UNGATED = _GATE + "ungated dump unreadable"
OTHER_RED = "  ABI FAIL: baseline unreadable"


def driver_leg():
    """run_od65_fault.sh's verdict, without a full check-archives run."""
    n0 = len(failures)
    with tempfile.TemporaryDirectory() as td:
        neg = Path(td) / "tools" / "negative"
        shutil.copytree(HERE / "shimbin", neg / "shimbin")
        shutil.copy2(HERE / "run_od65_fault.sh", neg)
        subprocess.run(["ca65", "--cpu", "6502", "-I", str(ROOT / "src"), "-o",
                        str(Path(td) / "lib_version_gated.o"),
                        str(ROOT / "src" / "lib_version.s")], check=True)
        obj = "lib_version_gated.o"
        ung = "lib_version_ungated.o"
        shutil.copy2(Path(td) / obj, Path(td) / ung)
        # desc, target, mode, the stub's variables, the driver's exit status
        for desc, target, mode, stub, want in (
                ("short dump, gated leg red", obj, "count",
                 {"STUB_LINE": SHORT_GATED}, 0),
                ("unreadable dump, gated leg red", obj, "unread",
                 {"STUB_LINE": UNREAD_GATED}, 0),
                ("short dump, ungated leg red", ung, "count",
                 {"STUB_LINE": SHORT_UNGATED, "OBJ": ung}, 0),
                ("unreadable dump, ungated leg red", ung, "unread",
                 {"STUB_LINE": UNREAD_UNGATED, "OBJ": ung}, 0),
                ("stale object name", "lib_version_stale.o", "count",
                 {"STUB_LINE": SHORT_GATED}, 1),
                ("fault injected, check green", obj, "count",
                 {"STUB_GREEN": "1"}, 1),
                ("red for another reason only", obj, "count",
                 {"STUB_GREEN": "1", "STUB_OTHER": OTHER_RED}, 1),
                ("red on the other arm's message", obj, "count",
                 {"STUB_LINE": SHORT_UNGATED}, 1),
                ("red on the other mode's message", obj, "count",
                 {"STUB_LINE": UNREAD_GATED}, 1)):
            stub = dict(stub)
            dumped = stub.pop("OBJ", obj)
            (Path(td) / "Makefile").write_text(
                STUB_MAKEFILE.replace("lib_version_gated.o", dumped))
            env = dict(os.environ, STUB_LINE="", STUB_GREEN="", STUB_OTHER="")
            env.update(stub)
            for k in ("MAKEFLAGS", "MFLAGS", "MAKELEVEL"):
                env.pop(k, None)
            r = subprocess.run(["sh", str(neg / "run_od65_fault.sh"), target, mode,
                                str(Path(td) / "out.log")], env=env,
                               capture_output=True, text=True)
            if r.returncode != want:
                fail("driver", f"{desc}: exit {r.returncode}, want {want}: "
                     f"{(r.stdout + r.stderr).strip()[-200:]}")
    if len(failures) == n0:
        print("[driver] PASS: passes only when a fault was injected and the "
              "gated-surface leg failed for it")


#: Run a checker's main() with one of its input paths swapped for a copy.
RUN_REDIRECTED = """import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import check_release_state as c
setattr(c, sys.argv[2], Path(sys.argv[3]))
sys.exit(c.main())
"""


def survivors_leg():
    """Planted defects that once passed check-release-state / check-docs. Each
    runs on a mutated copy and on a faithful one, so only the mutation can
    explain the finding."""
    n0 = len(failures)
    version = (ROOT / "VERSION").read_text().strip()
    # The checker's own test: the release tarball ships this leg, and without
    # this tree's own git it skips the tag half, so that finding cannot appear.
    sys.path.insert(0, str(ROOT / "tools"))
    import check_release_state as crs
    try:
        crs._require_own_repo()
        no_tag = ["`## [0.0.1]` has no tag"]
    except crs.NoGitRepo:
        no_tag = []

    def run(cmd):
        return subprocess.run([sys.executable, *cmd], capture_output=True,
                              text=True, cwd=ROOT)

    # Inside the tree: check_release_state prints paths relative to it.
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as td:
        for desc, attr, path, pattern, repl, wants in (
                ("equate written as an expression", "LIB_VERSION",
                 ROOT / "src" / "lib_version.s",
                 r"(?m)^(LIB_NISTCURVES_VERSION_PATCH = \d+)", r"\1 + 1",
                 ["[equates] LIB_NISTCURVES_VERSION_PATCH"]),
                ("release section body moved", "CHANGELOG",
                 ROOT / "CHANGELOG.md",
                 r"(?m)^(## \[" + re.escape(version) + r"\].*\n)",
                 "\\1\n## [0.0.1] - 2000-01-01\n",
                 [f"`## [{version}]` section is empty", *no_tag]),
                ("release section left with a subheading only", "CHANGELOG",
                 ROOT / "CHANGELOG.md",
                 r"(?ms)^(## \[" + re.escape(version) + r"\][^\n]*\n).*?(?=^## \[)",
                 "\\1\n### Documentation\n\n",
                 [f"`## [{version}]` section is empty"]),
                ("body under an unbracketed heading", "CHANGELOG",
                 ROOT / "CHANGELOG.md",
                 r"(?m)^(## \[" + re.escape(version) + r"\].*\n)",
                 "\\1\n## 0.16.9\n",
                 ["`## 0.16.9` is not"])):
            copy = Path(td) / path.name
            for mutated in (False, True):
                text, n = path.read_text(), 1
                if mutated:
                    text, n = re.subn(pattern, repl, text)
                copy.write_text(text)
                r = run(["-c", RUN_REDIRECTED, str(ROOT / "tools"), attr,
                         str(copy)])
                seen = [w for w in wants if w in r.stdout]
                if n != 1:
                    fail("survivors", f"{desc}: mutation applied {n} times")
                elif seen != (wants if mutated else []) or (
                        mutated and r.returncode != 1):
                    fail("survivors", f"{desc} (mutated={mutated}): exit "
                         f"{r.returncode}, saw {seen}: {r.stdout[-300:]}")

        lib = Path(td) / "lib"
        shutil.copytree(ROOT / "build" / "lib", lib,
                        ignore=shutil.ignore_patterns("*.a"))
        for mutated in (False, True):
            if mutated:
                with open(lib / "cfg" / "nistcurves-example.cfg", "a") as fh:
                    fh.write("# see src/fp256.s#L206\n")
            r = run([str(ROOT / "tools" / "check_shipped_citations.py"),
                     str(lib)])
            if r.returncode != int(mutated) or ("`#L206`" in r.stdout) != mutated:
                fail("survivors", f"#L citation (mutated={mutated}): exit "
                     f"{r.returncode}: {r.stdout[-300:]}")
    if len(failures) == n0:
        print("[survivors] PASS: expression equate, moved, subheading-only and "
              "unbracketed release bodies and #L citation are each reported")


def archmut_leg():
    """Planted defects that check-archives once passed, fed to the one leg
    that owns each. Each runs twice: clean input records nothing, planted
    input records the expected failure."""
    n0 = len(failures)
    sys.path.insert(0, str(ROOT / "tools"))
    import check_archives as ca

    def expect(desc, clean, planted, want):
        with contextlib.redirect_stdout(io.StringIO()):
            c, p = [], []
            clean(c)
            planted(p)
        if any(want in f for f in c):
            fail("archmut", f"{desc}: clean input already says {want!r}: {c}")
        if not any(want in f for f in p):
            fail("archmut", f"{desc}: planted input not caught: {p}")

    old_cwd = os.getcwd()
    try:
        os.chdir(ROOT)
        # An extra member nothing imports (comb anchor RAM in a verify set).
        archives = ca.parse_makefile_archives()
        name = "nistcurves-p256-verify.a"
        extra = dict(archives, **{name: archives[name] + ["data_p256_limlee"]})
        expect("excluded member",
               lambda f: ca.archive_contract_check(f, archives, name),
               lambda f: ca.archive_contract_check(f, extra, name),
               "documented to exclude")

        # A member-exclusion table that examines nothing, or names a phantom.
        real_table = ca.RESTRICTED_TUS
        for desc, table, want in (
                ("empty exclusion table", {}, "table is empty"),
                ("phantom archive", {**real_table, ("inv256",): (
                    *real_table[("inv256", "data_p256_invref")],
                    "nistcurves-phantom.a")}, "nistcurves-phantom.a"),
                ("phantom TU", {**real_table, ("no_such_tu",): (name,)},
                 "no_such_tu, which no archive")):
            def tabled(f, table=table):
                ca.RESTRICTED_TUS = table
                try:
                    ca.archive_contract_check(f, archives, name)
                finally:
                    ca.RESTRICTED_TUS = real_table

            expect(desc, lambda f: ca.archive_contract_check(f, archives, name),
                   tabled, want)

        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            # A forbidden export behind a comment the item parse cannot read.
            planted = td / "planted.s"
            planted.write_text(
                ".feature c_comments\n"
                ".export /* 8.0 bit */ LIB_SHARED_PRIMITIVES_SQTAB:abs\n")
            real = ca.source_scan_population

            def with_planted(a):
                files, unresolved = real(a)
                return files + [planted], unresolved

            def scan_planted(f):
                ca.source_scan_population = with_planted
                try:
                    ca.forbidden_export_source_scan(f, archives)
                finally:
                    ca.source_scan_population = real

            for want in (".feature c_comments", ".export /* 8.0 bit */"):
                expect(f"unreadable export ({want})",
                       lambda f: ca.forbidden_export_source_scan(f, archives),
                       scan_planted, want)

            # The same export through ca65's short macro spelling.
            planted.write_text(".mac LEAKX m\n  .export m:abs\n.endmac\n"
                               "LEAKX LIB_SHARED_PRIMITIVES_SQTAB\n")
            expect("export through .mac",
                   lambda f: ca.forbidden_export_source_scan(f, archives),
                   scan_planted, "exports ['LIB_SHARED_PRIMITIVES_SQTAB']")

            # A §1 equate gated on a consumer deferral switch.
            shutil.copytree(ROOT / "src", td / "src")
            lv = td / "src" / "lib_version.s"
            line = b".export LIB_NISTCURVES_ABI_VERSION:abs"
            body = lv.read_bytes()
            if body.count(line) != 1:
                fail("archmut", "lib_version.s: ABI export line not found once")
            lv.write_bytes(body.replace(
                line, b".ifndef SHARED_SQTAB_INIT\n" + line + b"\n.endif"))

            # A manifest export gated on one deferral switch without its pair.
            lm = td / "src" / "lib_manifest.s"
            line = b".export LIB_NISTCURVES_SHARED_CONSUMES:abs"
            body = lm.read_bytes()
            if body.count(line) != 1:
                fail("archmut", "lib_manifest.s: CONSUMES export line not "
                                "found once")
            lm.write_bytes(body.replace(
                line, b".if .not (.defined(SHARED_SQTAB_INIT) .and "
                      b"(.not .defined(SHARED_REU_MUL_INIT)))\n" + line
                      + b"\n.endif"))

            def identity_planted(f):
                os.chdir(td)
                try:
                    ca.version_identity_check(f)
                finally:
                    os.chdir(ROOT)

            expect("gated version equate", ca.version_identity_check,
                   identity_planted, "LIB_NISTCURVES_ABI_VERSION = not exported")
            expect("gated manifest export", ca.version_identity_check,
                   identity_planted,
                   "LIB_NISTCURVES_SHARED_CONSUMES = not exported")
    finally:
        os.chdir(old_cwd)
    if len(failures) == n0:
        print("[archmut] PASS: excluded member, unreadable and .mac exports, "
              "bad exclusion tables, gated version equate and gated manifest "
              "export are each caught")


def coldreach_leg():
    """measured_cold's reach scan, over copies of the nistcurves.a objects with
    one member reassembled from a planted source. Every case asserts the whole
    intrusion list, addresses masked."""
    n0 = len(failures)
    sys.path.insert(0, str(ROOT / "tools"))
    import check_archives as ca

    mods = ca.parse_makefile_archives()["nistcurves.a"]
    real_build = ca.BUILD
    comb, core = "points256_comb", "points384_core"
    entry, local = "ec_precompute_256", "@cmp_tloop"
    cold = f"(cold, in {comb}.o)"
    try:
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            for m in mods:
                shutil.copy(real_build / (m + ".o"), td / (m + ".o"))
            ca.BUILD = td

            def plant(member, text):
                src = td / (member + ".planted.s")
                src.write_text((ROOT / "src" / (member + ".s")).read_text()
                               + "\n" + text)
                r = subprocess.run(
                    ["ca65", "--cpu", "6502", "-g", "-I", str(ROOT / "src"),
                     "-o", str(td / (member + ".o")), str(src)],
                    capture_output=True, text=True)
                if r.returncode:
                    raise RuntimeError(f"planted {member}.s does not assemble: "
                                       f"{r.stderr}")

            def case(desc, member, text, want):
                try:
                    if member:
                        plant(member, text)
                    got = [re.sub(r"\$[0-9A-F]{4}", "$----", i)
                           for i in ca.measured_cold(mods)[1]]
                    if sorted(got) != sorted(want):
                        fail("coldreach", f"{desc}: want {want}, got {got}")
                finally:
                    if member:
                        shutil.copy(real_build / (member + ".o"),
                                    td / (member + ".o"))

            case("unplanted copies", None, "", [])
            labels = ca.link_members(mods)[0]
            span = ca.COLD_LABEL_SPANS[comb]
            if not (labels[span[0]] < labels.get(local, -1) < labels[span[1]]):
                fail("coldreach", f"{local} is not a label inside the {comb} "
                                  f"cold span; the fixture needs another one")
                return
            off = labels[local] - labels[entry]

            jsr_entry = f"{core}.o $---- jsr {entry} {cold}"
            imports = f"{core}.o imports {entry} {cold}"
            case("another member calls a cold entry", core,
                 f".import {entry}\n        jsr {entry}\n",
                 [jsr_entry, imports])
            case("same member jumps onto a cold cheap local", comb,
                 f"        jmp {entry}+{off}\n",
                 [f"{comb}.o $---- jmp {local} {cold}"])
            case("another member calls entry+N onto a cheap local", core,
                 f".import {entry}\n        jsr {entry}+{off}\n",
                 [imports])

            # Data bytes spelling `jsr <address>`, with no import. The address
            # is read from a link that already holds three planted bytes.
            def data(addr):
                return f"        .byte $20, {addr & 0xFF}, {addr >> 8}\n"

            plant(core, data(0))
            placed = ca.link_members(mods)[0]
            # Control: aimed at the exported entry the same bytes are reported,
            # so the scan does read them.
            case("data bytes aimed at a cold entry", core,
                 data(placed[entry]), [jsr_entry])
            case("data bytes aimed at another member's cheap local", core,
                 data(placed[local]), [])

            # The same bytes once a non-@ label names that address too: the
            # hit is kept. The alias adds no bytes, so the address holds.
            alias = "coldreach_alias"
            plant(comb, f"{alias} := {entry}+{off}\n")
            try:
                case("data bytes aimed at a cheap local with a second name",
                     core, data(placed[local]),
                     [f"{core}.o $---- jsr {alias} {cold}"])
            finally:
                shutil.copy(real_build / (comb + ".o"), td / (comb + ".o"))
    finally:
        ca.BUILD = real_build
    if len(failures) == n0:
        print("[coldreach] PASS: a call to a cold entry, a jump onto a cold "
              "cheap local and a call to entry+N are reported; data bytes "
              "aimed at another member's cheap local are not, unless a non-@ "
              "label names that address too")


def main():
    legs = (docs_leg, empty_leg, shim_leg, names_leg, driver_leg,
            survivors_leg, archmut_leg, coldreach_leg)
    for leg in legs:
        leg()
    if failures:
        print("\nNEGATIVE FIXTURES: FAIL")
        for f in failures:
            print(f"  {f}")
        return 1
    print(f"\nNEGATIVE FIXTURES: PASS ({len(legs)} legs)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
