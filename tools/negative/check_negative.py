#!/usr/bin/env python3
"""Run the checked-in negative fixtures and assert each expected outcome.

A checker that stops failing its fixture, or a fixture that drifts from the
checker, turns this red. `make -C tools/negative check` builds the library
archive first.

Legs
----
docs   -- check_doc_snippets.py over doc_fixture.md: exit 1, the exact reason
          per failing block, and the summary counts.
empty  -- over empty_fixture.md: fails for having no assembly block.
shim   -- shimbin/od65 drops one export name from the object it is aimed at,
          logs that it did, and leaves every other object alone.
names  -- the object names run_od65_fault.sh documents are the ones
          check_archives.py assembles.
driver -- run_od65_fault.sh over a stub check-archives: exit 0 only when a
          fault was injected and the check went red.
"""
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
    (15, "fence is never closed"),
]
EXPECT_COUNTS = {"assembled OK": 3, "FAILED": len(EXPECT_FAILED),
                 "untagged (FAIL)": 1, "bad marker(FAIL)": 1, "opted out": 1}
EXPECT_LINKED = 2            # blocks 1 and 11; 7 declares an external

failures: list[str] = []


def fail(leg, msg):
    failures.append(f"[{leg}] {msg}")


def snippets(doc):
    return subprocess.run(
        [sys.executable, str(ROOT / "tools" / "check_doc_snippets.py"),
         "--doc", str(doc)], capture_output=True, text=True, cwd=ROOT)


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
#: PATH and goes red when a name is missing -- unless STUB_GREEN is set.
STUB_MAKEFILE = """check-archives:
\tod65 --dump-exports lib_version_gated.o > dump
\ttest -n "$(STUB_GREEN)" || test `grep -c 'Name:' dump` -eq `awk '/Count:/ {print $$2}' dump`
"""


def driver_leg():
    """run_od65_fault.sh's verdict, without a full check-archives run."""
    n0 = len(failures)
    with tempfile.TemporaryDirectory() as td:
        neg = Path(td) / "tools" / "negative"
        shutil.copytree(HERE / "shimbin", neg / "shimbin")
        shutil.copy2(HERE / "run_od65_fault.sh", neg)
        (Path(td) / "Makefile").write_text(STUB_MAKEFILE)
        subprocess.run(["ca65", "--cpu", "6502", "-I", str(ROOT / "src"), "-o",
                        str(Path(td) / "lib_version_gated.o"),
                        str(ROOT / "src" / "lib_version.s")], check=True)
        for desc, target, green, want in (
                ("fault injected, check red", "lib_version_gated.o", "", 0),
                ("stale object name", "lib_version_stale.o", "", 1),
                ("fault injected, check green", "lib_version_gated.o", "1", 1)):
            env = dict(os.environ, STUB_GREEN=green)
            for k in ("MAKEFLAGS", "MFLAGS", "MAKELEVEL"):
                env.pop(k, None)
            r = subprocess.run(["sh", str(neg / "run_od65_fault.sh"), target, "count",
                                str(Path(td) / "out.log")], env=env,
                               capture_output=True, text=True)
            if r.returncode != want:
                fail("driver", f"{desc}: exit {r.returncode}, want {want}: "
                     f"{(r.stdout + r.stderr).strip()[-200:]}")
    if len(failures) == n0:
        print("[driver] PASS: red only when a fault was injected and the check failed")


def main():
    for leg in (docs_leg, empty_leg, shim_leg, names_leg, driver_leg):
        leg()
    if failures:
        print("\nNEGATIVE FIXTURES: FAIL")
        for f in failures:
            print(f"  {f}")
        return 1
    print("\nNEGATIVE FIXTURES: PASS (5 legs)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
