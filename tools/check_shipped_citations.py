#!/usr/bin/env python3
"""Fail on line-number citations in the text files `make lib` ships.

The header and example cfg under build/lib/ are what consumers read and copy.
Their comments pointed at `src/<file>:<line>` and "(lines N, M, ...)", and
those numbers went stale without any local edit to the shipped file: issue
#192's review found citations past the end of a 145-line file, guards cited
in the wrong file, and a verbatim-from-upstream include whose numbers drift
with every upstream bump. Cite by file and label instead; labels move with
the code.

Scans every non-archive file under build/lib (the shipped copies, so a new
shipped file is covered without editing this script). Fails closed if that
population is empty or lacks a file the Makefile is known to ship.

usage: check_shipped_citations.py [lib_dir]   (default: build/lib)
"""
import os
import re
import sys

# `foo.s:12`, `src/bar.inc:86-88`, `x.cfg:3,5`, `Makefile:816`, `fp256.S:12`,
# `` `fp256.s`:206 ``, `fp256.s: 12`, `fp256.s(206)`, and a number wrapped
# onto the next comment line after the colon.
FILE_LINE = re.compile(
    r"(?:\b[\w./-]+\.[A-Za-z][A-Za-z0-9]{0,3}|\bMakefile)`?"
    r"(?::(?:\s|[;#])*|\()\d+")
# "line 85", "lines 85, 140", "(lines 76, 196 ...)" -- also when the number
# wraps onto the next comment line ("lines\n; 76, ...", "lines\n    # 76").
LINE_WORD = re.compile(r"\blines?(?:\s|[;#])+\d+", re.IGNORECASE)
# The permalink spelling, `src/fp256.s#L206`, `...?plain=1#L206-L210`.
# Known limits: it also flags an immediate such as `lda #L1`; no pattern sees
# `file.s:L206`, `file.s L206`, `file.s#206` or `line ~206`.
LINE_ANCHOR = re.compile(r"#L\d+")
PATTERNS = (FILE_LINE, LINE_WORD, LINE_ANCHOR)

# One match each, and none: a pattern that rots would otherwise pass silently.
CONTROLS = ("src/fp256.s:206", "fp256.s(206)", "see lines\n; 76",
            "src/fp256.s#L206", "fp256.s?plain=1#L206")
ANTI_CONTROLS = ("src/fp256.s `fp_mul`", "#LIB_NISTCURVES", "lda #<label")

# Known members of the shipped set; their absence means the scan is looking
# at the wrong directory or `make lib` stopped shipping them.
EXPECTED = {"nistcurves.inc", "nistcurves_sqtab_base.inc",
            "nistcurves-example.cfg"}


def shipped_files(lib_dir):
    out = []
    for dirpath, _dirs, files in os.walk(lib_dir):
        for f in files:
            if f.endswith(".a"):
                continue
            out.append(os.path.join(dirpath, f))
    return sorted(out)


def main():
    lib_dir = sys.argv[1] if len(sys.argv) > 1 else "build/lib"
    failures = []
    for sample in CONTROLS:
        if not any(rx.search(sample) for rx in PATTERNS):
            failures.append(f"self-test: citation {sample!r} is not seen")
    for sample in ANTI_CONTROLS:
        if any(rx.search(sample) for rx in PATTERNS):
            failures.append(f"self-test: non-citation {sample!r} is flagged")
    files = shipped_files(lib_dir)
    names = {os.path.basename(p) for p in files}
    if not files:
        failures.append(f"{lib_dir}: no shipped text files found "
                        "(run `make lib` first)")
    missing = EXPECTED - names
    if missing:
        failures.append(f"{lib_dir}: expected shipped file(s) missing: "
                        f"{', '.join(sorted(missing))}")
    hits = 0
    for path in files:
        try:
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
        except UnicodeDecodeError as e:
            failures.append(f"{path}: not UTF-8 text ({e.reason}); a "
                            "non-text file in the shipped set is itself wrong")
            continue
        for rx in PATTERNS:
            for m in rx.finditer(text):
                hits += 1
                n = text.count("\n", 0, m.start()) + 1
                cite = " ".join(m.group(0).split())
                failures.append(f"{path}:{n}: line-number citation "
                                f"`{cite}` -- cite by file and label instead")
    print(f"shipped-citation check: {len(files)} file(s) scanned "
          f"({', '.join(sorted(names))}), {hits} citation(s) found")
    if failures:
        for f in failures:
            print(f"  FAIL {f}")
        print("SHIPPED CITATIONS CHECK: FAIL")
        return 1
    print("SHIPPED CITATIONS CHECK: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
