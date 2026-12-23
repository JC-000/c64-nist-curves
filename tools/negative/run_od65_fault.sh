#!/bin/sh
# Negative-test driver for issue #142.
#
# Runs `make check-archives` with a fault-injecting od65 on PATH, so the
# sentinel branches in od65_export_names() / od65_export_records() -- the
# COUNT_MISMATCH and unreadable-dump paths that no real input produces -- can
# be observed firing.
#
#   usage: tools/negative/run_od65_fault.sh <object-basename> <count|unread> <outfile>
#
#   <object-basename>  e.g. lib_version_ungated.o  (the ungated arm of the
#                      gated-surface leg) or lib_version_gated.o (the gated
#                      arm). Plain lib_version.o is NOT the gated arm: other
#                      legs read it.
#                      Objects under a build/ directory are passed through
#                      untouched unless OD65_ALLOW_BUILD is set, so the shim
#                      hits only the leg's own scratch assembly.
#   count              delete one `Name:` line, leaving od65's own Count
#                      record intact  -> COUNT_MISMATCH
#   unread             exit 1 with no output                 -> None
#
# Exit status: 0 only if a fault was injected AND check-archives went red.
# 1 if nothing was injected (stale object name) or the check stayed green.
#
# Observed results are recorded in the issue #142 audit table.
set -e
DIR=$(cd "$(dirname "$0")" && pwd)
OD65_REAL=$(command -v od65)
export OD65_REAL
OD65_TARGET="$1"
OD65_MODE="$2"
OD65_LOG=$(mktemp)
export OD65_TARGET OD65_MODE OD65_LOG
PATH="$DIR/shimbin:$PATH"
export PATH
set +e
make -C "$DIR/../.." check-archives > "$3" 2>&1
rc=$?
n=$(($(wc -l < "$OD65_LOG")))
rm -f "$OD65_LOG"
echo "rc=$rc injected=$n"
if [ "$n" -eq 0 ]; then
    echo "error: no fault injected -- $1 ($2) was never dumped, so this run tested nothing" >&2
    exit 1
fi
if [ "$rc" -eq 0 ]; then
    echo "error: check-archives stayed green with $n fault(s) injected" >&2
    exit 1
fi
