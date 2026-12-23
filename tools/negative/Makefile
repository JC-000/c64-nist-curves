# Negative fixtures with asserted outcomes. Opt-in:
#   make -C tools/negative check        (fast: fixtures and the od65 shim)
#   make -C tools/negative check-od65   (slow: two full check-archives runs,
#                                        each of which must go red)
PYTHON ?= python3

.PHONY: check check-od65
check:
	$(MAKE) -C ../.. BUILD_DIR=build lib lib-p256-verify
	$(PYTHON) check_negative.py

check-od65:
	sh run_od65_fault.sh lib_version_gated.o unread od65_gated.log
	sh run_od65_fault.sh lib_version_ungated.o count od65_ungated.log
	rm -f od65_gated.log od65_ungated.log
