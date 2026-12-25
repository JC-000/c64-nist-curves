#!/usr/bin/env python3
"""debug_u64_hang.py -- diagnose hangs in U64 monolithic trampoline benching.

Usage:
    U64_HOST=<ip> python3 tools/debug_u64_hang.py <routine label>

Exit status: 0 the routine finished within the capture window; 1 it did not
(hung, or still running: raise --capture-seconds) or nothing was captured;
2 the run could not start.

--skip-reboot needs the previous run to have finished ($02A8 == $42); after a
NOT DONE run, reboot.

The histogram is of bus addresses on CPU cycles.  The stream has no opcode
fetch marker, so operand reads and writes are counted with fetches, and above
1 MHz it is a 1-in-N sample.
"""
from __future__ import annotations

import argparse
import os
import socket
import sys
import time
from collections import Counter

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, PROJECT_ROOT)
sys.path.insert(0, os.path.join(PROJECT_ROOT, "tools"))

from bench_u64_common import (
    Ultimate64Client, Ultimate64Transport, probe_u64,
    set_turbo_mhz, set_reu, snapshot_state, restore_state,
    Labels,
    reboot_and_prepare, park_main_loop, hijack_main_loop,
    build_sweep_trampoline, TRAMPOLINE_ADDR, DONE_SENTINEL_ADDR,
    DONE_SENTINEL_VAL,
    set_ptr, write_le, install_shim,
    acquire_device_lock_or_exit, resolve_sweep_speeds,
)
from diag_verify384_turbo import (  # noqa: E402
    require_host, check_skip_reboot_preconditions,
)

from c64_test_harness.backends.u64_debug_capture import DebugCapture
from c64_test_harness.backends.ultimate64_helpers import (
    set_debug_stream_mode, get_debug_stream_mode, DEBUG_MODE_6510,
)

PRG_PATH = os.path.join(PROJECT_ROOT, "build", "nist-curves.prg")
LABELS_PATH = os.path.join(PROJECT_ROOT, "build", "labels.txt")

OPERAND_A = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296
OPERAND_B = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5


def _local_ip(host):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((host, 80))
        return s.getsockname()[0]
    finally:
        s.close()


def setup_field_ab(transport, labels):
    write_le(transport, labels["fp_tmp1"], OPERAND_A, 32)
    write_le(transport, labels["fp_tmp2"], OPERAND_B, 32)
    set_ptr(transport, labels["fp_src1"], labels["fp_tmp1"])
    set_ptr(transport, labels["fp_src2"], labels["fp_tmp2"])
    set_ptr(transport, labels["fp_dst"], labels["fp_tmp3"])


def load_symbol_map(labels_path):
    syms = []
    with open(labels_path) as f:
        for line in f:
            parts = line.split()
            if len(parts) >= 3 and parts[0] == "al":
                try:
                    addr = int(parts[1].split(":")[1], 16)
                except Exception:
                    continue
                name = parts[2].lstrip(".")
                syms.append((addr, name))
    syms.sort()
    return syms


def nearest_symbol(syms, addr):
    import bisect
    idx = bisect.bisect_right(syms, (addr, "\xff\xff")) - 1
    if idx < 0:
        return None, 0
    sym_addr, sym_name = syms[idx]
    return sym_name, addr - sym_addr


# Partition of the whole address space, for the standalone PRG's memory map
# (sqtab at its default base; BASIC banked out by main.s).
REGIONS = (
    ("zero page", 0x0000, 0x00FF),
    ("stack", 0x0100, 0x01FF),
    ("low RAM", 0x0200, 0x07FF),
    ("prg area", 0x0800, 0x9BFF),
    ("sqtab", 0x9C00, 0x9FFF),
    ("RAM, BASIC off", 0xA000, 0xBFFF),
    ("trampoline", 0xC000, 0xC0FF),
    ("free RAM", 0xC100, 0xCFFF),
    ("I/O", 0xD000, 0xDFFF),
    ("KERNAL ROM", 0xE000, 0xFFFF),
)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("routine")
    ap.add_argument("--loops", type=int, default=100)
    ap.add_argument("--capture-seconds", type=float, default=2.0)
    ap.add_argument("--mhz", type=int, default=8)
    ap.add_argument("--init-timeout", type=float, default=360.0)
    ap.add_argument("--skip-reboot", action="store_true",
                    help="Skip reboot (PRG initialized and the previous "
                         "run finished)")
    args = ap.parse_args()

    host = require_host()
    password = os.environ.get("U64_PASSWORD")

    print(f"Loading PRG: {PRG_PATH}")
    with open(PRG_PATH, "rb") as f:
        prg_data = f.read()

    labels = Labels.from_file(LABELS_PATH)
    syms = load_symbol_map(LABELS_PATH)

    pr = probe_u64(host, password=password)
    if not pr.reachable:
        print(f"FATAL: U64 unreachable: {pr}")
        sys.exit(2)

    local = _local_ip(host)
    print(f"  local IP: {local}")

    rc = 1
    lock = acquire_device_lock_or_exit(host)
    transport = None
    try:
        client = Ultimate64Client(host=host, password=password, timeout=60.0)
        transport = Ultimate64Transport(host=host, password=password, client=client)
        try:
            resolve_sweep_speeds(client, [args.mhz])
        except ValueError as e:
            print(f"ERROR: {e}")
            sys.exit(2)

        orig_state = snapshot_state(client)
        try:
            if not args.skip_reboot:
                ok = reboot_and_prepare(client, transport, prg_data, args.mhz,
                                        init_timeout=args.init_timeout)
                if not ok:
                    print("FATAL: init sentinel not observed")
                    sys.exit(2)
            else:
                why = check_skip_reboot_preconditions(transport, labels)
                if why:
                    print(f"FATAL: --skip-reboot refused: {why}")
                    sys.exit(2)
                install_shim(transport)
                set_turbo_mhz(client, args.mhz)
                time.sleep(0.5)

            set_ptr(transport, labels["fp_misc"], labels["ec_p256"])
            main_loop = labels["main_loop"]
            park_main_loop(transport, main_loop)

            setup_field_ab(transport, labels)

            routine_addr = labels[args.routine]
            print(f"  routine {args.routine} @ ${routine_addr:04x}")

            code = build_sweep_trampoline(
                routine_addr, args.loops,
                bench_ticks_addr=labels["bench_ticks"],
                vic_blank_addr=labels["vic_blank"],
                vic_unblank_addr=labels["vic_unblank"],
                main_loop_addr=main_loop,
                bench_start_addr=labels["bench_start"],
                bench_stop_addr=labels["bench_stop"])
            transport.write_memory(TRAMPOLINE_ADDR, code)
            transport.write_memory(DONE_SENTINEL_ADDR, bytes([0x00]))

            # Read first: a mode we cannot read is one we cannot restore.
            prior_mode = get_debug_stream_mode(client)
            try:
                set_debug_stream_mode(client, DEBUG_MODE_6510)
                cap = DebugCapture(port=11002)
                cap.start()
                try:
                    client.stream_debug_start(f"{local}:11002")
                    time.sleep(0.05)
                    hijack_main_loop(transport, main_loop, TRAMPOLINE_ADDR)
                    try:
                        transport.resume()
                    except Exception:
                        pass
                    time.sleep(args.capture_seconds)
                finally:
                    try:
                        client.stream_debug_stop()
                    except Exception as e:
                        print(f"  WARN: stream_debug_stop failed: {e}")
                    time.sleep(0.2)
                    result = cap.stop()
            finally:
                try:
                    set_debug_stream_mode(client, prior_mode)
                except Exception as e:
                    print(f"  WARN: Debug Stream Mode not restored to "
                          f"{prior_mode!r}: {e}")

            park_main_loop(transport, main_loop)

            done = transport.read_memory(DONE_SENTINEL_ADDR, 1)[0]
            print(f"  done sentinel = ${done:02x}")
            print(f"  capture: cycles={result.total_cycles} "
                  f"packets={result.packets_received} "
                  f"dropped={result.packets_dropped} "
                  f"dur={result.duration_seconds:.2f}s")

            if done != DONE_SENTINEL_VAL:
                print("  NOT DONE: routine did not finish within the capture "
                      "window")

            cpu_trace = [c for c in result.trace if c.is_cpu]
            print(f"  CPU cycles: {len(cpu_trace)}")
            if not cpu_trace:
                print("NO CPU CYCLES CAPTURED")
            else:
                print_report(cpu_trace, syms)
                if done == DONE_SENTINEL_VAL:
                    rc = 0

        finally:
            try:
                restore_state(client, orig_state)
            except Exception as e:
                print(f"WARN: restore_state failed: {e}")
    finally:
        if transport is not None:
            try:
                transport.close()
            except Exception:
                pass
        lock.release()
    sys.exit(rc)


def print_report(cpu_trace, syms):
    addr_counter = Counter()
    irq_asserted = 0
    for c in cpu_trace:
        addr_counter[c.address] += 1
        if c.irq:
            irq_asserted += 1

    total_cpu = len(cpu_trace)
    print(f"\n  IRQ# asserted: {irq_asserted} / {total_cpu} "
          f"({100.0 * irq_asserted / total_cpu:.2f}%)")

    print("\n  Top 30 bus addresses (fetches, operand reads and writes):")
    print(f"    {'addr':>6}  {'count':>8}  symbol+offset")
    for addr, cnt in addr_counter.most_common(30):
        name, off = nearest_symbol(syms, addr)
        label = f"{name}+{off}" if name else "?"
        print(f"    ${addr:04x}  {cnt:>8d}  {label}")

    print("\n  Region distribution (CPU bus cycles):")
    for region, lo, hi in REGIONS:
        n = sum(v for a, v in addr_counter.items() if lo <= a <= hi)
        print(f"    {region:<15} ${lo:04X}-${hi:04X} : {n}")

    sym_counter = Counter()
    for addr, cnt in addr_counter.items():
        name, _off = nearest_symbol(syms, addr)
        sym_counter[name or "?"] += cnt
    print("\n  Top 10 symbols by total bus hits:")
    for name, cnt in sym_counter.most_common(10):
        print(f"    {cnt:>8d}  {name}")


if __name__ == "__main__":
    main()
