#!/usr/bin/env python3
"""bench_ecdsa_u64.py -- Per-primitive cycle benchmarks for ECDSA verify and
variable-base scalar multiplication on Ultimate 64 Elite hardware.

Measures four primitives at 16 MHz and 48 MHz:

  1. ec_scalar_mul_var        (P-256 variable-base scalar multiplication,
                                 non-constant-time, ECDSA verify step)
  2. ec_scalar_mul_var_384    (P-384 variable-base scalar multiplication)
  3. ecdsa_verify_256         (full ECDSA-P256 verify; exercises one
                                 ec_scalar_mul AND one ec_scalar_mul_var)
  4. ecdsa_verify_384         (full ECDSA-P384 verify)

Timing source:

  * Primary: the existing jiffy-clock pattern used by tools/bench_p256_u64.py
    and tools/bench_p384_u64.py (CIA1 TOD via bench_start / bench_stop).
    Jiffy granularity is 17045 cycles per tick; the targets take millions
    of cycles so sub-jiffy precision is not meaningful.

  * Secondary (optional, cross-check): the Ultimate 64 Elite cycle-accurate
    debug bus-stream over UDP:11002.  The bench trampolines in src/main.s
    write a marker byte to $BFFF immediately before and after the measured
    routine (see src/main.s `bench_*_tramp`).  DebugCapture filters those
    writes out of the bus trace and reports the exact cycle delta between
    start-marker and stop-marker.  The jiffy count is still reported as
    the primary number; the debug-stream number is reported next to it
    for sanity-check.  Set BENCH_DEBUG_STREAM=1 to enable the debug-stream
    capture (it's opt-in because it allocates ~32 Mbps of UDP traffic for
    the duration of the capture).

Usage:
    U64_HOST=192.168.1.81 python3 tools/bench_ecdsa_u64.py
    U64_HOST=192.168.1.81 BENCH_DEBUG_STREAM=1 python3 tools/bench_ecdsa_u64.py
    U64_HOST=192.168.1.81 python3 tools/bench_ecdsa_u64.py --speeds 16,48
    python3 tools/bench_ecdsa_u64.py --self-test   # offline, no device

Compare mode (baseline versus candidate, one invocation, one DeviceLock hold):

    U64_HOST=<ip> python3 tools/bench_ecdsa_u64.py \\
        --baseline-prg base/nist-curves.prg --baseline-labels base/labels.txt \\
        --candidate-prg build/nist-curves.prg --candidate-labels build/labels.txt

  At each speed it runs baseline, candidate, baseline (B1, C, B2), each with
  its own reboot, upload, init wait and oracle gate: 3 reboot+upload cycles
  per speed (6 with the default --speeds 16,48; without compare mode it is 1
  per speed).  Per row, in percent of the mean of B1 and B2: the B1-B2 spread
  (the noise floor), the candidate delta on host wall-clock, and on jiffies.
  Wall-clock starts when the hijack write is issued.  The verdict is
  WITHIN-NOISE unless the wall |delta| exceeds both the spread and the wall
  resolution: the largest, over the three runs, of the FINAL done-sentinel
  poll gap plus the start gap (the hijack write's round trip); compare mode
  polls every 0.2 s.  Beyond that floor it is FASTER / SLOWER, or
  INCONSISTENT when the three boots agree on PAL/NTSC and the jiffy delta is
  zero or of the other sign.  A row whose oracle gate failed in any of the three runs
  (even if a retry then passed), or that any run did not measure, is
  UNVERIFIED with no delta, and the exit status is 1.  Byte-identical PRGs
  are refused unless --allow-identical-prgs asks for a noise calibration.
  Reading a result: the noise floor is a single B1-B2 sample, so one verdict
  is not enough to act on.  Require agreement across at least two invocations,
  plus a calibration run on identical PRGs.  Exit status 0 is not a keep
  signal: INCONSISTENT, WITHIN-NOISE and SLOWER also exit 0.
  A jiffy figure marked '*' passed after a retry following an exception
  (verdict kept); '!' passed after a retry following a gate mismatch (the row
  is UNVERIFIED).

If U64_HOST is unset or the device is not reachable the tool exits with a
clear message and leaves no artifacts on the network.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import sys
import time

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, PROJECT_ROOT)
sys.path.insert(0, os.path.join(PROJECT_ROOT, "tools"))

from tools.vectors import (  # noqa: E402
    jacobian_to_affine, scalar_mul_oracle,
)

from bench_u64_common import (  # noqa: E402
    ALL_SPEEDS, NTSC_CYCLES_PER_JIFFY, NTSC_CPU_HZ, resolve_sweep_speeds,
    Ultimate64Client, Ultimate64Transport, DeviceLock, probe_u64,
    get_turbo_mhz, set_turbo_mhz, set_reu, snapshot_state, restore_state,
    Labels,
    reboot_and_prepare, run_one_routine, park_main_loop,
    poison, short_reason, row_mark, line_tags, report_status,
    set_ptr, write_le, read_le,
    acquire_device_lock_or_exit, liveness_probe,
)

try:
    from c64_test_harness.backends.u64_debug_capture import (
        DebugCapture, DEFAULT_DEBUG_PORT,
    )
    from c64_test_harness.backends.ultimate64_helpers import (
        set_debug_stream_mode, set_stream_destination, DEBUG_MODE_6510,
    )
    _DEBUG_CAPTURE_OK = True
except Exception:
    _DEBUG_CAPTURE_OK = False


PRG_PATH = os.path.join(PROJECT_ROOT, "build", "nist-curves.prg")
LABELS_PATH = os.path.join(PROJECT_ROOT, "build", "labels.txt")


# ---------------------------------------------------------------------------
# Vectors
# ---------------------------------------------------------------------------

# RFC 6979 A.2.5 -- P-256, SHA-256, message "sample"
RFC6979_P256 = {
    "msg": b"sample",
    "d":  0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721,
    "Ux": 0x60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6,
    "Uy": 0x7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299,
    "r":  0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716,
    "s":  0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8,
}

# RFC 6979 A.3.1 -- P-384, SHA-384, message "sample"
RFC6979_P384 = {
    "msg": b"sample",
    "d":  0x6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5,
    "Ux": 0xEC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64DEF8F0EA9055866064A254515480BC13,
    "Uy": 0x8015D9B72D7D57244EA8EF9AC0C621896708A59367F9DFB9F54CA84B3F1C9DB1288B231C3AE0D4FE7344FD2533264720,
    "r":  0x94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C81A648152E44ACF96E36DD1E80FABE46,
    "s":  0x99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94FA329C145786E679E7B82C71A38628AC8,
}

# A non-trivial scalar used for the variable-base scalar_mul_var benches.
# We use the RFC 6979 A.2.5 (resp. A.3.1) signer's private key `d` so that
# the oracle gate compares against `scalar_mul_oracle(d, curve)`.
SCALAR_MUL_VAR_256_K = RFC6979_P256["d"]
SCALAR_MUL_VAR_384_K = RFC6979_P384["d"]

# Base points for scalar_mul_var: use the P-256 / P-384 generator G.
from tools.vectors.constants import GX256, GY256, GX384, GY384  # noqa: E402
SCALAR_MUL_VAR_256_BX = GX256
SCALAR_MUL_VAR_256_BY = GY256
SCALAR_MUL_VAR_384_BX = GX384
SCALAR_MUL_VAR_384_BY = GY384

# Scratch buffer in BASIC input-buffer area for BE scalars.
SCALAR_BUF_256 = 0x033C   # 32 BE bytes
SCALAR_BUF_384 = 0x035C   # 48 BE bytes


# ---------------------------------------------------------------------------
# Setup functions
# ---------------------------------------------------------------------------

def _pack_verify_struct_256(r, s, h_bytes, qx, qy):
    """Pack r|s|h|Qx|Qy as 5x32 BE bytes."""
    payload = (r.to_bytes(32, "big") + s.to_bytes(32, "big")
               + int.from_bytes(h_bytes, "big").to_bytes(32, "big")
               + qx.to_bytes(32, "big") + qy.to_bytes(32, "big"))
    assert len(payload) == 160
    return payload


def _pack_verify_struct_384(r, s, h_bytes, qx, qy):
    """Pack r|s|h|Qx|Qy as 5x48 BE bytes."""
    payload = (r.to_bytes(48, "big") + s.to_bytes(48, "big")
               + int.from_bytes(h_bytes, "big").to_bytes(48, "big")
               + qx.to_bytes(48, "big") + qy.to_bytes(48, "big"))
    assert len(payload) == 240
    return payload


def setup_scalar_mul_var_256(t, l):
    """Stage k and point ec_base_{x,y} at G for the P-256 scalar_mul_var."""
    poison(t, l["ec_p3"], 32, 3)
    k_be = SCALAR_MUL_VAR_256_K.to_bytes(32, "big")
    t.write_memory(SCALAR_BUF_256, k_be)
    set_ptr(t, l["ec_scalar_ptr"], SCALAR_BUF_256)
    write_le(t, l["ec_base_x"], SCALAR_MUL_VAR_256_BX, 32)
    write_le(t, l["ec_base_y"], SCALAR_MUL_VAR_256_BY, 32)


def setup_scalar_mul_var_384(t, l):
    """Stage k and point ec_base384_{x,y} at G for the P-384 scalar_mul_var."""
    poison(t, l["ec384_p3"], 48, 3)
    k_be = SCALAR_MUL_VAR_384_K.to_bytes(48, "big")
    t.write_memory(SCALAR_BUF_384, k_be)
    set_ptr(t, l["ec_scalar_ptr"], SCALAR_BUF_384)
    write_le(t, l["ec_base384_x"], SCALAR_MUL_VAR_384_BX, 48)
    write_le(t, l["ec_base384_y"], SCALAR_MUL_VAR_384_BY, 48)


def setup_ecdsa_verify_256(t, l):
    """Stage the 160 B verify struct from RFC 6979 A.2.5."""
    v = RFC6979_P256
    h = hashlib.sha256(v["msg"]).digest()
    payload = _pack_verify_struct_256(v["r"], v["s"], h, v["Ux"], v["Uy"])
    t.write_memory(l["ecdsa_inputs_256"], payload)
    # Zero the result byte so a stale 0/1 can't pass the gate.
    t.write_memory(l["ecdsa_result_256"], b"\xFF")


def setup_ecdsa_verify_384(t, l):
    """Stage the 240 B verify struct from RFC 6979 A.3.1."""
    v = RFC6979_P384
    h = hashlib.sha384(v["msg"]).digest()
    payload = _pack_verify_struct_384(v["r"], v["s"], h, v["Ux"], v["Uy"])
    t.write_memory(l["ecdsa_inputs_384"], payload)
    t.write_memory(l["ecdsa_result_384"], b"\xFF")


def setup_ecdsa_verify_with_msg_384(t, l):
    """Stage the 240 B verify struct + the raw message bytes for the
    one-shot ecdsa_verify_with_message_384 wrapper.

    The library hashes the message itself, so we leave the h slot zero;
    the wrapper splices in the computed SHA-384 digest before tail-calling
    ecdsa_verify_384. RFC 6979 A.3.1 message "sample".
    """
    v = RFC6979_P384
    msg = v["msg"]
    # h slot left zero (overwritten by the wrapper after sha384_final).
    payload = _pack_verify_struct_384(v["r"], v["s"], b"\x00" * 48,
                                      v["Ux"], v["Uy"])
    t.write_memory(l["ecdsa_inputs_384"], payload)
    # Stage message bytes at sha384_msg_buf and point c64-sha2's sha2_src / sha2_len at it.
    t.write_memory(l["sha384_msg_buf"], msg)
    set_ptr(t, l["sha2_src"], l["sha384_msg_buf"])
    set_ptr(t, l["sha2_len"], len(msg))
    t.write_memory(l["ecdsa_result_msg_384"], b"\xFF")


# ---------------------------------------------------------------------------
# Verifiers (oracle gates)
# ---------------------------------------------------------------------------

def verify_scalar_mul_var_256(t, l):
    """Expect ec_p3 to be k*G in Jacobian form."""
    jx = read_le(t, l["ec_p3"], 32)
    jy = read_le(t, l["ec_p3"] + 32, 32)
    jz = read_le(t, l["ec_p3"] + 64, 32)
    ax, ay = jacobian_to_affine(jx, jy, jz, "p256")
    return (ax, ay) == scalar_mul_oracle(SCALAR_MUL_VAR_256_K, "p256")


def verify_scalar_mul_var_384(t, l):
    """Expect ec384_p3 to be k*G in Jacobian form."""
    jx = read_le(t, l["ec384_p3"], 48)
    jy = read_le(t, l["ec384_p3"] + 48, 48)
    jz = read_le(t, l["ec384_p3"] + 96, 48)
    ax, ay = jacobian_to_affine(jx, jy, jz, "p384")
    return (ax, ay) == scalar_mul_oracle(SCALAR_MUL_VAR_384_K, "p384")


def verify_ecdsa_verify_256(t, l):
    """Expect result byte 0 (valid) for the RFC 6979 A.2.5 positive vector."""
    return t.read_memory(l["ecdsa_result_256"], 1)[0] == 0


def verify_ecdsa_verify_384(t, l):
    """Expect result byte 0 (valid) for the RFC 6979 A.3.1 positive vector."""
    return t.read_memory(l["ecdsa_result_384"], 1)[0] == 0


def verify_ecdsa_verify_with_msg_384(t, l):
    """Expect result byte 0 (valid) for the RFC 6979 A.3.1 positive vector
    with the message hashed in-place by the library wrapper."""
    return t.read_memory(l["ecdsa_result_msg_384"], 1)[0] == 0


# ---------------------------------------------------------------------------
# Bench plan
# ---------------------------------------------------------------------------

# (bench_tramp_label,          display_name,              loops,
#  setup_fn,                    verify_fn,                 timeout_at_1MHz,
#  marker_start, marker_stop)
#
# loops=1 for all five: each call takes tens of seconds of wall time at every
# turbo speed (wall-anchored REU DMA). Jiffy precision (1/60 s) is fine.
BENCH_PLAN = [
    ("bench_ec_scalar_mul_var_256_tramp", "ec_scalar_mul_var",       1,
     setup_scalar_mul_var_256,   verify_scalar_mul_var_256,  3600.0,
     0x82, 0x83),
    ("bench_ec_scalar_mul_var_384_tramp", "ec_scalar_mul_var_384",   1,
     setup_scalar_mul_var_384,   verify_scalar_mul_var_384,  3600.0,
     0x84, 0x85),
    ("bench_ecdsa_verify_256_tramp",      "ecdsa_verify_256",        1,
     setup_ecdsa_verify_256,     verify_ecdsa_verify_256,    3600.0,
     0x80, 0x81),
    ("bench_ecdsa_verify_384_tramp",      "ecdsa_verify_384",        1,
     setup_ecdsa_verify_384,     verify_ecdsa_verify_384,    3600.0,
     0x86, 0x87),
    ("bench_ecdsa_verify_with_msg_384_tramp",
     "ecdsa_verify_with_msg_384", 1,
     setup_ecdsa_verify_with_msg_384, verify_ecdsa_verify_with_msg_384,
     3600.0,
     0x88, 0x89),
]


# ---------------------------------------------------------------------------
# Debug-stream cross-check (optional)
# ---------------------------------------------------------------------------

def _make_bfff_write_filter():
    """Return a filter function for DebugCapture keyed on 6510 writes to $BFFF."""
    def keep(word: int) -> bool:
        # bit 31 = phi2 (1=CPU), bit 24 = R/W (1=read, 0=write)
        is_cpu = bool(word & (1 << 31))
        is_write = not bool(word & (1 << 24))
        addr = word & 0xFFFF
        return is_cpu and is_write and addr == 0xBFFF
    return keep


def debug_stream_cycle_delta(trace, start_tok, stop_tok):
    """Parse a filtered BusCycle trace to find the last (start, stop) pair
    and return the cycle count between them (= index delta when the trace
    is unfiltered bus cycles).

    Because our filter only retains writes-to-$BFFF, the trace is small
    (one entry per marker emission).  We need a different approach to
    compute cycle deltas: we have to *not* filter, and keep every bus
    cycle, then count cycles between the two markers.
    """
    # Find all writes with data == start_tok and data == stop_tok
    n_start = n_stop = 0
    last_start_idx = last_stop_idx = None
    for i, bc in enumerate(trace):
        if not bc.is_cpu or not bc.is_write or bc.address != 0xBFFF:
            continue
        if bc.data == start_tok:
            last_start_idx = i
            n_start += 1
        elif bc.data == stop_tok:
            last_stop_idx = i
            n_stop += 1
    if last_start_idx is None or last_stop_idx is None:
        return None, n_start, n_stop
    if last_stop_idx <= last_start_idx:
        return None, n_start, n_stop
    # Bus cycle count between markers = index delta (each entry is one cycle
    # of the PHI2 clock). The `sta $BFFF` instruction is 4 cycles; the stop
    # marker is *at* the write cycle (cycle 4 of the stop `sta`), so the
    # interval start_idx..stop_idx includes the 4-cy start `sta`'s write
    # cycle and ends on the stop `sta`'s write cycle.
    return last_stop_idx - last_start_idx, n_start, n_stop


# ---------------------------------------------------------------------------
# Per-speed driver
# ---------------------------------------------------------------------------

def run_sweep_for_speed(client, transport, prg_data, labels, mhz, args):
    main_loop = labels["main_loop"]

    print(f"\n{'='*72}\n  ECDSA sweep @ {mhz} MHz\n{'='*72}", flush=True)

    ok = reboot_and_prepare(client, transport, prg_data, mhz,
                            init_timeout=args.init_timeout)
    if not ok:
        return {name: {"ok": False, "reason": "INIT_TIMEOUT"}
                for (_t, name, *_r) in BENCH_PLAN}

    # Neither the verify nor scalar_mul_var entry points require a specific
    # `fp_misc` pointer on entry -- the ECDSA routines install the curve
    # prime via ec_set_modp / ec_set_modp_384 internally. But set it for
    # sanity (mirrors the primitive bench tools).
    set_ptr(transport, labels["fp_misc"], labels["ec_p256"])
    park_main_loop(transport, main_loop)

    speed_results = {}
    for tramp_name, disp_name, loops, setup_fn, verify_fn, base_timeout, \
            mk_start, mk_stop in BENCH_PLAN:
        # Per-primitive wall-time at turbo does NOT scale linearly with MHz:
        # jiffy clock (CIA raster IRQ) ticks at real-time NTSC 60 Hz regardless
        # of turbo speed, and REU DMA runs at 1 MHz regardless of CPU turbo.
        # Empirically, 48 MHz wall time is ~70-75% of 16 MHz wall for these
        # primitives. Timeout must leave ample headroom for that and for
        # benign HTTP polling stalls. Use max(180s, 3*base_timeout/mhz).
        timeout = max(180.0, 3.0 * base_timeout / mhz)
        print(f"  {disp_name:<24} loops={loops:<3d} timeout={timeout:6.1f}s ...",
              flush=True, end=" ")

        # Optional debug-stream capture for this primitive.
        dbg_cap = None
        if args.debug_stream and _DEBUG_CAPTURE_OK:
            try:
                dbg_cap = DebugCapture(port=DEFAULT_DEBUG_PORT)
                dbg_cap.start()
                # Configure and start the stream (fire-and-forget).
                set_debug_stream_mode(client, DEBUG_MODE_6510)
                # NB: stream destination is typically pre-configured in the
                # U64E Web UI. We ask the device to start the stream to
                # whatever destination is currently configured. If the user
                # hasn't configured it this is a no-op and dbg_cap will
                # receive no packets.
                try:
                    client.stream_debug_start(args.debug_destination or "")
                except Exception as e:
                    print(f"[dbg stream_start failed: {e}]", end=" ")
            except Exception as e:
                print(f"[dbg init failed: {e}]", end=" ")
                dbg_cap = None

        res = run_one_routine(
            transport, labels, main_loop,
            tramp_name, loops, setup_fn, verify_fn, timeout,
            poll_interval=getattr(args, "poll_interval", None))

        # Stop & parse the debug-stream capture.
        dbg_cycles = None
        dbg_start_count = dbg_stop_count = 0
        dbg_dropped = 0
        if dbg_cap is not None:
            try:
                client.stream_debug_stop()
            except Exception:
                pass
            try:
                result = dbg_cap.stop()
                dbg_cycles, dbg_start_count, dbg_stop_count = \
                    debug_stream_cycle_delta(result.trace, mk_start, mk_stop)
                # The delta is an index difference in the trace: any lost
                # packet shortens it, so a lossy capture gives no figure.
                dbg_dropped = getattr(result, "packets_dropped", 0)
                if dbg_dropped:
                    dbg_cycles = None
            except Exception as e:
                print(f"[dbg stop failed: {e}]", end=" ")

        res["dbg_cycles"] = dbg_cycles
        res["dbg_start_count"] = dbg_start_count
        res["dbg_stop_count"] = dbg_stop_count
        res["dbg_dropped"] = dbg_dropped
        speed_results[disp_name] = res

        print(format_call_line(res, mhz))

    return speed_results


def jiffy_seconds_per_call(res):
    """Per-call wall time from the C64 jiffy clock: jiffies / 60 / loops.
    On a PAL-latch boot the jiffy is 16421 cycles, and `cycles` with it.

    `res["cycles"]` is jiffies x NTSC_CYCLES_PER_JIFFY / loops -- a
    1-MHz-EQUIVALENT figure, not machine cycles at turbo.  The NTSC jiffy
    IRQ ticks at 60 Hz of wall time whatever the CPU turbo is, so the
    elapsed wall time is cycles / NTSC_CPU_HZ (= jiffies / 60) at every
    speed.  Dividing by the turbo MHz instead (as this tool did through
    2026-10-22) reported 0.572 s for a 27 s ecdsa_verify_256 @ 48 MHz.
    jiffies / 60 is chosen over cycles / 1e6 because the jiffy IS 1/60 s;
    cycles / 1e6 reads 2.3 % high (NTSC_CPU_HZ is 1 022 700, not 1e6).
    """
    return res["cycles"] / (
        res.get("cycles_per_jiffy", NTSC_CYCLES_PER_JIFFY) * 60)


def format_call_line(res, mhz):
    """The per-call result line printed after each bench step.

    `mhz` is not used for the time: see jiffy_seconds_per_call.
    """
    if not res["ok"]:
        return f"{res['reason']:<22}  [wall {res['wall']:.1f}s]"
    # Primary: jiffies × NTSC_CYCLES_PER_JIFFY = 1-MHz-equivalent cycles
    # (bench_start / bench_stop measures jiffy elapsed inside the
    # trampoline body).
    cyc = res["cycles"]
    jsec = jiffy_seconds_per_call(res)
    extra = line_tags(res)
    if res.get("dbg_dropped"):
        extra += (f"  [dbg: {res['dbg_dropped']} packets dropped, "
                  f"no cycle delta]")
    dbg_cycles = res.get("dbg_cycles")
    if dbg_cycles is not None:
        diff = dbg_cycles - cyc
        pct = (100.0 * diff / cyc) if cyc else 0.0
        extra += (f"  [dbg={dbg_cycles} Δ={diff:+d} ({pct:+.2f}%)]")
    return (f"{res['jiffies']:>6d}j  {cyc:>12d}cy@1MHz-eq  "
            f"jiffy {jsec:>7.2f}s  [wall {res['wall']:.1f}s]{extra}")


# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------

def _fmt_cy(c):
    if c is None:
        return "-"
    # commas for readability
    return f"{c:,}"


def print_summary(all_results, speeds):
    print()
    print("=" * 96)
    print("  ECDSA / scalar_mul_var U64E bench -- 1-MHz-equivalent cycles/call"
          " (jiffy-derived, not machine cycles at turbo; * retried, "
          "~ jiffy floor)")
    print("=" * 96)
    names = [disp for (_t, disp, *_r) in BENCH_PLAN]
    hdr = f"  {'Primitive':<24}"
    for mhz in speeds:
        hdr += f" {str(mhz)+' MHz':>16}"
    print(hdr)
    print("  " + "-" * (24 + 17 * len(speeds)))
    for name in names:
        row = f"  {name:<24}"
        for mhz in speeds:
            res = all_results.get(mhz, {}).get(name)
            if res is None or not res.get("ok"):
                row += f" {short_reason(res):>16}"
            else:
                row += f" {_fmt_cy(res['cycles']) + row_mark(res):>16}"
        print(row)

    print()
    print("=" * 96)
    print("  Wall-clock per call, seconds, from the C64 jiffy clock "
          "(jiffies / 60, turbo-independent)")
    print("=" * 96)
    hdr = f"  {'Primitive':<24}"
    for mhz in speeds:
        hdr += f" {str(mhz)+' MHz':>16}"
    print(hdr)
    print("  " + "-" * (24 + 17 * len(speeds)))
    for name in names:
        row = f"  {name:<24}"
        for mhz in speeds:
            res = all_results.get(mhz, {}).get(name)
            if res is None or not res.get("ok"):
                row += f" {'-':>16}"
            else:
                s = jiffy_seconds_per_call(res)
                row += f" {s:>13.3f} s{row_mark(res)}"
        print(row)
    print("=" * 96)

    # Debug-stream cross-check block
    has_dbg = any(
        (all_results.get(mhz, {}).get(n) or {}).get("dbg_cycles") is not None
        for n in names for mhz in speeds)
    if has_dbg:
        print()
        print("=" * 96)
        print("  Debug-stream cross-check (bus-cycle delta between markers)")
        print("=" * 96)
        hdr = f"  {'Primitive':<24}"
        for mhz in speeds:
            hdr += f" {str(mhz)+' MHz':>16}"
        print(hdr)
        print("  " + "-" * (24 + 17 * len(speeds)))
        for name in names:
            row = f"  {name:<24}"
            for mhz in speeds:
                res = all_results.get(mhz, {}).get(name) or {}
                dbg = res.get("dbg_cycles")
                if dbg is None:
                    row += f" {'-':>16}"
                else:
                    row += f" {_fmt_cy(dbg) + row_mark(res):>16}"
            print(row)
        print("=" * 96)


# ---------------------------------------------------------------------------
# Compare mode: baseline, candidate, baseline under one lock hold
# ---------------------------------------------------------------------------

#: (result key, which build)
COMPARE_RUNS = (("B1", "baseline"), ("C", "candidate"), ("B2", "baseline"))
COMPARE_POLL_INTERVAL = 0.2
COMPARE_OPTIONS = ("baseline_prg", "baseline_labels",
                   "candidate_prg", "candidate_labels")


def run_compare_for_speed(client, transport, builds, mhz, args, into):
    """B1, C, B2 at one speed.  `into` is filled run by run, so an
    interrupted sweep still reports what it measured."""
    for key, which in COMPARE_RUNS:
        prg_data, labels = builds[which]
        print(f"\n--- compare @ {mhz} MHz: run {key} ({which}) ---",
              flush=True)
        into[key] = run_sweep_for_speed(
            client, transport, prg_data, labels, mhz, args)


def _gate_ok(res):
    """Measured, and the oracle gate never rejected an attempt."""
    return (res is not None and res.get("ok")
            and "UNVERIFIED" not in res.get("failed_attempts", ()))


COMPARE_LEGEND = (
    "  marks: * passed after a retry following an exception (verdict kept)",
    "         ! passed after a retry following a gate MISMATCH (row is "
    "UNVERIFIED)",
    "         ~ at the jiffy floor",
)


def compare_mark(res):
    """row_mark, with '!' for a retry after a gate mismatch."""
    mark = row_mark(res)
    if "UNVERIFIED" in res.get("failed_attempts", ()):
        mark = mark.replace("*", "!")
    return mark


def compare_row(b1, c, b2):
    """Delta figures for one routine from its three results, or None when any
    of them has no gated measurement."""
    if not (_gate_ok(b1) and _gate_ok(c) and _gate_ok(b2)):
        return None
    base = (b1["run_wall"] + b2["run_wall"]) / 2.0
    delta = c["run_wall"] - base
    spread = abs(b1["run_wall"] - b2["run_wall"])
    resolution = max(r["wall_resolution"] for r in (b1, c, b2))
    # Jiffy counts from boots with different CIA latches are different units.
    jiffy_delta = None
    if len({r.get("cycles_per_jiffy") for r in (b1, c, b2)}) == 1:
        jbase = (b1["jiffies"] + b2["jiffies"]) / 2.0
        jiffy_delta = 100.0 * (c["jiffies"] - jbase) / jbase
    if abs(delta) <= max(spread, resolution) + 1e-6:
        verdict = "WITHIN-NOISE"
    elif jiffy_delta is not None and jiffy_delta * delta <= 0:
        # The C64's own clock says the other direction, or no change.
        verdict = "INCONSISTENT"
    else:
        verdict = "FASTER" if delta < 0 else "SLOWER"
    return {"spread": 100.0 * spread / base, "wall": 100.0 * delta / base,
            "jiffy": jiffy_delta, "resolution": 100.0 * resolution / base,
            "verdict": verdict}


def print_compare(all_results, speeds, names, calibration=False):
    """Print one table per speed; return the exit status."""
    bad = []
    for mhz in speeds:
        runs = all_results.get(mhz, {})
        print()
        print("=" * 118)
        print(f"  Compare @ {mhz} MHz: B1 (baseline) / C (candidate) / "
              f"B2 (baseline); wall = host seconds; % of mean(B1,B2)")
        print("  wall starts when the hijack write is issued")
        print("=" * 118)
        print(f"  {'Primitive':<26}{'jiffies B1/C/B2':<20}"
              f"{'wall s B1/C/B2':<22}{'spread':>8}{'wall d':>9}"
              f"{'jiffy d':>9}  verdict")
        notes = []
        for name in names:
            three = [runs.get(key, {}).get(name) for key, _w in COMPARE_RUNS]
            jif = "/".join(
                f"{r['jiffies']}{compare_mark(r)}" if r and r.get("ok")
                else short_reason(r) for r in three)
            wall = "/".join(
                f"{r['run_wall']:.2f}" if r and r.get("ok") else "-"
                for r in three)
            row = compare_row(*three)
            if row is None:
                bad.append(f"{name}@{mhz}")
                spread = dwall = djiffy = "-"
                verdict = "UNVERIFIED"
            else:
                spread = f"{row['spread']:.2f}%"
                dwall = f"{row['wall']:+.2f}%"
                djiffy = ("-" if row["jiffy"] is None
                          else f"{row['jiffy']:+.2f}%")
                verdict = row["verdict"]
                notes.append(row["resolution"])
                if row["jiffy"] is None:
                    print(f"  WARNING: boots disagree on PAL/NTSC; no jiffy "
                          f"delta for the next row")
            print(f"  {name:<26}{jif:<20}{wall:<22}{spread:>8}{dwall:>9}"
                  f"{djiffy:>9}  {verdict}")
        for line in COMPARE_LEGEND:
            print(line)
        if calibration:
            print("  NOTE: --allow-identical-prgs: the verdict column is a "
                  "noise calibration")
        if notes:
            print(f"  wall resolution (final poll gap + start gap) up to "
                  f"{max(notes):.2f}%; a smaller delta is WITHIN-NOISE")
            print("  INCONSISTENT: the wall delta is beyond the noise floor "
                  "but the jiffy delta is zero or of the other sign")
    if bad:
        print(f"  FAILED: {len(bad)} row(s) without a verdict: "
              + ", ".join(bad))
    return 1 if bad else 0


# ---------------------------------------------------------------------------
# Offline self-test (no device, no VICE)
# ---------------------------------------------------------------------------

# (name, mhz, loops, total jiffies, total host wall seconds)
# The loops=1 rows are real measurements, C64 Ultimate, 2026-10-22.  The
# host wall is time.monotonic() around the done-sentinel poll, an
# independent clock from the C64 jiffy counter.  The reported per-call time
# must land near host wall / loops; a figure divided by the turbo MHz lands
# mhz / 1.0227 times low (~15x at 16, ~47x at 48 MHz).
# The loops=2 rows are SYNTHETIC: the measured ec_scalar_mul_var runs
# (2025j / 34.3 s @ 16, 1405j / 23.8 s @ 48) doubled, to exercise the
# per-call division that BENCH_PLAN's loops=1 never does.
_SELF_TEST_MEASURED = [
    ("ecdsa_verify_256",  16, 1, 2326, 39.1),
    ("ecdsa_verify_256",  48, 1, 1610, 27.1),
    ("ecdsa_verify_384",  16, 1, 6020, 100.5),
    ("ecdsa_verify_384",  48, 1, 3953, 66.3),
    ("ec_scalar_mul_var", 16, 2, 4050, 68.6),
    ("ec_scalar_mul_var", 48, 2, 2810, 47.6),
]
_SELF_TEST_BAND = 0.05   # +-5 % of host wall / loops
_SELF_TEST_EXACT = 0.005  # reported value == jiffies / 60 / loops to 2 dp


def _self_test_res(jiffies, loops, wall):
    """A result dict shaped as run_one_routine builds it: cycles is the
    total jiffy-derived cycles floor-divided by loops."""
    cycles = (jiffies * NTSC_CYCLES_PER_JIFFY) // loops
    return {"ok": True, "jiffies": jiffies, "cycles": cycles,
            "ms": (cycles / NTSC_CPU_HZ) * 1000.0, "wall": wall,
            "reason": "OK", "dbg_cycles": None}


def _parse_call_line_seconds(line):
    """Per-call time the line reports: the figure just before '[wall'."""
    import re
    m = re.search(r"(\d+(?:\.\d+)?)\s*(ms|s)\b[^\[]*\[wall", line)
    if not m:
        return None
    v = float(m.group(1))
    return v / 1000.0 if m.group(2) == "ms" else v


def _parse_diag_time_seconds(line):
    """The `time=` figure of diag_verify384_turbo's RESULT line."""
    import re
    m = re.search(r"time=(\d+(?:\.\d+)?)\s*(ms|s)\b", line)
    if not m:
        return None
    v = float(m.group(1))
    return v / 1000.0 if m.group(2) == "ms" else v


def _parse_summary_seconds(text, name, speeds):
    """{mhz: seconds} from the summary's per-call wall-clock table."""
    import re
    lines = text.splitlines()
    try:
        start = next(i for i, ln in enumerate(lines)
                     if "Wall-clock per call" in ln)
    except StopIteration:
        return None
    for ln in lines[start:]:
        if ln.strip().startswith(name + " "):
            vals = [float(v) for v in re.findall(r"(\d+\.\d+)\s*s\b", ln)]
            return dict(zip(speeds, vals)) if len(vals) == len(speeds) \
                else None
    return None


def self_test():
    import contextlib
    import io
    fails = []

    def check(label, cond, detail=""):
        print(f"  {'PASS' if cond else 'FAIL'}  {label}"
              + (f"  ({detail})" if detail and not cond else ""))
        if not cond:
            fails.append(label)

    def near(v, ref):
        return v is not None and abs(v - ref) <= _SELF_TEST_BAND * ref

    def _r3(v):
        return v if v is None else round(v, 3)

    def exact(v, jiffies, loops):
        # Separates jiffies / 60 from cycles / 1e6 (2.3 % apart, inside
        # the band) and from a figure that ignores loops.
        return v is not None and \
            abs(v - jiffies / 60.0 / loops) <= _SELF_TEST_EXACT

    def both(label, got, jiffies, loops, wall, detail=""):
        ref = wall / loops
        check(f"{label}: {_r3(got)} s vs host wall/loops {ref:.2f} s",
              near(got, ref), detail)
        check(f"{label}: {_r3(got)} s == jiffies/60/loops "
              f"{jiffies / 60.0 / loops:.2f} s", exact(got, jiffies, loops),
              detail)

    print("bench_ecdsa_u64 self-test: per-call time vs host wall "
          f"(band +-{_SELF_TEST_BAND:.0%}) and == jiffies/60/loops (2 dp)")
    speeds = sorted({m for (_n, m, *_r) in _SELF_TEST_MEASURED})
    # Two fixtures: the real host wall, and a decoy host wall of 999 s.
    # The decoy proves the reported time comes from the jiffy counter and
    # is not the host wall echoed back (which would pass the band test
    # against itself while examining nothing).
    for decoy in (False, True):
        tag = " [decoy wall=999s]" if decoy else ""
        results = {}
        for name, mhz, loops, jiffies, wall in _SELF_TEST_MEASURED:
            res = _self_test_res(jiffies, loops, 999.0 if decoy else wall)
            results.setdefault(mhz, {})[name] = res
            line = format_call_line(res, mhz)
            both(f"per-call line {name} @ {mhz} MHz loops={loops}{tag}",
                 _parse_call_line_seconds(line), jiffies, loops, wall,
                 line.strip())
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            print_summary(results, speeds)
        for name, mhz, loops, jiffies, wall in _SELF_TEST_MEASURED:
            got = (_parse_summary_seconds(buf.getvalue(), name, speeds)
                   or {}).get(mhz)
            both(f"summary {name} @ {mhz} MHz loops={loops}{tag}",
                 got, jiffies, loops, wall)

    # tools/diag_verify384_turbo.py prints the same jiffy-derived time on
    # its RESULT line (single call, loops=1).
    import diag_verify384_turbo as diag
    for name, mhz, loops, jiffies, wall in _SELF_TEST_MEASURED:
        if name != "ecdsa_verify_384":
            continue
        cycles = jiffies * NTSC_CYCLES_PER_JIFFY
        line = diag.format_result_line(
            {"ok": True, "wall": wall, "jiffies": jiffies, "cycles": cycles,
             "verify_ok": True, "target_mhz": mhz, "debug_result": None})
        got = _parse_diag_time_seconds(line)
        both(f"diag_verify384_turbo RESULT @ {mhz} MHz", got, jiffies, 1,
             wall, line.strip())
    print(f"\nself-test: {'ALL PASS' if not fails else f'{len(fails)} FAILED'}")
    return 1 if fails else 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def parse_args():
    p = argparse.ArgumentParser(
        epilog="Compare mode (all four --baseline-*/--candidate-* options) "
               "runs baseline, candidate, baseline under one DeviceLock hold "
               "and costs 3 reboot+upload cycles per speed (6 with the "
               "default --speeds), against 1 per speed otherwise. Its noise "
               "floor is a single B1-B2 sample: a verdict needs agreement "
               "across at least two invocations plus an identical-PRG "
               "calibration run. Exit status 0 is not a keep signal "
               "(INCONSISTENT also exits 0).")
    p.add_argument("--speeds", type=str, default="16,48",
                   help="Comma-separated speeds in MHz (default: 16,48).")
    p.add_argument("--init-timeout", type=float, default=360.0)
    p.add_argument("--prg", type=str, default=None,
                   help="PRG to bench (default: build/nist-curves.prg).")
    p.add_argument("--labels", type=str, default=None,
                   help="Its labels file (default: build/labels.txt).")
    p.add_argument("--baseline-prg", help="Compare mode: baseline PRG.")
    p.add_argument("--baseline-labels", help="Compare mode: its labels file.")
    p.add_argument("--candidate-prg", help="Compare mode: candidate PRG.")
    p.add_argument("--candidate-labels",
                   help="Compare mode: its labels file.")
    p.add_argument("--allow-identical-prgs", action="store_true",
                   help="Compare mode: run even if the two PRGs are "
                        "byte-identical (noise calibration).")
    p.add_argument("--debug-stream", action="store_true",
                   default=bool(os.environ.get("BENCH_DEBUG_STREAM")),
                   help="Enable U64E debug-stream cycle cross-check "
                        "(requires stream destination configured on device).")
    p.add_argument("--debug-destination", type=str,
                   default=os.environ.get("BENCH_DEBUG_DEST", ""),
                   help="IP:port destination for the debug stream. If empty, "
                        "uses the U64E's pre-configured destination.")
    p.add_argument("--self-test", action="store_true",
                   help="Run the offline result-formatting self-test "
                        "(no device) and exit.")
    return p.parse_args()


def load_build(prg_path, labels_path, which=None):
    """(PRG bytes, Labels), with every label the plan needs present."""
    tag = f" ({which})" if which else ""
    print(f"Loading PRG{tag}: {prg_path}")
    with open(prg_path, "rb") as f:
        prg_data = f.read()
    print(f"  {len(prg_data)} bytes")
    if which:
        print(f"  sha256 {hashlib.sha256(prg_data).hexdigest()}")

    print(f"Loading labels{tag}: {labels_path}")
    labels = Labels.from_file(labels_path)

    required = [
        "main_loop",
        "fp_misc",
        "bench_ticks", "vic_blank", "vic_unblank",
        "bench_start", "bench_stop",
        "ec_p256", "ec_p384",
        "ec_scalar_ptr",
        "ec_base_x", "ec_base_y", "ec_base384_x", "ec_base384_y",
        "ec_p3", "ec384_p3",
        "ecdsa_inputs_256", "ecdsa_inputs_384",
        "ecdsa_result_256", "ecdsa_result_384",
        "ecdsa_result_msg_384",
        "sha384_msg_buf", "sha2_src", "sha2_len",
    ]
    required += [t for (t, *_r) in BENCH_PLAN]
    missing = [n for n in required if labels.address(n) is None]
    if missing:
        print(f"FATAL: missing labels{tag}: {missing}")
        sys.exit(1)
    return prg_data, labels


def main():
    args = parse_args()
    if args.self_test:
        sys.exit(self_test())

    given = [n for n in COMPARE_OPTIONS if getattr(args, n) is not None]
    compare = bool(given)
    if compare and len(given) != len(COMPARE_OPTIONS):
        print("ERROR: compare mode needs all of " + ", ".join(
            "--" + n.replace("_", "-") for n in COMPARE_OPTIONS))
        sys.exit(2)
    if compare and (args.prg is not None or args.labels is not None):
        print("ERROR: --prg/--labels cannot be combined with compare mode")
        sys.exit(2)
    if args.allow_identical_prgs and not compare:
        print("ERROR: --allow-identical-prgs applies to compare mode only")
        sys.exit(2)
    # "is None": an explicit --prg "" must fail on open, not bench the default.
    if args.prg is None:
        args.prg = PRG_PATH
    if args.labels is None:
        args.labels = LABELS_PATH
    args.poll_interval = COMPARE_POLL_INTERVAL if compare else None

    host = os.environ.get("U64_HOST")
    if not host:
        print("ERROR: U64_HOST not set")
        print("  Set U64_HOST=<ip> (and optionally U64_PASSWORD) to run the "
              "bench.")
        print("  Skipping bench; the PRG still builds and the code paths "
              "still link.")
        sys.exit(2)
    password = os.environ.get("U64_PASSWORD")

    speeds = [int(s.strip()) for s in args.speeds.split(",")]
    for m in speeds:
        if m not in ALL_SPEEDS:
            print(f"ERROR: unsupported turbo speed {m} MHz; must be one of "
                  f"{ALL_SPEEDS}")
            sys.exit(2)

    if compare and len(set(speeds)) != len(speeds):
        print(f"ERROR: compare mode takes each speed once, got {speeds}")
        sys.exit(2)

    if compare:
        builds = {w: load_build(getattr(args, w + "_prg"),
                                getattr(args, w + "_labels"), w)
                  for w in ("baseline", "candidate")}
        if (builds["baseline"][0] == builds["candidate"][0]
                and not args.allow_identical_prgs):
            print("ERROR: baseline and candidate PRGs are byte-identical; "
                  "pass --allow-identical-prgs for a noise calibration")
            sys.exit(2)
        print(f"Compare mode: 3 reboot+upload cycles per speed, "
              f"{3 * len(speeds)} for this run")
    else:
        prg_data, labels = load_build(args.prg, args.labels)

    print(f"Probing U64 at {host} ...")
    pr = probe_u64(host, password=password)
    if not pr.reachable:
        print(f"FATAL: U64 not reachable: {pr}")
        print("  The bench requires live Ultimate 64 Elite hardware. Exiting.")
        sys.exit(2)
    print("  reachable (GET-only; writemem health probed post-acquire)")

    if args.debug_stream:
        if not _DEBUG_CAPTURE_OK:
            print("WARNING: --debug-stream requested but DebugCapture import "
                  "failed; proceeding without cross-check.")
            args.debug_stream = False
        else:
            print(f"Debug-stream cross-check ENABLED (UDP "
                  f"{DEFAULT_DEBUG_PORT})")

    lock = acquire_device_lock_or_exit(host)
    try:
        live = liveness_probe(host, password=password)
        if not live.healthy:
            print(f"FATAL: liveness probe failed: {live.summary}")
            if live.recommendation:
                print(f"  recommendation: {live.recommendation}")
            sys.exit(3)
        print(f"  [liveness] {live.summary}")

        client = Ultimate64Client(host=host, password=password, timeout=60.0)
        transport = Ultimate64Transport(host=host, password=password,
                                        client=client)
        info = client.get_info()
        print(f"  Connected: {info.get('product','?')} "
              f"fw={info.get('firmware_version','?')}")
        try:
            speeds = resolve_sweep_speeds(client, speeds)
        except ValueError as e:
            print(f"ERROR: {e}")
            try:
                transport.close()
            except Exception:
                pass
            sys.exit(2)

        orig_state = snapshot_state(client)

        all_results = {}
        t_start = time.monotonic()
        try:
            for mhz in speeds:
                if compare:
                    run_compare_for_speed(
                        client, transport, builds, mhz, args,
                        all_results.setdefault(mhz, {}))
                else:
                    all_results[mhz] = run_sweep_for_speed(
                        client, transport, prg_data, labels, mhz, args)
        except KeyboardInterrupt:
            print("\n[interrupted]")
        finally:
            try:
                restore_state(client, orig_state)
            except Exception as e:
                print(f"WARN: restore_state failed: {e}")
            try:
                transport.close()
            except Exception:
                pass

        print(f"\nTotal sweep wall time: "
              f"{(time.monotonic()-t_start)/60:.1f} min")
    finally:
        lock.release()

    names = [r[1] for r in BENCH_PLAN]
    if compare:
        rc = print_compare(all_results, speeds, names,
                           calibration=args.allow_identical_prgs)
    else:
        print_summary(all_results, speeds)
        rc = report_status(all_results, speeds, names)
    if rc:
        sys.exit(rc)


if __name__ == "__main__":
    main()
