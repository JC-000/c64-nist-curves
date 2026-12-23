#!/usr/bin/env python3
"""diag_verify384_turbo.py -- Round 1 isolation for the 48 MHz
ecdsa_verify_384 timeout.

Boots at 48 MHz, polls init sentinel, runs ONLY ecdsa_verify_384
at 48 MHz with a long per-call timeout (300 s) and no retries
so the total test cycle is at most ~310 s. Captures a small debug
stream of writes to $02A8 (done sentinel) and $BFFF (marker bytes
$86/$87) between start and expected completion.

Hypothesis under test: the 48 MHz verify_384 T/O in Task #11 was
caused by cumulative state left by the three prior primitives in
the same session (scalar_mul_var / scalar_mul_var_384 / verify_256).
If an isolated run completes, this is confirmed.

Usage:
    U64_HOST=<ip> python3 tools/diag_verify384_turbo.py
    U64_HOST=<ip> python3 tools/diag_verify384_turbo.py \
        --timeout 300 --debug-stream

Exit status: 0 the verify completed and accepted the signature; 1 timeout
or rejected; 2 the run could not start (no U64_HOST, unreachable device,
unsupported speed, failed init, --no-reboot precondition).

--debug-stream records only the CPU writes to $BFFF and $02A8.  The stream
is capped at about 1 M entries/s, so above 1 MHz it is a 1-in-N sample and a
count of 0 proves nothing; neither does one from a capture that lost packets.

--no-reboot needs the previous run to have finished ($02A8 == $42); after a
timeout, reboot.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import socket
import sys
import time

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, PROJECT_ROOT)
sys.path.insert(0, os.path.join(PROJECT_ROOT, "tools"))

from bench_u64_common import (  # noqa: E402
    Ultimate64Client, Ultimate64Transport, probe_u64,
    set_turbo_mhz, set_reu, snapshot_state, restore_state,
    Labels,
    reboot_and_prepare, park_main_loop, hijack_main_loop,
    build_sweep_trampoline, TRAMPOLINE_ADDR, DONE_SENTINEL_ADDR,
    DONE_SENTINEL_VAL, INIT_SENTINEL_ADDR, INIT_SENTINEL_VAL, install_shim,
    acquire_device_lock_or_exit, resolve_sweep_speeds,
    set_ptr, write_le, read_le,
    poll_done_sentinel,
    NTSC_CYCLES_PER_JIFFY, NTSC_CPU_HZ,
)

try:
    from c64_test_harness.backends.u64_debug_capture import (
        DebugCapture, DEFAULT_DEBUG_PORT,
    )
    from c64_test_harness.backends.ultimate64_helpers import (
        set_debug_stream_mode, get_debug_stream_mode, DEBUG_MODE_6510,
    )
    _DEBUG_CAPTURE_OK = True
except Exception as _e:
    _DEBUG_CAPTURE_OK = False

PRG_PATH = os.path.join(PROJECT_ROOT, "build", "nist-curves.prg")
LABELS_PATH = os.path.join(PROJECT_ROOT, "build", "labels.txt")


# --- RFC 6979 A.3.1 ---
RFC6979_P384 = {
    "msg": b"sample",
    "Ux": 0xEC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64DEF8F0EA9055866064A254515480BC13,
    "Uy": 0x8015D9B72D7D57244EA8EF9AC0C621896708A59367F9DFB9F54CA84B3F1C9DB1288B231C3AE0D4FE7344FD2533264720,
    "r":  0x94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C81A648152E44ACF96E36DD1E80FABE46,
    "s":  0x99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94FA329C145786E679E7B82C71A38628AC8,
}


def _pack_verify_struct_384(r, s, h_bytes, qx, qy):
    payload = (r.to_bytes(48, "big") + s.to_bytes(48, "big")
               + int.from_bytes(h_bytes, "big").to_bytes(48, "big")
               + qx.to_bytes(48, "big") + qy.to_bytes(48, "big"))
    assert len(payload) == 240
    return payload


def setup_ecdsa_verify_384(t, l):
    v = RFC6979_P384
    h = hashlib.sha384(v["msg"]).digest()
    payload = _pack_verify_struct_384(v["r"], v["s"], h, v["Ux"], v["Uy"])
    t.write_memory(l["ecdsa_inputs_384"], payload)
    t.write_memory(l["ecdsa_result_384"], b"\xFF")


def verify_ecdsa_verify_384(t, l):
    return t.read_memory(l["ecdsa_result_384"], 1)[0] == 0


def _local_ip(host):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((host, 80))
        return s.getsockname()[0]
    finally:
        s.close()


def require_host():
    """The device address comes from U64_HOST only; never guess one."""
    host = os.environ.get("U64_HOST")
    if not host:
        print("ERROR: U64_HOST not set; refusing to guess a device address.",
              file=sys.stderr)
        sys.exit(2)
    return host


def check_skip_reboot_preconditions(transport, labels):
    """None if the running program can be hijacked without a reboot, else
    why not.  Reads only.

    main_loop is re-parked even after a timeout, so it does not show that the
    CPU is there.  The done sentinel does: every run zeroes it before the
    hijack and the trampoline sets it last.  A boot with no completed run is
    refused too."""
    got = transport.read_memory(INIT_SENTINEL_ADDR, 1)[0]
    if got != INIT_SENTINEL_VAL:
        return (f"init sentinel ${INIT_SENTINEL_ADDR:04x} is ${got:02x}, not "
                f"${INIT_SENTINEL_VAL:02x}: the PRG has not finished booting")
    main_loop = labels["main_loop"]
    want = bytes([0x4C, main_loop & 0xFF, main_loop >> 8])
    code = bytes(transport.read_memory(main_loop, 3))
    if code != want:
        return (f"main_loop ${main_loop:04x} holds {code.hex()}, not "
                f"{want.hex()} (JMP main_loop): this build is not parked there")
    done = transport.read_memory(DONE_SENTINEL_ADDR, 1)[0]
    if done != DONE_SENTINEL_VAL:
        return (f"done sentinel ${DONE_SENTINEL_ADDR:04x} is ${done:02x}, not "
                f"${DONE_SENTINEL_VAL:02x}: no run is known to have finished, "
                f"so the CPU may still be in one; rerun with a reboot")
    return None


# Every debug-stream word that is a CPU (bit 31) write (bit 24 clear) to the
# marker byte or the done sentinel, with any data byte and control bits.
_MARKER_WORDS = frozenset(
    0x80000000 | ctl << 25 | data << 16 | addr
    for ctl in range(64) for data in range(256)
    for addr in (0xBFFF, DONE_SENTINEL_ADDR))
# DebugCapture calls its filter once per word, about 1 M times a second, in the
# receive thread, so this is a C-level lookup and not a Python function.  The
# receive loop is still per-word Python: check packets_dropped.
marker_filter = _MARKER_WORDS.__contains__


def result_exit_code(res):
    return 0 if res["ok"] and res["verify_ok"] is True else 1


def run_isolated_verify384(client, transport, labels, timeout,
                           enable_debug_stream=False, local_ip=None,
                           target_mhz=48):
    main_loop = labels["main_loop"]
    routine_addr = labels["bench_ecdsa_verify_384_tramp"]
    bench_ticks = labels["bench_ticks"]
    vic_blank = labels["vic_blank"]
    vic_unblank = labels["vic_unblank"]

    # Mirror the bench's fp_misc preset.
    set_ptr(transport, labels["fp_misc"], labels["ec_p256"])

    park_main_loop(transport, main_loop)

    # Stage verify inputs.
    setup_ecdsa_verify_384(transport, labels)

    code = build_sweep_trampoline(
        routine_addr, 1, bench_ticks, vic_blank, vic_unblank,
        main_loop_addr=main_loop,
        bench_start_addr=labels["bench_start"],
        bench_stop_addr=labels["bench_stop"])
    transport.write_memory(TRAMPOLINE_ADDR, code)

    transport.write_memory(DONE_SENTINEL_ADDR, bytes([0x00]))
    time.sleep(0.02)
    transport.write_memory(DONE_SENTINEL_ADDR, bytes([0x00]))
    for _ in range(20):
        if transport.read_memory(DONE_SENTINEL_ADDR, 1)[0] == 0x00:
            break
        transport.write_memory(DONE_SENTINEL_ADDR, bytes([0x00]))
        time.sleep(0.02)

    transport.write_memory(bench_ticks, bytes([0x00, 0x00, 0x00]))

    dbg_cap = None
    prior_mode = None
    result = None
    try:
        if enable_debug_stream and _DEBUG_CAPTURE_OK:
            print(f"  [debug-stream] starting capture UDP:{DEFAULT_DEBUG_PORT}"
                  f" -> {local_ip}", flush=True)
            try:
                # Read first: a mode we cannot read is one we cannot restore.
                prior_mode = get_debug_stream_mode(client)
                cap = DebugCapture(port=DEFAULT_DEBUG_PORT,
                                   filter=marker_filter)
                cap.start()
                dbg_cap = cap
                set_debug_stream_mode(client, DEBUG_MODE_6510)
                client.stream_debug_start(
                    f"{local_ip}:{DEFAULT_DEBUG_PORT}" if local_ip else "")
            except Exception as e:
                print(f"  [debug-stream] init failed: {e}", flush=True)

        hijack_main_loop(transport, main_loop, TRAMPOLINE_ADDR)
        try:
            transport.resume()
        except Exception:
            pass

        wall_start = time.monotonic()
        print(f"  [run] hijacked, polling done sentinel "
              f"(timeout {timeout:.0f}s)...", flush=True)
        ok = poll_done_sentinel(transport, timeout, poll_interval=1.0)
        wall = time.monotonic() - wall_start
    finally:
        if dbg_cap is not None:
            try:
                client.stream_debug_stop()
            except Exception as e:
                print(f"  WARN: stream_debug_stop failed: {e}", flush=True)
            time.sleep(0.2)
            try:
                result = dbg_cap.stop()
            except Exception as e:
                print(f"  [debug-stream] stop failed: {e}", flush=True)
        if prior_mode is not None:
            try:
                set_debug_stream_mode(client, prior_mode)
            except Exception as e:
                print(f"  WARN: Debug Stream Mode not restored to "
                      f"{prior_mode!r}: {e}", flush=True)

    park_main_loop(transport, main_loop)
    try:
        transport.resume()
    except Exception:
        pass
    time.sleep(0.1)

    res = {"ok": ok, "wall": wall}
    if ok:
        raw = transport.read_memory(bench_ticks, 3)
        jiffies = (raw[0] << 16) | (raw[1] << 8) | raw[2]
        res["jiffies"] = jiffies
        res["cycles"] = jiffies * NTSC_CYCLES_PER_JIFFY
        res["verify_ok"] = verify_ecdsa_verify_384(transport, labels)
    else:
        res["jiffies"] = None
        res["cycles"] = None
        res["verify_ok"] = None

    res["debug_result"] = result
    res["target_mhz"] = target_mhz
    return res


def summarize_debug_trace(result, log=print, mhz=None):
    if result is None:
        log("  [debug-stream] no trace")
        return
    if mhz is not None and mhz > 1:
        log(f"  [debug-stream] NOTE: at {mhz} MHz the stream carries about 1 "
            f"cycle in {mhz}; a marker count of 0 is not evidence that the "
            f"write did not happen")
    resyncs = getattr(result, "sequence_resyncs", 0)
    if result.packets_dropped or resyncs or not result.packets_received:
        log(f"  [debug-stream] NOTE: the capture is incomplete "
            f"(received={result.packets_received} "
            f"dropped={result.packets_dropped} resyncs={resyncs}); a marker "
            f"count of 0 is not evidence that the write did not happen")
    log(f"  [debug-stream] kept_entries={result.total_cycles} "
        f"packets={result.packets_received} "
        f"dropped={result.packets_dropped} "
        f"dur={result.duration_seconds:.2f}s")
    # Filter CPU writes to $BFFF and $02A8.
    marker_writes = []
    done_writes = []
    for i, bc in enumerate(result.trace):
        if not bc.is_cpu or not bc.is_write:
            continue
        if bc.address == 0xBFFF:
            marker_writes.append((i, bc.data))
        elif bc.address == DONE_SENTINEL_ADDR:
            done_writes.append((i, bc.data))
    log(f"  marker writes to $BFFF: {len(marker_writes)}")
    for i, d in marker_writes[:40]:
        log(f"    #{i:<4d} val=${d:02x}")
    log(f"  done sentinel writes to $02A8: {len(done_writes)}")
    for i, d in done_writes[:10]:
        log(f"    #{i:<4d} val=${d:02x}")


def format_result_line(res):
    """The RESULT line for one isolated run (tested offline by
    `tools/bench_ecdsa_u64.py --self-test`)."""
    if not res["ok"]:
        return f"  RESULT: TIMEOUT after wall {res['wall']:.1f}s"
    mhz = res["target_mhz"]
    cyc = res["cycles"]
    # cycles is jiffies x NTSC_CYCLES_PER_JIFFY: 1-MHz-equivalent, not
    # machine cycles at turbo.  The jiffy clock is wall-anchored (60 Hz at
    # any turbo), so the time is cycles / NTSC_CPU_HZ = jiffies / 60, the
    # bench_u64_common `ms` convention.  Dividing by the turbo MHz, as this
    # line did until 2026-10-22, read ~47x short at 48 MHz.
    jsec = cyc / NTSC_CPU_HZ
    return (f"  RESULT: COMPLETED in wall {res['wall']:.1f}s  "
            f"jiffies={res['jiffies']}  cycles@1MHz-eq={cyc}  "
            f"jiffy_time={jsec:.2f}s @ {mhz}MHz  "
            f"verify_ok={res['verify_ok']}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--timeout", type=float, default=300.0,
                    help="Per-call timeout in seconds (default 300).")
    ap.add_argument("--init-timeout", type=float, default=360.0)
    ap.add_argument("--debug-stream", action="store_true",
                    help="Capture U64E debug stream during the call.")
    ap.add_argument("--target-mhz", type=int, default=48)
    ap.add_argument("--no-reboot", action="store_true",
                    help="Skip reboot (PRG initialized and the previous "
                         "run finished)")
    args = ap.parse_args()

    host = require_host()
    password = os.environ.get("U64_PASSWORD")

    print(f"Loading PRG: {PRG_PATH}")
    with open(PRG_PATH, "rb") as f:
        prg_data = f.read()
    print(f"  {len(prg_data)} bytes")
    labels = Labels.from_file(LABELS_PATH)

    required = [
        "main_loop", "fp_misc", "bench_ticks",
        "vic_blank", "vic_unblank", "bench_start", "bench_stop",
        "ec_p256",
        "bench_ecdsa_verify_384_tramp",
        "ecdsa_inputs_384", "ecdsa_result_384",
    ]
    missing = [n for n in required if labels.address(n) is None]
    if missing:
        print(f"FATAL: missing labels: {missing}")
        sys.exit(1)

    pr = probe_u64(host, password=password)
    if not pr.reachable:
        print(f"FATAL: U64 unreachable: {pr}")
        sys.exit(2)
    print(f"  reachable: {pr}")

    local = _local_ip(host)
    print(f"  local IP: {local}")

    lock = acquire_device_lock_or_exit(host)
    transport = None
    try:
        client = Ultimate64Client(host=host, password=password, timeout=60.0)
        transport = Ultimate64Transport(host=host, password=password,
                                        client=client)
        info = client.get_info()
        print(f"  Connected: {info.get('product','?')} "
              f"fw={info.get('firmware_version','?')}")
        try:
            resolve_sweep_speeds(client, [args.target_mhz])
        except ValueError as e:
            print(f"ERROR: {e}")
            sys.exit(2)

        orig_state = snapshot_state(client)
        try:
            if not args.no_reboot:
                ok = reboot_and_prepare(
                    client, transport, prg_data, args.target_mhz,
                    init_timeout=args.init_timeout)
                if not ok:
                    print("FATAL: init sentinel never set")
                    sys.exit(2)
            else:
                why = check_skip_reboot_preconditions(transport, labels)
                if why:
                    print(f"FATAL: --no-reboot refused: {why}")
                    sys.exit(2)
                install_shim(transport)
                set_turbo_mhz(client, args.target_mhz)
                time.sleep(0.3)

            print(f"\n[ROUND 1] ecdsa_verify_384 isolated @ {args.target_mhz} MHz")
            print(f"          timeout={args.timeout:.0f}s  retries=0")

            res = run_isolated_verify384(
                client, transport, labels,
                timeout=args.timeout,
                enable_debug_stream=args.debug_stream,
                local_ip=local,
                target_mhz=args.target_mhz,
            )

            print(format_result_line(res))

            if args.debug_stream:
                summarize_debug_trace(res["debug_result"], mhz=args.target_mhz)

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
    sys.exit(result_exit_code(res))


if __name__ == "__main__":
    main()
