"""Fake C64 + result-reporting legs for `make check-bench-tools`.

Run through tools/bench_u64_common.py --self-test.  No device, no VICE.

The bench tools' REAL main(), run_sweep_for_speed(), run_one_routine() and
print_summary() run here; only the device seams are fakes.  FakeMachine
"executes" a routine when the tool hijacks main_loop: it decodes the
installed trampoline, computes the result in Python, and sets the jiffy
count and done sentinel.  Each routine can be scripted to misbehave:

    "wrong"    write garbage into the output
    "noop"     write no output at all
    "unreduced"  write fp_mod_add's / fp_mod_sub's result without the
                 reduction by p (the carry-free row's wrong value is p itself)
    "timeout"  never set the done sentinel (the routine stays in flight)

A `jiffies` entry may be a callable of the trampoline's loop count, and
`slow` delays a routine's done sentinel by that many (fake) seconds.
"""
from __future__ import annotations

import contextlib
import importlib
import io
import os
import subprocess
import sys
import time

TRAMPOLINE = 0xC000
MAIN_LOOP = 0x0835
DONE = 0x02A8
INIT = 0x02A7
PALFLAG = 0x02A6

BENCH_TOOLS = ("bench_p256_u64", "bench_p384_u64", "bench_ecdsa_u64")


class FakeLabels:
    """Distinct address per name, handed out on demand."""

    def __init__(self):
        self.table = {"main_loop": MAIN_LOOP}
        self.next = 0x2000

    def __getitem__(self, name):
        if name not in self.table:
            self.table[name] = self.next
            self.next += 0x100
            assert self.next < 0xC000, "fake label space exhausted"
        return self.table[name]

    address = __getitem__

    def name_at(self, addr):
        return next(n for n, a in self.table.items() if a == addr)


class FakeMachine:
    def __init__(self, script=None, jiffies=None, pal=0, boots=True,
                 slow=None):
        self.labels = FakeLabels()
        self.slow = dict(slow or {})
        self.done_at = 0.0
        self.loops = []           # loop count of each run
        self.script = {k: list(v) for k, v in (script or {}).items()}
        self.jiffies = dict(jiffies or {})
        self.pal = pal
        self.boots = boots
        self.mem = bytearray(65536)
        self.running = False
        self.runs = []            # routine names, in execution order
        self.clobbers = 0         # trampoline writes under a running routine
        self.interrupt_on = None

    # -- device seams -----------------------------------------------------
    def reboot(self):
        self.mem = bytearray(65536)
        self.running = False

    def run_prg(self, data):
        self.mem[PALFLAG] = self.pal
        self.mem[INIT] = 0x42 if self.boots else 0x00

    def write_memory(self, addr, data):
        if addr == TRAMPOLINE and self.running:
            self.clobbers += 1
        self.mem[addr:addr + len(data)] = data
        if addr == MAIN_LOOP + 1 and bytes(data) == b"\x00":
            self._execute()

    def read_memory(self, addr, length):
        if addr == DONE and time.monotonic() < self.done_at:
            return bytes(length)
        return bytes(self.mem[addr:addr + length])

    def resume(self):
        pass

    def close(self):
        pass

    # -- "CPU" ------------------------------------------------------------
    def _execute(self):
        code = self.mem[TRAMPOLINE:TRAMPOLINE + 96]
        loops = code[7] | (code[12] << 8)
        # From the loop top (offset 16): LDA # / STA abs pairs, then the JSR.
        reload, pc = [], 16
        while code[pc] == 0xA9:
            assert code[pc + 2] == 0x8D, "unmodelled loop-body opcode"
            reload.append((code[pc + 3] | (code[pc + 4] << 8), code[pc + 1]))
            pc += 5
        assert code[pc] == 0x20, "loop body has no JSR"
        name = self.labels.name_at(code[pc + 1] | (code[pc + 2] << 8))
        self.runs.append(name)
        self.loops.append(loops)
        if name == self.interrupt_on:
            raise KeyboardInterrupt
        queue = self.script.get(name) or self.script.get("*")
        outcome = queue.pop(0) if queue else "ok"
        if outcome == "timeout":
            self.running = True
            return
        j = self.jiffies.get(name, self.jiffies.get("*", 500))
        if callable(j):
            j = j(loops)
        ticks = self.labels["bench_ticks"]
        self.mem[ticks:ticks + 3] = j.to_bytes(3, "big")
        if outcome != "noop":
            # Twice is enough to show a second call reading clobbered state.
            for _ in range(min(loops, 2)):
                for addr, value in reload:
                    self.mem[addr] = value
                self._result(name, garbage=(outcome == "wrong"),
                             unreduced=(outcome == "unreduced"))
        self.done_at = time.monotonic() + self.slow.get(name, 0.0)
        self.mem[DONE] = 0x42

    def _get(self, addr, n):
        return int.from_bytes(self.mem[addr:addr + n], "little")

    def _store(self, addr, value, n, garbage):
        data = (value % (1 << (8 * n))).to_bytes(n, "little")
        if garbage:
            data = bytes(b ^ 0x5A for b in data)
        self.mem[addr:addr + n] = data

    def _result(self, name, garbage, unreduced=False):
        from tools.vectors import P256_P, P384_P, scalar_mul_oracle
        lab = self.labels
        wide384 = "384" in name
        n = 48 if wide384 else 32
        p = P384_P if wide384 else P256_P
        fam = "fp384" if wide384 else "fp"

        def ptr(z):
            return self._get(lab[z], 2)

        if "ecdsa_verify" in name:
            res = ("ecdsa_result_msg_384" if "with_msg" in name
                   else f"ecdsa_result_{384 if wide384 else 256}")
            self.mem[lab[res]] = 1 if garbage else 0
            return
        if "scalar_mul_var" in name:
            from bench_ecdsa_u64 import (SCALAR_MUL_VAR_256_K,
                                         SCALAR_MUL_VAR_384_K)
            k = SCALAR_MUL_VAR_384_K if wide384 else SCALAR_MUL_VAR_256_K
            x, y = scalar_mul_oracle(k, "p384" if wide384 else "p256")
            p3 = lab["ec384_p3" if wide384 else "ec_p3"]
            for i, v in enumerate((x, y, 1)):
                self._store(p3 + i * n, v, n, garbage)
            return
        if "reduce" in name:
            self._store(lab[f"{fam}_r0"],
                      self._get(lab[f"{fam}_wide"], 2 * n) % p, n, garbage)
            return
        a = self._get(ptr("fp_src1"), n)
        op = name.replace("_384", "").replace("384", "")
        assert not unreduced or op in ("fp_mod_add", "fp_mod_sub"), op
        if op == "fp_mod_inv":
            self._store(lab[f"{fam}_r0"], pow(a, -1, p), n, garbage)
            # src/mod256.s, mod384.s: on return fp_src1 points at the GCD's
            # own buffer (holding 1), not at the caller's operand.
            buf = lab[f"{fam}_inv_u"]
            self._store(buf, 1, n, False)
            self._store(lab["fp_src1"], buf, 2, False)
            return
        b = self._get(ptr("fp_src2"), n) if "sqr" not in op else a
        if op in ("fp_add", "fp_sub"):
            self._store(ptr("fp_dst"), a + b if op == "fp_add" else a - b, n,
                      garbage)
        elif op in ("fp_mod_add", "fp_mod_sub"):
            v = a + b if op == "fp_mod_add" else a - b
            self._store(ptr("fp_dst"), v if unreduced else v % p, n, garbage)
        elif op in ("fp_mul", "fp_sqr"):
            self._store(lab[f"{fam}_wide"], a * b, 2 * n, garbage)
        elif op in ("fp_mod_mul", "fp_mod_sqr"):
            self._store(lab[f"{fam}_wide"], a * b, 2 * n, garbage)
            self._store(lab[f"{fam}_r0"], (a * b) % p, n, garbage)
        else:
            raise AssertionError(f"fake machine cannot execute {name}")


class _Obj:
    def __init__(self, **kw):
        self.__dict__.update(kw)


def _row_name(tool, row):
    return row[1] if tool == "bench_ecdsa_u64" else row[0]


@contextlib.contextmanager
def _patched(obj, **values):
    missing = object()
    saved = {k: getattr(obj, k, missing) for k in values}
    for k, v in values.items():
        setattr(obj, k, v)
    try:
        yield
    finally:
        for k, v in saved.items():
            if v is missing:
                delattr(obj, k)
            else:
                setattr(obj, k, v)


def drive(tool, machine, client, plan=None, argv=(), prg_path="", extra=None,
          single=True):
    """Run a bench tool's real main() end to end against `machine`.
    single=False leaves --prg/--labels off (bench_ecdsa_u64 compare mode).

    Returns (exit code or exception, stdout).
    """
    m = importlib.import_module(tool)
    real_reboot, real_run = client.reboot, client.run_prg

    def reboot():
        real_reboot()
        machine.reboot()

    def run_prg(data):
        real_run(data)
        machine.run_prg(data)

    client.reboot, client.run_prg = reboot, run_prg
    patches = {
        "probe_u64": lambda host, **kw: _Obj(reachable=True),
        "acquire_device_lock_or_exit":
            lambda host, **kw: _Obj(release=lambda: None),
        "liveness_probe": lambda host, **kw: _Obj(
            healthy=True, summary="fake", recommendation=None),
        "Ultimate64Client": lambda **kw: client,
        "Ultimate64Transport": lambda **kw: machine,
        "snapshot_state": lambda c: None,
        "restore_state": lambda c, s: None,
        "get_turbo_mhz": lambda c: None,
        "Labels": _Obj(from_file=lambda path: machine.labels),
    }
    if plan is not None:
        rows = {_row_name(tool, r): r for r in m.BENCH_PLAN}
        patches["BENCH_PLAN"] = [rows[n] for n in plan]
    patches.update(extra or {})
    patches = {k: v for k, v in patches.items() if hasattr(m, k)}
    buf = io.StringIO()
    result = 0
    saved_argv, saved_host = sys.argv, os.environ.get("U64_HOST")
    base = ["--prg", prg_path, "--labels", prg_path] if single else []
    sys.argv = [tool + ".py", *base, *argv]
    os.environ["U64_HOST"] = "fake.invalid"
    try:
        with _patched(m, **patches), contextlib.redirect_stdout(buf):
            m.main()
    except SystemExit as e:
        result = e.code
    except KeyboardInterrupt as e:
        result = e
    except Exception as e:
        result = e
    finally:
        sys.argv = saved_argv
        if saved_host is None:
            os.environ.pop("U64_HOST", None)
        else:
            os.environ["U64_HOST"] = saved_host
    return result, buf.getvalue()


def _table_rows(out, name):
    """Summary-table rows for `name` (the per-call lines say 'loops=')."""
    return [ln for ln in out.splitlines()
            if ln.startswith(f"  {name} ") and "loops=" not in ln]


def _call_line(out, name):
    return next((ln for ln in out.splitlines()
                 if ln.startswith(f"  {name} ") and "loops=" in ln), "")


# (tool, two rows of its plan as (row name, routine label))
_CASES = {
    "bench_p256_u64": (("fp_add", "fp_add"), ("fp_sub", "fp_sub")),
    "bench_p384_u64": (("fp_add_384", "fp_add_384"),
                       ("fp_sub_384", "fp_sub_384")),
    "bench_ecdsa_u64": (
        ("ecdsa_verify_256", "bench_ecdsa_verify_256_tramp"),
        ("ecdsa_verify_384", "bench_ecdsa_verify_384_tramp")),
}


def reporting_legs(check, client_factory, prg_path):
    """Retry marking, exit status, floor, PAL/NTSC and TIMEOUT legs."""
    for tool, ((row, label), (row2, label2)) in _CASES.items():
        plan = [row, row2]
        one = ["--speeds", "16"]

        def go(argv=one, client=None, **kw):
            machine = FakeMachine(**kw)
            rc, out = drive(tool, machine, client or client_factory(),
                            plan=plan, argv=argv, prg_path=prg_path)
            return rc, out, machine

        rc, out, mc = go()
        check(f"{tool}: clean run exits 0 with no retry/floor flags",
              rc in (0, None) and "RETRIED" not in out
              and "JIFFY-FLOOR" not in out
              and not any("*" in ln or "~" in ln
                          for ln in _table_rows(out, row)),
              f"rc={rc!r}")

        # flaky: wrong once, then right
        rc, out, mc = go(script={label: ["wrong"]})
        line = _call_line(out, row)
        rows = _table_rows(out, row)
        check(f"{tool}: flaky row prints the failed attempt",
              "UNVERIFIED" in line, f"line={line!r}")
        check(f"{tool}: flaky row is marked RETRIED on its result line",
              "RETRIED" in line, f"line={line!r}")
        check(f"{tool}: flaky row is marked '*' in every summary table",
              len(rows) == 2 and all("*" in ln for ln in rows),
              f"rows={rows}")
        check(f"{tool}: summary counts the retried row",
              "1 row(s) passed only after a retry" in out)

        for what, kw, short in (
                ("all-UNVERIFIED", {"script": {"*": ["wrong"] * 20}},
                 "UNVRF"),
                ("TIMEOUT", {"script": {label: ["timeout"] * 3}}, "T/O"),
                ("never booted", {"boots": False}, "INIT"),
                ("0 jiffies", {"jiffies": {label: 0}}, "SKIP0")):
            rc, out, mc = go(**kw)
            rows = _table_rows(out, row)
            check(f"{tool}: {what} exits 1", rc == 1, f"rc={rc!r}")
            check(f"{tool}: {what} shows {short} in the summary",
                  bool(rows) and short in rows[0], f"rows={rows}")

        # A clock that never ticks: the sweeps re-run once with more loops
        # (rescale_legs), ECDSA rows not at all.
        want_runs = 1 if tool == "bench_ecdsa_u64" else 2
        rc, out, mc = go(jiffies={label: 0})
        check(f"{tool}: a 0-jiffy row is not retried until a tick lands",
              mc.runs.count(label) == want_runs, f"runs={mc.runs}")

        # interrupted sweep
        machine = FakeMachine()
        machine.interrupt_on = label2
        rc, out = drive(tool, machine, client_factory(), plan=plan,
                        argv=one, prg_path=prg_path)
        check(f"{tool}: interrupted sweep exits non-zero",
              rc not in (0, None), f"rc={rc!r}")

        # jiffy floor
        rc, out, mc = go(jiffies={label: 3})
        line = _call_line(out, row)
        rows = _table_rows(out, row)
        check(f"{tool}: 3-jiffy row is flagged on its result line",
              "JIFFY-FLOOR" in line, f"line={line!r}")
        check(f"{tool}: 3-jiffy row is marked '~' in every summary table",
              len(rows) == 2 and all("~" in ln for ln in rows),
              f"rows={rows}")
        check(f"{tool}: summary counts the floor row",
              "1 row(s) at the jiffy floor" in out)

        # PAL / NTSC latch from $02A6
        for pal, cpj, std in ((0, 17045, "NTSC"), (1, 16421, "PAL")):
            rc, out, mc = go(pal=pal)
            m = importlib.import_module(tool)
            loops = next(int(r[2] if tool == "bench_ecdsa_u64" else 1)
                         for r in m.BENCH_PLAN if _row_name(tool, r) == row)
            if tool != "bench_ecdsa_u64":
                base = next(r[1] for r in m.BENCH_PLAN if r[0] == row)
                loops = m.scaled_loops(base, 16)
            want = 500 * cpj // loops
            got = out.replace(",", "")
            check(f"{tool}: $02A6={pal} -> cycles use {cpj} ({want})",
                  any(str(want) in ln.split()
                      for ln in _table_rows(got, row)),
                  f"rows={_table_rows(got, row)}")
            check(f"{tool}: $02A6={pal} -> run log says {std}",
                  f"$02A6={pal} ({std}" in out)

        # TIMEOUT: nothing may be installed under the running routine
        rc, out, mc = go(argv=["--speeds", "16,48"],
                         script={label: ["timeout"]})
        check(f"{tool}: no trampoline install under a timed-out routine",
              mc.clobbers == 0, f"clobbers={mc.clobbers} runs={mc.runs}")
        check(f"{tool}: rest of that speed is NOT_RUN, next speed runs",
              mc.runs == [label, label, label2]
              and "NOT_RUN" in _call_line(out, row2),
              f"runs={mc.runs} line={_call_line(out, row2)!r}")


#: (tool, positional argv, its MHz flag): the diag tools that also reboot.
_DIAG_CASES = (("diag_verify384_turbo", [], "--target-mhz"),
               ("debug_u64_hang", ["fp_mul"], "--mhz"))


def generation_legs(check, generations, prg_path):
    """Each tool's REAL main() and run_sweep_for_speed() on each generation.

    The bare run keeps the arguments the tool itself hands
    reboot_and_prepare, so a boot speed the device lacks (init_mhz=64 on a
    U64E) reaches set_turbo_mhz here, as it would mid-run after a reboot.
    `generations` maps a device name to a factory for its fake client.
    """
    _diag_generation_legs(check, generations, prg_path)
    for tool, ((row, _label), _second) in _CASES.items():
        for dev, make_client in generations.items():
            client, machine = make_client(), FakeMachine()
            rc, _out = drive(tool, machine, client, plan=[row],
                             prg_path=prg_path)
            set_speeds = [e[2]["CPU Speed"] for e in client.events
                          if e[0] == "set" and "CPU Speed" in e[2]]
            check(f"{tool}: {dev} bare run boots and sweeps only speeds the "
                  f"device has",
                  rc in (0, None) and bool(machine.runs) and bool(set_speeds)
                  and all(s in client.cpu_presets for s in set_speeds),
                  f"rc={rc!r} runs={len(machine.runs)} set={set_speeds}")

        # The leg's own control: the same run with a U64E booted at 64 MHz.
        m = importlib.import_module(tool)
        real = m.reboot_and_prepare

        def boot_at_64(*a, **kw):
            return real(*a, **{**kw, "init_mhz": 64})

        machine = FakeMachine()
        rc, _out = drive(tool, machine, generations["U64E"](), plan=[row],
                         prg_path=prg_path,
                         extra={"reboot_and_prepare": boot_at_64})
        check(f"{tool}: control -- a 64 MHz boot on a U64E is caught",
              _unsupported(rc, 64) and not machine.runs,
              f"rc={rc!r} runs={len(machine.runs)}")


def _diag_generation_legs(check, generations, prg_path):
    """The same question for the diag tools, at their own default speed."""
    for tool, argv, _flag in _DIAG_CASES:
        for dev, make_client in generations.items():
            client = make_client()
            rc, ev = _drive_diag(tool, argv, client, prg_path)
            set_speeds = [e[2]["CPU Speed"] for e in ev
                          if e[0] == "set" and "CPU Speed" in e[2]]
            check(f"{tool}: {dev} bare run boots at only speeds the device has",
                  isinstance(rc, _PastTheCheck) and ("reboot",) in ev
                  and bool(set_speeds)
                  and all(s in client.cpu_presets for s in set_speeds),
                  f"rc={rc!r} set={set_speeds}")


def _unsupported(rc, mhz):
    """The harness refusing a speed the device lacks -- not any failure."""
    return isinstance(rc, ValueError) and f"speed {mhz} not supported" in str(rc)


def rescale_legs(check, client_factory, prg_path):
    """A healthy call shorter than one jiffy must still yield a figure."""
    for tool, row in (("bench_p256_u64", "fp_mod_inv"),
                      ("bench_p384_u64", "fp_mod_inv_384")):
        def go(**kw):
            machine = FakeMachine(**kw)
            rc, out = drive(tool, machine, client_factory(), plan=[row],
                            argv=["--speeds", "16"], prg_path=prg_path)
            return rc, out, machine

        def quarter(loops):          # a call of a quarter jiffy
            return loops // 4

        rc, out, mc = go(jiffies={row: quarter})
        line, rows = _call_line(out, row), _table_rows(out, row)
        check(f"{tool}: sub-jiffy {row} exits 0", rc in (0, None),
              f"rc={rc!r} line={line!r}")
        check(f"{tool}: sub-jiffy {row} is re-run once at loops=64",
              mc.loops == [1, 64], f"loops={mc.loops}")
        check(f"{tool}: its result line is flagged RESCALED and at the floor",
              "RESCALED" in line and "JIFFY-FLOOR" in line, f"line={line!r}")
        want = str(16 * 17045 // 64)
        check(f"{tool}: the figure is per call ({want}) and marked '^'",
              bool(rows) and f"{want}~^" in rows[0].split()
              and "^" in rows[-1], f"rows={rows}")
        check(f"{tool}: summary counts the rescaled row",
              "1 row(s) read 0 jiffies" in out)

        rc, out, mc = go(jiffies={row: quarter}, script={row: ["ok", "wrong"]})
        line = _call_line(out, row)
        check(f"{tool}: a retry of the re-run keeps the larger loop count",
              rc in (0, None) and mc.loops == [1, 64, 64]
              and "RETRIED" in line and "RESCALED" in line,
              f"rc={rc!r} loops={mc.loops} line={line!r}")

        # 0 jiffies from a call that took 20 s (inside its timeout) is a
        # clock that did not count; 64x that call would only time out.
        rc, out, mc = go(jiffies={row: 0}, slow={row: 20.0})
        line = _call_line(out, row)
        check(f"{tool}: a slow 0-jiffy call is SKIP, not re-run",
              rc == 1 and mc.loops == [1] and "SKIP(0 jiffies)" in line,
              f"rc={rc!r} loops={mc.loops} line={line!r}")


def gate_legs(check, client_factory, prg_path):
    """A gate must not pass on output the previous row (or attempt) left."""
    for tool, plan, label, row in (
            ("bench_p256_u64", ["fp_mod_reduce256", "fp_mod_mul"],
             "fp_mod_mul", "fp_mod_mul"),
            ("bench_p384_u64", ["fp_mod_reduce384", "fp_mod_mul_384"],
             "fp_mod_mul_384", "fp_mod_mul_384")):
        machine = FakeMachine(script={label: ["noop"] * 3})
        rc, out = drive(tool, machine, client_factory(), plan=plan,
                        argv=["--speeds", "16"], prg_path=prg_path)
        line = _call_line(out, row)
        check(f"{tool}: {row} that writes nothing is UNVERIFIED",
              "UNVERIFIED" in line, f"line={line!r}")

    # Every row: whatever the gate reads, setup must have written first.
    for tool in BENCH_TOOLS:
        m = importlib.import_module(tool)
        stale = []
        for r in m.BENCH_PLAN:
            setup, verify = ((r[3], r[4]) if tool == "bench_ecdsa_u64"
                             else (r[2], r[3]))
            machine = FakeMachine()
            written, read = set(), set()

            def write(addr, data):
                written.update(range(addr, addr + len(data)))
                machine.mem[addr:addr + len(data)] = data

            def rd(addr, length):
                read.update(range(addr, addr + length))
                return machine.read_memory(addr, length)

            setup(_Obj(write_memory=write), machine.labels)
            try:
                verify(_Obj(read_memory=rd), machine.labels)
            except Exception:
                pass
            if not read or read - written:
                stale.append(_row_name(tool, r))
        check(f"{tool}: every row's setup poisons what its gate reads",
              not stale, f"stale={stale}")


def _correction_arms(p, n):
    """(op, route, predicate) for every way into add's and sub's correction.
    fp_mod_add reduces on a carry out, and separately on a carry-free sum
    that is still >= p."""
    top = 1 << (8 * n)
    return (("fp_mod_add", "carry-out", lambda a, b: a + b >= top),
            ("fp_mod_add", "no-carry", lambda a, b: p <= a + b < top),
            ("fp_mod_sub", "borrow", lambda a, b: a < b))


def _operands(machine, n):
    return [machine._get(machine._get(machine.labels[z], 2), n)
            for z in ("fp_src1", "fp_src2")]


def arm_legs(check, client_factory, prg_path):
    """Some row must take each modular correction route of add and of sub."""
    from tools.vectors import P256_P, P384_P
    for tool, p, n, suffix in (("bench_p256_u64", P256_P, 32, ""),
                               ("bench_p384_u64", P384_P, 48, "_384")):
        m = importlib.import_module(tool)
        for op, route, takes in _correction_arms(p, n):
            hits = []
            for r in m.BENCH_PLAN:
                if r[0].split(":")[0] != op + suffix:
                    continue
                machine = FakeMachine()
                r[2](machine, machine.labels)
                if takes(*_operands(machine, n)):
                    hits.append(r[0])
            check(f"{tool}: a {op}{suffix} row takes the {route} route",
                  bool(hits), f"hits={hits}")
            if hits:
                rc, out = drive(tool, FakeMachine(), client_factory(),
                                plan=hits, argv=["--speeds", "16"],
                                prg_path=prg_path)
                check(f"{tool}: {hits[0]} gates and times cleanly",
                      rc in (0, None), f"rc={rc!r}")
            for hit in hits:
                label = hit.split(":")[0]
                for bad in ("unreduced", "wrong"):
                    machine = FakeMachine(script={label: [bad] * 20})
                    rc, out = drive(tool, machine, client_factory(),
                                    plan=[hit], argv=["--speeds", "16"],
                                    prg_path=prg_path)
                    line, rows = _call_line(out, hit), _table_rows(out, hit)
                    check(f"{tool}: {hit} gate rejects the {bad} result",
                          rc == 1 and bool(machine.runs)
                          and "UNVERIFIED" in line
                          and bool(rows) and "UNVRF" in rows[0],
                          f"rc={rc!r} line={line!r} rows={rows}")


def vice_gate_legs(check):
    """The VICE benches' plans and gates, driven through their own
    bench_routine() on a FakeMachine."""
    from tools.vectors import P256_P, P384_P
    for tool, p, n, suffix, reduce_row in (
            ("bench_p256", P256_P, 32, "", "fp_mod_reduce256"),
            ("bench_p384", P384_P, 48, "_384", "fp_mod_reduce384")):
        m = importlib.import_module(tool)
        rows = {r[0]: r for r in m.BENCH_PLAN}

        def run(machine, row, computes=True, bad=None):
            """True if the row's gate accepted the output.  `bad` is a
            FakeMachine outcome: "wrong" or "unreduced"."""
            name, loops, setup, verify, timeout = rows[row]
            label = name.split(":")[0]

            def jsr(t, addr, timeout=None):
                if computes and addr == machine.labels[label]:
                    machine._result(label, garbage=(bad == "wrong"),
                                    unreduced=(bad == "unreduced"))

            with _patched(m, jsr=jsr,
                          write_bytes=lambda t, a, d: t.write_memory(a, d),
                          read_bytes=lambda t, a, k: t.read_memory(a, k)):
                try:
                    m.bench_routine(machine, machine.labels, name, loops,
                                    setup_fn=setup, verify_fn=verify)
                except RuntimeError:
                    return False
            return True

        stale = []
        for name, _loops, setup, verify, _timeout in m.BENCH_PLAN:
            machine = FakeMachine()
            written, read = set(), set()

            def write(t, addr, data):
                written.update(range(addr, addr + len(data)))
                machine.mem[addr:addr + len(data)] = data

            def rd(t, addr, length):
                read.update(range(addr, addr + length))
                return machine.read_memory(addr, length)

            with _patched(m, write_bytes=write, read_bytes=rd):
                setup(machine, machine.labels)
                verify(machine, machine.labels)
            if not read or read - written:
                stale.append(name)
        check(f"{tool}: every row's setup poisons what its gate reads",
              not stale, f"stale={stale}")

        machine = FakeMachine()
        mul = "fp_mod_mul" + suffix
        first = run(machine, reduce_row)
        check(f"{tool}: {mul} that writes nothing is UNVERIFIED",
              first and not run(machine, mul, computes=False))

        for op, route, takes in _correction_arms(p, n):
            hits = []
            for name, _loops, setup, _verify, _timeout in m.BENCH_PLAN:
                if name.split(":")[0] != op + suffix:
                    continue
                machine = FakeMachine()
                with _patched(m, write_bytes=lambda t, a, d:
                              t.write_memory(a, d)):
                    setup(machine, machine.labels)
                if takes(*_operands(machine, n)):
                    hits.append(name)
            check(f"{tool}: a {op}{suffix} row takes the {route} route",
                  bool(hits), f"hits={hits}")
            for hit in hits:
                check(f"{tool}: {hit} gate accepts the right result",
                      run(FakeMachine(), hit))
                check(f"{tool}: {hit} gate rejects no output",
                      not run(FakeMachine(), hit, computes=False))
                for bad in ("unreduced", "wrong"):
                    check(f"{tool}: {hit} gate rejects the {bad} result",
                          not run(FakeMachine(), hit, bad=bad))


def debug_stream_legs(check, client_factory, prg_path):
    """A lossy capture must not print a cycle delta."""
    def cycle(data):
        return _Obj(is_cpu=True, is_write=True, address=0xBFFF, data=data)

    filler = _Obj(is_cpu=True, is_write=False, address=0, data=0)
    for dropped in (0, 1000):
        class Cap:
            def __init__(self, **kw):
                pass

            def start(self):
                pass

            def stop(self):
                return _Obj(trace=[cycle(0x80)] + [filler] * 99
                            + [cycle(0x81)], packets_dropped=dropped)

        client = client_factory()
        client.stream_debug_start = lambda dest: None
        client.stream_debug_stop = lambda: None
        rc, out = drive(
            "bench_ecdsa_u64", FakeMachine(), client,
            plan=["ecdsa_verify_256"],
            argv=["--speeds", "16", "--debug-stream"], prg_path=prg_path,
            extra={"_DEBUG_CAPTURE_OK": True, "DebugCapture": Cap,
                   "set_debug_stream_mode": lambda c, mode: None,
                   "DEBUG_MODE_6510": 0, "DEFAULT_DEBUG_PORT": 11002})
        line = _call_line(out, "ecdsa_verify_256")
        if dropped == 0:
            check("bench_ecdsa_u64: lossless capture prints dbg=100",
                  "dbg=100" in line, f"rc={rc!r} line={line!r}")
        else:
            check("bench_ecdsa_u64: 1000 dropped packets -> no dbg= delta",
                  "dbg=" not in line, f"line={line!r}")
            check("bench_ecdsa_u64: the drop count is printed",
                  "1000 packets dropped" in line, f"line={line!r}")


class _CompareMachine(FakeMachine):
    """A FakeMachine whose timings depend on which boot is running.

    `boots_plan` is one dict per expected run_prg, in order:
    {"jiffies": j, "wall": seconds, "script": {label: [outcomes]}}, plus
    optional transport faults, all in (fake) seconds:
      "request_late"  the hijack write reaches the C64 this long after it
                      is issued
      "reply_late"    the hijack write's reply comes back this long after
                      the C64 started
      "slow_resume"   the resume() right after the hijack takes this long
      "read_dur"      each read of the done sentinel takes this long
      "read_raises"   this many reads of bench_ticks raise OSError
    and "boots": False for a run whose init sentinel never appears.
    The two PRGs carry DIFFERENT label addresses, so a run driven with the
    other build's labels cannot be executed.
    """

    def __init__(self, boots_plan, labels_by_prg):
        super().__init__()
        self.plan = list(boots_plan)
        self.labels_by_prg = labels_by_prg
        self.uploads = []
        self.cfg = {}
        self.resume_delay = 0.0
        self.raises = 0

    def write_memory(self, addr, data):
        hijack = addr == MAIN_LOOP + 1 and bytes(data) == b"\x00"
        if hijack:
            time.sleep(self.cfg.get("request_late", 0.0))
        super().write_memory(addr, data)
        if hijack:
            time.sleep(self.cfg.get("reply_late", 0.0))
            self.resume_delay = self.cfg.get("slow_resume", 0.0)

    def read_memory(self, addr, length):
        if addr == DONE:
            time.sleep(self.cfg.get("read_dur", 0.0))
        if addr == self.labels.table.get("bench_ticks") and self.raises:
            self.raises -= 1
            raise OSError("simulated read failure")
        return super().read_memory(addr, length)

    def resume(self):
        delay, self.resume_delay = self.resume_delay, 0.0
        time.sleep(delay)

    def run_prg(self, data):
        cfg = self.cfg = self.plan[len(self.uploads)]
        self.uploads.append(bytes(data))
        self.labels = self.labels_by_prg[bytes(data)]
        self.pal = cfg.get("pal", 0)
        self.boots = cfg.get("boots", True)
        self.raises = cfg.get("read_raises", 0)
        if cfg.get("interrupt"):
            self.interrupt_on = cfg["interrupt"]
        self.jiffies = {"*": cfg.get("jiffies", 500)}
        # poll_done_sentinel looks every 0.2 s in compare mode: half a step
        # short of `wall` makes the measured wall come out at `wall`.
        wall = cfg.get("wall", 30.0)
        self.slow = _Always(wall - 0.1)
        self.script = {k: list(v) for k, v in cfg.get("script", {}).items()}
        super().run_prg(data)


class _Always(dict):
    def __init__(self, value):
        super().__init__()
        self.value = value

    def get(self, key, default=None):
        return self.value


_V256, _V384 = "ecdsa_verify_256", "ecdsa_verify_384"
_T256 = "bench_ecdsa_verify_256_tramp"


def _compare_row(out, name):
    """The compare table's row for `name` (per-call lines say 'loops=')."""
    rows = _table_rows(out, name)
    return rows[0].split() if len(rows) == 1 else []


def _compare_start_legs(check, go, timing, client_factory):
    """Where a run's wall-clock starts, and what the verdict needs."""
    flat = ((1800, 30.0),) * 3

    def one(boots):
        rc, out, _mc = go(client_factory(), boots)
        return _compare_row(out, _V256), out

    # The C64 starts when the hijack write lands, not when its reply and
    # the resume come back.
    for what, late in (("C only", ("r1",)), ("B1 and B2", ("r0", "r2"))):
        row, _out = one(timing(*flat, **{k: {"reply_late": 0.6}
                                        for k in late}))
        check(f"compare: hijack reply 0.6 s late on {what}: walls equal, "
              f"WITHIN-NOISE",
              row[2:3] == ["30.00/30.00/30.00"]
              and row[-1:] == ["WITHIN-NOISE"], f"row={row}")
    # The other side of the same uncertainty: the write itself is late, so
    # the run really does start 0.6 s after the timestamp.
    for what, late, jiffies in (
            ("C only", ("r1",), (1800, 1803, 1800)),
            ("B1 and B2", ("r0", "r2"), (1803, 1800, 1803))):
        row, _out = one(timing(*((j, 30.0) for j in jiffies),
                               **{k: {"request_late": 0.6} for k in late}))
        check(f"compare: hijack write 0.6 s late on {what} is inside the "
              f"start uncertainty: WITHIN-NOISE",
              row[-1:] == ["WITHIN-NOISE"], f"row={row}")
    row, _out = one(timing((1800, 30.0), (1500, 25.0), (1800, 30.0),
                           r1={"reply_late": 0.6}))
    check("compare: a delta beyond the start uncertainty is still FASTER",
          row[-1:] == ["FASTER"], f"row={row}")
    # A resume slower than the routine: the first poll finds it done, and
    # all that is known is that it ended some time after the hijack.
    row, _out = one(timing((1800, 30.0), (1803, 30.0), (1800, 30.0),
                           r1={"slow_resume": 40.0}))
    check("compare: done at the first poll is bounded from the hijack: "
          "WITHIN-NOISE", row[-1:] == ["WITHIN-NOISE"], f"row={row}")

    for what, c in (("wall slower, jiffies faster", (1788, 31.0)),
                    ("wall faster, jiffies slower", (1812, 29.0)),
                    ("wall faster, jiffies unchanged", (1800, 29.0))):
        row, out = one(timing((1800, 30.0), c, (1800, 30.0)))
        check(f"compare: {what} is INCONSISTENT",
              row[-1:] == ["INCONSISTENT"], f"row={row}")


def _compare_floor_legs(check, go, timing, client_factory):
    """The noise floor, the per-speed bookkeeping and the printed cost."""
    def run(boots, **kw):
        return go(client_factory(), boots, **kw)

    def one(boots):
        rc, out, _mc = run(boots)
        return _compare_row(out, _V256), out

    # spread is |B1-B2|, all of it
    row, _out = one(timing((1920, 32.0), (1776, 29.6), (1800, 30.0)))
    check("compare: B2 faster than B1 still gives a positive spread",
          row[-4:] == ["6.45%", "-4.52%", "-4.52%", "WITHIN-NOISE"],
          f"row={row}")
    row, _out = one(timing((1800, 30.0), (1776, 29.6), (1920, 32.0)))
    check("compare: a delta above half the spread is WITHIN-NOISE",
          row[-1:] == ["WITHIN-NOISE"], f"row={row}")

    # the resolution is the largest of the three runs', whichever it is
    for boot, who in enumerate(("B1", "C", "B2")):
        row, _out = one(timing((1800, 30.0), (1776, 29.6), (1800, 30.0),
                               **{f"r{boot}": {"reply_late": 0.6}}))
        check(f"compare: a wide start gap on {who} alone sets the floor",
              row[2:3] == ["30.00/29.60/30.00"]
              and row[-1:] == ["WITHIN-NOISE"], f"row={row}")

    # the poll gap runs from the last empty look's ISSUE: 0.5 read + 0.2
    # sleep + 0.5 read = 1.2 s of 30.6
    slow = {"read_dur": 0.5}
    _row, out = one(timing(*((1800, 30.2),) * 3,
                           r0=slow, r1=slow, r2=slow))
    check("compare: resolution includes both reads around the last poll gap",
          "up to 3.92%" in out,
          next((ln for ln in out.splitlines() if "resolution" in ln), ""))

    # the floor's slack is float noise, not 50 ms
    m = importlib.import_module("bench_ecdsa_u64")

    def res(wall):
        return {"ok": True, "run_wall": wall, "wall_resolution": 0.2,
                "jiffies": round(wall * 60), "cycles_per_jiffy": 17045}

    for wall, want in ((30.23, "SLOWER"), (29.77, "FASTER"),
                       (30.2, "WITHIN-NOISE")):
        got = m.compare_row(res(30.0), res(wall), res(30.0))["verdict"]
        check(f"compare: {wall} s against 30.0 s, floor 0.2 s, is {want}",
              got == want, f"got {got}")

    for boot, who in enumerate(("B1", "C", "B2")):
        row, _out = one(timing((1800, 30.0), (1500, 25.0), (1800, 30.0),
                               **{f"r{boot}": {"pal": 1}}))
        check(f"compare: PAL boot of {who} alone gives no jiffy delta",
              row[-2:-1] == ["-"], f"row={row}")
        rc, out, _mc = run(timing(
            (1800, 30.0), (1500, 25.0), (1800, 30.0),
            **{f"r{boot}": {"boots": False}}))
        row = _compare_row(out, _V256)
        check(f"compare: {who} never boots: exit 1, UNVERIFIED, no delta",
              rc == 1 and len(row) > 1 and row[1].split("/")[boot] == "INIT"
              and row[-4:] == ["-", "-", "-", "UNVERIFIED"],
              f"rc={rc!r} row={row}")

    # two speeds with different timings, and a failure at the first only
    at16 = timing((1800, 30.0), (1500, 25.0), (1800, 30.0))
    at48 = timing((1200, 20.0), (1440, 24.0), (1200, 20.0))
    rc, out, _mc = run(at16 + at48, speeds="16,48")
    got = [r.split()[1:3] for r in _table_rows(out, _V256)]
    want = [["1800/1500/1800", "30.00/25.00/30.00"],
            ["1200/1440/1200", "20.00/24.00/20.00"]]
    check("compare: each speed's table shows that speed's runs",
          got == want, f"got={got}")
    check("compare: cost line, two speeds",
          "Compare mode: 3 reboot+upload cycles per speed, 6 for this run"
          in out)
    rc, out, _mc = run(at16)
    check("compare: cost line, one speed",
          "Compare mode: 3 reboot+upload cycles per speed, 3 for this run"
          in out)
    bad16 = timing((1800, 30.0), (1500, 25.0), (1800, 30.0),
                   r1={"script": {_T256: ["wrong"] * 3}})
    rc, out, _mc = run(bad16 + at48, speeds="16,48")
    check("compare: a failure at the first speed only still exits 1",
          rc == 1, f"rc={rc!r}")


def _compare_text_legs(check, go, timing, client_factory):
    """The retry marks, their legend and the calibration reminder."""
    boots = timing((1800, 30.0), (1500, 25.0), (1800, 30.0))
    boots[1]["read_raises"] = 1
    rc, out, _mc = go(client_factory(), boots)
    row = _compare_row(out, _V256)
    check("compare: retry after an exception is '*' and keeps the verdict",
          rc in (0, None) and row[1:2] == ["1800/1500*/1800"]
          and row[-1:] == ["FASTER"], f"rc={rc!r} row={row}")
    check("compare: legend explains '*' as an exception, verdict kept",
          "* passed after a retry following an exception (verdict kept)"
          in out)
    rc, out, _mc = go(client_factory(), timing(
        (1800, 30.0), (1500, 25.0), (1800, 30.0),
        r1={"script": {_T256: ["wrong"]}}))
    row = _compare_row(out, _V256)
    check("compare: retry after a gate mismatch is '!' and UNVERIFIED",
          rc == 1 and row[1:2] == ["1800/1500!/1800"]
          and row[-1:] == ["UNVERIFIED"], f"rc={rc!r} row={row}")
    check("compare: legend explains '!' as a mismatch, row UNVERIFIED",
          "! passed after a retry following a gate MISMATCH (row is "
          "UNVERIFIED)" in out)

    reminder = "the verdict column is a noise calibration"
    same = timing(*((1800, 30.0),) * 3)
    rc, out, _mc = go(client_factory(), same, cand_key="twin",
                      more=["--allow-identical-prgs"])
    check("compare: --allow-identical-prgs prints the calibration reminder",
          reminder in out, f"rc={rc!r}")
    rc, out, _mc = go(client_factory(), same)
    check("compare: no calibration reminder without the flag",
          rc in (0, None) and reminder not in out, f"rc={rc!r}")


def compare_legs(check, generations):
    """bench_ecdsa_u64 compare mode: its real main() on each generation."""
    import hashlib
    import tempfile
    tool = "bench_ecdsa_u64"
    plan = [_V256, _V384]
    with tempfile.TemporaryDirectory() as tmp:
        files = {}
        for key, content in (("base", b"\x01\x08BASE"),
                             ("cand", b"\x01\x08CAND"),
                             ("twin", b"\x01\x08BASE")):
            path = os.path.join(tmp, key)
            with open(path, "wb") as f:
                f.write(content)
            files[key] = (path, content)
        base, cand = files["base"], files["cand"]

        def go(client, boots, speeds="16", cand_key="cand", more=(),
               args=None, script_plan=plan, extra=None, drop=None):
            labels = {base[1]: FakeLabels(), cand[1]: FakeLabels()}
            labels[cand[1]].next = 0x6000
            if drop:
                which, gone = drop
                one = labels[files[which][1]]
                one.address = lambda n, one=one: None if n == gone else one[n]
            by_path = {base[0]: labels[base[1]], cand[0]: labels[cand[1]],
                       files["twin"][0]: labels[base[1]]}
            machine = _CompareMachine(boots, labels)
            other = files[cand_key]
            if args is None:
                args = ["--baseline-prg", base[0], "--baseline-labels",
                        base[0], "--candidate-prg", other[0],
                        "--candidate-labels", other[0]]
            events = client.events

            def lock(host, **kw):
                events.append(("lock",))
                return _Obj(release=lambda: events.append(("unlock",)))

            rc, out = drive(
                tool, machine, client, plan=script_plan, single=False,
                argv=[*args, "--speeds", speeds, *more],
                extra={"acquire_device_lock_or_exit": lock,
                       "Labels": _Obj(from_file=lambda p: by_path[p]),
                       **(extra or {})})
            return rc, out, machine

        def timing(b1, c, b2, **kw):
            boots = [{"jiffies": j, "wall": w} for j, w in (b1, c, b2)]
            for i, extra in kw.items():
                boots[int(i[1:])].update(extra)
            return boots

        def writes(client):
            return [e for e in client.events
                    if e[0] in ("set", "reboot", "run_prg")]

        for dev, make_client in generations.items():
            tag = f"compare[{dev}]"
            # delta arithmetic; jiffies and wall move by different amounts
            client = make_client()
            rc, out, mc = go(client, timing((1800, 30.0), (1600, 25.0),
                                            (1860, 31.0)))
            row = _compare_row(out, _V256)
            check(f"{tag}: clean compare exits 0", rc in (0, None),
                  f"rc={rc!r} {out[-800:]}")
            check(f"{tag}: run order is baseline, candidate, baseline",
                  mc.uploads == [base[1], cand[1], base[1]],
                  f"uploads={mc.uploads}")
            marks = [e[0] for e in client.events
                     if e[0] in ("lock", "unlock", "run_prg")]
            check(f"{tag}: all three runs under one lock hold",
                  marks == ["lock", "run_prg", "run_prg", "run_prg",
                            "unlock"], f"marks={marks}")
            want = ["1800/1600/1860", "30.00/25.00/31.00", "3.28%", "-18.03%",
                    "-12.57%", "FASTER"]
            check(f"{tag}: row reports jiffies, wall, spread, both deltas",
                  row[1:] == want, f"row={row} want={want}")
            for key in ("base", "cand"):
                data = files[key][1]
                check(f"{tag}: prints sha256 and size of the {key} PRG",
                      hashlib.sha256(data).hexdigest() in out
                      and f"{len(data)} bytes" in out)

            rc, out, mc = go(make_client(), timing((1800, 30.0), (2100, 35.0),
                                                   (1800, 30.0)))
            row = _compare_row(out, _V256)
            check(f"{tag}: a slower candidate is SLOWER, delta +16.67%",
                  row[-3:] == ["+16.67%", "+16.67%", "SLOWER"], f"row={row}")

            # noise floor: |-3.23%| is inside a 6.45% B1-B2 spread
            rc, out, mc = go(make_client(), timing((1800, 30.0), (1500, 30.0),
                                                   (1920, 32.0)))
            row = _compare_row(out, _V256)
            check(f"{tag}: delta inside the spread is WITHIN-NOISE",
                  rc in (0, None) and row[-4:] ==
                  ["6.45%", "-3.23%", "-19.35%", "WITHIN-NOISE"],
                  f"rc={rc!r} row={row}")

            # equal baselines: one 0.2 s poll step is still not a result
            rc, out, mc = go(make_client(), timing((1800, 30.0), (1788, 29.8),
                                                   (1800, 30.0)))
            row = _compare_row(out, _V256)
            check(f"{tag}: a delta of one poll step is WITHIN-NOISE",
                  row[2] == "30.00/29.80/30.00" and row[-1:] == ["WITHIN-NOISE"],
                  f"row={row}")

            # gate failures, on the candidate, on B2, and passed-on-retry
            for what, key, outcomes in (
                    ("candidate gate failure", "r1", ["wrong"] * 3),
                    ("B1 gate failure", "r0", ["wrong"] * 3),
                    ("B2 gate failure", "r2", ["wrong"] * 3),
                    ("candidate wrong once then right", "r1", ["wrong"]),
                    ("B1 wrong once then right", "r0", ["wrong"]),
                    ("B2 wrong once then right", "r2", ["wrong"]),
                    ("candidate timeout", "r1", ["timeout"])):
                rc, out, mc = go(make_client(), timing(
                    (1800, 30.0), (1500, 25.0), (1800, 30.0),
                    **{key: {"script": {_T256: outcomes}}}))
                row = _compare_row(out, _V256)
                check(f"{tag}: {what} exits 1", rc == 1, f"rc={rc!r}")
                check(f"{tag}: {what} is UNVERIFIED, no delta, no verdict",
                      row[-1:] == ["UNVERIFIED"] and row[-4:-1] == ["-"] * 3
                      and not {"FASTER", "SLOWER", "WITHIN-NOISE"} & set(row),
                      f"row={row}")

            rc, out, mc = go(make_client(), timing(
                (1800, 30.0), (1500, 25.0), (1800, 30.0),
                r1={"script": {_T256: ["wrong"] * 3}}))
            row = _compare_row(out, _V384)
            check(f"{tag}: the other row keeps its verdict",
                  row[-1:] == ["FASTER"], f"row={row}")

            rc, out, mc = go(make_client(), timing(
                (1800, 30.0), (1500, 25.0), (1800, 30.0), r1={"pal": 1}))
            row = _compare_row(out, _V256)
            check(f"{tag}: a PAL candidate boot gets no jiffy delta",
                  row[-3:] == ["-16.67%", "-", "FASTER"]
                  and "disagree on PAL/NTSC" in out, f"row={row}")

            client = make_client()
            rc, out, mc = go(client, timing(
                (1800, 30.0), (1500, 25.0), (1800, 30.0),
                r2={"interrupt": _T256}))
            row = _compare_row(out, _V256)
            check(f"{tag}: an interrupted B2 exits 1 as UNVERIFIED",
                  rc == 1 and row[-1:] == ["UNVERIFIED"]
                  and client.events[-1] == ("unlock",),
                  f"rc={rc!r} row={row}")

            # two speeds: B1 C B2 at each
            flat = timing((1800, 30.0), (1500, 25.0), (1800, 30.0))
            rc, out, mc = go(make_client(), flat + flat, speeds="16,48")
            check(f"{tag}: two speeds run B1 C B2 at each, two tables",
                  rc in (0, None)
                  and mc.uploads == [base[1], cand[1], base[1]] * 2
                  and len(_table_rows(out, _V256)) == 2,
                  f"rc={rc!r} uploads={len(mc.uploads)}")

            # identical PRGs
            client = make_client()
            rc, out, mc = go(client, flat, cand_key="twin")
            check(f"{tag}: identical PRGs refused before the lock or a write",
                  rc == 2 and not client.events,
                  f"rc={rc!r} events={client.events[:4]}")
            rc, out, mc = go(make_client(), flat, cand_key="twin",
                             more=["--allow-identical-prgs"])
            check(f"{tag}: --allow-identical-prgs runs the self-comparison",
                  rc in (0, None) and mc.uploads == [base[1]] * 3,
                  f"rc={rc!r} uploads={len(mc.uploads)}")

            foreign = 5 if dev == "C64U" else 64
            client = make_client()
            rc, out, mc = go(client, flat, speeds=f"16,{foreign}")
            check(f"{tag}: foreign speed {foreign} refused before any config "
                  f"write/reboot/upload", rc == 2 and not writes(client),
                  f"rc={rc!r} writes={writes(client)}")

        client_factory = next(iter(generations.values()))
        _compare_start_legs(check, go, timing, client_factory)
        _compare_floor_legs(check, go, timing, client_factory)
        _compare_text_legs(check, go, timing, client_factory)

        # a build without one of the labels the plan needs
        for which in ("base", "cand"):
            client = client_factory()
            rc, out, mc = go(client, timing(*((1800, 30.0),) * 3),
                             drop=(which, "sha2_len"))
            check(f"compare: missing label in the {which} build refused "
                  f"before the lock or a write",
                  rc == 1 and not client.events and "sha2_len" in out,
                  f"rc={rc!r} events={client.events[:4]}")

        # Single-PRG mode: an empty --prg / --labels names no file.  It must
        # not fall back to the default build and reboot the device.  The
        # defaults point at real fixtures here, so a fallback would run.
        defaults = {"PRG_PATH": base[0], "LABELS_PATH": base[0]}
        rc, out, mc = go(client_factory(), [{"wall": 30.0}],
                         args=[], extra=defaults)
        check("single: no --prg/--labels benches the default build",
              rc in (0, None) and mc.uploads == [base[1]],
              f"rc={rc!r} uploads={mc.uploads}")
        # Single-PRG mode prints the wall-clock from after the hijack and the
        # resume: a reply 2 s late on the hijack write is not in it.
        rc, out, mc = go(client_factory(), [{"wall": 30.0, "reply_late": 2.0}],
                         args=[], extra=defaults)
        line = _call_line(out, _V256)
        check("single: the printed wall excludes the hijack round trip",
              "[wall 28.0s]" in line, f"line={line!r}")
        rc, out, mc = go(client_factory(), [{"wall": 30.0, "slow_resume": 2.0}],
                         args=[], extra=defaults)
        line = _call_line(out, _V256)
        check("single: the printed wall excludes the resume after the hijack",
              "[wall 28.0s]" in line, f"line={line!r}")
        for opt in ("--prg", "--labels"):
            client = client_factory()
            rc, out, mc = go(client, [{"wall": 30.0}], args=[opt, ""],
                             extra=defaults)
            check(f'single: {opt} "" fails before the lock or a device write',
                  rc not in (0, None) and not client.events,
                  f"rc={rc!r} events={client.events[:4]}")

        four = ["--baseline-prg", base[0], "--baseline-labels", base[0],
                "--candidate-prg", cand[0], "--candidate-labels", cand[0]]
        for what, args in (
                ("three of the four options", four[:6]),
                ("--prg beside compare options", four + ["--prg", base[0]]),
                ("--labels beside compare options",
                 four + ["--labels", base[0]]),
                ("--allow-identical-prgs alone",
                 ["--allow-identical-prgs"])):
            client = client_factory()
            rc, out, mc = go(client, [], args=args)
            check(f"compare: {what} refused (rc 2), no device write",
                  rc == 2 and not client.events,
                  f"rc={rc!r} events={client.events[:4]}")
        client = client_factory()
        rc, out, mc = go(client, [], speeds="16,16")
        check("compare: a repeated speed is refused (rc 2)",
              rc == 2 and not client.events, f"rc={rc!r}")


def _count_calls(code):
    """Tiny 6502 subset interpreter: how many JSRs does the trampoline make?"""
    mem, a, z, pc, calls = {}, 0, False, 0, 0
    for _ in range(2_000_000):
        op = code[pc]
        if op == 0xA9:
            a, z, pc = code[pc + 1], code[pc + 1] == 0, pc + 2
        elif op == 0x8D:
            mem[code[pc + 1] | code[pc + 2] << 8] = a
            pc += 3
        elif op == 0x20:
            calls += 1
            pc += 3
        elif op == 0xCE:
            addr = code[pc + 1] | code[pc + 2] << 8
            mem[addr] = (mem[addr] - 1) & 0xFF
            z, pc = mem[addr] == 0, pc + 3
        elif op == 0xD0:
            off = code[pc + 1] - (256 if code[pc + 1] > 127 else 0)
            pc += 2 + (0 if z else off)
        elif op == 0x60:
            return calls
        else:
            raise AssertionError(f"unmodelled opcode {op:#x}")
    raise AssertionError("trampoline did not return")


class _FakeViceManager:
    def __init__(self, **kw):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def acquire(self):
        return _Obj(pid=0, port=0, transport=_Obj(resume=lambda: None))

    def release(self, inst):
        pass


def _drive_reu_mult(broken, prg_path, overflows=None):
    """Run bench_reu_mult.main() on a fake VICE.  Returns (rc, stdout)."""
    m = importlib.import_module("bench_reu_mult")
    labels = FakeLabels()
    mem = bytearray(65536)
    mem[INIT] = 0x42

    def write_bytes(t, addr, data):
        mem[addr:addr + len(data)] = data
        for name in ("fp_tmp1", "fp_tmp2", "fp_tmp3"):     # 32 B each
            if overflows is not None and addr == labels[name] \
                    and len(data) > 32:
                overflows.append((name, len(data)))

    def read_bytes(t, addr, n):
        return bytes(mem[addr:addr + n])

    def get(addr, n):
        return int.from_bytes(mem[addr:addr + n], "little")

    def jsr(t, addr, timeout=None):
        if addr == labels["bench_stop"]:
            mem[labels["bench_ticks"]:labels["bench_ticks"] + 3] = (
                500).to_bytes(3, "big")
        if addr != TRAMPOLINE or mem[TRAMPOLINE + 5] != 0x20:
            return
        routine = labels.name_at(get(TRAMPOLINE + 6, 2))
        n = 48 if "384" in routine else 32
        a = get(get(labels["fp_src1"], 2), n)
        b = a if "sqr" in routine else get(get(labels["fp_src2"], 2), n)
        out = a * b
        if routine == broken:
            out ^= 1 << 100
        wide = labels["fp384_wide" if n == 48 else "fp_wide"]
        mem[wide:wide + 2 * n] = out.to_bytes(2 * n, "little")

    cwd = os.getcwd()
    saved_skip = os.environ.get("C64_SKIP_BUILD")
    os.environ["C64_SKIP_BUILD"] = "1"
    buf = io.StringIO()
    result = 0
    try:
        with _patched(m, PRG_PATH=prg_path,
                      Labels=_Obj(from_file=lambda p: labels),
                      ViceConfig=lambda **kw: None,
                      ViceInstanceManager=_FakeViceManager,
                      read_bytes=read_bytes, write_bytes=write_bytes,
                      jsr=jsr), contextlib.redirect_stdout(buf):
            m.main()
    except SystemExit as e:
        result = e.code
    except Exception as e:
        result = e
    finally:
        os.chdir(cwd)
        if saved_skip is None:
            os.environ.pop("C64_SKIP_BUILD", None)
        else:
            os.environ["C64_SKIP_BUILD"] = saved_skip
    return result, buf.getvalue()


def reu_mult_legs(check, prg_path):
    m = importlib.import_module("bench_reu_mult")
    for outer in (1, 20):
        got = _count_calls(m.build_nested_trampoline(0x1234, outer))
        check(f"bench_reu_mult: nested trampoline outer={outer} makes "
              f"{256 * outer} calls", got == 256 * outer, f"calls={got}")
    over = []
    rc, out = _drive_reu_mult(None, prg_path, over)
    check("bench_reu_mult: no operand overflows a 32-byte fp_tmp buffer",
          not over, f"writes={over}")
    check("bench_reu_mult: correct products -> exit 0, table printed",
          rc in (0, None) and "REU table speedup" in out, f"rc={rc!r}")
    for routine in ("fp_mul", "fp_sqr", "fp_mul_384", "fp_sqr_384"):
        rc, out = _drive_reu_mult(routine, prg_path)
        check(f"bench_reu_mult: wrong {routine} product -> exit 1, "
              f"UNVERIFIED, no ratios",
              rc == 1 and "UNVERIFIED" in out
              and "REU table speedup" not in out,
              f"rc={rc!r}")


class _PastTheCheck(Exception):
    """Raised by the first thing a diag main() does after its reboot."""


def _drive_diag(modname, argv, client, prg_path):
    """Run a diag tool's REAL main() against `client`; only the device seams
    are replaced, and the run is stopped just after reboot_and_prepare.
    Returns (exit code or exception, client.events)."""
    import bench_u64_common as common
    m = importlib.import_module(modname)
    transport = common._FakeTransport(client)

    def stop(*a, **k):
        raise _PastTheCheck()

    patches = {
        "PRG_PATH": prg_path,
        "LABELS_PATH": prg_path,
        "Labels": common._FakeLabels,
        "load_symbol_map": lambda path: {},
        "probe_u64": lambda host, **kw: common._Obj(reachable=True),
        "_local_ip": lambda host: "127.0.0.1",
        "acquire_device_lock_or_exit":
            lambda host, **kw: common._Obj(release=lambda: None),
        "Ultimate64Client": lambda **kw: client,
        "Ultimate64Transport": lambda **kw: transport,
        "snapshot_state": lambda c: None,
        "restore_state": lambda c, s: None,
        "run_isolated_verify384": stop,
        "park_main_loop": stop,
    }
    saved = {k: getattr(m, k) for k in patches if hasattr(m, k)}
    saved_argv, saved_host = sys.argv, os.environ.get("U64_HOST")
    for k in saved:
        setattr(m, k, patches[k])
    sys.argv = [modname + ".py"] + argv
    os.environ["U64_HOST"] = "fake.invalid"
    result = 0
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            m.main()
    except SystemExit as e:
        result = e.code
    except Exception as e:
        result = e
    finally:
        for k, v in saved.items():
            setattr(m, k, v)
        sys.argv = saved_argv
        if saved_host is None:
            os.environ.pop("U64_HOST", None)
        else:
            os.environ["U64_HOST"] = saved_host
    return result, list(client.events)


def diag_legs(check, client, prg_path):
    """t8 finding 8b: the diag tools take a MHz argument and reboot too."""
    for tool, argv, flag in _DIAG_CASES:
        rc, ev = _drive_diag(tool, argv + [flag, "5"], client(), prg_path)
        writes = [e[0] for e in ev if e[0] in ("set", "reboot", "run_prg")]
        check(f"{tool}.main(): C64U {flag} 5 exits 2 before any config "
              f"write/reboot/upload", rc == 2 and not writes,
              f"rc={rc!r} writes={writes}")
        rc, ev = _drive_diag(tool, argv + [flag, "16"], client(), prg_path)
        check(f"{tool}.main(): C64U {flag} 16 gets past the check to a reboot",
              isinstance(rc, _PastTheCheck) and ("reboot",) in ev,
              f"rc={rc!r}")


def other_self_tests(check):
    """The other two offline self-tests had no make target (t8 finding 8)."""
    here = os.path.dirname(os.path.abspath(__file__))
    for tool in ("bench_ecdsa_u64.py", "test_reu_mul_u64.py"):
        r = subprocess.run(
            [sys.executable, os.path.join(here, tool), "--self-test"],
            capture_output=True, text=True, timeout=600)
        check(f"{tool} --self-test passes", r.returncode == 0,
              f"rc={r.returncode} {(r.stdout + r.stderr)[-600:]}")
