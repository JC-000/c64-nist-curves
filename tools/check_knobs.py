#!/usr/bin/env python3
"""check_knobs.py -- every placement knob is honoured by the code, or rejected.

`make check-archives` proves a knob REACHED the build by reading the exported
equate.  A knob no code reads passes that (LIB_NISTCURVES_REU_OFFSET_COMB_P256
did).  These legs look at the built artifact instead -- linked PRG bytes and
ld65 label files -- always at NON-default values:

  comb offsets   the stash and fetch routines of both curves are lifted out of
                 the linked PRG and executed for all 256 indices up to the REU
                 execute, and the offset and bank registers are compared
  rejections     layouts that overlap or truncate must FAIL the build, with the
                 intended diagnostic; boundary-adjacent ones must still build
  staging pages  one-sided and sqtab-overlapping LIB_SHARED_REU_MUL_STAGE_* fail
  ct_mul         -D SHARED_CT_MUL_8X8 alone links against a canonical provider
  zero page      a consumer linked through cfg/nistcurves-example.cfg lands on
                 no library slot; overlapping / legacy ZP overrides fail

No VICE, no device.  Builds in a throwaway BUILD_DIR; needs libs/sha2 for the
PRG legs.  Failures accumulate and the exit status is 1 if there are any.
"""

import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
CFG = REPO / "cfg" / "nistcurves-example.cfg"
MAKE = os.environ.get("MAKE") or "make"
ENV = {k: v for k, v in os.environ.items()
       if k not in ("MAKEFLAGS", "MFLAGS", "MAKELEVEL")}

failures = []


def sh(cmd):
    p = subprocess.run([str(c) for c in cmd], capture_output=True, text=True,
                       cwd=REPO, env=ENV)
    return p.returncode, p.stdout + p.stderr


def fail(msg):
    failures.append(msg)
    print(f"  FAIL: {msg}")


def ok(msg):
    print(f"  ok: {msg}")


class Build:
    """One throwaway BUILD_DIR per configuration."""

    def __init__(self, root, name, defines="", zp=""):
        self.dir = Path(root) / name
        self.dir.mkdir()
        self.args = [f"BUILD_DIR={self.dir}", f"CONTRACT_DEFINES={defines}",
                     f"CONTRACT_ZP_DEFINES={zp}"]

    def make(self, *targets):
        # -s: no echoed recipe lines, so a diagnostic match cannot be
        # satisfied by the command line that carried the -D.
        return sh([MAKE, "-s", "-C", REPO, *self.args,
                   *(f"{self.dir}/{t}" if "." in t else t for t in targets)])


# --- a 6502 just large enough for the comb stash / fetch routines ------------

def labels(path):
    out = {}
    for line in Path(path).read_text().splitlines():
        m = re.match(r"al (?:C:)?([0-9a-fA-F]+) \.(\S+)", line)
        if m:
            out[m.group(2)] = int(m.group(1), 16)
    return out


REU_COMMAND = 0xDF01


def run_to_execute(mem, pc, a=0):
    """Run from `pc` until the routine writes the REU command register."""
    c, stack = 0, []
    for _ in range(300):
        op = mem[pc]
        imm = mem[pc + 1]
        absa = mem[pc + 1] | (mem[pc + 2] << 8)
        if op == 0x20:                                  # jsr
            stack.append(pc + 3)
            pc = absa
        elif op == 0x60:                                # rts
            if not stack:
                raise RuntimeError("routine returned without an REU execute")
            pc = stack.pop()
        elif op == 0xAD:
            a, pc = mem[absa], pc + 3
        elif op == 0xA5:
            a, pc = mem[imm], pc + 2
        elif op == 0xA9:
            a, pc = imm, pc + 2
        elif op == 0x8D:
            mem[absa], pc = a, pc + 3
            if absa == REU_COMMAND:
                return
        elif op == 0x85:
            mem[imm], pc = a, pc + 2
        elif op == 0x18:
            c, pc = 0, pc + 1
        elif op == 0x0A:
            c, a, pc = a >> 7, (a << 1) & 0xFF, pc + 1
        elif op == 0x2A:
            c, a, pc = a >> 7, ((a << 1) | c) & 0xFF, pc + 1
        elif op == 0x4A:
            c, a, pc = a & 1, a >> 1, pc + 1
        elif op in (0x69, 0x65, 0x6D):
            v = imm if op == 0x69 else mem[imm] if op == 0x65 else mem[absa]
            t = a + v + c
            a, c = t & 0xFF, t >> 8
            pc += 3 if op == 0x6D else 2
        else:
            raise RuntimeError(f"opcode ${op:02X} at ${pc:04X} not modelled")
    raise RuntimeError("routine did not reach the REU execute")


def load_prg(build):
    raw = (build.dir / "nist-curves.prg").read_bytes()
    base = raw[0] | (raw[1] << 8)
    mem = bytearray(0x10000)
    mem[base:base + len(raw) - 2] = raw[2:]
    return mem, labels(build.dir / "labels.txt")


COMB_ROUTINES = {256: ("sm256_reu_stash_affine", "sm256_reu_fetch_affine"),
                 384: ("sm384w_stash_p2", "sm384w_fetch_to_p2")}


def comb_registers(build, routine):
    """{index: (offset, bank)} as the linked routine programs the REU."""
    mem, sym = load_prg(build)
    out = {}
    for idx in range(256):
        for reg in (0xDF01, 0xDF04, 0xDF05, 0xDF06):
            mem[reg] = 0xEE
        if "ec384_precomp_i" in sym:            # sm384w_stash_p2 takes it here
            mem[sym["ec384_precomp_i"]] = idx
        run_to_execute(mem, sym[routine], a=idx)
        out[idx] = (mem[0xDF04] | (mem[0xDF05] << 8), mem[0xDF06])
    return out


def leg_comb_offsets(td):
    print("\n=== comb table address follows the offset / bank knobs (linked PRG) ===")
    cases = [
        ("default", "", 0x0000, 0x4000, 2),
        ("p256atA000", "-D LIB_NISTCURVES_REU_OFFSET_COMB_P256=0xA000",
         0xA000, 0x4000, 2),
        ("swapped", "-D LIB_NISTCURVES_REU_OFFSET_COMB_P256=0x8000 "
                    "-D LIB_NISTCURVES_REU_OFFSET_COMB_P384=0x0000",
         0x8000, 0x0000, 2),
        ("edges", "-D LIB_NISTCURVES_REU_OFFSET_COMB_P256=0xC000 "
                  "-D LIB_NISTCURVES_REU_OFFSET_COMB_P384=0x0100 "
                  "-D LIB_NISTCURVES_REU_BANK_COMB=0x0A", 0xC000, 0x0100, 10),
    ]
    prgs = {}
    for name, defs, b256, b384, bank in cases:
        b = Build(td, f"prg_{name}", defs)
        rc, out = b.make("nist-curves.prg", "labels.txt")
        if rc:
            fail(f"comb [{name}]: build failed: {out.strip()[-600:]}")
            continue
        prgs[name] = (b.dir / "nist-curves.prg").read_bytes()
        for curve, base, size in ((256, b256, 64), (384, b384, 96)):
            for routine in COMB_ROUTINES[curve]:
                got = comb_registers(b, routine)
                bad = [(i, got[i][0]) for i in range(256)
                       if got[i][0] != base + i * size]
                banks = {v[1] for v in got.values()}
                if bad:
                    i, g = bad[0]
                    fail(f"comb [{name}] {routine}: {len(bad)}/256 slots wrong; "
                         f"slot {i} is at ${g:04X}, knob says "
                         f"${base + i * size:04X}")
                elif banks != {bank}:
                    fail(f"comb [{name}] {routine}: bank register gets {banks}, "
                         f"knob says {bank}")
                else:
                    ok(f"[{name}] {routine}: 256 slots at ${base:04X}+{size}*i, "
                       f"bank {bank}")
    # x1-mirror-3: a placement knob that changes no linked byte is decorative.
    for knob, val in (("LIB_NISTCURVES_REU_BANK_MUL", "0x07"),
                      ("LIB_NISTCURVES_REU_BANK_COMB", "0x09"),
                      ("LIB_NISTCURVES_REU_OFFSET_COMB_P256", "0xA000"),
                      ("LIB_NISTCURVES_REU_OFFSET_COMB_P384", "0x8000")):
        b = Build(td, f"moved_{knob}", f"-D {knob}={val}")
        rc, out = b.make("nist-curves.prg")
        if rc:
            fail(f"{knob}={val}: build failed: {out.strip()[-600:]}")
        elif (b.dir / "nist-curves.prg").read_bytes() == prgs.get("default"):
            fail(f"{knob}={val}: linked PRG is byte-identical to the default "
                 f"-- no code reads the knob")
        else:
            ok(f"{knob}={val} changes linked bytes")


def expect(td, name, target, defines, want_error, zp=""):
    """want_error None => must build; else must fail naming want_error."""
    b = Build(td, name, defines, zp)
    rc, out = b.make(target)
    judge(f"{target} {defines or zp}", rc, out, want_error)


def judge(what, rc, out, want_error):
    if want_error is None:
        if rc:
            fail(f"must build but failed: {what}: {out.strip()[-400:]}")
        else:
            ok(f"builds: {what}")
    elif not rc:
        fail(f"must be rejected but built: {what}")
    elif want_error not in out:
        fail(f"rejected for the wrong reason: {what}: want {want_error!r}, "
             f"got {out.strip()[-400:]}")
    else:
        ok(f"rejected: {what}")


def leg_reu_layout(td):
    print("\n=== REU layouts that overlap or truncate are rejected ===")
    p256 = "-D LIB_NISTCURVES_REU_OFFSET_COMB_P256="
    p384 = "-D LIB_NISTCURVES_REU_OFFSET_COMB_P384="
    cases = [
        ("lib", p384 + "0x4080", "OFFSET_COMB_P384 must be page-aligned"),
        ("lib", p256 + "0x8001", "OFFSET_COMB_P256 must be page-aligned"),
        ("lib", p384 + "0xA100", "P-384 comb table"),
        ("lib", p256 + "0xC100", "P-256 comb table"),
        ("lib", p384 + "0x3F00", "comb tables overlap"),
        ("lib", p256 + "0x4000", "comb tables overlap"),
        ("lib", p256 + "0x9F00", "comb tables overlap"),
        ("lib", p256 + "0x8000", "comb tables overlap"),
        ("lib", p384 + "0xA000", None),
        ("lib", p256 + "0xC000", None),
        ("lib", p256 + "0xA000", None),
    ]
    for i, (target, defs, want) in enumerate(cases):
        expect(td, f"reu{i}", target, defs, want)


def leg_stage(td):
    print("\n=== staging-page knobs: both or neither, clear of sqtab ===")
    lo = "-D LIB_SHARED_REU_MUL_STAGE_LO="
    hi = "-D LIB_SHARED_REU_MUL_STAGE_HI="

    def pair(x):
        return f"{lo}0x{x:04X} {hi}0x{x + 0x100:04X}"

    cases = [
        (hi + "0x5100",
         "Symbol 'LIB_SHARED_REU_MUL_STAGE_HI' is already defined"),
        (lo + "0x5000", "LIB_SHARED_REU_MUL_STAGE_HI"),
        (pair(0x9C00), "staging pages overlap the sqtab window"),
        (pair(0x9B00), "staging pages overlap the sqtab window"),
        (pair(0x9F00), "staging pages overlap the sqtab window"),
        (pair(0x9A00), None),
        (pair(0xA000), None),
        (pair(0x7000) + " -D LIB_SHARED_SQTAB_BASE=0x7000",
         "staging pages overlap the sqtab window"),
    ]
    for i, (defs, want) in enumerate(cases):
        expect(td, f"stage{i}", "data_mul_stage.o", defs, want)


def leg_comb_bank(td):
    print("\n=== comb bank vs multiply-table banks, as a consumer links it ===")
    comb = "-D LIB_NISTCURVES_REU_BANK_COMB="
    mul = "-D LIB_SHARED_REU_MUL_BANK="
    clash = "comb bank overlaps the multiply-table banks"
    both = ("ec_scalar_mul", "ec_scalar_mul_384")
    cases = [
        # (make target, archive, entry points, defines, want_error)
        ("lib", "nistcurves.a", both, comb + "0x00", clash),
        ("lib", "nistcurves.a", both, comb + "0x01", clash),
        ("lib", "nistcurves.a", both, mul + "0x02", clash),
        ("lib", "nistcurves.a", both, comb + "0x07 " + mul + "0x06", clash),
        ("lib", "nistcurves.a", ("ec_scalar_mul_384",), mul + "0x01", clash),
        ("lib", "nistcurves.a", both, comb + "0x08 " + mul + "0x06", None),
        ("lib-p256-comb", "nistcurves-p256-comb.a", ("ec_scalar_mul",),
         mul + "0x01", clash),
        # onchip archives use no multiply table: comb in bank 0 is legitimate
        ("lib-onchip", "nistcurves-onchip.a", both, comb + "0x00", None),
        ("lib-p256-comb-onchip", "nistcurves-p256-comb-onchip.a",
         ("ec_scalar_mul",), comb + "0x00", None),
        # archives with no comb: the multiply table may sit anywhere
        ("lib-p256-verify", "nistcurves-p256-verify.a", ("ecdsa_verify_256",),
         mul + "0x01", None),
        ("lib-p256-verify", "nistcurves-p256-verify.a", ("ecdsa_verify_256",),
         mul + "0x02", None),
        ("lib-p384-verify", "nistcurves-p384-verify.a", ("ecdsa_verify_384",),
         mul + "0x01", None),
        ("lib-p384-curve", "nistcurves-p384-curve.a", ("ecdsa_verify_384",),
         mul + "0x02", None),
    ]
    for i, (target, archive, entries, defs, want) in enumerate(cases):
        what = f"{target} + consumer of {','.join(entries)}: {defs}"
        b = Build(td, f"bank{i}", defs)
        rc, out = b.make(target)
        if not rc:
            src = "".join(f".import {e}\n" for e in entries)
            src += '.segment "CODE"\n'
            src += "".join(f"\tjsr {e}\n" for e in entries) + "\trts\n"
            rc, out, _ = link(td, f"bank{i}_link", src, b.dir / "lib" / archive)
        judge(what, rc, out, want)
    b = Build(td, "bankprg", comb + "0x00")
    rc, out = b.make("nist-curves.prg")
    judge(f"nist-curves.prg {comb}0x00", rc, out, clash)


def link(td, name, src, archive, extra=()):
    """Assemble `src`, link it through the shipped example cfg."""
    d = Path(td) / name
    d.mkdir()
    objs = []
    for i, text in enumerate((src, *extra)):
        (d / f"c{i}.s").write_text(text)
        rc, out = sh(["ca65", "--cpu", "6502", "-g", "-o", d / f"c{i}.o", d / f"c{i}.s"])
        if rc:
            return rc, out, {}
        objs.append(d / f"c{i}.o")
    rc, out = sh(["ld65", "-C", CFG, "-o", d / "c.prg", "-Ln", d / "c.lbl",
                  *objs, archive])
    return rc, out, ({} if rc else labels(d / "c.lbl"))


def leg_ct_mul(td):
    print("\n=== -D SHARED_CT_MUL_8X8 alone links a canonical-name provider ===")
    b = Build(td, "ct", "-D SHARED_CT_MUL_8X8")
    rc, out = b.make("lib")
    if rc:
        fail(f"ct_mul: build failed: {out.strip()[-400:]}")
        return
    consumer = ('.import reu_mul_tables_init\n.segment "CODE"\n'
                '\tjsr reu_mul_tables_init\n\trts\n')
    provider = ('.export ct_mul_8x8, smc_sum_a_imm, smc_diff_a_imm\n'
                '.export poly_prod_lo, poly_prod_hi\n.segment "CODE"\n'
                'ct_mul_8x8:\n\trts\nsmc_sum_a_imm:\n\tlda #0\n'
                'smc_diff_a_imm:\n\tlda #0\n'
                'poly_prod_lo:\n\t.byte 0\npoly_prod_hi:\n\t.byte 0\n')
    rc, out, _ = link(td, "ct_link", consumer, b.dir / "lib" / "nistcurves.a",
                      extra=(provider,))
    if rc:
        fail(f"ct_mul: link against the five §8.3 names failed: {out.strip()[-300:]}")
    else:
        ok("links against ct_mul_8x8 + its four cells, no mul_8x8 alias")


SLOTS = {"nistcurves_zp_tmp1": 1, "nistcurves_zp_tmp2": 1,
         "nistcurves_zp_ptr1": 2, "nistcurves_zp_ptr2": 2,
         "fp_src1": 2, "fp_src2": 2, "fp_dst": 2, "fp_misc": 2,
         "fp_carry": 1, "fp_mul_i": 1, "fp_mul_j": 1, "ec_scalar_ptr": 2}


def leg_example_cfg(td):
    print("\n=== cfg/nistcurves-example.cfg: consumer ZEROPAGE misses every slot ===")
    b = Build(td, "cfgzp")
    rc, out = b.make("lib")
    if rc:
        fail(f"cfg: build failed: {out.strip()[-400:]}")
        return
    m = re.search(r'^\s*ZP:\s+file = "",\s+start = \$([0-9A-Fa-f]+),\s+'
                  r'size = \$([0-9A-Fa-f]+)', CFG.read_text(), re.M)
    if not m:
        fail("cfg: cannot read the ZP memory area from the example cfg")
        return
    start, size = int(m.group(1), 16), int(m.group(2), 16)
    src = "".join(f".importzp {s}\n" for s in SLOTS)
    src += '.exportzp consumer_zp\n.segment "ZEROPAGE"\n'
    src += f'consumer_zp:\t.res {size}\n.segment "CODE"\n'
    src += "".join(f"\tlda {s}\n" for s in SLOTS) + "\tlda consumer_zp\n\trts\n"
    rc, out, sym = link(td, "cfg_link", src, b.dir / "lib" / "nistcurves.a")
    if rc:
        fail(f"cfg: a ZEROPAGE consumer filling the {size}-byte area does not "
             f"link: {out.strip()[-300:]}")
        return
    if sym["consumer_zp"] != start:
        fail(f"cfg: consumer landed at ${sym['consumer_zp']:02X}, area starts "
             f"at ${start:02X}")
        return
    mine = set(range(start, start + size))      # every byte the area offers
    hits = [f"{s} (${sym[s]:02X})" for s, n in SLOTS.items()
            if mine & set(range(sym[s], sym[s] + n))]
    if mine & set(range(0x80, 0x88)):
        hits.append("c64-sha2 slots ($80-$87)")
    if hits:
        fail(f"cfg: consumer ZEROPAGE ${min(mine):02X}-${max(mine):02X} "
             f"overlaps {', '.join(hits)}")
    else:
        ok(f"consumer ZEROPAGE at ${min(mine):02X}-${max(mine):02X}, clear")


def leg_zp(td):
    print("\n=== ZP overrides: legacy bare names and overlaps are rejected ===")
    for i, bare in enumerate(("zp_tmp1", "zp_tmp2", "zp_ptr1", "zp_ptr2")):
        expect(td, f"bare{i}", "zp_config.o", "",
               f"Symbol '{bare}' is already defined", zp=f"-D {bare}=0x40")
    overlap = "ZP slots overlap"
    outside = "outside $02..$FF"
    arms = ("zp_config", "zp_config_p256verify", "zp_config_p384verify",
            "zp_config_p384curve", "zp_config_p256comb")
    for i, arm in enumerate(arms):
        expect(td, f"ov{i}", f"{arm}.o", "", overlap, zp="-D fp_src2=0x23")
        expect(td, f"ok{i}", f"{arm}.o", "", None, zp="-D fp_src1=0x50")
    cases = [
        ("zp_config", "-D fp_src1=0x02", overlap),
        ("zp_config", "-D fp_carry=0xFC", overlap),
        ("zp_config", "-D ec_scalar_ptr=0x2D", overlap),
        ("zp_config", "-D nistcurves_zp_ptr1=0xFD", overlap),
        # slots an arm does not claim are free for reuse in that arm
        ("zp_config_p256verify", "-D fp_src1=0x02", None),
        ("zp_config_p256verify", "-D fp_src1=0xFB", None),
        ("zp_config_p256comb", "-D fp_src1=0x02", None),
        ("zp_config_p256comb", "-D fp_src1=0xFB", overlap),
        # a slot may not wrap past $FF or sit on the 6510 port ($00/$01)
        ("zp_config", "-D nistcurves_zp_ptr2=0xFF -D fp_src1=0x00", outside),
        ("zp_config", "-D nistcurves_zp_ptr2=0xFF", outside),
        ("zp_config", "-D fp_src1=0x00", outside),
        ("zp_config", "-D fp_carry=0x01", outside),
        ("zp_config", "-D fp_carry=0xFF", None),
        ("zp_config", "-D nistcurves_zp_ptr2=0xFE", None),
        ("zp_config_p256verify", "-D nistcurves_zp_ptr2=0xFF", outside),
        ("zp_config_p256comb", "-D ec_scalar_ptr=0xFF", outside),
    ]
    for i, (arm, zp, want) in enumerate(cases):
        expect(td, f"zpc{i}", f"{arm}.o", "", want, zp=zp)


LEGS = (leg_comb_offsets, leg_reu_layout, leg_comb_bank, leg_stage, leg_ct_mul,
        leg_example_cfg, leg_zp)


def main():
    ran = 0
    with tempfile.TemporaryDirectory(prefix="check_knobs_") as td:
        for leg in LEGS:
            try:
                leg(td)
                ran += 1
            except Exception as e:              # a crashed leg is a failure
                fail(f"{leg.__name__} crashed: {type(e).__name__}: {e}")
    print(f"\nlegs: {ran} of {len(LEGS)} ran to completion")
    if failures:
        print(f"check-knobs: {len(failures)} FAILURE(S)")
        return 1
    print("check-knobs: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
