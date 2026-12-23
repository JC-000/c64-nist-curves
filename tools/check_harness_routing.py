#!/usr/bin/env python3
"""Gate: all device traffic in tools/ enters at the harness's own altitude.

Why this exists
---------------
The harness is meant to be the single point where traffic to an Ultimate
device can be filtered — capability-aware PUT/POST selection, chunking,
``/Temp`` hygiene, and whatever budget or refusal lands next.  That only
works if every tool enters at the managed layer and lets the harness
decide.  A fix added there covers every tool at once; a fix added at a
call site has to be repeated everywhere and rots when the next call site
appears.

So the rule is about **altitude, not chunking**:

* ``transport.write_memory`` is the sanctioned entry point.  It already
  consults the device-capability table to pick ``PUT ?data=`` over the
  leaking ``POST /v1/machine:writemem``.  Use it directly.
* Do **not** pre-chunk at the call site.  It looks like hygiene and is
  really a policy decision moved to the wrong layer: the available
  helper, ``memory.write_bytes``, chunks at 84 B because that is where
  VICE's text monitor truncates (``memory.py:14-16``) — a VICE constant,
  not a device one.  It happens to fall under the Ultimate's 128 B
  ceiling, and a coincidence is not a contract.  Pre-chunking also costs
  a round trip per chunk and has to be unpicked once the harness lands
  device-aware chunking in ``write_memory``.
* Do **not** reach below the transport — no ``client.write_mem``, no
  ``_post_binary`` / ``_request``, no raw HTTP or sockets.  Those skip
  the policy layer entirely and are invisible to any harness-side fix.

Known gap this gate does not close: upload *volume*.  ``client.run_prg``
is unconditionally a POST, and while the harness now spends `/Temp`
budget per body-carrying request and runs hygiene when the device's
capability arms it, how many uploads a run issues is still operator
choice (``--speeds``).  That is a sizing decision, not an altitude one.

Legs
----
1. altitude  -- no call reaching below the harness's managed transport
2. bypass    -- no raw HTTP/socket client reaching a device around the harness
               (imported, or used as `urllib.request.x` / `http.client.x`)
3. harness   -- no sys.path manipulation that could shadow the installed harness
4. policy    -- no call-site pre-chunking in a tool that talks to an Ultimate,
                and nothing that forces ``U64_AUTO_TEMP_GC``

Legs 1, 2 and 4 walk the syntax tree; leg 3 is a text match.  This is a
static scan of the shapes in CONTROLS: a name built at run time, or a device
write reached through a helper module outside tools/, is not seen.

Each leg carries a positive control so a green result cannot mean "the
detector found nothing because it examines nothing" (see the seven
green-but-empty shapes in .claude/agents/adversarial-reviewer.md lane 4).

Exit 0 on pass, 1 on any failure.  No device, no VICE, no network.
"""

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
REPO = TOOLS.parent

#: This gate polices the repo's own tools.  The checker itself is excluded
#: (its docstring and patterns quote the very strings it looks for).
EXCLUDE = {"check_harness_routing.py"}

#: Leg 1. ``transport.write_memory`` is the sanctioned entry point and is NOT
#: flagged: it is where the harness applies its device-capability policy.
#: Flagged: the low-level client write under any spelling (call, alias,
#: getattr), the client's private request helpers, and any private attribute
#: or computed getattr on something named like a client or transport.
LOW_WRITE = {"write_mem"}
PRIVATE_HELPER = re.compile(r"^_(?:put|post|request)(?:_|$)")
CLIENT_LIKE = re.compile(r"client|transport", re.I)

#: Leg 2. Network clients that would route around the harness entirely. UDP
#: (the debug-stream listeners) is not REST traffic and is left alone.
HTTP_MODULES = {"requests", "httpx", "aiohttp", "urllib3", "urllib.request",
                "http.client", "pycurl", "ftplib", "telnetlib", "websockets"}
STREAM_OPENERS = {"create_connection", "open_connection"}

#: The dotted HTTP modules are also flagged by use, however they were bound
#: (`import urllib` then `urllib.request.urlopen`). A single-word one can only
#: be reached through an import, which is flagged at the import.
DOTTED_HTTP = tuple(sorted(m for m in HTTP_MODULES if "." in m))

#: Leg 4. tools/ modules that are Ultimate-facing themselves, so importing one
#: makes the importer Ultimate-facing. main() extends this from the sources.
DEVICE_TOOLS = frozenset({"bench_u64_common"})
GC_VAR = "U64_AUTO_TEMP_GC"
ENV_WRITERS = {"setdefault", "putenv", "update", "__setitem__"}


def _name(node: ast.AST) -> str:
    """Last component of a Name / Attribute chain ('' otherwise)."""
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Name):
        return node.id
    return ""


def _is_const(node: ast.AST, value: str) -> bool:
    return isinstance(node, ast.Constant) and node.value == value


def _bindings(tree: ast.AST) -> tuple[set[str], dict[str, str]]:
    """Imported module names, and local name -> the dotted name it is bound to."""
    modules: set[str] = set()
    bound: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for al in node.names:
                modules.add(al.name)
                if al.asname:
                    bound[al.asname] = al.name
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            modules.add(mod)
            for al in node.names:
                full = f"{mod}.{al.name}"
                modules.add(full)
                bound[al.asname or al.name] = full
    return modules, bound


def _dotted(node: ast.AST, bound: dict[str, str]) -> str:
    """The full dotted name a Name / Attribute chain refers to ('' if the chain
    does not start at a plain name)."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return ""
    return ".".join([bound.get(node.id, node.id), *reversed(parts)])


def is_device(source: str, device_tools: frozenset[str]) -> bool:
    """Ultimate-facing: imports anything Ultimate / DeviceLock, or a tools/
    module that does."""
    modules, _ = _bindings(ast.parse(source))
    return any("Ultimate" in m or "DeviceLock" in m or "ultimate" in m
               or m.removeprefix("tools.") in device_tools for m in modules)


def device_tools_in(paths: list[Path]) -> frozenset[str]:
    """The tools/ modules that are Ultimate-facing, directly or through another."""
    found = set(DEVICE_TOOLS)
    while True:
        more = set()
        for p in paths:
            try:
                if p.stem not in found and is_device(p.read_text(), frozenset(found)):
                    more.add(p.stem)
            except SyntaxError:
                pass            # main() reports it as not examined
        if not more:
            return frozenset(found)
        found |= more


def scan_tree(source: str, device_tools: frozenset[str] = DEVICE_TOOLS
              ) -> list[tuple[int, str, str]]:
    """(line, leg, what) for legs 1, 2 and 4."""
    tree = ast.parse(source)
    hits: list[tuple[int, str, str]] = []

    def hit(node, leg, what):
        hits.append((node.lineno, leg, what))

    _, bound = _bindings(tree)
    socket_names: set[str] = set()      # `from socket import socket [as x]`
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for al in node.names:
                if al.name in HTTP_MODULES:
                    hit(node, "bypass", f"import {al.name}")
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            for al in node.names:
                full = f"{mod}.{al.name}"
                if mod in HTTP_MODULES or full in HTTP_MODULES:
                    hit(node, "bypass", f"from {mod} import {al.name}")
                if mod == "socket" and al.name == "socket":
                    socket_names.add(al.asname or al.name)
    #: Only in an Ultimate-facing tool is the harness's VICE chunking helper a
    #: device policy choice.
    device = is_device(source, device_tools)

    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            base = _name(node.value)
            if node.attr in LOW_WRITE:
                hit(node, "routing", f".{node.attr}")
            # A private request helper counts on any base, self/cls included:
            # a client subclass in tools/ reaches below the transport that way.
            elif PRIVATE_HELPER.match(node.attr) or (
                    base not in ("self", "cls") and CLIENT_LIKE.search(base)
                    and node.attr.startswith("_")
                    and not node.attr.startswith("__")):
                hit(node, "routing", f"private {base}.{node.attr}")
            dotted = _dotted(node, bound)
            if any(dotted.startswith(m + ".") for m in DOTTED_HTTP):
                hit(node, "bypass", f"uses {dotted}")
        if isinstance(node, ast.Call):
            fn = _name(node.func)
            args = [*node.args, *(k.value for k in node.keywords)]
            if fn == "getattr" and len(node.args) > 1:
                base, attr = _name(node.args[0]), node.args[1]
                if isinstance(attr, ast.Constant):
                    s = str(attr.value)
                    if s in LOW_WRITE or PRIVATE_HELPER.match(s):
                        hit(node, "routing", f"getattr {s!r}")
                elif CLIENT_LIKE.search(base):
                    hit(node, "routing", f"computed getattr on {base}")
            dgram = any(_name(x) == "SOCK_DGRAM" for x in args)
            if not dgram and (
                    (fn == "socket" and isinstance(node.func, ast.Attribute)
                     and _dotted(node.func.value, bound) == "socket")
                    or (isinstance(node.func, ast.Name) and fn in socket_names)):
                hit(node, "bypass", "stream socket")
            target = _dotted(node.func, bound)
            opener = target.rsplit(".", 1)[-1]
            if fn in STREAM_OPENERS or opener in STREAM_OPENERS:
                hit(node, "bypass", opener or fn)
            if fn in ("import_module", "__import__") and node.args \
                    and isinstance(node.args[0], ast.Constant) \
                    and node.args[0].value in HTTP_MODULES:
                hit(node, "bypass", f"import of {node.args[0].value}")
            if device and target.startswith("c64_test_harness.") \
                    and target.endswith(".write_bytes"):
                hit(node, "policy", f"call-site chunking via {target}()")
            if fn in ENV_WRITERS and (
                    any(_is_const(x, GC_VAR) for x in node.args)
                    or any(k.arg == GC_VAR for k in node.keywords)):
                hit(node, "policy", f"forces {GC_VAR}")
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if node.value in ("curl", "wget") or node.value.startswith(("curl -", "wget -")):
                hit(node, "bypass", f"shells out to {node.value.split()[0]}")
        if isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Store) \
                and _is_const(node.slice, GC_VAR):
            hit(node, "policy", f"forces {GC_VAR}")
        if isinstance(node, ast.Dict) and any(k is not None and _is_const(k, GC_VAR)
                                              for k in node.keys):
            hit(node, "policy", f"forces {GC_VAR}")
    return sorted(set(hits))


#: A sys.path insert naming an absolute path outside this repo can shadow
#: the installed harness with an arbitrary (possibly pre-fix) checkout —
#: and with it an arbitrary capability table, which is what decides PUT vs
#: POST.  The real in-tree instance bound the path to a NAME first
#: (``_HARNESS_SRC = "/home/..."`` then ``sys.path.insert(0, _HARNESS_SRC)``),
#: so matching only the literal-argument form made this leg vacuous — it
#: found nothing on the very shim it exists to catch.  Match the absolute
#: path literal itself, wherever it is bound.
#
#: Enumerating platform root directories was the second miss: the list
#: (home|usr|opt|...) omitted ``/Users``, which is the platform this repo
#: actually lives on, while ``/private`` reddened any tool holding a
#: scratchpad path — wrong in both directions at once.  Match on what the
#: shim IS instead of where it points: (a) any absolute path literal
#: naming a harness checkout or an install root, wherever it is bound, and
#: (b) any sys.path mutation carrying an absolute literal.
#: Third refinement: requiring a leading ``/`` on the name alternative
#: missed the ``os.path.join(HOME, "c64-test-harness", "src")`` form —
#: the natural way to write a *portable* version of the deleted shim, and
#: one that defeated both alternatives at once (the segment literal has no
#: slash, and the sys.path alternative cannot see past the inner call's
#: paren).  Match the harness/install name in any string literal.
#: Dropping the leading slash outright then matched ``c64_test_harness``
#: inside docstrings and f-strings — including this repo's own provenance
#: printer.  The separating fact: the *module* is ``c64_test_harness``
#: (underscores) and appears legitimately in imports and prose, while the
#: *directory* a shim points at is ``c64-test-harness`` (hyphens).  So the
#: hyphenated form is a path segment wherever it appears; the underscored
#: form counts only inside something already shaped like a path.
RE_PATH_SHIM = re.compile(
    r"[\"'][^\"']*c64-test-harness"
    r"|[\"'][^\"']*/[^\"']*(?:c64_test_harness|site-packages|dist-packages)"
    r"|sys\.path\.(?:insert|append)\s*\([^)]*[\"']/"
)

_ULT = "from c64_test_harness import Ultimate64Client\n"

#: Positive controls: source the detectors MUST flag, on the named leg. If one
#: stops being flagged the detector is broken and the leg's silence means
#: nothing. This is what keeps an empty population honest.
CONTROLS = [
    ("routing", "self._client.write_mem(addr, data)"),
    ("routing", "client._post_binary('/v1/runners:run_prg', data)"),
    ("routing", "client._put_binary('/v1/machine:writemem', data)"),
    ("routing", "self._client._request_uncounted('GET', '/x')"),
    ("routing", "w = client.write_mem"),
    ("routing", "getattr(client, 'write_mem')(addr, data)"),
    ("routing", "getattr(client, 'write_' + 'mem')(addr, data)"),
    ("routing", "transport._client.run_prg(prg)"),
    ("bypass", "import requests"),
    ("bypass", "import httpx"),
    ("bypass", "import urllib3"),
    ("bypass", "import urllib.request"),
    ("bypass", "from urllib import request"),
    ("bypass", "from http import client"),
    ("bypass", "import socket\ns = socket.socket()"),
    ("bypass", "import socket\ns = socket.socket(socket.AF_INET, socket.SOCK_STREAM)"),
    ("bypass", "import socket\ns = socket.create_connection((h, 80))"),
    ("bypass", "from socket import socket, AF_INET\ns = socket(AF_INET)"),
    ("bypass", "asyncio.open_connection(h, 80)"),
    ("bypass", "importlib.import_module('requests')"),
    ("bypass", "subprocess.run(['curl', '-X', 'POST', url])"),
    ("policy", _ULT + "from c64_test_harness.memory import write_bytes\n"
               "write_bytes(transport, a, d)"),
    ("policy", "os.environ['U64_AUTO_TEMP_GC'] = '1'"),
    ("policy", "os.environ.setdefault('U64_AUTO_TEMP_GC', '1')"),
    ("policy", "subprocess.run(cmd, env={'U64_AUTO_TEMP_GC': '1'})"),
    # Attribute-style use of an HTTP module, however it was imported.
    ("bypass", "urllib.request.urlopen(url)"),
    ("bypass", "import urllib\nurllib.request.urlopen(url)"),
    ("bypass", "import http\nc = http.client.HTTPConnection(h)"),
    ("bypass", "import urllib as u\nu.request.urlopen(url)"),
    ("bypass", "import socket as sk\ns = sk.socket()"),
    ("bypass", "from socket import create_connection as cc\ns = cc((h, 80))"),
    ("bypass", "from asyncio import open_connection as oc\noc(h, 80)"),
    # A client subclass defined in tools/ reaching below the transport.
    ("routing", _ULT + "class C(Ultimate64Client):\n"
                "    def f(self): self._post_binary('/v1/runners:run_prg', d)"),
    ("routing", "class C(Ultimate64Client):\n"
                "    def f(self): self._request('POST', '/x', d)"),
    ("routing", "class C(Ultimate64Client):\n"
                "    @classmethod\n"
                "    def f(cls): cls._put_binary('/x', d)"),
    # The module-qualified chunker, and device-facing via a tools/ module.
    ("policy", _ULT + "from c64_test_harness import memory\n"
               "memory.write_bytes(transport, a, d)"),
    ("policy", _ULT + "import c64_test_harness.memory as mem\n"
               "mem.write_bytes(transport, a, d)"),
    ("policy", _ULT + "import c64_test_harness\n"
               "c64_test_harness.memory.write_bytes(transport, a, d)"),
    ("policy", "from bench_u64_common import connect\n"
               "from c64_test_harness.memory import write_bytes\n"
               "write_bytes(transport, a, d)"),
    ("policy", "from tools import bench_u64_common\n"
               "from c64_test_harness import write_bytes\n"
               "write_bytes(transport, a, d)"),
]

#: Negative controls: source that MUST NOT be flagged on any leg, so a leg
#: cannot pass by matching everything.
ANTI_CONTROLS = [
    # The managed entry point. Flagging it would push chunking policy back
    # into our call sites, which is the thing this gate exists to prevent.
    "transport.write_memory(addr, payload)",
    "client.run_prg(prg)",
    "self._client = client",
    "self._clock_window(n)",
    "import socket\ns = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)",
    "print(os.environ.get('U64_AUTO_TEMP_GC', '<unset>'))",
    # VICE tools chunk at VICE's own limit; a Path has a write_bytes method.
    "from c64_test_harness import write_bytes\nwrite_bytes(transport, a, d)",
    _ULT + "out.write_bytes(data)",
    '"""Do not call write_mem; curl is not used."""',
    # urllib.parse is not an HTTP client; a VICE tool may use the module form.
    "import urllib.parse\nurllib.parse.quote(s)",
    "from c64_test_harness import memory\nmemory.write_bytes(transport, a, d)",
    "from bench_p256 import helper\nfrom c64_test_harness import write_bytes\n"
    "write_bytes(transport, a, d)",
]

#: Leg 3 controls, matched as text.
SHIM_CONTROLS = [
    'sys.path.insert(0, "/home/someone/c64-test-harness/src")',
    # The form actually found in-tree: bound to a name, inserted by name.
    '_HARNESS_SRC = "/home/someone/c64-test-harness/src"',
    # The same shim on THIS repo's own platform -- the form the first two
    # versions of this detector could not see.
    '_HARNESS_SRC = "/Users/someone/c64-test-harness/src"',
    'sys.path.append("/opt/homebrew/lib/python3.13/site-packages")',
    'sys.path.insert(1, "/home/x/src")',
    # The portable form: path split across os.path.join segments, no
    # leading slash on any of them.
    'sys.path.insert(0, os.path.join(HOME, "c64-test-harness", "src"))',
    'os.environ["PYTHONPATH"] = "/Users/x/c64-test-harness/src"',
]

SHIM_ANTI_CONTROLS = [
    "sys.path.insert(0, PROJECT_ROOT)",
    # A scratchpad path is not harness shadowing; the previous detector
    # flagged it and that was a false positive, not a finding.
    'SCRATCH = "/private/tmp/foo"',
    # The module name in prose or an import is not a path shim. Matching
    # it flagged this repo's own provenance printer.
    '''"""Print which c64_test_harness was loaded."""''',
    'print(f"  harness: {c64_test_harness.__file__}")',
]


def _sources() -> list[Path]:
    return sorted(
        p for p in TOOLS.glob("*.py") if p.name not in EXCLUDE
    )


def _scan(paths: list[Path], pattern: re.Pattern[str]) -> list[str]:
    hits: list[str] = []
    for path in paths:
        for n, line in enumerate(path.read_text().splitlines(), 1):
            code = line.split("#", 1)[0]
            if pattern.search(code):
                rel = path.relative_to(REPO)
                hits.append(f"{rel}:{n}: {line.strip()}")
    return hits


def main() -> int:
    failures: list[str] = []
    sources = _sources()

    # --- Leg 0: the detectors themselves --------------------------------
    for leg, sample in CONTROLS:
        if leg not in {h[1] for h in scan_tree(sample)}:
            failures.append(
                f"detector self-test FAILED: leg {leg!r} no longer flags its "
                f"positive control {sample!r} — its silence means nothing"
            )
    for sample in ANTI_CONTROLS:
        if scan_tree(sample):
            failures.append(
                f"detector self-test FAILED: NEGATIVE control {sample!r} is "
                f"flagged ({scan_tree(sample)}) — sanctioned code would redden"
            )
    for sample in SHIM_CONTROLS:
        if not RE_PATH_SHIM.search(sample):
            failures.append(f"detector self-test FAILED: path-shim leg misses {sample!r}")
    for sample in SHIM_ANTI_CONTROLS:
        if RE_PATH_SHIM.search(sample):
            failures.append(f"detector self-test FAILED: path-shim leg flags {sample!r}")
    if not sources:
        failures.append(
            "population is EMPTY: no tools/*.py scanned — a pass here would "
            "mean nothing"
        )

    # --- Legs 1, 2, 4: the syntax tree -----------------------------------
    messages = {
        "routing": "[routing] reaches below the harness's managed transport",
        "bypass": "[bypass] raw network client in a tool",
        "policy": "[policy] device policy decided at the call site",
    }
    counts = dict.fromkeys(messages, 0)
    device_tools = device_tools_in(sources)
    for path in sources:
        rel = path.relative_to(REPO)
        try:
            found = scan_tree(path.read_text(), device_tools)
        except SyntaxError as e:
            failures.append(f"[parse] {rel}: not examined ({e})")
            continue
        for line, leg, what in found:
            counts[leg] += 1
            failures.append(f"{messages[leg]}: {rel}:{line}: {what}")

    # --- Leg 3: one harness, resolved the same way everywhere -----------
    for hit in _scan(sources, RE_PATH_SHIM):
        failures.append(
            f"[harness] absolute sys.path shim can shadow the installed "
            f"harness (and its capability table): {hit}"
        )

    print(f"scanned {len(sources)} tool sources under {TOOLS.relative_to(REPO)}/")
    print(f"  findings      : {counts}")
    print(f"  detectors     : {len(CONTROLS) + len(SHIM_CONTROLS)} positive + "
          f"{len(ANTI_CONTROLS) + len(SHIM_ANTI_CONTROLS)} negative controls")

    if failures:
        print(f"\nFAIL — {len(failures)} finding(s):\n")
        for f in failures:
            print(f"  {f}")
        print(
            "\nFix: enter at the harness layer -- transport.write_memory()\n"
            "for writes, client.run_prg() for uploads -- and let the\n"
            "harness apply device policy. Do not pre-chunk at the call\n"
            "site and do not reach below the transport.\n"
        )
        return 1

    print("\nPASS — none of the recognised bypass shapes appears in tools/*.py "
          "(static scan; names built at run time are not seen).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
