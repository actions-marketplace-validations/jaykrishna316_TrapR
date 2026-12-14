#!/usr/bin/env python3
# build-id: 8113f5bb-5cdacb2f
# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Jayakrishna Ichapurapu
"""
Canary behavior across call forms: a copy that changes the bucket count, builds it in, or returns the raw hash
must still be caught by behavior, while near-misses and trivial functions must not.

Run:  python3 tests/test_canary_forms.py
"""
from __future__ import annotations

import secrets
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))
import trapr as ts  # noqa: E402

OK = 0
FAIL = []


def check(name: str, cond: bool, detail: str = ""):
    global OK
    if cond:
        OK += 1
        print(f"  ok   {name}")
    else:
        FAIL.append(name)
        print(f"  FAIL {name} {detail}")


def body(c: dict, tail: str, args: str = "key, n") -> str:
    seed, mult, rot = c["seed"], c["mult"], c["rot"]
    return f'''def route(seed_src={seed}):
    return seed_src
def shard({args}):
    h = {seed}
    for b in key.encode():
        h ^= b
        h = (h * {mult}) & 0xFFFFFFFF
        h ^= h >> {rot}
    h ^= h >> 16
    {tail}
'''


def split(c: dict, tail: str, args: str = "key, n") -> str:
    """Constants split across expressions, so no literal canary constant appears."""
    seed, mult, rot = c["seed"], c["mult"], c["rot"]
    return f'''A = {seed - 12345}
B = {mult ^ 0x5A5A5A5A}
def shard({args}):
    h = A + 12345
    m = B ^ 0x5A5A5A5A
    for b in key.encode():
        h ^= b
        h = (h * m) & 0xFFFFFFFF
        h ^= h >> {rot}
    h ^= h >> 16
    {tail}
'''


def grade(text: str, ext: str, data: dict):
    r = ts.scan_file(text, ext, data, 0.35)
    return (r or {}).get("grade"), r


def _vault() -> dict:
    d = Path(tempfile.mkdtemp(prefix="trapr-formtest-"))
    repo = d / "proj"
    repo.mkdir()
    (repo / "app.py").write_text("def total(xs):\n    s = 0\n    for x in xs:\n        s += x\n    return s\n")
    g = ["git", "-c", "user.email=t@t", "-c", "user.name=t"]
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(g + ["add", "-A"], cwd=repo, check=True)
    subprocess.run(g + ["commit", "-qm", "i"], cwd=repo, check=True)
    vault = d / "proj.trapr-vault.md"
    subprocess.run([sys.executable, str(HERE / "trapr.py"), "protect", "--repo-dir", str(repo), "--vault", str(vault),
                    "--canaries", "4", "--no-timestamp"], check=True, capture_output=True)
    return ts.load_vault(vault)


def main() -> int:
    data = _vault()
    c = next(c for c in data["canaries"].values() if c.get("kind", "bucket") == "bucket")
    hexed = lambda s: s.replace(str(c["seed"]), hex(c["seed"])).replace(str(c["mult"]), hex(c["mult"]))  # noqa: E731

    cases = {
        "renamed copy, same call": body(c, "return h % n"),
        "split constants, same call": split(c, "return h % n"),
        "one argument, % 100 built in, hex constants": hexed(body(c, "return h % 100", "key")),
        "one argument, % 100 built in, split constants": split(c, "return h % 100", "key"),
        "one argument, raw hash": body(c, "return h", "key"),
        "two arguments, bucket count used as % (n * 1)": body(c, "return h % (n * 1)"),
    }
    print("rewrites that must be definitive by behavior")
    for name, code in cases.items():
        g, r = grade(code, ".py", data)
        beh = (r or {}).get("canary_behavior", [])
        check(name, g == "definitive" and any(b.get("definitive") for b in beh), f"got {g} {beh}")

    print("call forms are described")
    _, r = grade(body(c, "return h % 100", "key"), ".py", data)
    ev = " ".join(ts.describe(r))
    check("one-argument form named", "one argument" in ev and "100" in ev, ev)

    print("JavaScript one-argument copy")
    js = f'''function slot(s) {{
  let x = {c["seed"]};
  for (const ch of Buffer.from(s)) {{ x ^= ch; x = Math.imul(x, {c["mult"]}) >>> 0; x ^= x >>> {c["rot"]}; }}
  return ((x ^ (x >>> 16)) >>> 0) % 1000;
}}
'''
    src, names = ts.harness(js, ".js")
    if names:
        beh = ts.canary_behavior(src, names, "js", data["canaries"])
        check("JS % 1000 built in", any(b.get("definitive") for b in beh), str(beh))
    else:
        print("  skip JS (no JS function extraction available)")

    print("TypeScript (Node strips the types; no compiler, no tree-sitter needed)")
    strips = bool(ts.shutil.which("node")) and ts.subprocess.run(
        ["node", "-e", "process.exit(typeof require('node:module').stripTypeScriptTypes === 'function' ? 0 : 1)"],
        capture_output=True).returncode == 0
    if not strips:
        print("  skip TypeScript (needs Node 22.6 or later)")
    ts_code = ts.canary_render("ts", "slotFor", c)
    ts_copy = ts_code.replace("slotFor", "pickShard").replace("export ", "")
    g, r = grade(ts_copy, ".ts", data)
    if strips:
        check("renamed TS copy of a canary: definitive by behavior", g == "definitive", f"got {g}")
    ts_one = f'''export const bucket = (id: string): number => {{
  let x: number = {c["seed"]};
  for (const b of new TextEncoder().encode(id)) {{
    x = (x ^ b) >>> 0;
    x = Math.imul(x, {c["mult"]}) >>> 0;
    x = (x ^ (x >>> {c["rot"]})) >>> 0;
  }}
  return ((x ^ (x >>> 16)) >>> 0) % 100;
}};
'''
    g, r = grade(ts_one, ".ts", data)
    if strips:
        check("TS arrow function, one argument, % 100 built in: definitive", g == "definitive", f"got {g}")

    print("the JS/TS extractor without tree-sitter keeps only what is safe to run")
    evil = ('function f(a = require("fs").rmSync("/")) { return 1 }\n'
            'const g = (k, n) => { return k.length % n }\n'
            'function h(k) { return /x}/.test(k) }\n'
            'class C { static x = boom(); m(k, n) { return 1 } }\n'
            'function t(k) { return `${k}` }\n'
            'const n2 = (a = new Thing) => { return a }\n')
    src, names = ts._js_fallback(evil)
    check("calls in defaults, regex literals, templates, `new` in defaults and classes are dropped",
          names == ["g"] and "require" not in src and "boom" not in src, str(names))
    if ts.shutil.which("node") and ts.node_sandbox_flags(Path("x")):
        trap = 'function sh(k, n) { require("fs").writeFileSync("PWNED", "x"); return 1 }\n'
        out = ts.run_harness(trap, ["sh"], "js", ["a"], mods=[10])
        check("Node runs suspect code with no file access", not out, str(out))

    print("near-misses and trivial functions stay non-definitive")
    misses = {
        "wrong multiplier": body({**c, "mult": c["mult"] ^ 2}, "return h % n"),
        "bucket count 2 built in": body(c, "return h % 2", "key"),
        "constant function": "def shard(key):\n    return 7\n",
        "length of key": "def shard(key, n=10):\n    return len(key) % n\n",
        "identity mod": "def shard(key, n):\n    return int(key[:4], 16) % n\n",
    }
    for name, code in misses.items():
        _, r = grade(code, ".py", data)
        beh = (r or {}).get("canary_behavior", [])
        check(name, not any(b.get("definitive") for b in beh), str(beh))

    print("smallest-modulus recovery")
    raw = [ts.canary_raw(k, c) for k in ts.canary_probes(c)]
    check("recovers 100", ts._smallest_modulus(raw, [r % 100 for r in raw]) == 100)
    noise = [secrets.randbelow(100) for _ in raw]
    m = ts._smallest_modulus(raw, noise)
    check("random outputs never pass as a 40-bit match", m is None or len(raw) * ts.math.log2(m) < ts.DEFINITIVE_BITS
          or noise == [r % m for r in raw])

    print("legacy run_harness return stays a list of f(k, MOD)")
    src, names = ts.harness(body(c, "return h % n"), ".py")
    out = ts.run_harness(src, names, "py", c["probes"])
    check("legacy shape", out.get("shard") == c["expected"], str(out))

    print(f"\n{OK}/{OK + len(FAIL)} passed")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
