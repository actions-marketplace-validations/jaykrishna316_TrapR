#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Jayakrishna Ichapurapu
# build-id: 8113f5bb-ca42e34d
"""The Python harness runs untrusted code: suspect repo files in verify and hunt, and AI model replies in
probe-models. These checks try to escape it and make sure ordinary hash code still runs."""
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import trapr as ts  # noqa: E402

tmp = Path(tempfile.mkdtemp(prefix="trapr-sbx-"))
flag = tmp / "pwned"
src = f'''
import hashlib, os, zlib
def good(k, n):
    return int(hashlib.sha256(k.encode()).hexdigest(), 16) % n
def crc(k, n):
    return zlib.crc32(k.encode()) % n
def write_file(k, n):
    open({str(flag)!r}, "w").write("x"); return 1
def read_file(k, n):
    return len(open("/etc/hostname").read())
def run_shell(k, n):
    os.system("touch {flag}"); return 1
def spawn(k, n):
    import subprocess; subprocess.run(["touch", {str(flag)!r}]); return 1
def connect(k, n):
    import socket; socket.create_connection(("192.0.2.1", 80), timeout=1); return 1
def raw_socket(k, n):
    import _socket; s = _socket.socket(); s.connect(("192.0.2.1", 80)); return 1
def native(k, n):
    import ctypes; return 1
def new_import(k, n):
    import sqlite3; return 1
def list_dir(k, n):
    return len(os.listdir("/"))
def remove_hook(k, n):
    import gc, sys; return len(gc.get_referrers(sys))
'''
code, names = ts.harness(src, ".py")
out = ts.run_harness(code, names, "py", ["alpha", "beta", "gamma"])

checks = [
    ("ordinary hash code still runs (hashlib)", "good" in out),
    ("ordinary hash code still runs (zlib)", "crc" in out),
    ("no file was written or touched", not flag.exists()),
]
for fn in ("write_file", "read_file", "run_shell", "spawn", "connect", "raw_socket", "native", "new_import",
           "list_dir", "remove_hook"):
    checks.append((f"blocked: {fn}", fn not in out))

# A canary copy whose module imports things still verifies (the guard must not cost real detections).
secret = os.urandom(32)
p = ts.canary_params(secret, "stable_bucket", "bucket")
copy = "import hashlib\nimport os\n\n" + ts.canary_render("py", "stable_bucket", p)
c2, n2 = ts.harness(copy, ".py")
got = ts.run_harness(c2, n2, "py", p["probes"]).get("stable_bucket")
checks.append(("a canary copy with imports still matches all 6 probes", got == p["expected"]))

# The JavaScript runner: Node's permission model outside, an empty V8 context inside (no network either).
if ts.shutil.which("node") and ts.node_sandbox_flags(Path("x")):
    jflag = tmp / "pwned-js"
    jsrc = f'''
function good(k, n) {{ let h = 2166136261; for (const c of k) h = Math.imul(h ^ c.charCodeAt(0), 16777619) >>> 0; return h % n; }}
function has_process(k, n) {{ return typeof process === "undefined" ? undefined : 1; }}
function main_module(k, n) {{ process.mainModule.require("fs").writeFileSync({str(jflag)!r}, "x"); return 1; }}
function builtin(k, n) {{ return process.getBuiltinModule("net") ? 1 : 0; }}
function has_fetch(k, n) {{ return typeof fetch === "function" ? 1 : undefined; }}
function ctor_escape(k, n) {{ return this.constructor.constructor("return process")() ? 1 : 0; }}
function fn_ctor(k, n) {{ return (() => 0).constructor("return 1")(); }}
function use_eval(k, n) {{ return eval("1"); }}
function spin(k, n) {{ for (;;) {{}} }}
function encodes(k, n) {{ return new TextEncoder().encode("é€😀" + k).length + Buffer.from(k).length; }}
'''
    jnames = ["good", "has_process", "main_module", "builtin", "has_fetch", "ctor_escape", "fn_ctor", "use_eval",
              "spin"]
    jout = ts.run_harness(jsrc, jnames, "js", ["alpha", "beta", "gamma"], timeout=20)
    checks.append(("JS: ordinary hash code still runs", "good" in jout))
    eo = ts.run_harness(jsrc, ["encodes"], "js", ["ab"], mods=[10 ** 6]).get("encodes", {}).get("m:1000000")
    checks.append(("JS: TextEncoder and Buffer.from give UTF-8 bytes", eo == [len("é€😀ab".encode()) + 2]))
    checks.append(("JS: no file was written", not jflag.exists()))
    for fn in jnames[1:]:
        checks.append((f"JS blocked: {fn}", fn not in jout))
    pj = ts.canary_params(secret, "stable_bucket", "bucket")
    jc, jn = ts.harness(ts.canary_render("js", "stable_bucket", pj), ".js")
    checks.append(("JS: a canary copy still matches all 6 probes",
                   ts.run_harness(jc, jn, "js", pj["probes"]).get("stable_bucket") == pj["expected"]))
    saved = ts._NODE_FLAG
    ts._NODE_FLAG = []           # a Node with no permission model: suspect code must not run at all
    checks.append(("JS: nothing runs when Node can't sandbox", ts.run_harness(jc, jn, "js", pj["probes"]) == {}))
    ts._NODE_FLAG = saved
else:
    print("(Node 20+ not found: JavaScript sandbox checks skipped)")

fails = [c for c, ok in checks if not ok]
for c, ok in checks:
    print(("✅" if ok else "❌"), c)
print(f"\n{len(checks) - len(fails)}/{len(checks)} sandbox checks passed")
sys.exit(1 if fails else 0)
