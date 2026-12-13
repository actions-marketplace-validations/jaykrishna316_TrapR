#!/usr/bin/env python3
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

fails = [c for c, ok in checks if not ok]
for c, ok in checks:
    print(("✅" if ok else "❌"), c)
print(f"\n{len(checks) - len(fails)}/{len(checks)} sandbox checks passed")
sys.exit(1 if fails else 0)
