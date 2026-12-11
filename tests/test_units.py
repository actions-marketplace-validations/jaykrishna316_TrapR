#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Jayakrishna Ichapurapu
# build-id: 8113f5bb-89012f2a
"""
Function-level ("unit") layer: partial copies are caught, look-alike boilerplate is not.

Run:  python3 tests/test_units.py
"""
from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))
import trapr as ts  # noqa: E402

ORIGINAL = '''
def merge_intervals(spans, gap=0):
    ordered = sorted(spans, key=lambda s: (s[0], s[1]))
    out = []
    for start, end in ordered:
        if out and start <= out[-1][1] + gap:
            last_start, last_end = out[-1]
            out[-1] = (last_start, max(last_end, end))
        else:
            out.append((start, end))
    return out


def window_stats(values, size):
    if size <= 0 or size > len(values):
        raise ValueError("bad window")
    total = sum(values[:size])
    best = worst = total
    for i in range(size, len(values)):
        total += values[i] - values[i - size]
        best = max(best, total)
        worst = min(worst, total)
    return best / size, worst / size


def tool_list():
    return [
        {"name": "analyze", "description": "Analyze a repository", "inputSchema": {"type": "object",
         "properties": {"path": {"type": "string", "description": "Path to analyze"}}, "required": ["path"]}},
        {"name": "status", "description": "Show status", "inputSchema": {"type": "object",
         "properties": {"verbose": {"type": "boolean", "description": "More detail"}}, "required": []}},
    ]
'''

HOST = '''
import os


def load_settings(path):
    with open(path) as fh:
        return [line.strip() for line in fh if line.strip() and not line.startswith("#")]


def main():
    for item in load_settings(os.environ.get("CFG", "app.cfg")):
        print(item)
'''

# merge_intervals, renamed and reformatted, pasted into someone else's module
PARTIAL_COPY = HOST + '''

def combine(ranges, slack=0):
    srt = sorted(ranges, key=lambda r: (r[0], r[1]))
    acc = []
    for lo, hi in srt:
        if acc and lo <= acc[-1][1] + slack:
            a, b = acc[-1]
            acc[-1] = (a, max(b, hi))
        else:
            acc.append((lo, hi))
    return acc
'''

# another project's MCP tool schema: same shape as tool_list(), different words
OTHER_SCHEMA = HOST + '''

def get_tools():
    return [
        {"name": "deploy", "description": "Deploy a service", "inputSchema": {"type": "object",
         "properties": {"env": {"type": "string", "description": "Target environment"}}, "required": ["env"]}},
        {"name": "rollback", "description": "Roll back", "inputSchema": {"type": "object",
         "properties": {"force": {"type": "boolean", "description": "Skip checks"}}, "required": []}},
    ]
'''


def _vault(tmp: Path) -> dict:
    repo = tmp / "proj"
    repo.mkdir()
    (repo / "core.py").write_text(ORIGINAL)
    for c in (["init", "-q"], ["add", "-A"], ["commit", "-qm", "i"]):
        subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *c], cwd=repo, check=True)
    vault = tmp / "proj.trapr-vault.md"
    subprocess.run([sys.executable, str(HERE / "trapr.py"), "protect", "--repo-dir", str(repo), "--vault", str(vault),
                    "--canaries", "0", "--no-timestamp"], check=True, capture_output=True)
    return ts.load_vault(vault)


def _checks() -> list[tuple[str, bool]]:
    out = []
    with tempfile.TemporaryDirectory(prefix="trapr-unittest-") as d:
        data = _vault(Path(d))
        units = data["files"]["core.py"]["units"]
        out.append(("protect stores function fingerprints in the vault", len(units) >= 2))

        r = ts.scan_file(PARTIAL_COPY, ".py", data)
        out.append(("one renamed function pasted into another module: flagged",
                    bool(r) and any(s.get("units") for s in r["structural"])))
        out.append(("the report says which function-level evidence fired",
                    bool(r) and any("functions of `core.py` copied" in e for e in ts.describe(r))))

        out.append(("a different MCP tool schema (same shape) is not flagged", ts.scan_file(OTHER_SCHEMA, ".py", data) is None))
        out.append(("unrelated module is not flagged", ts.scan_file(HOST, ".py", data) is None))

        js = 'function add(a, b) { if (a > b) { return a - b; } else if (a) { x(); } return a + b; }\n' \
             'class K { get(y) { for (const z of y) { q(z); } return 1; } }'
        names = [u.split("(")[0].split()[-1] for u in ts.code_units(js, ".js")]
        out.append(("JS: functions and methods found, if/for blocks are not units", names == ["add", "get"]))

        old = {**data, "files": {k: {kk: vv for kk, vv in v.items() if kk != "units"} for k, v in data["files"].items()}}
        old.pop("_ucommon", None)
        ok = True
        try:
            ts.scan_file(PARTIAL_COPY, ".py", old)
            ts.encode_data(ts.serializable(old))
        except Exception:
            ok = False
        out.append(("vaults made before 0.6.0 (no function data) still load and scan", ok))
    return out


if __name__ == "__main__":
    results = _checks()
    for label, passed in results:
        print(f"  {'PASS' if passed else 'FAIL'}  {label}")
    print(f"\n{sum(bool(p) for _, p in results)}/{len(results)} passed")
    sys.exit(0 if all(p for _, p in results) else 1)
