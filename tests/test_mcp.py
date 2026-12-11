#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Jayakrishna Ichapurapu
# build-id: 8113f5bb-762c4626
"""
`trapr mcp`: protocol behaviour (legacy initialize and modern per-request _meta), the four tools, and safety rules
(no secret in any output, every stdout line is a JSON-RPC message, only configured vaults).

Run:  python3 tests/test_mcp.py
"""
from __future__ import annotations

import base64
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))
import trapr as ts  # noqa: E402

MODERN = {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
          "io.modelcontextprotocol/clientInfo": {"name": "trapr-test", "version": "1"},
          "io.modelcontextprotocol/clientCapabilities": {}}

APP = '''import json


def load_cart(path):
    with open(path) as fh:
        return json.load(fh)


def cart_total(items, tax_rate=0.0825):
    subtotal = 0
    for item in items:
        if item.get("qty", 0) > 0:
            subtotal += item["qty"] * item["price"]
    discount = 0.1 * subtotal if subtotal > 100 else 0
    return round((subtotal - discount) * (1 + tax_rate), 2)


def split_bill(total, people):
    if people <= 0:
        raise ValueError("people must be positive")
    share = round(total / people, 2)
    return [share] * (people - 1) + [round(total - share * (people - 1), 2)]
'''

UNRELATED = '''def parse_args(argv):
    out = {}
    for a in argv:
        if a.startswith("--") and "=" in a:
            k, v = a[2:].split("=", 1)
            out[k] = v
    return out
'''


def setup(tmp: Path):
    repo = tmp / "shop"
    repo.mkdir()
    (repo / "cart.py").write_text(APP)
    for c in (["init", "-q"], ["add", "-A"], ["commit", "-qm", "i"]):
        subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *c], cwd=repo, check=True)
    vault = tmp / "shop.trapr-vault.md"
    subprocess.run([sys.executable, str(HERE / "trapr.py"), "protect", "--repo-dir", str(repo), "--vault", str(vault),
                    "--canaries", "2", "--canary-lang", "py", "--no-timestamp"], check=True, capture_output=True)
    copy = tmp / "copy"
    shutil.copytree(repo, copy, ignore=shutil.ignore_patterns(".git"))
    data = ts.load_vault(vault)
    for p in copy.rglob("*.py"):                       # careful copier: strip markers and licence lines
        lines = [ln for ln in p.read_text().splitlines() if f"{data['ptag']}-" not in ln and "SPDX" not in ln]
        p.write_text("\n".join(lines) + "\n")
    other = tmp / "other"
    other.mkdir()
    (other / "cli.py").write_text(UNRELATED)
    return repo, vault, copy, other, data


class Server:
    def __init__(self, *args: str):
        self.p = subprocess.Popen([sys.executable, str(HERE / "trapr.py"), "mcp", *args], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.n = 0

    def send(self, obj) -> None:
        self.p.stdin.write((obj if isinstance(obj, str) else json.dumps(obj)) + "\n")
        self.p.stdin.flush()

    def call(self, method: str, params: dict | None = None, modern: bool = False) -> dict:
        self.n += 1
        params = dict(params or {})
        if modern:
            params["_meta"] = {**MODERN, **params.get("_meta", {})}
        self.send({"jsonrpc": "2.0", "id": self.n, "method": method, "params": params})
        return json.loads(self.p.stdout.readline())

    def close(self) -> tuple[str, str]:
        out, err = self.p.communicate(timeout=30)
        return out, err


def _checks() -> list[tuple[str, bool]]:
    out: list[tuple[str, bool]] = []
    with tempfile.TemporaryDirectory(prefix="trapr-mcptest-") as d:
        repo, vault, copy, other, data = setup(Path(d))
        secret_forms = {data["secret"], base64.b64decode(data["secret"]).hex()}
        seen = []

        # ---------------- legacy client: initialize handshake
        s = Server("--vault", str(vault), "--repo", f"{data['name']}={repo}")
        r = s.call("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                  "clientInfo": {"name": "t", "version": "1"}})
        out.append(("legacy: initialize echoes a supported version",
                    r["result"]["protocolVersion"] == "2025-06-18" and "tools" in r["result"]["capabilities"]))
        s.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        r = s.call("tools/list")
        names = [t["name"] for t in r["result"]["tools"]]
        out.append(("legacy: tools/list returns the four read-only tools",
                    names == ["trapr_list_vaults", "trapr_verify", "trapr_similarity", "trapr_hunt"]
                    and all(t["annotations"]["readOnlyHint"] for t in r["result"]["tools"])))
        r = s.call("tools/call", {"name": "trapr_list_vaults", "arguments": {}})
        v = r["result"]["structuredContent"]["vaults"]
        out.append(("list_vaults: names the project, never the key",
                    v[0]["name"] == data["name"] and v[0]["function_matching"] and v[0]["similarity_ready"]))
        r = s.call("tools/call", {"name": "trapr_verify", "arguments": {"vault": data["name"], "target": str(copy)}})
        sc = r["result"]["structuredContent"]
        out.append(("verify: stripped copy is definitive (canaries)", sc["counts"]["definitive"] >= 1))
        out.append(("verify: text result is labelled as untrusted data",
                    r["result"]["content"][0]["text"].startswith("Results below. Paths and names come from third-party")))
        r = s.call("tools/call", {"name": "trapr_verify", "arguments": {"vault": data["name"], "target": str(other)}})
        out.append(("verify: unrelated code has no findings", r["result"]["structuredContent"]["findings"] == []))
        r = s.call("tools/call", {"name": "trapr_similarity", "arguments": {"vault": data["name"], "target": str(copy)}})
        out.append(("similarity: copy is a lead", r["result"]["structuredContent"]["lead"] is True))
        r = s.call("tools/call", {"name": "trapr_verify", "arguments": {"vault": str(vault), "target": str(copy)}})
        out.append(("vault paths from the agent are refused (only configured names)",
                    r["result"]["isError"] and "Unknown project" in r["result"]["content"][0]["text"]))
        r = s.call("tools/call", {"name": "trapr_hunt", "arguments": {"vault": data["name"], "max_queries": 99}})
        out.append(("bad arguments come back as a tool error", r["result"]["isError"] is True))
        r = s.call("tools/call", {"name": "trapr_delete_everything", "arguments": {}})
        out.append(("unknown tool is a protocol error", r.get("error", {}).get("code") == -32602))
        s.send("{not json")
        r = json.loads(s.p.stdout.readline())
        out.append(("malformed JSON gets a parse error", r["error"]["code"] == -32700))
        o, e = s.close()
        seen += [o, e]

        # ---------------- modern client: stateless, per-request _meta
        s = Server("--vault", str(vault))
        r = s.call("server/discover", modern=True)
        out.append(("modern: server/discover lists 2026-07-28",
                    r["result"]["supportedVersions"] == ["2026-07-28"] and r["result"]["resultType"] == "complete"))
        r = s.call("tools/call", {"name": "trapr_verify", "arguments": {"vault": data["name"], "target": str(copy)}},
                   modern=True)
        out.append(("modern: tools/call works without initialize",
                    r["result"]["structuredContent"]["counts"]["definitive"] >= 1))
        r = s.call("tools/list", {"_meta": {"io.modelcontextprotocol/protocolVersion": "1900-01-01"}}, modern=True)
        out.append(("modern: unsupported version gets -32022 with the supported list",
                    r["error"]["code"] == -32022 and r["error"]["data"]["supported"] == ["2026-07-28"]))
        r = s.call("tools/list", {"_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}})
        out.append(("modern: missing clientCapabilities is invalid params", r["error"]["code"] == -32602))
        r = s.call("tools/call", {"name": "trapr_similarity", "arguments": {"vault": data["name"], "target": str(copy)}},
                   modern=True)
        out.append(("similarity without a configured source folder explains how to enable it",
                    r["result"]["isError"] and "--repo" in r["result"]["content"][0]["text"]))
        o, e = s.close()
        seen += [o, e]

        # ---------------- two projects with the same name, the way a bundle passes picked files
        d2 = Path(d) / "second"
        d2.mkdir()
        _, vault2, copy2, _, data2 = setup(d2)
        s = Server(str(vault), str(vault2))
        r = s.call("tools/call", {"name": "trapr_list_vaults", "arguments": {}}, modern=True)
        names = [x["name"] for x in r["result"]["structuredContent"]["vaults"]]
        out.append(("same-named projects are both kept, distinctly", names == [data["name"], f"{data['name']}-2"]))
        r1 = s.call("tools/call", {"name": "trapr_verify", "arguments": {"vault": names[0], "target": str(copy)}}, modern=True)
        r2 = s.call("tools/call", {"name": "trapr_verify", "arguments": {"vault": names[1], "target": str(copy2)}}, modern=True)
        out.append(("each name verifies against its own key",
                    r1["result"]["structuredContent"]["counts"]["definitive"] >= 1
                    and r2["result"]["structuredContent"]["counts"]["definitive"] >= 1))
        o, e = s.close()
        seen += [o, e]
        secret_forms |= {data2["secret"], base64.b64decode(data2["secret"]).hex()}

        # ---------------- neither era: no _meta and no initialize
        s = Server("--vault", str(vault))
        r = s.call("tools/list")
        out.append(("no _meta and no initialize: rejected with the versions it supports",
                    r["error"]["code"] == -32602 and "2026-07-28" in r["error"]["message"]))
        o, e = s.close()
        seen += [o, e]

        # ---------------- hygiene
        stdout_lines = [ln for blob in seen[0::2] for ln in blob.splitlines() if ln.strip()]
        out.append(("every stdout line is a JSON-RPC message",
                    all(json.loads(ln).get("jsonrpc") == "2.0" for ln in stdout_lines)))
        out.append(("the vault secret appears nowhere in stdout or stderr",
                    not any(f in blob for f in secret_forms for blob in seen)))
        out.append(("an unfilled ${user_config...} token placeholder is ignored",
                    subprocess.run([sys.executable, "-c", "import sys; sys.path.insert(0, sys.argv[1]); import trapr, os; "
                                    "os.environ['GITHUB_TOKEN']='${user_config.github_token}'; "
                                    "os.environ['PATH']=''; print(trapr.github_token())", str(HERE)],
                                   capture_output=True, text=True).stdout.strip() == "None"))
        r = subprocess.run([sys.executable, str(HERE / "trapr.py"), "mcp"], capture_output=True, text=True,
                           env={"PATH": "/usr/bin:/bin"})
        out.append(("refuses to start without configured vaults", r.returncode != 0 and "no vaults" in r.stderr))
    return out


if __name__ == "__main__":
    results = _checks()
    for label, passed in results:
        print(f"  {'PASS' if passed else 'FAIL'}  {label}")
    print(f"\n{sum(bool(p) for _, p in results)}/{len(results)} passed")
    sys.exit(0 if all(p for _, p in results) else 1)
