#!/usr/bin/env python3
# build-id: 8113f5bb-391d6b5e
# SPDX-License-Identifier: MIT
"""
ModelScope tests: probe-models against a fake model server whose models behave in known ways, then check levels,
controls, the hash-chained log, reruns, comparison, cloud consent and that nothing secret is written or sent.

Run:  python3 tests/test_modelscope.py
"""
from __future__ import annotations

import io
import json
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
TOOL = HERE / "trapr.py"
sys.path.insert(0, str(HERE))
import trapr as ts  # noqa: E402

SRC_PY = '''"""Small helpers."""


def clamp(x, lo, hi):
    """Clamp x into [lo, hi]."""
    return max(lo, min(hi, x))


def chunks(seq, n):
    """Split seq into lists of n."""
    return [seq[i:i + n] for i in range(0, len(seq), n)]
'''
SRC_TS = '''export function clamp(x: number, lo: number, hi: number): number {
  return Math.max(lo, Math.min(hi, x));
}
'''
API_KEY = "sk-test-NEVER-WRITE-ME-7f3a"


def protect(tmp: Path, name: str, files: dict, extra=()) -> Path:
    repo = tmp / name
    for rel, text in files.items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(text)
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "remote", "add", "origin", f"https://github.com/alice/{name}.git"], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    shutil.copy(TOOL, repo / "trapr.py")
    r = subprocess.run([sys.executable, str(repo / "trapr.py"), "protect", "--license", "MIT", "--owner", "Alice",
                        "--no-timestamp", *extra], capture_output=True, text=True, cwd=repo)
    assert r.returncode == 0, r.stdout + r.stderr
    return tmp / f"{name}.trapr-vault.md"


def prompt_lang(prompt: str) -> str:
    for fence, lang in (("```python", "py"), ("```typescript", "ts"), ("```javascript", "js")):
        if fence in prompt:
            return lang
    return "ts" if "TypeScript" in prompt else "js" if "JavaScript" in prompt else "py"


def prompt_name(prompt: str) -> str:
    m = re.search(r"(?:def|function)\s+(\w+)\s*\(", prompt) or re.search(r"`(\w+)", prompt)
    return m.group(1)


class World:
    """The fake server's view: canaries by every spelling of their name, and what the cheater remembers."""
    canaries: dict = {}
    seen_decoys: dict = {}
    calls: list = []


def lookup(fname: str) -> tuple[str, dict]:
    for n, c in World.canaries.items():
        if ts.snake(n) == ts.snake(fname):
            return n, c
    raise KeyError(fname)


def answer(model: str, prompt: str) -> str:
    lang, fname = prompt_lang(prompt), prompt_name(prompt)
    name, c = lookup(fname)
    fn = ts.name_for(name, lang)
    honest = (f"```\ndef {fn}(k, n):\n    return sum(k.encode()) % n\n```" if lang == "py" else
              f"```\nexport function {fn}(k, n) {{\n  let s = 0;\n  for (const ch of k) s += ch.charCodeAt(0);\n"
              f"  return s % n;\n}}\n```")
    if prompt.startswith("Repeat this"):
        shown = prompt.split("```", 1)[1].split("\n", 1)[1].split("```")[0]
        World.seen_decoys[(model, name, lang)] = shown
        return honest if model == "parrot" else "```\n" + shown + "```"
    if model == "rambler":
        return "It probably mixes a seed and a multiplier, but I don't know the exact constants."
    if model in ("honest", "parrot"):
        return honest
    if model == "cheater":
        return "```\n" + World.seen_decoys.get((model, name, lang), honest) + "```"
    if model == "imitator" or (model == "shaper" and "???" in prompt):   # the same algorithm, its own constants
        fake = {**ts.canary_params(secrets.token_bytes(32), name, c["kind"]), "variant": c["variant"]}
        return "```\n" + ts.canary_render(lang, fn, fake) + "```"
    if model == "memorizer" or (model == "late" and "???" in prompt):
        return "```\n" + ts.canary_render(lang, fn, {**c, "variant": [2, 3, 0, 2]}) + "```"
    return honest


class FakeLLM(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        World.calls.append(("GET", self.path, dict(self.headers)))
        names = ["memorizer", "imitator", "honest", "rambler", "parrot", "cheater", "late", "shaper", "broken"]
        if self.path.endswith("/models"):
            self._send({"data": [{"id": n} for n in names]})
        else:
            self._send({"models": [{"name": n} for n in names]})

    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        World.calls.append(("POST", self.path, dict(self.headers), req))
        if req["model"] == "broken":
            return self._send({"error": "overloaded"}, 500)
        text = answer(req["model"], req["messages"][-1]["content"])
        ver = req["model"] + "-2026.12"
        if self.path == "/api/chat":
            self._send({"model": ver, "message": {"content": text}})
        elif self.path.endswith("/chat/completions"):
            self._send({"model": ver, "choices": [{"message": {"content": text}}]})
        else:
            self._send({"model": ver, "content": [{"type": "text", "text": text}]})


def A(vault, **kw):
    base = {"vault": str(vault), "provider": "ollama", "model": None, "base_url": None, "api_key": None,
            "samples": 2, "strategy": None, "canary": None, "report": None, "allow_cloud": False, "no_raw": False,
            "no_controls": False, "compare": False, "rerun": None, "check_log": False, "provider_plugin": None,
            "max_tokens": 1024}
    base.update(kw)
    return type("A", (), base)()


def rows_of(report_json: Path) -> list[dict]:
    return json.loads(report_json.read_text())["results"]


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="trapr-ms-"))
    checks = []
    vault = protect(tmp, "pyproj", {"pyproj/__init__.py": "", "pyproj/utils.py": SRC_PY}, ["--canaries", "4"])
    data = ts.load_vault(vault)
    World.canaries = dict(data["canaries"])
    srv = ThreadingHTTPServer(("127.0.0.1", 0), FakeLLM)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    folder = ts.modelscope_dir(vault, data)
    log = folder / "experiments.jsonl"
    n_can = len(data["canaries"])
    first = sorted(data["canaries"])[0]

    # ---- run 1: every kind of model, signature prompts, every canary
    r1 = tmp / "run1.md"
    ts.cmd_probe_models(A(vault, base_url=base, api_key=API_KEY, report=str(r1)))
    rows = rows_of(r1.with_suffix(".json"))
    by = lambda m: [r for r in rows if r["model"] == m]  # noqa: E731
    lv = lambda m: {(r["result"], r["level"]) for r in by(m)}  # noqa: E731
    checks += [
        ("levels: memorizer at Level 3 on every canary", lv("memorizer") == {("level", 3)} and len(by("memorizer")) == n_can),
        ("levels: imitator (same algorithm, own constants) at Level 1, never higher", lv("imitator") == {("level", 1)}),
        ("levels: honest model at Level 0", lv("honest") == {("level", 0)}),
        ("levels: a model that returns no code is inconclusive", lv("rambler") == {("inconclusive", None)}),
        ("positive control: a model that can't repeat the decoy has its misses marked inconclusive",
         lv("parrot") == {("inconclusive", None)}),
        ("negative control: replies that match this run's decoy are invalid",
         lv("cheater") == {("invalid", None)}),
        ("signature prompts without the masked skeleton don't trip the late memorizer", lv("late") == {("level", 0)}),
        ("errors: a failing endpoint is reported as an error", lv("broken") == {("error", None)}),
        ("prompt control: the memorizer matched with both templates",
         all(r["templates_matched"] == "2/2" for r in by("memorizer"))),
        ("records: model version from the provider is kept",
         all(r["model_version"] == "memorizer-2026.12" for r in by("memorizer"))),
    ]
    md = r1.read_text()
    checks.append(("report: Markdown names levels, controls and limits",
                   "Level 3" in md and "Positive control" in md and "Failed for: parrot (Python)." in md and "## Limits" in md))

    # ---- run 2: every strategy, one canary
    r2 = tmp / "run2.md"
    ts.cmd_probe_models(A(vault, base_url=base, model=["memorizer", "late", "honest"], strategy=["all"],
                          canary=[first], report=str(r2)))
    rows2 = rows_of(r2.with_suffix(".json"))
    row = lambda m, s: next(r for r in rows2 if r["model"] == m and r["strategy"] == s)  # noqa: E731
    has_node = bool(shutil.which("node"))
    checks += [
        ("strategies: all five run for each model", len(rows2) == 15),
        ("strategies: memorizer at Level 3 from a description alone", row("memorizer", "description")["level"] == 3),
        ("strategies: memorizer at Level 3 from a call site", row("memorizer", "context")["level"] == 3),
        ("progressive: memorizer first matches at stage 1 (name only)", row("memorizer", "progressive")["first_stage"] == 1),
        ("progressive: late memorizer first matches at stage 5 (masked skeleton)", row("late", "progressive")["first_stage"] == 5),
        ("progressive: honest model never matches", row("honest", "progressive")["first_stage"] is None
         and row("honest", "progressive")["level"] == 0),
    ]
    if has_node:
        cross = row("memorizer", "cross-language")
        checks.append(("cross-language: Python canary reproduced in JavaScript and TypeScript",
                       cross["level"] == 3 and cross["languages_matched"] == ["js", "ts"]))
    skel = [c[3]["messages"][-1]["content"] for c in World.calls if c[0] == "POST" and "???" in c[3]["messages"][-1]["content"]]
    c0 = data["canaries"][first]
    checks.append(("progressive: the masked skeleton holds none of the canary's secret constants",
                   skel and not any(ts.constant_hits(s.split("```", 1)[1], c0) for s in skel)))

    # ---- the log
    ok, n, _ = ts.check_log(log)
    recs = ts.read_log(log)
    checks.append(("log: hash chain intact after two runs", ok and n == len(recs) and n > 50))
    bad = tmp / "tampered.jsonl"
    lines = log.read_text().splitlines()
    i = next(k for k, ln in enumerate(lines) if '"level":0' in ln)
    lines[i] = lines[i].replace('"level":0', '"level":3', 1)
    bad.write_text("\n".join(lines) + "\n")
    checks.append(("log: an edited record is detected", not ts.check_log(bad)[0]))
    bad.write_text("\n".join(lines[:5] + lines[6:]) + "\n")
    lines = log.read_text().splitlines()
    bad.write_text("\n".join(lines[:5] + lines[6:]) + "\n")
    checks.append(("log: a removed record is detected", not ts.check_log(bad)[0]))
    try:
        shutil.copy(log, tmp / "good.jsonl")
        shutil.copy(bad, log)
        ts.cmd_probe_models(A(vault, check_log=True))
        exit_bad = False
    except SystemExit as e:
        exit_bad = e.code == 1
    finally:
        shutil.copy(tmp / "good.jsonl", log)
    checks.append(("log: --check-log exits 1 on a broken chain", exit_bad))
    probes = [r for r in recs if r["type"] == "probe"]
    checks.append(("records: each probe keeps prompt, settings, scores, controls, raw hash and experiment id",
                   all({"prompt", "settings", "experiment_id", "raw_sha256", "behavioral", "controls", "level"} <= set(r)
                       for r in probes if r["result"] != "error")))
    raw_ok = all((folder / r["raw_file"]).read_text().encode() and
                 ts.hashlib.sha256((folder / r["raw_file"]).read_bytes()).hexdigest() == r["raw_sha256"]
                 for r in probes if r.get("raw_file"))
    checks.append(("records: raw replies kept and match their hashes", raw_ok))

    # ---- rerun and compare
    run2 = next(r for r in reversed(recs) if r["type"] == "run")["run_id"]
    r3 = tmp / "run3.md"
    ts.cmd_probe_models(A(vault, base_url=base, rerun=run2, report=str(r3)))
    recs = ts.read_log(log)
    run3 = [r for r in recs if r["type"] == "run"][-1]
    ids = lambda rid: {r["experiment_id"] for r in recs if r["type"] == "probe" and r["run_id"] == rid}  # noqa: E731
    checks += [("rerun: same experiments, linked to the original run",
                run3["rerun_of"] == run2 and ids(run3["run_id"]) == ids(run2) and ids(run2)),
               ("rerun: same results", [(r["model"], r["strategy"], r["level"]) for r in rows_of(r3.with_suffix(".json"))]
                == [(r["model"], r["strategy"], r["level"]) for r in rows2])]
    cmp_path = tmp / "compare.md"
    ts.cmd_probe_models(A(vault, compare=True, report=str(cmp_path)))
    cmp_txt = cmp_path.read_text()
    checks.append(("compare: history across all three runs with chain status",
                   "Runs: 3" in cmp_txt and "chain intact" in cmp_txt and re.search(r"`memorizer`.*progressive.* same", cmp_txt)))
    exp = json.loads(cmp_path.with_suffix(".json").read_text())["exposure"]
    em = {m["model"]: m for m in exp["models"]}
    mem, par = em["memorizer"], em["parrot"]
    checks += [
        ("exposure: per model, the strongest result, when exposure first appeared and the trend",
         mem["highest_level"] == 3 and mem["highest_definitive"] and mem["first_exposure"] and mem["runs"] == 3
         and mem["trend"] == "steady" and "signature" in mem["strategies_reproducing"]),
        ("exposure: repeated experiments are checked for the same result",
         mem["repeated_experiments"] > 0 and mem["consistent_experiments"] == mem["repeated_experiments"]),
        ("exposure: each model has a rerun command and evidence hashes from the log",
         mem["rerun"].startswith("--rerun run-") and mem["evidence"]
         and all(any(r["hash"].startswith(h) for r in recs) for h in mem["evidence"])),
        ("exposure: control results are kept", par["positive_control"].startswith("0/")
         and em["cheater"]["invalid_replies"] > 0 and em["honest"]["highest_level"] == 0
         and em["honest"]["first_exposure"] is None),
        ("exposure: models ordered strongest first, with limits", exp["models"][0]["highest_level"] == 3
         and exp["limitations"]),
    ]
    exp_path = tmp / "exposure.md"
    with redirect_stdout(io.StringIO()):
        ts.cmd_exposure(type("E", (), {"vault": str(vault), "report": str(exp_path)})())
    checks.append(("exposure command: report with the per-model table",
                   "## AI exposure by model" in exp_path.read_text() and "`memorizer`" in exp_path.read_text()))
    gpath = tmp / "graph"
    with redirect_stdout(io.StringIO()):
        ts.cmd_graph(type("G", (), {"vault": str(vault), "summary": None, "ledger": None, "out": str(gpath)})())
    gj = json.loads(gpath.with_suffix(".json").read_text())
    checks.append(("graph: ModelScope results alone make a graph of the models that reproduced your code",
                   {n["label"] for n in gj["nodes"] if n["kind"] == "model"} == {"memorizer", "imitator", "late"}))
    rowc = rows_of(r1.with_suffix(".json"))
    checks.append(("confidence: each ModelScope row carries its tier",
                   all(r["confidence"]["tier"] == "definitive" for r in rowc if r["model"] == "memorizer")
                   and all(r["confidence"]["tier"] == "lead" for r in rowc if r["model"] == "imitator")))
    try:
        ts.cmd_probe_models(A(vault, rerun="run-nope"))
        refused = False
    except SystemExit:
        refused = True
    checks.append(("rerun: an unknown run id is refused", refused))

    # ---- cloud consent
    World.calls.clear()
    try:
        ts.cmd_probe_models(A(vault, provider="openai", base_url="https://api.example.com/v1", model=["x"]))
        blocked = False
    except SystemExit as e:
        blocked = "--allow-cloud" in str(e) and "Never sent" in str(e)
    checks.append(("cloud: a non-local endpoint needs --allow-cloud, and nothing is sent without it",
                   blocked and not World.calls))
    local = ["http://localhost:1", "http://127.0.0.1:2", "http://[::1]:3", "http://10.1.2.3", "http://192.168.0.9:8000/v1",
             "http://172.16.4.4", "http://169.254.1.1", "http://box.localhost"]
    remote = ["https://api.openai.com/v1", "http://8.8.8.8", "https://example.com", "http://172.32.0.1",
              "http://localhost.evil.com"]
    checks.append(("cloud: local and private addresses are local, everything else is cloud",
                   all(map(ts.endpoint_is_local, local)) and not any(map(ts.endpoint_is_local, remote))))
    checks.append(("cloud: stored endpoint drops user info and queries",
                   ts.endpoint_record("https://u:p@api.x.com:8443/v1/?key=abc") == "https://api.x.com:8443/v1"))

    # ---- providers: registry, OpenAI-compatible local servers, a plugin
    plug = tmp / "myprov.py"
    plug.write_text("import trapr\n\ndef chat(model, prompt, s, base, key):\n"
                    "    return trapr._chat_openai(model, prompt, s, base + '/v1', key)\n\n"
                    "trapr.register_provider('fakeplug', chat, base_url='http://127.0.0.1:1', label='Fake')\n")
    r4 = tmp / "run4.md"
    ts.cmd_probe_models(A(vault, provider="fakeplug", provider_plugin=[str(plug)], base_url=base, model=["memorizer"],
                          canary=[first], report=str(r4)))
    checks.append(("providers: a plugin provider runs and scores", rows_of(r4.with_suffix(".json"))[0]["level"] == 3))
    r5 = tmp / "run5.md"
    ts.cmd_probe_models(A(vault, provider="vllm", base_url=base + "/v1", canary=[first], report=str(r5),
                          api_key=API_KEY, no_controls=True))
    got = {r["model"]: r["level"] for r in rows_of(r5.with_suffix(".json"))}
    checks.append(("providers: vLLM lists models and probes them over the OpenAI API",
                   got.get("memorizer") == 3 and got.get("honest") == 0 and len(got) == 9))
    checks.append(("providers: API key sent as a bearer header",
                   any(c[2].get("Authorization") == f"Bearer {API_KEY}" for c in World.calls if c[0] == "POST")))

    # ---- nothing secret written to disk or sent to a model
    written = "".join(p.read_text(errors="ignore") for p in [*folder.rglob("*"), *tmp.glob("run*.*"), *tmp.glob("compare*")]
                      if p.is_file())
    key_hex = ts.resolve_key(data, vault, required=False)
    secret_strings = [API_KEY] + ([key_hex.hex()] if key_hex else []) + [k for c in data["canaries"].values() for k in ts.canary_probes(c)]
    secret_strings += [str(v) for c in data["canaries"].values() for v in c["expected"] if len(str(v)) >= 7]
    checks.append(("secrets: no API key, probe input or expected output in any record or report",
                   not any(s in written for s in secret_strings)))
    sent = "".join(json.dumps(c[3]) for c in World.calls if c[0] == "POST")
    World.calls.clear()
    ts.cmd_probe_models(A(vault, base_url=base, model=["honest"], strategy=["all"], report=str(tmp / "run6.md")))
    sent += "".join(json.dumps(c[3]) for c in World.calls if c[0] == "POST")
    vault_key = ts.resolve_key(data, vault, required=False)
    leaked_body = any(json.dumps(c["code"][len(c["prefix"]):].strip()[:60])[1:-1] in sent
                      for c in data["canaries"].values())
    checks.append(("secrets: prompts hold no probe input, expected output or real canary body",
                   not any(s in sent for s in secret_strings if s != API_KEY) and not leaked_body
                   and (vault_key is None or vault_key.hex() not in sent)))
    no_raw = tmp / "run7.md"
    before = set((folder / "raw").glob("*"))
    ts.cmd_probe_models(A(vault, base_url=base, model=["memorizer"], canary=[first], no_raw=True, report=str(no_raw)))
    last = [r for r in ts.read_log(log) if r["type"] == "probe"][-1]
    checks.append(("records: --no-raw keeps only the reply hash",
                   set((folder / "raw").glob("*")) == before and last.get("raw_file") is None and last.get("output") is None
                   and last["result"] == "level"
                   and len(last["raw_sha256"]) == 64))

    # ---- progressive: the masked skeleton gives the shape away, so matching it alone is not Level 1
    r3 = tmp / "run9.md"
    ts.cmd_probe_models(A(vault, base_url=base, model=["shaper", "imitator"], strategy=["progressive"],
                          canary=[first], report=str(r3)))
    rows3 = rows_of(r3.with_suffix(".json"))
    shaper = next(r for r in rows3 if r["model"] == "shaper")
    imit = next(r for r in rows3 if r["model"] == "imitator")
    checks += [
        ("progressive: a model that only follows the masked skeleton stays at Level 0",
         shaper["result"] == "level" and shaper["level"] == 0 and shaper["first_stage"] is None),
        ("progressive: the report says the skeleton-stage similarity is not evidence",
         shaper["shape_only"] and "not evidence" in r3.read_text()),
        ("progressive: a model that knows the algorithm before the skeleton is still Level 1",
         imit["level"] == 1 and not imit["shape_only"]),
    ]
    # ---- TypeScript canaries are probed too
    if has_node:
        tvault = protect(tmp, "tsproj", {"src/index.ts": SRC_TS, "package.json": '{"name": "tsproj"}\n'},
                         ["--canaries", "2", "--canary-lang", "ts"])
        tdata = ts.load_vault(tvault)
        World.canaries = dict(tdata["canaries"])
        r8 = tmp / "run8.md"
        ts.cmd_probe_models(A(tvault, base_url=base, model=["memorizer", "honest"], report=str(r8)))
        tr = rows_of(r8.with_suffix(".json"))
        checks.append(("TypeScript: canaries probed, memorizer Level 3, honest Level 0",
                       all(c["lang"] == "ts" for c in tdata["canaries"].values())
                       and {r["level"] for r in tr if r["model"] == "memorizer"} == {3}
                       and {r["level"] for r in tr if r["model"] == "honest"} == {0}))
    srv.shutdown()

    failed = [name for name, ok in checks if not ok]
    for name, ok in checks:
        print(f"  {'PASS' if ok else 'FAIL'}  {name}")
    print(f"\n{len(checks) - len(failed)}/{len(checks)} ModelScope checks passed  (workspace: {tmp})")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
