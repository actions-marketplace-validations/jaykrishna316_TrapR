#!/usr/bin/env python3
# build-id: 8113f5bb-8da4ddea
# SPDX-License-Identifier: MIT
"""
Evidence confidence and the provenance graph:
  * findings are tiered definitive (cryptographic), strong (structural or partial) or lead, each with its evidence,
    a chance bound where one exists, what it doesn't prove and what would settle it
  * hunt summaries, the ledger and ModelScope results become a graph of repos, forks, packages and models, in
    JSON, Markdown with Mermaid, and Graphviz DOT

Run:  python3 tests/test_provenance.py
"""
from __future__ import annotations

import io
import json
import sys
import tempfile
from contextlib import redirect_stdout
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE / "tests"))
import benchmark as bm  # noqa: E402
import trapr as ts  # noqa: E402


def main() -> int:
    out: list[tuple[str, bool]] = []
    tmp = Path(tempfile.mkdtemp(prefix="trapr-provtest-"))
    data, repo = bm.build(tmp)
    vault = tmp / "project.trapr-vault.md"
    origin = data.get("repo") or data["name"]
    cname = "stable_bucket"          # the benchmark vault has no canaries: plant one in memory
    c = {**ts.canary_params(ts.secrets.token_bytes(32), cname, "bucket"), "lang": "py", "path": "utils.py"}
    data["canaries"][cname] = c
    canary_copy = "import os\n\n\n" + ts.canary_render(c["lang"], cname, {**c, "variant": [1, 2, 1, 1]})
    originals = sorted(repo.glob("*.py"), key=lambda p: -len(p.read_text()))
    whole = bm.renamed(bm._unmark(originals[0].read_text(), data), 3)
    host = bm.src("csv")
    lead_code = None
    for p in originals:
        tree = bm.ast.parse(bm.renamed(bm._unmark(p.read_text(), data), 5))
        for fn in (n for n in bm.ast.walk(tree) if isinstance(n, bm.ast.FunctionDef)):
            fn.col_offset = 0
            code = host + "\n\n" + bm.ast.unparse(fn) + "\n"
            if (ts.scan_file(code, ".py", data) or {}).get("grade") == "moderate":
                lead_code = code
                break
        if lead_code:
            break

    # ---- confidence tiers
    d = ts.scan_file(canary_copy, ".py", data)
    s = ts.scan_file(whole, ".py", data)
    m = ts.scan_file(lead_code or "", ".py", data)
    ad, as_, am = (ts.assess_evidence(r, data) if r else None for r in (d, s, m))
    out.append(("confidence: a canary copy is a definitive cryptographic match with a chance bound",
                ad and ad["tier"] == "definitive" and ad["basis"] == "cryptographic"
                and any(i["weight"] == "cryptographic" and i["bits"] >= 124 for i in ad["items"])
                and "2^" in (ad["chance"] or "")))
    out.append(("confidence: a renamed whole-file copy is strong structural, with no chance bound claimed",
                as_ and as_["tier"] == "strong" and as_["basis"] == "structural" and as_["chance"] is None))
    out.append(("confidence: one similar function is a lead", am and am["tier"] == "lead"
                and all(i["weight"] == "weak" for i in am["items"])))
    out.append(("confidence: every tier says what it doesn't show and what to do next",
                all(a and a["limits"] and a["next"] for a in (ad, as_, am))))
    out.append(("confidence: tiers agree with grades", all(a["tier"] == ts.TIER_OF_GRADE[r["grade"]]
                                                       for a, r in ((ad, d), (as_, s), (am, m)) if a)))
    ms_rows = [{"result": "level", "level": 3, "definitive_behavior": True},
               {"result": "level", "level": 2, "definitive_behavior": False},
               {"result": "level", "level": 1}, {"result": "level", "level": 0}, {"result": "inconclusive", "level": None}]
    tiers = [ts.assess_model_row(r)["tier"] for r in ms_rows]
    out.append(("confidence: ModelScope levels map onto the same tiers", tiers == ["definitive", "strong", "lead", None, None]))

    # ---- a hunt's worth of findings across repos, forks and packages
    def finding(r, repo_name, meta, source):
        return {**json.loads(json.dumps(r)), "suspect": f"{repo_name}/x.py", "repo": repo_name, "repo_meta": meta,
                "source": source}
    findings = [
        finding(d, "eve/project", {"fork": True, "parent": origin, "created_at": "2026-11-20"}, "forks"),
        finding(s, "mallory/clone", {"fork": False, "created_at": "2026-11-25", "license": None}, "code"),
        finding(m, "trent/clone-fork", {"fork": True, "parent": "mallory/clone", "created_at": "2026-12-02"}, "code"),
        finding(s, "pypi:clone==1.0", {"source_repo": "mallory/clone", "created_at": "2026-12-05"}, "pypi"),
        finding(m, "npm:other@2.0.0", {"source_repo": None}, "npm"),
    ]
    verdicts = ts.repo_verdicts(findings)
    ledger = {"version": 1, "projects": {data["name"]: {"repos": {
        "npm:other@2.0.0": {"state": "dismissed", "first_seen": "2026-12-06"}}}}}
    rows = ts.summary_rows(data, findings, verdicts, ["mallory/clone"], ledger)
    by = {r["repo"]: r for r in rows}
    out.append(("summary rows: confidence, source, parent and verbatim flags are kept",
                by["eve/project"]["confidence"] == "definitive" and by["eve/project"]["verbatim"]
                and by["trent/clone-fork"]["meta"]["parent"] == "mallory/clone"
                and by["pypi:clone==1.0"]["meta"]["source_repo"] == "mallory/clone"
                and by["npm:other@2.0.0"]["state"] == "dismissed"))
    exposure = {"models": [{"model": "memorizer", "highest_level": 3, "highest_definitive": True,
                            "first_probed": "2026-12-01", "last_probed": "2026-12-10", "highest_run": "run-x",
                            "trend": "steady", "provider": "ollama"},
                           {"model": "honest", "highest_level": 0, "first_probed": "2026-12-01",
                            "last_probed": "2026-12-10", "highest_run": "run-x", "trend": "steady"}]}
    g = ts.build_graph(data, rows, ledger, exposure)
    E = {(e["from"], e["to"], e["kind"]) for e in g["edges"]}
    kinds = {n["id"]: n["kind"] for n in g["nodes"]}
    out.append(("graph: a fork of your repo is one forked edge, carrying its confidence",
                (origin, "eve/project", "forked") in E and not any(e[:2] == (origin, "eve/project") and e[2] != "forked" for e in E)
                and next(e for e in g["edges"] if e["to"] == "eve/project")["tier"] == "definitive"))
    out.append(("graph: a structure-only copy is a derivative edge", (origin, "mallory/clone", "derivative") in E))
    out.append(("graph: a fork of a copy hangs off the copy", ("mallory/clone", "trent/clone-fork", "forked") in E))
    out.append(("graph: a package is linked to the repo it was published from",
                ("mallory/clone", "pypi:clone==1.0", "published") in E and kinds["pypi:clone==1.0"] == "package"))
    out.append(("graph: a package with no known source links to your repo", (origin, "npm:other@2.0.0", "derivative") in E))
    out.append(("graph: models that reproduced your code are nodes, models that didn't aren't",
                (origin, "model:memorizer", "reproduced") in E and "model:honest" not in kinds))
    out.append(("graph: your triage decisions are on the edges",
                next(e for e in g["edges"] if e["to"] == "npm:other@2.0.0")["state"] == "dismissed"))
    mer, dot, md = ts.graph_mermaid(g), ts.graph_dot(g), ts.graph_markdown(g)
    out.append(("graph: Mermaid flowchart with every node and edge",
                mer.startswith("```mermaid\nflowchart LR") and mer.count("-->") + mer.count("-.->") == len(g["edges"])
                and "{{" in mer and "[/" in mer))
    out.append(("graph: Graphviz DOT with every edge, dashed for derivatives and dismissed",
                dot.startswith("digraph trapr") and dot.count(" -> ") == len(g["edges"]) and "style=dashed" in dot))
    out.append(("graph: Markdown has the table, a timeline and the limits",
                "| From | To |" in md and "## Timeline" in md and "## Limits" in md and "2026-11-20" in md))

    # ---- from saved hunt summaries, with the command
    summary = tmp / f"{data['name']}-summary.json"
    ts.write_summary(summary, data, findings, verdicts, ["mallory/clone"], ledger, tmp / "h.md")
    sm = json.loads(summary.read_text())
    out.append(("hunt summary: confidence counts and per-repo rows",
                set(sm["confidence"]) == {"definitive", "strong", "lead"} and len(sm["repos"]) == 5))
    led_path = tmp / "ledger.json"
    led_path.write_text(json.dumps(ledger))
    buf = io.StringIO()
    with redirect_stdout(buf):
        ts.cmd_graph(type("A", (), {"vault": str(vault), "summary": None, "ledger": str(led_path),
                                    "out": str(tmp / "prov")})())
    gj = json.loads((tmp / "prov.json").read_text())
    out.append(("graph command: finds the summary next to the vault and writes JSON, Markdown and DOT",
                len(gj["edges"]) == len(g["edges"]) - 1 and (tmp / "prov.md").exists() and (tmp / "prov.dot").exists()))
    try:
        ts.cmd_graph(type("A", (), {"vault": str(vault), "summary": [str(tmp / "nothing.json")], "ledger": None,
                                    "out": None})())
        empty = False
    except SystemExit:
        empty = True
    out.append(("graph command: says what to run when there's nothing to graph", empty))
    clean = tmp / "clean-summary.json"
    clean.write_text(json.dumps({"project": data["name"], "repos": [], "alert": []}))
    buf = io.StringIO()
    with redirect_stdout(buf):
        ts.cmd_graph(type("A", (), {"vault": str(vault), "summary": [str(clean)], "ledger": None,
                                    "out": str(tmp / "clean")})())
    cg = json.loads((tmp / "clean.json").read_text())
    out.append(("graph command: a hunt with no copies gives a graph of just your repo, and says so",
                not cg["edges"] and "No copies found yet" in buf.getvalue()))

    # ---- reports show the confidence
    rep = tmp / "r.md"
    with redirect_stdout(io.StringIO()):
        ts.write_report(data, findings, "test", rep)
    txt = rep.read_text()
    out.append(("report: a confidence table and, per finding, its evidence, chance, limits and next step",
                "## Confidence" in txt and "Confidence: **Definitive: cryptographic match**" in txt
                and "by chance" in txt and "What this doesn't show" in txt and "Next:" in txt))
    out.append(("github_repo_of: reads owner/name from repository URLs",
                ts.github_repo_of("git+https://github.com/a/b.git") == "a/b"
                and ts.github_repo_of("https://github.com/a/b-c/tree/main") == "a/b-c"
                and ts.github_repo_of("https://gitlab.com/a/b") is None))

    for name, ok in out:
        print(f"  {'PASS' if ok else 'FAIL'}  {name}")
    n = sum(ok for _, ok in out)
    print(f"\n{n}/{len(out)} provenance checks passed")
    return 0 if n == len(out) else 1


if __name__ == "__main__":
    sys.exit(main())
