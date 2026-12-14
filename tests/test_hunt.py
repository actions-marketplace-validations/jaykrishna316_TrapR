#!/usr/bin/env python3
# build-id: 8113f5bb-f901f423
# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Jayakrishna Ichapurapu
"""
Repo-level hunting and the findings ledger, against a mocked GitHub API:
  * a code-search hit expands to the rest of its repo, and a repo that copies many of your files is graded as a whole
  * the ledger records each suspect repo once; a triaged repo isn't raised again unless the evidence grows
  * `alerts` writes one issue body per new suspect repo; triage decisions can come from issue labels

Run:  python3 tests/test_hunt.py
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
    tmp = Path(tempfile.mkdtemp(prefix="trapr-hunttest-"))
    data, repo = bm.build(tmp)
    vault = tmp / "project.trapr-vault.md"
    host = bm.src("csv")
    # mallory/spread: one function from each of 7 originals, in 7 files of one repo; code search finds only one
    spread = {}
    for i, p in enumerate(sorted(repo.glob("*.py"))):
        tree = bm.ast.parse(bm.renamed(bm._unmark(p.read_text(), data), i))
        for fn in (n for n in bm.ast.walk(tree) if isinstance(n, bm.ast.FunctionDef)):
            fn.col_offset = 0
            code = host + "\n\n" + bm.ast.unparse(fn) + "\n"
            if (ts.scan_file(code, ".py", data) or {}).get("grade") == "moderate":
                spread[f"pkg/mod{i}.py"] = code
                break
        if len(spread) == 6:
            break
    grades = [(ts.scan_file(t, ".py", data) or {}).get("grade") for t in spread.values()]
    first = next(k for k, t in spread.items() if ts.scan_file(t, ".py", data))
    tree = {"tree": [{"path": k, "type": "blob", "size": len(v)} for k, v in spread.items()] +
                    [{"path": "node_modules/x.js", "type": "blob", "size": 10}]}

    def fake_fetch(url, token=None, accept=None, timeout=60):
        if "/search/code" in url:
            it = {"repository": {"full_name": "mallory/spread"}, "path": first,
                  "url": f"https://api.github.com/raw/{first}", "html_url": f"https://github.com/mallory/spread/blob/main/{first}"}
            return json.dumps({"total_count": 1, "items": [it]}).encode()
        if url.startswith("https://api.github.com/raw/"):
            return spread[url.split("/raw/", 1)[1]].encode()
        if url.endswith("/repos/mallory/spread"):
            return json.dumps({"default_branch": "main", "created_at": "2026-12-01", "stargazers_count": 1}).encode()
        if "/repos/mallory/spread/git/trees/" in url:
            return json.dumps(tree).encode()
        if "/repos/mallory/spread/contents/" in url:
            rel = ts.urllib.parse.unquote(url.split("/contents/")[1].split("?")[0])
            return spread[rel].encode()
        raise AssertionError(url)

    ts.fetch, ts.github_token = fake_fetch, (lambda: "fake")
    ledger = tmp / "trapr-findings.json"
    summary = tmp / "s.json"

    def hunt():
        a = type("A", (), {"vault": str(vault), "max_queries": 1, "max_files": 50, "pause": 0, "sources": "code",
                           "max_forks": 0, "max_packages": 0, "min_score": 0.35, "report": str(tmp / "h.md"),
                           "ledger": str(ledger), "summary": str(summary)})()
        with redirect_stdout(io.StringIO()):
            ts.cmd_hunt(a)
        return json.loads(summary.read_text()), (tmp / "h.md").read_text()

    sm, rep = hunt()
    rv = next((r for r in sm["repos"] if r["repo"] == "mallory/spread"), None)
    out.append(("per file, the spread copy is moderate at best", len(spread) >= 5 and all(g == "moderate" for g in grades)))
    out.append(("the code-search hit expands to the rest of its repo", bool(rv) and rv["files"] >= 5))
    out.append(("the repo as a whole is a strong suspect", bool(rv) and rv["grade"] == "strong"))
    out.append(("moderate files in it are raised to strong, with the reason",
                "raised to strong" in rep and sm["counts"]["strong"] >= 5))
    out.append(("the report has a repositories table", "## Repositories" in rep and "mallory/spread" in rep))
    out.append(("vendored folders aren't fetched", "node_modules" not in rep))
    out.append(("first hunt: the repo is new and alerted", sm["alert"] == ["mallory/spread"]))

    sm2, _ = hunt()
    out.append(("second hunt: already in the ledger, not alerted again", sm2["alert"] == []))

    with redirect_stdout(io.StringIO()):
        ts.cmd_triage(type("A", (), {"ledger": str(ledger), "from_issues": None, "repo": "mallory/spread",
                                     "state": "dismissed", "project": None, "note": "test"})())
    led = json.loads(ledger.read_text())
    e = led["projects"][data["name"]]["repos"]["mallory/spread"]
    out.append(("triage records the decision", e["state"] == "dismissed" and e["triaged_grade"] == "strong"))
    sm3, _ = hunt()
    out.append(("a dismissed repo is not raised again at the same grade", sm3["alert"] == []))
    e["grade"] = e["triaged_grade"] = "moderate"
    ledger.write_text(json.dumps(led))
    sm4, _ = hunt()
    out.append(("but is raised again when the evidence grows", sm4["alert"] == ["mallory/spread"]))

    issues = tmp / "issues.json"
    issues.write_text(json.dumps([{"title": ts.issue_title("mallory/spread", data["name"]),
                                   "labels": [{"name": "trapr:credited"}], "state": "OPEN"},
                                  {"title": ts.issue_title("eve/other", data["name"]), "labels": [], "state": "CLOSED"},
                                  {"title": "unrelated issue", "labels": [], "state": "OPEN"}]))
    with redirect_stdout(io.StringIO()):
        ts.cmd_triage(type("A", (), {"ledger": str(ledger), "from_issues": str(issues), "repo": None, "state": None,
                                     "project": None, "note": None})())
    led = json.loads(ledger.read_text())["projects"][data["name"]]["repos"]
    out.append(("an issue label sets the state", led["mallory/spread"]["state"] == "credited"))
    out.append(("an issue closed with no label means known", led["eve/other"]["state"] == "known"))

    buf = io.StringIO()
    with redirect_stdout(buf):
        ts.cmd_alerts(type("A", (), {"summaries": [str(summary)], "out": str(tmp / "issues")})())
    titles = sorted((tmp / "issues").glob("*.title"))
    out.append(("alerts: one issue body per new repo, with the triage labels explained",
                len(titles) == 1 and "trapr:dismissed" in titles[0].with_suffix(".md").read_text()))
    out.append(("alerts: totals for the workflow", "new=1" in buf.getvalue() and "strong=" in buf.getvalue()))

    folder = tmp / "suspect"
    folder.mkdir()
    for k, v in spread.items():
        (folder / Path(k).name).write_text(v)
    buf = io.StringIO()
    with redirect_stdout(buf):
        ts.cmd_verify(type("A", (), {"vault": str(vault), "target": str(folder), "min_score": 0.35,
                                     "report": str(tmp / "v.md")})())
    out.append(("verify on a folder grades it as a whole", "REPO STRONG" in buf.getvalue()))

    calls = {"n": 0}
    real = ts.fetch

    def flaky(url, token=None, accept=None, timeout=60):
        if "/search/code" in url and calls["n"] == 0:
            calls["n"] += 1
            raise ts.urllib.error.HTTPError(url, 408, "Request Timeout", {}, None)
        return real(url, token, accept, timeout)

    ts.fetch = flaky
    sm5, _ = hunt()
    ts.fetch = real
    out.append(("a search that times out is tried once more",
                calls["n"] == 1 and any(r["repo"] == "mallory/spread" for r in sm5["repos"])))

    import warnings
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        units = ts.code_units("def f():\n    return '\\m'\n", ".py")
    out.append(("someone else's invalid escapes give no SyntaxWarning",
                len(units) == 1 and not any(issubclass(c.category, SyntaxWarning) for c in caught)))

    for name, ok in out:
        print(f"  {'ok  ' if ok else 'FAIL'} {name}")
    bad = [n for n, ok in out if not ok]
    print(f"\n{len(out) - len(bad)}/{len(out)} passed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
