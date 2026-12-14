#!/usr/bin/env python3
# build-id: 8113f5bb-4946a5ee
# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Jayakrishna Ichapurapu
"""
Per-project policy (trapr.toml / trapr.json) and pluggable hunt sources:
  * the policy file is found beside the vault, checked strictly, and tunes the grade thresholds
  * skip_paths, exclude_owners and allow_repos leave findings out, and the report says so
  * a stoplist folder (other people's code) removes fingerprints that are common everywhere
  * a plugin file adds a source with trapr.register_source; a source that fails doesn't stop the others
  * the crates.io source scans a published crate (mocked)

Run:  python3 tests/test_policy.py
"""
from __future__ import annotations

import io
import json
import sys
import tarfile
import tempfile
from contextlib import redirect_stdout
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE / "tests"))
import benchmark as bm  # noqa: E402
import trapr as ts  # noqa: E402

try:
    import tomllib  # noqa: F401
    HAS_TOML = True
except ImportError:      # Python 3.10
    HAS_TOML = False


def exits(fn) -> bool:
    try:
        with redirect_stdout(io.StringIO()):
            fn()
    except SystemExit:
        return True
    return False


def main() -> int:
    out: list[tuple[str, bool]] = []
    tmp = Path(tempfile.mkdtemp(prefix="trapr-policytest-"))
    data, repo = bm.build(tmp)
    vault = tmp / "project.trapr-vault.md"
    orig = sorted(repo.glob("*.py"))[0]
    copy = bm._unmark(orig.read_text(), data)
    lines = copy.splitlines()
    half = "\n".join(lines[: len(lines) // 2]) + "\n"

    # ---- loading and checking
    bad = tmp / "bad.json"
    bad.write_text(json.dumps({"hunt": {"exclude_owner": ["x"]}}))
    out.append(("an unknown key stops the run", exits(lambda: ts.load_policy(bad))))
    bad.write_text(json.dumps({"thresholds": {"moderate": 3}}))
    out.append(("an out-of-range threshold stops the run", exits(lambda: ts.load_policy(bad))))
    bad.write_text(json.dumps({"thresholds": {"moderate": 0.7, "strong": 0.5}}))
    out.append(("strong below moderate stops the run", exits(lambda: ts.load_policy(bad))))
    out.append(("no policy file: defaults", ts.find_policy(vault) is None and ts.load_policy(None) == {}))
    (tmp / "trapr.json").write_text(json.dumps({"skip_paths": ["docs/*"]}))
    p = ts.find_policy(vault)
    out.append(("trapr.json beside the vault is found", p is not None and p.name == "trapr.json"
                and ts.load_policy(p)["skip_paths"] == ["docs/*"]))
    if HAS_TOML:
        (tmp / "trapr.toml").write_text('[hunt]\nsources = ["pypi"]\n\n[thresholds]\nstrong = 0.9\n')
        p = ts.find_policy(vault)
        pol = ts.load_policy(p)
        out.append(("trapr.toml wins over trapr.json, [hunt] keys read", p.name == "trapr.toml" and pol["sources"] == ["pypi"]))
    else:
        (tmp / "trapr.toml").write_text('[hunt]\nsources = ["pypi"]\n')
        out.append(("Python 3.10: a trapr.toml stops the run with a hint", exits(lambda: ts.load_policy(ts.find_policy(vault)))))
        (tmp / "trapr.toml").unlink()
        p = ts.find_policy(vault)

    # ---- thresholds
    base = ts.scan_file(half, ".py", data)
    d2 = ts.apply_policy(ts.load_vault(vault), {"thresholds": {"moderate": 0.9, "strong": 0.95, "unit_strong": 10000},
                                                "_dir": str(tmp), "_path": str(p)})
    raised = ts.scan_file(half, ".py", d2)
    out.append(("defaults: half a file copied is strong", (base or {}).get("grade") == "strong"))
    out.append(("thresholds raised: the same file is moderate", (raised or {}).get("grade") == "moderate"))
    d3 = ts.apply_policy(ts.load_vault(vault), {"thresholds": {"min_shared": 100000}, "_dir": str(tmp), "_path": str(p)})
    out.append(("thresholds.min_shared raised: no whole-file match",
                not any(s["score"] for s in (ts.scan_file(copy, ".py", d3) or {}).get("structural", []))))
    out.append(("defaults are unchanged without a policy", ts.thresholds(data) == ts.DEFAULT_THRESHOLDS))

    # ---- skip paths and trusted repos
    sus = tmp / "suspect"
    (sus / "docs").mkdir(parents=True)
    (sus / "docs" / "copy.py").write_text(copy)
    (sus / "app.py").write_text(copy)
    d4 = ts.apply_policy(ts.load_vault(vault), {"skip_paths": ["docs/*"], "_dir": str(tmp), "_path": str(p)})
    got = [Path(r["suspect"]).name for r in ts.scan_tree(sus, d4)]
    out.append(("skip_paths leaves a folder out of a scan", got == ["app.py"]))
    d5 = ts.apply_policy(ts.load_vault(vault), {"exclude_owners": ["MyOrg"], "allow_repos": ["partner/tool"],
                                                "skip_paths": ["vendor/*"], "_dir": str(tmp), "_path": str(p)})
    f = lambda repo, path: {"repo": repo, "suspect": f"https://github.com/{repo}/blob/main/{path}"}  # noqa: E731
    log: list = []
    kept = ts.filter_by_policy(d5, [f("myorg/app", "a.py"), f("partner/tool", "b.py"), f("eve/x", "vendor/c.py"),
                                    f("eve/x", "src/d.py"), {"repo": "pypi:x==1", "suspect": "pypi:x==1: x/e.py"}], log)
    out.append(("exclude_owners, allow_repos and skip_paths leave findings out",
                [k["suspect"].rsplit("/", 1)[-1] for k in kept] == ["d.py", "e.py"]))
    out.append(("the report says what the policy left out", bool(log) and "3 finding(s) left out" in log[0]))

    # ---- stoplist
    corpus = tmp / "corpus"
    corpus.mkdir()
    (corpus / "common.py").write_text(copy)
    d6 = ts.apply_policy(ts.load_vault(vault), {"stoplist": {"dirs": ["corpus"]}, "_dir": str(tmp), "_path": str(p)})
    r6 = ts.scan_file(copy, ".py", d6) or {}
    out.append(("a stoplist of code that's everywhere removes those fingerprints",
                not any(s["score"] for s in r6.get("structural", []))))
    out.append(("a missing stoplist folder stops the run",
                exits(lambda: ts.apply_policy(ts.load_vault(vault), {"stoplist": {"dirs": ["nope"]}, "_dir": str(tmp),
                                                                    "_path": str(p)}))))

    # ---- repo spread
    rs = [{"repo": "eve/x", "grade": "moderate", "structural": [{"original": f"o{i}.py"}], "markers": [],
           "canary_constants": {}} for i in range(3)]
    out.append(("thresholds.repo_spread is honoured", ts.repo_verdicts([dict(r) for r in rs])[0]["grade"] == "moderate"
                and ts.repo_verdicts([dict(r) for r in rs], 3)[0]["grade"] == "strong"))

    # ---- plugin sources
    (tmp / "trapr.toml").unlink(missing_ok=True)
    (tmp / "trapr.json").unlink()
    plug = tmp / "plug.py"
    (tmp / "copied.py").write_text(copy)
    plug.write_text(
        "import trapr\nfrom pathlib import Path\n"
        "def find(data, token, args, log):\n"
        "    r = trapr.scan_file((Path(__file__).parent / 'copied.py').read_text(), '.py', data, args.min_score)\n"
        "    r.update(suspect='gitlab:eve/x: copied.py', repo='gitlab:eve/x')\n"
        "    log.append('| GitLab | 1 file |')\n"
        "    return [r]\n"
        "def broken(data, token, args, log):\n"
        "    raise RuntimeError('service down')\n"
        "trapr.register_source('gitlab', find, label='GitLab')\n"
        "trapr.register_source('broken', broken)\n")
    summary = tmp / "s.json"

    def hunt(**kw):
        a = dict(vault=str(vault), max_queries=0, max_files=0, pause=0, sources="broken,gitlab", max_forks=0,
                 max_packages=2, min_score=None, report=str(tmp / "h.md"), ledger=None, summary=str(summary),
                 source_plugin=[str(plug)], policy=None)
        a.update(kw)
        with redirect_stdout(io.StringIO()):
            ts.cmd_hunt(type("A", (), a)())
        return json.loads(summary.read_text()), (tmp / "h.md").read_text()

    sm, rep = hunt()
    out.append(("a plugin source's findings are graded like any other",
                any(r["repo"] == "gitlab:eve/x" for r in sm["repos"])))
    out.append(("a failing source is reported and the others still run", "broken | failed" in rep and "| GitLab | 1 file |" in rep))
    out.append(("an unknown source stops the run", exits(lambda: hunt(sources="nope", source_plugin=[]))))
    bad_name = tmp / "bad_name.py"
    bad_name.write_text("import trapr\ntrapr.register_source('Bad Name!', lambda *a: [])\n")
    out.append(("a bad source name is refused", exits(lambda: ts.load_source_plugins([str(bad_name)]))))

    # ---- policy sources and crates.io (mocked)
    crate = tmp / "crate.tar.gz"
    with tarfile.open(crate, "w:gz") as t:
        t.add(tmp / "copied.py", arcname="dupe-0.1.0/src/copied.py")

    def fake_fetch(url, token=None, accept=None, timeout=60):
        if url.startswith("https://crates.io/api/v1/crates?"):
            return json.dumps({"crates": [{"name": "dupe", "max_stable_version": "0.1.0",
                                           "created_at": "2026-12-01"}]}).encode()
        if url == "https://crates.io/api/v1/crates/dupe/0.1.0/download":
            return crate.read_bytes()
        raise AssertionError(url)

    real = ts.fetch
    ts.fetch = fake_fetch
    try:
        (tmp / "trapr.json").write_text(json.dumps({"hunt": {"sources": ["crates"]}}))
        sm, rep = hunt(sources=None, source_plugin=[])
    finally:
        ts.fetch = real
    out.append(("with no --sources, the policy's sources are searched", ts.SOURCES["crates"]["label"] in rep and "GitLab" not in rep))
    out.append(("crates.io: a crate with your code is flagged", any(r["repo"] == "crates:dupe@0.1.0" for r in sm["repos"])))
    out.append(("built-in defaults are unchanged", ts.default_sources() == list(ts.HUNT_SOURCES)))

    for name, ok in out:
        print(f"  {'ok  ' if ok else 'FAIL'} {name}")
    bad = [n for n, ok in out if not ok]
    print(f"\n{len(out) - len(bad)}/{len(out)} passed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
