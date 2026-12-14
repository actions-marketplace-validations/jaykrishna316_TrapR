#!/usr/bin/env python3
# build-id: 8113f5bb-ef100f97
# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Jayakrishna Ichapurapu
"""
Workflow pieces: the signing key kept apart from the vault, the gate check and gate action, the sync action's
paths, and `trapr doctor` against a mocked GitHub API.

Run:  python3 tests/test_workflow.py
"""
from __future__ import annotations

import base64
import io
import json
import os
import subprocess
import sys
import tempfile
from contextlib import redirect_stdout
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))
import trapr as ts  # noqa: E402

TOOL = [sys.executable, str(HERE / "trapr.py")]
G = ["git", "-c", "user.email=t@t", "-c", "user.name=t"]


def repo_with(files: dict[str, str], d: Path) -> Path:
    r = d / "proj"
    r.mkdir()
    for k, v in files.items():
        (r / k).parent.mkdir(parents=True, exist_ok=True)
        (r / k).write_text(v)
    subprocess.run(["git", "init", "-q"], cwd=r, check=True)
    subprocess.run(G + ["add", "-A"], cwd=r, check=True)
    subprocess.run(G + ["commit", "-qm", "i"], cwd=r, check=True)
    return r


def run(*a, env=None, cwd=None) -> subprocess.CompletedProcess:
    return subprocess.run(TOOL + list(a), capture_output=True, text=True, env={**os.environ, **(env or {})}, cwd=cwd)


def main() -> int:
    out: list[tuple[str, bool]] = []
    d = Path(tempfile.mkdtemp(prefix="trapr-wftest-"))
    code = "def total(xs):\n    s = 0\n    for x in xs:\n        s += x * 3 + 1\n    return s\n" * 3
    repo = repo_with({"app.py": code, "lib/util.py": code.replace("total", "count")}, d)
    vault = d / "proj.trapr-vault.md"

    # ---- split key at protect
    r = run("protect", "--repo-dir", str(repo), "--vault", str(vault), "--canaries", "1", "--no-timestamp", "--split-key")
    data = ts.load_vault(vault)
    kp = ts.key_path_for(vault)
    out.append(("protect --split-key: the vault holds no key", r.returncode == 0 and "secret" not in data
                and "key_sha256" in data and kp.exists()))
    out.append(("  the key file is private (mode 600)", (kp.stat().st_mode & 0o777) == 0o600 or os.name == "nt"))
    out.append(("  and the vault text doesn't contain it", kp.read_text().split()[-1] not in vault.read_text()))
    out.append(("  and so is the vault (mode 600)", (vault.stat().st_mode & 0o777) == 0o600 or os.name == "nt"))
    marked = (repo / "app.py").read_text()
    r2 = ts.scan_file(marked, ".py", data)
    out.append(("hunting needs only the vault: a marked copy is still definitive", bool(r2) and r2["grade"] == "definitive"))

    (repo / "new.py").write_text("def other(a):\n    return a * 7\n")
    subprocess.run(G + ["add", "-A"], cwd=repo, check=True)
    hidden = d / "elsewhere"
    hidden.mkdir()
    kp.rename(hidden / kp.name)
    r = run("refresh", "--vault", str(vault), "--repo-dir", str(repo))
    out.append(("refresh without the key: refused with a clear message", r.returncode != 0 and "apart" in (r.stderr + r.stdout)))
    r = run("refresh", "--vault", str(vault), "--repo-dir", str(repo), "--key", str(hidden / kp.name))
    out.append(("refresh with --key: marks the new file", r.returncode == 0 and data["ptag"] in (repo / "new.py").read_text()))
    out.append(("  and the vault stays split", "secret" not in ts.load_vault(vault)))
    bak = vault.with_suffix(".md.bak")
    out.append(("  and its backup is private too (mode 600)", bak.exists() and ((bak.stat().st_mode & 0o777) == 0o600 or os.name == "nt")))
    vault.chmod(0o644)
    r = run("refresh", "--vault", str(vault), "--repo-dir", str(repo), "--key", str(hidden / kp.name))
    out.append(("refresh makes an older, world-readable vault private", r.returncode == 0 and ((vault.stat().st_mode & 0o777) == 0o600 or os.name == "nt")))
    r = run("refresh", "--vault", str(vault), "--repo-dir", str(repo), "--key", (hidden / kp.name).read_text().split()[-1])
    out.append(("--key with the key itself, not a file: refused, pointing to TRAPR_KEY",
                r.returncode != 0 and "TRAPR_KEY" in (r.stderr + r.stdout)))
    keytext = (hidden / kp.name).read_text().split()[-1]
    (repo / "new2.py").write_text("def other2(a):\n    return a * 9\n")
    subprocess.run(G + ["add", "-A"], cwd=repo, check=True)
    r = run("mark", "--vault", str(vault), "--repo-dir", str(repo), env={"TRAPR_KEY": keytext})
    out.append(("mark with TRAPR_KEY (a CI secret): works", r.returncode == 0 and data["ptag"] in (repo / "new2.py").read_text()))
    wrong = base64.b64encode(b"x" * 32).decode()
    r = run("mark", "--vault", str(vault), "--repo-dir", str(repo), env={"TRAPR_KEY": wrong})
    out.append(("a wrong key is refused", r.returncode != 0 and "belongs" in (r.stderr + r.stdout)))
    out.append(("the commitment is the same with or without the key in the vault",
                json.loads(ts.commitment_bytes(data))["secret_sha256"] == ts.key_sha256(base64.b64decode(keytext))))

    # ---- split an existing combined vault
    d2 = Path(tempfile.mkdtemp(prefix="trapr-wftest2-"))
    repo2 = repo_with({"app.py": code}, d2)
    v2 = d2 / "p2.trapr-vault.md"
    run("protect", "--repo-dir", str(repo2), "--vault", str(v2), "--canaries", "0", "--no-timestamp")
    before = ts.load_vault(v2)
    r = run("split-vault", "--vault", str(v2))
    after = ts.load_vault(v2)
    out.append(("split-vault: key moved out, evidence unchanged", r.returncode == 0 and "secret" not in after
                and after["files"]["app.py"]["ftag"] == before["files"]["app.py"]["ftag"]
                and ts.resolve_key(after, v2) == base64.b64decode(before["secret"])))
    out.append(("split-vault twice: refused", run("split-vault", "--vault", str(v2)).returncode != 0))

    # ---- gate check
    (repo / "unmarked.py").write_text("x = 1\n")
    subprocess.run(G + ["add", "-A"], cwd=repo, check=True)
    gh_out = d / "gh_output"
    r = run("gate-check", "--ptag", data["ptag"], "--repo-dir", str(repo), env={"GITHUB_OUTPUT": str(gh_out)})
    out.append(("gate-check: finds the one unmarked file and writes the count",
                "unmarked.py" in r.stdout and gh_out.read_text().strip() == "missing=1"))
    out.append(("gate-check --strict: fails", run("gate-check", "--ptag", data["ptag"], "--repo-dir", str(repo),
                                                 "--strict").returncode == 1))
    env = {**os.environ, "TRAPR_GATE": json.dumps(ts.gate_config(data)), "GITHUB_OUTPUT": str(d / "gh2")}
    subprocess.run([sys.executable, "-c", ts.GATE_CHECK], cwd=repo, env=env, capture_output=True)
    out.append(("the inline workflow's script and gate-check agree", (d / "gh2").read_text().strip() == "missing=1"))

    # ---- the hunt and protect actions refuse a repo they can't confirm is private
    for name, path in (("hunt", HERE / "action.yml"), ("protect", HERE / "protect" / "action.yml")):
        a = (path).read_text()
        out.append((f"{name} action: asks GitHub whether the repo is private, and stops unless it is",
                    "--jq .private" in a and '"$private" != "true"' in a and "GH_TOKEN: ${{ github.token }}" in a))

    # ---- the gate action and sync action
    ga = (HERE / "gate" / "action.yml").read_text()
    out.append(("gate action: runs gate-check from TrapR's own copy",
                "gate-check" in ga and "github.action_path }}/../trapr.py" in ga))
    out.append(("gate action: a fork's pull request passes with a warning",
                "Pull request from a fork" in ga and "fail-fork-prs" in ga))
    sa = (HERE / "sync" / "action.yml").read_text()
    out.append(("sync action: refuses public repos, takes one token and an optional key",
                "private != true" in sa and "inputs.token" in sa and "TRAPR_KEY" in sa))

    # sync from a config in another folder, with the tool given by TRAPR_TOOL (as the action runs it)
    base = d / "remotes"
    (base / "alice").mkdir(parents=True)
    subprocess.run(["git", "clone", "-q", "--bare", str(repo), str(base / "alice" / "proj.git")], check=True)
    cfgdir = d / "vaults-repo"
    cfgdir.mkdir()
    (cfgdir / "proj.trapr-vault.md").write_text(vault.read_text())
    (cfgdir / "trapr-sync.json").write_text(json.dumps({"projects": [{"repo": "alice/proj", "vault": "proj.trapr-vault.md",
                                                                       "branches": ["master"], "primary": "master"}]}))
    head = subprocess.run(["git", "symbolic-ref", "--short", "HEAD"], cwd=repo, capture_output=True, text=True).stdout.strip()
    if head != "master":
        (cfgdir / "trapr-sync.json").write_text((cfgdir / "trapr-sync.json").read_text().replace("master", head))
    subprocess.run(G + ["commit", "-qm", "more"], cwd=repo, check=False)
    subprocess.run(["git", "push", "-q", str(base / "alice" / "proj.git"), f"HEAD:{head}"], cwd=repo, check=False)
    r = subprocess.run([sys.executable, str(HERE / "sync" / "trapr_sync.py"), str(cfgdir / "trapr-sync.json")],
                       capture_output=True, text=True, cwd=d,
                       env={**os.environ, "TRAPR_SYNC_BASE": str(base), "TRAPR_TOOL": str(HERE / "trapr.py"),
                            "TRAPR_KEY": keytext, "TRAPR_SYNC_TEST_PRS": "[]"})
    out.append(("sync: vault paths are relative to the config, the tool comes from TRAPR_TOOL, the key from TRAPR_KEY",
                r.returncode == 0 and "alice/proj" in r.stdout, r.stdout[-300:] + r.stderr[-300:]))

    # ---- doctor (mocked GitHub API)
    gate_yml = f"uses: jaykrishna316/TrapR/gate@v{ts.VERSION}\n  ptag: \"{data['ptag']}\"\n"
    api = {
        "repos/alice/proj": {"private": False, "default_branch": "main", "permissions": {"push": True}},
        "repos/alice/proj/contents/.github/workflows/trapr-gate.yml?ref=main":
            {"content": base64.b64encode(gate_yml.encode()).decode()},
        "repos/alice/proj/rules/branches/main": [{"type": "required_status_checks",
                                                  "parameters": {"required_status_checks": [{"context": "trapr-gate"}]}}],
        "repos/alice/vaults": {"private": True},
        "repos/alice/vaults/actions/workflows/trapr-sync.yml/runs?per_page=1":
            {"workflow_runs": [{"conclusion": "success", "created_at": "2026-12-10T00:00:00Z"}]},
        "repos/alice/vaults/actions/workflows/trapr-hunt.yml/runs?per_page=1":
            {"workflow_runs": [{"conclusion": "failure", "created_at": "2026-12-07T00:00:00Z", "html_url": "u"}]},
    }

    def fake_fetch(url, token=None, accept=None, timeout=60):
        k = url.split("api.github.com/", 1)[1]
        if k not in api:
            raise ts.urllib.error.HTTPError(url, 404, "nf", {}, None)
        return json.dumps(api[k]).encode()

    real = ts.fetch
    ts.fetch = fake_fetch
    dd = {**data, "repo": "alice/proj"}
    checks = ts.doctor_checks(dd, vault, "tok", "alice/vaults", "main")
    msgs = " | ".join(f"{lv}:{m}" for lv, m in checks)
    out.append(("doctor: required check, pinned version and private vaults repo are ok",
                "ok:trapr-gate is a required status check" in msgs and f"gate action {ts.VERSION}" in msgs
                and "ok:the vaults repo alice/vaults is private" in msgs, msgs))
    out.append(("doctor: a failed hunt run is a warning", "warn:the last hunt run" in msgs, msgs))
    api["repos/alice/vaults"] = {"private": False}
    api["repos/alice/proj/rules/branches/main"] = []
    checks = ts.doctor_checks(dd, vault, "tok", "alice/vaults", "main")
    msgs = " | ".join(f"{lv}:{m}" for lv, m in checks)
    out.append(("doctor: a public vaults repo is an error; a missing required check is a warning",
                "error:the vaults repo alice/vaults is PUBLIC" in msgs and "isn't a required status check" in msgs, msgs))
    ts.fetch = real
    buf = io.StringIO()
    with redirect_stdout(buf):
        try:
            ts.cmd_doctor(type("A", (), {"vault": str(vault), "vaults_repo": None, "branch": "main", "strict": False})())
        except SystemExit:
            pass
    out.append(("doctor offline / with no repo: says what it skipped", "skipped" in buf.getvalue(), buf.getvalue()))
    return finish(out)


def finish(out):
    for name, ok, *detail in out:
        print(f"  {'ok  ' if ok else 'FAIL'} {name}" + ("" if ok or not detail else f"\n       {detail[0]}"))
    bad = [n for n, ok, *_ in out if not ok]
    print(f"\n{len(out) - len(bad)}/{len(out)} passed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
