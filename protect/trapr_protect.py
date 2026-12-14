#!/usr/bin/env python3
# build-id: 8113f5bb-2c6874eb
# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Jayakrishna Ichapurapu
"""Protect one repository with TrapR from your PRIVATE vaults repo (the TrapR protect action).

Runs inside your private vaults repo, on GitHub's runner, so the secret key is made and kept in your
own account. TrapR never sees or stores it. For the repository named in TRAPR_REPO it:
  1. clones the repository into the runner's temp folder, never into the vaults repo,
  2. refuses if it already carries TrapR markers, or if its vault already exists (use refresh),
  3. runs `trapr protect`, writing the vault into the vaults repo's checkout,
  4. commits and pushes the vault to the vaults repo FIRST, so markers never go public without
     a stored key that proves them,
  5. pushes the markers and canaries to a new branch of the protected repo and opens a pull request.

Never prints the vault or its key. Needs TRAPR_PUSH_TOKEN with Contents and Pull requests read/write
on the protected repository. The vaults repo is pushed with the workflow's own credentials.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
TRAPR = Path(os.environ.get("TRAPR_TOOL") or HERE.parent / "trapr.py")
BOT = ["-c", "user.name=trapr-bot", "-c", "user.email=41898282+github-actions[bot]@users.noreply.github.com"]
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
LABELS = ["build-ref", "src-ref", "rev", "revision-id", "origin-id", "module-id", "trace-id", "ref",
          "build-id", "source-id"]
MARKER_RE = re.compile(r"\b(?:" + "|".join(map(re.escape, LABELS)) + r"): [0-9a-f]{8}-[0-9a-f]{8}\b")
SOURCE_EXT = {".c", ".cjs", ".cpp", ".cs", ".dart", ".go", ".h", ".hpp", ".java", ".js", ".jsx", ".kt", ".lua",
              ".mjs", ".php", ".pl", ".py", ".r", ".rb", ".rs", ".scala", ".sh", ".sql", ".swift", ".ts", ".tsx"}


def env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def token() -> str:
    return env("TRAPR_PUSH_TOKEN")


def scrub(text: str) -> str:
    t = token()
    return text.replace(t, "***") if t else text


def sh(*cmd, cwd=None, check=True) -> subprocess.CompletedProcess:
    r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise RuntimeError(f"{cmd[0]} {cmd[1] if len(cmd) > 1 else ''} failed: {scrub(r.stderr.strip()[-400:])}")
    return r


def fail(msg: str) -> None:
    print(f"::error::{scrub(msg)}", flush=True)
    sys.exit(1)


def remote_url(repo: str) -> str:
    base = env("TRAPR_PROTECT_BASE")            # tests point this at local bare repos
    if base:
        return f"{base}/{repo}.git"
    if not token():
        fail("TRAPR_PUSH_TOKEN is not set. Add a fine-grained token for the repository you're protecting, with "
             "Contents and Pull requests set to Read and write, as a secret in this private vaults repo.")
    return f"https://x-access-token:{token()}@github.com/{repo}.git"


def api(method: str, path: str, body: dict | None = None) -> dict:
    req = urllib.request.Request(f"https://api.github.com{path}", method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {token()}",
                                          "Accept": "application/vnd.github+json",
                                          "X-GitHub-Api-Version": "2022-11-28",
                                          "User-Agent": "trapr-protect"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read() or b"{}")


def already_marked(root: Path) -> list[str]:
    hits = []
    for p in root.rglob("*"):
        if ".git" in p.parts or not p.is_file() or p.suffix.lower() not in SOURCE_EXT:
            continue
        try:
            if MARKER_RE.search(p.read_text(encoding="utf-8", errors="replace")):
                hits.append(p.relative_to(root).as_posix())
        except OSError:
            continue
        if len(hits) >= 3:
            break
    return hits


def push_vaults(workspace: Path, paths: list[Path], name: str) -> None:
    rel = [p.relative_to(workspace).as_posix() for p in paths]
    sh("git", "add", "--", *rel, cwd=workspace)
    sh("git", *BOT, "commit", "-q", "-m", f"Vaults: add {name} TrapR vault", cwd=workspace)
    for _ in range(5):        # another run may have pushed meanwhile
        if sh("git", "push", "-q", cwd=workspace, check=False).returncode == 0:
            return
        sh("git", "pull", "-q", "--rebase", cwd=workspace, check=False)
    raise RuntimeError("could not push the vault to this vaults repo. Does the workflow have `contents: write`?")


def pr_body(name: str, vault_rel: str, canaries: list[str], vaults_repo: str) -> str:
    lines = [f"This pull request protects **{name}** with [TrapR](https://github.com/jaykrishna316/TrapR).",
             "",
             "- Every source file gains a short build-reference comment (and an SPDX header, if one was asked for).",
             "- Behavioral canaries were added:" if canaries else "- No canaries were added.",
             *[f"  - `{c}`" for c in canaries],
             "",
             f"The vault that proves these markers is stored in your private vaults repo (`{vaults_repo}`, "
             f"`{vault_rel}`). It is not in this pull request, and it never should be.",
             "",
             "Before merging: run your tests. After merging, wire each canary into real code so a copier can't "
             "delete it without breaking something."]
    return "\n".join(lines)


def main() -> int:
    repo, name = env("TRAPR_REPO"), env("TRAPR_NAME")
    if not REPO_RE.match(repo):
        fail(f"`repo` must look like owner/name, got {repo!r}.")
    name = name or repo.split("/")[1]
    if not NAME_RE.match(name):
        fail(f"`name` may hold only letters, digits, '.', '_' and '-', got {name!r}.")
    workspace = Path(env("GITHUB_WORKSPACE") or ".").resolve()
    vault_dir = (workspace / (env("TRAPR_VAULT_DIR") or "vaults")).resolve()
    if workspace != vault_dir and workspace not in vault_dir.parents:
        fail("`vault-dir` must be a folder inside this vaults repo.")
    vault = vault_dir / f"{name}.trapr-vault.md"
    if vault.exists():
        fail(f"{vault.relative_to(workspace)} already exists, so {repo} is already protected. "
             "Use `trapr refresh` with that vault instead; protecting again would make the old markers unprovable.")
    if env("TRAPR_PROTECT_BASE") == "" and env("GITHUB_REPOSITORY") == repo:
        fail("`repo` is this vaults repo. Name the public repository you want to protect.")

    with tempfile.TemporaryDirectory(prefix="trapr-protect-") as tmp:
        target = Path(tmp) / "target"
        clone = ["git", "clone", "-q", "--depth", "1"]
        if env("TRAPR_BRANCH"):
            clone += ["--branch", env("TRAPR_BRANCH")]
        sh(*clone, remote_url(repo), str(target))
        base = sh("git", "rev-parse", "--abbrev-ref", "HEAD", cwd=target).stdout.strip()
        hits = already_marked(target)
        if hits:
            fail(f"{repo}@{base} already carries TrapR markers (for example in {', '.join(hits)}). "
                 "Use `trapr refresh` with its existing vault instead of protecting again.")

        cmd = [sys.executable, str(TRAPR), "protect", "--repo-dir", str(target), "--name", name,
               "--github", repo, "--vault", str(vault), "--canaries", env("TRAPR_CANARIES") or "3"]
        if env("TRAPR_NO_SPDX").lower() == "true":
            cmd.append("--no-spdx")
        else:
            if env("TRAPR_LICENSE"):
                cmd += ["--license", env("TRAPR_LICENSE")]
            if env("TRAPR_OWNER"):
                cmd += ["--owner", env("TRAPR_OWNER")]
        if env("TRAPR_TIMESTAMP").lower() == "false":
            cmd.append("--no-timestamp")
        out = sh(*cmd).stdout
        print(scrub(out), flush=True)

        # nothing secret may sit in the protected repo
        leaked = [l for l in sh("git", "status", "--porcelain", "--untracked-files=all", cwd=target).stdout.splitlines()
                  if "trapr-vault" in l or "trapr-commitment" in l or l.endswith(".ots")]
        if leaked:
            fail("A vault file ended up inside the protected repo. Nothing was pushed.")
        if not sh("git", "status", "--porcelain", cwd=target).stdout.strip():
            fail(f"protect changed nothing in {repo}. Does it have source files TrapR knows?")
        canaries = re.findall(r"^\s*(?:from \S+ import|import \{) ?([A-Za-z_][A-Za-z0-9_]*)", out, re.M)

        # 1. the key goes to the private vaults repo first
        stored = sorted(p for p in vault_dir.glob(f"{name}.trapr*") if p.is_file())
        push_vaults(workspace, stored, name)
        vault_rel = vault.relative_to(workspace).as_posix()
        print(f"Stored the vault in this private repo as {vault_rel}.", flush=True)

        # 2. then the markers go to a branch of the protected repo
        head = env("TRAPR_PR_BRANCH") or "trapr/protect"
        sh("git", "checkout", "-q", "-b", head, cwd=target)
        sh("git", "add", "-A", cwd=target)
        sh("git", *BOT, "commit", "-q", "-m", "Protect with TrapR: add build references and canaries", cwd=target)
        r = sh("git", "push", "-q", "origin", f"HEAD:refs/heads/{head}", cwd=target, check=False)
        if r.returncode != 0:
            fail(f"Could not push branch {head} to {repo}: {r.stderr.strip()[-300:]} The vault is already stored, "
                 f"so delete {vault_rel} from this repo before you run the action again.")
        vaults_repo = env("GITHUB_REPOSITORY") or "your vaults repo"
        if env("TRAPR_PROTECT_BASE"):
            url = "(pull request skipped in test mode)"
        else:
            try:
                url = api("POST", f"/repos/{repo}/pulls", {"title": f"Protect {name} with TrapR", "head": head,
                                                           "base": base, "body": pr_body(name, vault_rel, canaries,
                                                                                         vaults_repo)})["html_url"]
            except Exception as e:  # the branch is pushed; the user can open the PR by hand
                url = f"branch {head} pushed, but the pull request could not be opened ({scrub(str(e))[:200]})"
        print(f"Pull request: {url}", flush=True)
        gh_out = env("GITHUB_OUTPUT")
        if gh_out:
            with open(gh_out, "a") as f:
                f.write(f"vault={vault_rel}\npull-request={url}\nbranch={head}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
