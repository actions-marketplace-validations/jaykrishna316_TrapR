#!/usr/bin/env python3
# build-id: 8113f5bb-acb1801b
# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Jayakrishna Ichapurapu
"""
The TrapR protect action (`protect/trapr_protect.py`), run against local bare repos: the vault lands only in the
vaults repo and is pushed there first, the protected repo gets a branch with markers and canaries but no secret,
and the action refuses to protect twice.

Run:  python3 tests/test_protect.py
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
SCRIPT = HERE / "protect" / "trapr_protect.py"
sys.path.insert(0, str(HERE))
import trapr as ts  # noqa: E402

BOT = ["-c", "user.name=t", "-c", "user.email=t@example.com"]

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
'''
UTIL = '''def slugify(text):
    out = []
    for ch in text.lower():
        out.append(ch if ch.isalnum() else "-")
    return "".join(out).strip("-")
'''


def git(*a, cwd=None):
    return subprocess.run(["git", *BOT, *a], cwd=cwd, capture_output=True, text=True, check=True).stdout


def setup(tmp: Path):
    base = tmp / "remotes"
    (base / "jane").mkdir(parents=True)
    # the public project
    src = tmp / "src"
    (src / "shop").mkdir(parents=True)
    (src / "shop" / "app.py").write_text(APP)
    (src / "shop" / "util.py").write_text(UTIL)
    git("init", "-q", "-b", "main", cwd=src)
    git("add", "-A", cwd=src)
    git("commit", "-q", "-m", "init", cwd=src)
    git("clone", "-q", "--bare", str(src), str(base / "jane" / "shop.git"))
    # the private vaults repo, as actions/checkout leaves it
    git("init", "-q", "--bare", "-b", "main", str(base / "jane" / "vaults.git"))
    ws = tmp / "ws"
    git("clone", "-q", str(base / "jane" / "vaults.git"), str(ws))
    (ws / "README.md").write_text("private vaults\n")
    git("add", "-A", cwd=ws)
    git("commit", "-q", "-m", "init", cwd=ws)
    git("push", "-q", "-u", "origin", "main", cwd=ws)
    return base, ws


def run(base: Path, ws: Path, **extra):
    e = {k: v for k, v in os.environ.items() if not k.startswith(("TRAPR_", "GITHUB_"))}
    e.update({"TRAPR_PROTECT_BASE": str(base), "TRAPR_REPO": "jane/shop", "GITHUB_WORKSPACE": str(ws),
              "GITHUB_REPOSITORY": "jane/vaults", "TRAPR_LICENSE": "MIT", "TRAPR_OWNER": "Jane Doe",
              "TRAPR_TIMESTAMP": "false", "GITHUB_OUTPUT": str(ws.parent / "out.txt"),
              "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
              "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com"})
    e.update(extra)
    return subprocess.run([sys.executable, str(SCRIPT)], env=e, capture_output=True, text=True)


def _checks() -> list[tuple[str, bool]]:
    out = []
    with tempfile.TemporaryDirectory() as t:
        tmp = Path(t)
        base, ws = setup(tmp)
        r = run(base, ws)
        out.append(("protect run succeeds", r.returncode == 0))
        if r.returncode != 0:
            print(r.stdout[-1500:], r.stderr[-1500:])
            return out
        vault = ws / "vaults" / "shop.trapr-vault.md"
        out.append(("vault written in the vaults repo", vault.exists()))
        pushed = git("--git-dir", str(base / "jane" / "vaults.git"), "ls-tree", "-r", "--name-only", "main")
        out.append(("vault pushed to the private vaults repo", "vaults/shop.trapr-vault.md" in pushed))
        secret = ts.load_vault(vault).get("secret", "")
        out.append(("vault holds a secret", bool(secret)))
        out.append(("secret never printed", bool(secret) and secret not in r.stdout + r.stderr))
        shop = base / "jane" / "shop.git"
        branches = git("--git-dir", str(shop), "branch", "--list")
        out.append(("markers pushed to trapr/protect", "trapr/protect" in branches))
        files = git("--git-dir", str(shop), "ls-tree", "-r", "--name-only", "trapr/protect").split()
        out.append(("no vault file in the protected repo", not any("trapr-vault" in f or "trapr-commitment" in f
                                                                 or f.endswith(".ots") for f in files)))
        app = git("--git-dir", str(shop), "show", "trapr/protect:shop/app.py")
        out.append(("source files carry markers and SPDX", "SPDX-License-Identifier: MIT" in app and "-" in app))
        whole = "".join(git("--git-dir", str(shop), "show", f"trapr/protect:{f}") for f in files)
        out.append(("secret not in the protected repo", secret not in whole))
        main = git("--git-dir", str(shop), "show", "main:shop/app.py")
        out.append(("main branch untouched", main == APP))
        o = (ws.parent / "out.txt").read_text()
        out.append(("action outputs set", "vault=vaults/shop.trapr-vault.md" in o and "branch=trapr/protect" in o))

        r2 = run(base, ws)
        out.append(("refuses when the vault already exists", r2.returncode != 0 and "already exists" in r2.stdout))
        # a repo whose markers are already on main, with a fresh vaults checkout
        git("--git-dir", str(shop), "update-ref", "refs/heads/main", "refs/heads/trapr/protect")
        ws2 = tmp / "ws2"
        git("clone", "-q", str(base / "jane" / "vaults.git"), str(ws2))
        r3 = run(base, ws2, TRAPR_NAME="shop2", TRAPR_PR_BRANCH="trapr/again")
        out.append(("refuses a repo that already carries markers", r3.returncode != 0 and "already carries" in r3.stdout))
        r4 = run(base, ws2, TRAPR_REPO="not a repo")
        out.append(("rejects a malformed repo name", r4.returncode != 0))
        r5 = run(base, ws2, TRAPR_VAULT_DIR="../outside")
        out.append(("refuses a vault folder outside the vaults repo", r5.returncode != 0 and "inside" in r5.stdout))
    return out


if __name__ == "__main__":
    results = _checks()
    for name, ok in results:
        print(("✅ " if ok else "❌ ") + name)
    print(f"\n{sum(p for _, p in results)}/{len(results)} checks passed")
    sys.exit(0 if results and all(p for _, p in results) else 1)
