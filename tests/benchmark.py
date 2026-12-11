#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Jayakrishna Ichapurapu
# build-id: 8113f5bb-26b54d81
"""
Accuracy benchmark: how often does TrapR catch disguised copies, and how often does it flag unrelated code?

Offline and deterministic. The corpus is Python's own standard library, split into disjoint groups:
  * ORIGINALS   - "your project": protected with TrapR (markers on, canaries off, so only the structural
                  layers are measured; canaries and markers are exact and tested elsewhere)
  * NEGATIVES   - unrelated code that must never be flagged
  * (background modules for boilerplate filtering live in trapr.py and are disjoint from both)

Each original file is disguised the way a copier would disguise it, then scored with `scan_file`:
  stripped     markers, comments and docstrings removed
  renamed      every local name, argument, function and class renamed, then reformatted (ast.unparse)
  reordered    renamed + top-level definitions shuffled
  partial      about a third of the top-level definitions, renamed, pasted into an unrelated module
  single       the largest function only, renamed, pasted into an unrelated module

Run:  python3 tests/benchmark.py            (prints the table)
      python3 tests/benchmark.py --check    (also fails if accuracy drops below the recorded floor)
"""
from __future__ import annotations

import ast
import builtins
import json
import random
import subprocess
import sys
import sysconfig
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))
import trapr as ts  # noqa: E402

STDLIB = Path(sysconfig.get_paths()["stdlib"])
ORIGINALS = ["textwrap", "shlex", "fractions", "statistics", "difflib", "heapq", "calendar", "graphlib",
             "sched", "colorsys", "netrc", "mailbox", "ipaddress", "pprint"]
NEGATIVES = ["argparse", "csv", "gettext", "glob", "gzip", "hmac", "imaplib", "inspect", "locale", "logging/__init__",
             "mimetypes", "nntplib", "numbers", "opcode", "operator", "optparse", "pathlib", "pickle", "pkgutil",
             "platform", "plistlib", "poplib", "posixpath", "pstats", "py_compile", "pyclbr", "queue", "quopri",
             "random", "reprlib", "rlcompleter", "runpy", "secrets", "selectors", "shelve", "shutil", "smtplib",
             "socket", "socketserver", "stat", "string", "stringprep", "struct", "subprocess", "symtable",
             "tabnanny", "tarfile", "tempfile", "threading", "timeit", "token", "tokenize", "trace", "traceback",
             "tracemalloc", "types", "uuid", "wave", "weakref", "zipapp"]
DISGUISES = ["stripped", "renamed", "reordered", "partial", "single"]
FLOOR = HERE / "tests" / "benchmark_floor.json"


def src(mod: str) -> str | None:
    p = STDLIB / f"{mod}.py"
    return p.read_text(encoding="utf-8", errors="replace") if p.exists() else None


# ---------------------------------------------------------------------------- disguises
class _Renamer(ast.NodeTransformer):
    """Consistently renames every user-defined name. Builtins and imported module names are kept."""

    def __init__(self, keep: set[str], seed: int):
        self.keep, self.map, self.rng = keep, {}, random.Random(seed)

    def new(self, name: str) -> str:
        if name in self.keep or name.startswith("__"):
            return name
        if name not in self.map:
            self.map[name] = f"{self.rng.choice(['val', 'item', 'node', 'data', 'obj', 'tmp'])}_{len(self.map)}"
        return self.map[name]

    def visit_Name(self, n):
        n.id = self.new(n.id)
        return n

    def visit_arg(self, n):
        n.arg = self.new(n.arg)
        n.annotation = None
        return n

    def visit_FunctionDef(self, n):
        n.name = self.new(n.name)
        n.returns = None
        self.generic_visit(n)
        return n

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, n):
        n.name = self.new(n.name)
        self.generic_visit(n)
        return n

    def visit_Attribute(self, n):
        self.generic_visit(n)
        n.attr = self.new(n.attr)
        return n


def _drop_docstrings(tree: ast.AST) -> None:
    for n in ast.walk(tree):
        body = getattr(n, "body", None)
        if isinstance(body, list) and body and isinstance(body[0], ast.Expr) \
                and isinstance(getattr(body[0], "value", None), ast.Constant) and isinstance(body[0].value.value, str):
            body.pop(0)
            if not body:
                body.append(ast.Pass())


def _keep(tree: ast.AST) -> set[str]:
    keep = set(dir(builtins)) | {"self", "cls"}
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            keep |= {(a.asname or a.name).split(".")[0] for a in n.names}
        elif isinstance(n, ast.ImportFrom):
            keep |= {a.asname or a.name for a in n.names}
    return keep


def renamed(text: str, seed: int, shuffle: bool = False) -> str:
    tree = ast.parse(text)
    _drop_docstrings(tree)
    tree = _Renamer(_keep(tree), seed).visit(tree)
    if shuffle:
        imports = [s for s in tree.body if isinstance(s, (ast.Import, ast.ImportFrom))]
        rest = [s for s in tree.body if s not in imports]
        random.Random(seed).shuffle(rest)
        tree.body = imports + rest
    return ast.unparse(ast.fix_missing_locations(tree))


def stripped(text: str) -> str:
    tree = ast.parse(text)
    _drop_docstrings(tree)
    return ast.unparse(tree)


def defs(text: str) -> list[ast.stmt]:
    return [s for s in ast.parse(text).body if isinstance(s, (ast.FunctionDef, ast.ClassDef, ast.AsyncFunctionDef))]


def partial(text: str, host: str, seed: int, single: bool = False) -> str | None:
    tree = ast.parse(text)
    _drop_docstrings(tree)
    tree = _Renamer(_keep(tree), seed).visit(tree)
    ds = [s for s in tree.body if isinstance(s, (ast.FunctionDef, ast.ClassDef, ast.AsyncFunctionDef))]
    if not ds:
        return None
    if single:
        pick = [max(ds, key=lambda d: len(ast.unparse(d)))]
    else:
        rng = random.Random(seed)
        pick = rng.sample(ds, max(1, round(len(ds) / 3)))
    return host + "\n\n" + "\n\n".join(ast.unparse(d) for d in pick) + "\n"


# ---------------------------------------------------------------------------- run
def build(tmp: Path) -> tuple[dict, Path]:
    repo = tmp / "project"
    repo.mkdir()
    for m in ORIGINALS:
        t = src(m)
        if t:
            (repo / f"{m}.py").write_text(t)
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "-c", "user.email=b@b", "-c", "user.name=b", "add", "-A"], cwd=repo, check=True)
    subprocess.run(["git", "-c", "user.email=b@b", "-c", "user.name=b", "commit", "-qm", "i"], cwd=repo, check=True)
    vault = tmp / "project.trapr-vault.md"
    subprocess.run([sys.executable, str(HERE / "trapr.py"), "protect", "--repo-dir", str(repo), "--vault", str(vault),
                    "--canaries", "0", "--no-timestamp"], check=True, capture_output=True)
    return ts.load_vault(vault), repo


def grade(text: str, data: dict) -> str | None:
    r = ts.scan_file(text, ".py", data)
    return r["grade"] if r else None


def run() -> dict:
    with tempfile.TemporaryDirectory(prefix="trapr-bench-") as d:
        data, repo = build(Path(d))
        hosts = [t for m in NEGATIVES[:10] if (t := src(m))]
        res = {k: {"n": 0, "moderate+": 0, "strong+": 0} for k in DISGUISES}
        for i, p in enumerate(sorted(repo.glob("*.py"))):
            orig = p.read_text()
            orig_nomark = "\n".join(ln for ln in orig.splitlines() if f"{data['ptag']}-" not in ln and "SPDX" not in ln)
            variants = {
                "stripped": stripped(orig_nomark),
                "renamed": renamed(orig_nomark, i),
                "reordered": renamed(orig_nomark, i, shuffle=True),
                "partial": partial(orig_nomark, hosts[i % len(hosts)], i),
                "single": partial(orig_nomark, hosts[(i + 3) % len(hosts)], i, single=True),
            }
            for k, v in variants.items():
                if v is None:
                    continue
                g = grade(v, data)
                res[k]["n"] += 1
                res[k]["moderate+"] += g in ("moderate", "strong", "definitive")
                res[k]["strong+"] += g in ("strong", "definitive")
        neg = {"n": 0, "moderate+": 0, "strong+": 0, "flagged": []}
        for m in NEGATIVES:
            t = src(m)
            if not t:
                continue
            g = grade(t, data)
            neg["n"] += 1
            neg["moderate+"] += g in ("moderate", "strong", "definitive")
            neg["strong+"] += g in ("strong", "definitive")
            if g:
                neg["flagged"].append(f"{m}:{g}")
        res["UNRELATED (false positives)"] = neg
        return res


def table(res: dict) -> str:
    lines = ["| Disguise | Files | Caught (moderate+) | Caught (strong+) |", "|---|---|---|---|"]
    for k, r in res.items():
        if r["n"]:
            lines.append(f"| {k} | {r['n']} | {r['moderate+']}/{r['n']} ({r['moderate+'] / r['n']:.0%}) "
                         f"| {r['strong+']}/{r['n']} ({r['strong+'] / r['n']:.0%}) |")
    return "\n".join(lines)


if __name__ == "__main__":
    res = run()
    print(table(res))
    neg = res["UNRELATED (false positives)"]
    if neg["flagged"]:
        print("\nflagged unrelated modules:", ", ".join(neg["flagged"]))
    if "--json" in sys.argv:
        print(json.dumps({k: {x: v[x] for x in ("n", "moderate+", "strong+")} for k, v in res.items()}))
    if "--check" in sys.argv and FLOOR.exists():
        floor = json.loads(FLOOR.read_text())
        bad = []
        for k, f in floor.items():
            r = res.get(k)
            if not r or not r["n"]:
                continue
            if k.startswith("UNRELATED"):
                if r["moderate+"] > f["moderate+"]:
                    bad.append(f"{k}: {r['moderate+']} false positives (allowed {f['moderate+']})")
            elif r["moderate+"] / r["n"] < f["recall"]:
                bad.append(f"{k}: recall {r['moderate+'] / r['n']:.0%} below floor {f['recall']:.0%}")
        if bad:
            print("\nBENCHMARK REGRESSION:\n  " + "\n  ".join(bad))
            sys.exit(1)
        print("\nbenchmark: no regression")
