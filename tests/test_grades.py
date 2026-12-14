#!/usr/bin/env python3
# build-id: 8113f5bb-79be9f1a
# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Jayakrishna Ichapurapu
"""
Corroborated grades: a marker needs some of its file's code to be definitive, a small original needs the token
and AST layers to agree, and fingerprints shared by many of your own files are not evidence.

Run:  python3 tests/test_grades.py
"""
from __future__ import annotations

import subprocess
import sys
import sysconfig
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))
import trapr as ts  # noqa: E402

STDLIB = Path(sysconfig.get_paths()["stdlib"])


def vault(files: dict[str, str]) -> tuple[dict, Path]:
    d = Path(tempfile.mkdtemp(prefix="trapr-gradetest-"))
    repo = d / "proj"
    repo.mkdir()
    for k, v in files.items():
        (repo / k).write_text(v)
    g = ["git", "-c", "user.email=t@t", "-c", "user.name=t"]
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(g + ["add", "-A"], cwd=repo, check=True)
    subprocess.run(g + ["commit", "-qm", "i"], cwd=repo, check=True)
    v = d / "proj.trapr-vault.md"
    subprocess.run([sys.executable, str(HERE / "trapr.py"), "protect", "--repo-dir", str(repo), "--vault", str(v),
                    "--canaries", "0", "--no-timestamp"], check=True, capture_output=True)
    return ts.load_vault(v), repo


def checks() -> list[tuple[str, bool]]:
    out = []
    data, repo = vault({"fractions.py": (STDLIB / "fractions.py").read_text(),
                        "tiny.py": "X = 1\n"})
    marked = (repo / "fractions.py").read_text()
    marker = next(ln for ln in marked.splitlines() if f"{data['ptag']}-" in ln)

    r = ts.scan_file(marked, ".py", data)
    out.append(("marked copy with its code: definitive", bool(r) and r["grade"] == "definitive"))

    alone = f"{marker}\n" + (STDLIB / "csv.py").read_text()
    r = ts.scan_file(alone, ".py", data)
    out.append(("marker pasted onto unrelated code: strong, not definitive",
                bool(r) and r["grade"] == "strong" and r["uncorroborated_markers"] == ["fractions.py"]))
    out.append(("  and the report says the code is missing",
                bool(r) and any("none of its code" in e for e in ts.describe(r))))

    tiny_marker = next(ln for ln in (repo / "tiny.py").read_text().splitlines() if f"{data['ptag']}-" in ln)
    r = ts.scan_file(tiny_marker + "\nY = 2\n", ".py", data)
    out.append(("marker of a file too small to compare: still definitive", bool(r) and r["grade"] == "definitive"))

    sdata, _ = vault({"token.py": (STDLIB / "token.py").read_text(), "app.py": (STDLIB / "fractions.py").read_text()})
    for m in ("logging/handlers", "email/headerregistry"):
        t = (STDLIB / f"{m}.py").read_text()
        out.append((f"small original vs {m}: not flagged (one layer alone)", ts.scan_file(t, ".py", sdata) is None))
    tok = "\n".join(ln for ln in (STDLIB / "token.py").read_text().splitlines() if "SPDX" not in ln)
    r = ts.scan_file(tok, ".py", sdata)
    out.append(("small original copied whole: still flagged", bool(r) and r["grade"] in ("strong", "definitive")))

    # boilerplate shared by 4+ of your own files is not evidence
    header = "".join(f"import os{i}\n" for i in range(30)) + "".join(f"V{i} = os{i}.path\n" for i in range(30))
    bodies = {f"m{i}.py": header + f"def f{i}(a):\n" + "".join(f"    a = a * {j} + {i}\n" for j in range(40)) + "    return a\n"
              for i in range(5)}
    bdata, _ = vault(bodies)
    common = ts.file_common(bdata)
    out.append(("fingerprints shared by 4+ of your files are boilerplate", len(common["tok"]) > 0))
    r = ts.scan_file(header + "def other(z):\n    return z\n", ".py", bdata)
    out.append(("a file with only that shared header is not flagged", r is None))
    return out


def main() -> int:
    res = checks()
    for name, ok in res:
        print(f"  {'ok  ' if ok else 'FAIL'} {name}")
    bad = [n for n, ok in res if not ok]
    print(f"\n{len(res) - len(bad)}/{len(res)} passed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
