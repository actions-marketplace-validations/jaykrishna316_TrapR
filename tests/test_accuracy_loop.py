#!/usr/bin/env python3
# build-id: 8113f5bb-2d5741a2
# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Jayakrishna Ichapurapu
"""
Accuracy loop fixes (2.0.1): Ruby functions, no-op padding, chance correction for huge files, interface stubs,
the Strong rule for two copied functions, canaries that return floats, short functions copied whole, copies under
a generated-file header, the text and templates in strings, and comments read the way the compiler reads them.

Run:  python3 tests/test_accuracy_loop.py
"""
from __future__ import annotations

import random
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))
import trapr as ts  # noqa: E402

RESULTS = []


def check(name, ok, detail=""):
    RESULTS.append(ok)
    print(("PASS " if ok else "FAIL ") + name + (f"  ({detail})" if detail and not ok else ""))


def vault(files: dict) -> dict:
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        paths = []
        for rel, text in files.items():
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(text)
            paths.append(root / rel)
        return {"files": ts.build_index(root, paths, b"k" * 32, "deadbeef"), "ptag": "deadbeef", "canaries": {}}


def grade(text, ext, data):
    r = ts.scan_file(text, ext, data)
    return r["grade"] if r else "none"


RUBY = '''
module Billing
  class Ledger
    def initialize(entries)
      @entries = entries
      @cache = {}
    end

    def balance_for(account, until_date)
      key = [account, until_date]
      return @cache[key] if @cache.key?(key)
      total = 0
      @entries.each do |e|
        next unless e[:account] == account
        next if e[:date] > until_date
        total += e[:kind] == :credit ? e[:amount] : -e[:amount]
      end
      @cache[key] = total
    end

    def overdrawn(accounts, date, floor = 0)
      accounts.select do |a|
        b = balance_for(a, date)
        b < floor && !@entries.any? { |e| e[:account] == a && e[:kind] == :waiver }
      end.sort_by { |a| balance_for(a, date) }
    end

    def monthly(account, year)
      (1..12).map do |m|
        last = Date.new(year, m, -1)
        [m, balance_for(account, last)]
      end.to_h
    end
  end
end
'''

# 1. Ruby methods are units
units = ts.code_units(RUBY, ".rb")
check("ruby: every def...end is a unit", len(units) == 4 and all(u.lstrip().startswith("def") for u in units), units)
check("ruby: endless def and modifier if open nothing",
      len(ts.code_units("def a = 1\ndef b(x)\n  return 1 if x\n  x.each do |y|\n    y\n  end\nend\n", ".rb")) == 1)
data = vault({"lib/ledger.rb": RUBY})
host = "\n".join(f"def helper_{i}(x)\n  x.to_s * {i}\nend\n" for i in range(30))
pasted = host + "\n" + "\n".join(units[1:3]).replace("balance_for", "bal").replace("account", "acct")
check("ruby: two pasted, renamed methods are found", grade(pasted, ".rb", data) in ("strong", "definitive"),
      grade(pasted, ".rb", data))

# 2. no-op padding is ignored
JS = '''
export function mergeIntervals(spans, gap) {
  const ordered = spans.slice().sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  const out = [];
  for (const [start, end] of ordered) {
    if (out.length && start <= out[out.length - 1][1] + gap) {
      const last = out[out.length - 1];
      out[out.length - 1] = [last[0], Math.max(last[1], end)];
    } else {
      out.push([start, end]);
    }
  }
  return out;
}
'''
padded = "\n".join(l + (f"\n  void 0;\n  let unusedPad{i} = 7;" if l.rstrip().endswith(";") else "")
                   for i, l in enumerate(JS.split("\n")))
check("no-ops: padded copy fingerprints like the original",
      ts.fingerprints(padded, ".js")["tok"] == ts.fingerprints(JS, ".js")["tok"])
check("no-ops: a used variable set to a literal stays",
      "let count = 0" in ts.strip_noops("  let count = 0;\n  count += 1;\n").replace(";", ""))
check("no-ops: module constants stay", ts.strip_noops("TIMEOUT = 30\n") == "TIMEOUT = 30\n")

# 3. binomial chance bound
check("chance: tail is 0 at rate 0", ts._binom_tail(6, 8, 0.0) == 0.0)
check("chance: tail grows with the rate", ts._binom_tail(6, 8, 0.01) < 1e-9 < ts._binom_tail(6, 8, 0.3))

# 4. a huge file of other code does not make a copy of a small one Strong
rng = random.Random(3)
originals = {f"src/m{i}.py": "\n".join(
    f"def f{i}_{j}(a, b):\n    x = a * {rng.randint(2, 99)} + b\n    for k in range({j + 2}):\n        x = (x ^ k) % {rng.randint(7, 97)}\n"
    f"    if x > {j}:\n        return x - b\n    return x + a\n" for j in range(12)) for i in range(8)}
originals["src/intervals.py"] = """
def merge_intervals(spans, gap=0):
    ordered = sorted(spans, key=lambda s: (s[0], s[1]))
    out = []
    for start, end in ordered:
        if out and start <= out[-1][1] + gap:
            last_start, last_end = out[-1]
            out[-1] = (last_start, max(last_end, end))
        else:
            out.append((start, end))
    return out


def window_stats(values, size):
    if size <= 0 or size > len(values):
        raise ValueError("bad window")
    total = sum(values[:size])
    best = worst = total
    for i in range(size, len(values)):
        total += values[i] - values[i - size]
        best, worst = max(best, total), min(worst, total)
    return best / size, worst / size
"""
data = vault(originals)
big = "\n".join(f"def g{n}(a, b):\n    x = a * {rng.randint(2, 99)} + b\n    for k in range({n % 9 + 2}):\n        x = (x ^ k) % {rng.randint(7, 97)}\n"
                f"    if x > {n % 7}:\n        return x - b\n    return x + a\n" for n in range(3000))
check("chance: 3,000 look-alike functions are not Strong", grade(big, ".py", data) not in ("strong", "definitive"),
      grade(big, ".py", data))
check("chance: a real copy is still found", grade(originals["src/intervals.py"], ".py", data) in ("strong", "definitive"))

# 5. interface stubs don't make a match
GO = '''package doc

import "strings"

func hasSeeAlso(cmd *Command) bool {
	if cmd.HasParent() {
		return true
	}
	for _, c := range cmd.Commands() {
		if !c.IsAvailableCommand() || c.IsAdditionalHelpTopicCommand() {
			continue
		}
		return true
	}
	return false
}

func forceMultiLine(s string) string {
	if len(s) > 60 && !strings.Contains(s, "\\n") {
		s += "\\n"
	}
	return s
}

type byName []*Command

func (s byName) Len() int           { return len(s) }
func (s byName) Swap(i, j int)      { s[i], s[j] = s[j], s[i] }
func (s byName) Less(i, j int) bool { return s[i].Name() < s[j].Name() }
'''
data = vault({"doc/util.go": GO})
OTHER = '''package table

import "sort"

type entry struct {
	key   string
	value int
}

type byKey []entry

func (s byKey) Len() int           { return len(s) }
func (s byKey) Swap(i, j int)      { s[i], s[j] = s[j], s[i] }
func (s byKey) Less(i, j int) bool { return s[i].key < s[j].key }

func build(m map[string]int) []entry {
	out := make([]entry, 0, len(m))
	for k, v := range m {
		out = append(out, entry{k, v})
	}
	sort.Sort(byKey(out))
	return out
}

func total(es []entry) (n int) {
	for _, e := range es {
		n += e.value * 3
	}
	return n
}
'''
check("stubs: sharing Len/Swap/Less is not a match", grade(OTHER, ".go", data) == "none", grade(OTHER, ".go", data))
check("stubs: a copy of the file still is", grade(GO.replace("byName", "sortedCmds"), ".go", data) != "none")

# 6. a canary returning a float is not a crash
check("canary: float outputs are no modulus", ts._smallest_modulus([30, 41], [1.5, 2.0]) is None)

# 7. a short function copied whole and renamed (BigCloneEval's smallest clones: 6 lines, 50 tokens)
SHA = '''public class Digests {
    public static String sha1(String text) throws NoSuchAlgorithmException, UnsupportedEncodingException {
        MessageDigest md;
        md = MessageDigest.getInstance("SHA-1");
        byte[] sha1hash = new byte[40];
        md.update(text.getBytes("iso-8859-1"), 0, text.length());
        sha1hash = md.digest();
        return convertToHex(sha1hash);
    }
}
'''
COPY = SHA.replace("sha1(", "generate(").replace("sha1hash", "out").replace("Digests", "Util")
rng = random.Random(3)
filler = {f"F{i}.java": "public class F%d {\n%s\n}\n" % (i, "\n".join(
    "    int m%d(int a, int b) { int c = a * %d; for (int i = 0; i < b; i++) { c += i ^ %d; } return c - %d; }"
    % (j, rng.randrange(99), rng.randrange(99), rng.randrange(99)) for j in range(4))) for i in range(30)}
check("small copy: found in a one-file vault", grade(COPY, ".java", vault({"Digests.java": SHA})) != "none")
check("small copy: found among 30 other files", grade(COPY, ".java", vault({"Digests.java": SHA, **filler})) != "none")
check("small copy: one short function is a lead, not Strong",
      grade(COPY, ".java", vault({"Digests.java": SHA, **filler})) == "moderate")
EDITED = COPY.replace('MessageDigest md;\n        md = MessageDigest.getInstance("SHA-1");',
                      'MessageDigest md = MessageDigest.getInstance("SHA-1");')   # declaration merged
check("small copy: found after a small edit too", grade(EDITED, ".java", vault({"Digests.java": SHA, **filler})) != "none",
      grade(EDITED, ".java", vault({"Digests.java": SHA, **filler})))

OTHERJ = '''public class Store {
    public static void save(File dir, String name, byte[] data) throws IOException {
        File out = new File(dir, name + ".bin");
        try (FileOutputStream fos = new FileOutputStream(out)) {
            fos.write(data, 0, data.length);
            fos.flush();
        }
        Log.info("saved " + out.getPath());
    }
}
'''
check("small copy: an unrelated short function is not", grade(OTHERJ, ".java", vault({"Digests.java": SHA, **filler})) == "none")

# 8. a "generated" header pasted above copied code does not hide it (files marked generated skip the file layers)
GEN = "// Code generated by protoc-gen-go. DO NOT EDIT.\n\n" + COPY
check("generated header: a copied function below it is still found",
      grade(GEN, ".java", vault({"Digests.java": SHA, **filler})) != "none",
      grade(GEN, ".java", vault({"Digests.java": SHA, **filler})))

# 9. the text in strings: an embedded script or help text copied into code of another shape
HELP = '''package cli

func usage() string {
	return `Usage: deploy [flags] <target>

Deploys the current build to the named target environment.
Run deploy list to see every environment you can reach.
Flags are read from deploy.yaml before the command line.
Use --dry-run to print each step without changing anything.
`
}
'''
SHAPE = '''package tool

var helpText = map[string]string{
	"deploy": "Deploys the current build to the named target environment.\nRun deploy list to see every environment you can reach.",
	"flags":  "Flags are read from deploy.yaml before the command line.\nUse --dry-run to print each step without changing anything.",
}
'''
GOFILL = {f"F{i}.go": "package f\n\nfunc m%d(a, b int) int {\n\tc := a * %d\n\tfor i := 0; i < b; i++ {\n\t\tc += i ^ %d\n\t}\n\treturn c\n}\n"
          % (i, i + 3, i + 7) for i in range(30)}
gv = vault({"cli/usage.go": HELP, **GOFILL})
check("strings: copied help text in other code is found", grade(SHAPE, ".go", gv) != "none", grade(SHAPE, ".go", gv))
check("strings: three matching lines are not enough",
      grade(SHAPE.replace("Use --dry-run", "Pass --dry-run"), ".go", gv) == "none")

# 10. comments read the way the compiler reads them: a // inside a string, template or regex is text
check("comments: a URL in a template literal keeps its line",
      "f();" in ts.strip_comments("return ok(`http://[${v}]`); // tail\nf();", ".ts"))
check("comments: a regex with // keeps its braces",
      ts.strip_comments("if (!/^https?:\\/\\//i.test(t)) { a(); } // x", ".ts").count("{") == 1)
check("comments: a Rust lifetime opens no string",
      ts.strip_comments("fn f<'a>(x: &'a str) {} // c\nfn g() {}", ".rs").strip().endswith("fn g() {}"))
TSFN = '''export function datetime(args: { precision?: number | null; offset?: boolean; local?: boolean }) {
  const time = timeSource({ precision: args.precision });
  const opts = ["Z"];
  if (args.local) opts.push("");
  if (args.offset) opts.push(`([+-](?:[01]\\d|2[0-3]):[0-5]\\d)`);
  const timeRegex = `${time}(?:${opts.join("|")})`;
  return new RegExp(`^${dateSource}T(?:${timeRegex})$`);
}
'''
check("functions: object types in the parameters still make a function",
      any(u.lstrip().startswith("export function datetime") for u in ts.code_units(TSFN, ".ts")))

# 11. a template kept in strings (a shell completion script) copied into code of another shape
SCRIPT = [f"    local cur_{i} prev_{i} words_{i} cword_{i}; _get_comp_words_by_ref -n =: cur_{i} prev_{i}" for i in range(30)]
COMP = "package cli\n\nconst script = `\n" + "\n".join(SCRIPT) + "\n`\n"
PASTE = "package other\n\nfunc gen() string {\n\tparts := []string{\n" + "\n".join(f'\t\t"{l.strip()}",' for l in SCRIPT[:24]) + "\n\t}\n\treturn strings.Join(parts, \"\\n\")\n}\n"
tv = vault({"cli/comp.go": COMP, **GOFILL})
check("templates: most of a copied script is found", grade(PASTE, ".go", tv) != "none", grade(PASTE, ".go", tv))
FEW = "package other\n\nfunc gen() []string {\n\treturn []string{\n" + "\n".join(f'\t\t"{l.strip()}",' for l in SCRIPT[:8]) + "\n\t}\n}\n"
check("templates: a few of its lines are not", grade(FEW, ".go", tv) == "none", grade(FEW, ".go", tv))
BIG = [f"    compopt -o nospace; COMPREPLY+=( $(compgen -W $flags_{i} -- $cur) ) # step {i}" for i in range(50)]
BIGF = "package cli\n\nconst big = `\n" + "\n".join(BIG) + "\n`\n"
BIGP = "package other\n\nvar parts = []string{\n" + "\n".join(f'\t"{l.strip()}",' for l in BIG[:45]) + "\n}\n"
bv = vault({"cli/big.go": BIGF, **GOFILL})
check("templates: a whole copied script is strong", grade(BIGP, ".go", bv) == "strong", grade(BIGP, ".go", bv))

n = sum(RESULTS)
print(f"\n{n}/{len(RESULTS)} passed")
sys.exit(0 if n == len(RESULTS) else 1)
