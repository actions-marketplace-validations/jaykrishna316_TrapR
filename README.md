<p align="center">
  <img src="assets/primeape94-mark.svg" width="110" alt="Primeape94 Lab mark">
  <br>
  <sub>Built by <a href="https://www.linkedin.com/in/jayakrishnaichapurapu/">Jayakrishna Ichapurapu</a> · <b>Primeape94 Lab</b> · MIT License</sub>
</p>


# TrapR

**Plant traceable fingerprints in your open-source code, then hunt for copies, with your own CLI or with an AI agent.**

[![ci](https://github.com/jaykrishna316/TrapR/actions/workflows/ci.yml/badge.svg)](https://github.com/jaykrishna316/TrapR/actions/workflows/ci.yml)
![python](https://img.shields.io/badge/python-3.10%2B-blue) ![deps](https://img.shields.io/badge/dependencies-zero-brightgreen) ![license](https://img.shields.io/badge/license-MIT-green)
[![GitHub Marketplace](https://img.shields.io/badge/Marketplace-TrapR%20hunt-2ea44f?logo=github)](https://github.com/marketplace/actions/trapr-hunt)

Mapmakers used to draw fake "trap streets", roads that don't exist, to prove when someone copied their map. **TrapR** does the same for code.

> **New in 2.0.1:** partial and edited copies are found far more often in Python, Go, C, Ruby, TypeScript, JavaScript
> and Rust, with chance-corrected evidence and still no false Strong on 11,284 unrelated files; canaries are checked in
> files with `from __future__` imports; generated files and re-export modules no longer raise false suspects.
>
> **New in 2.0.0:** ModelScope tests whether AI models can reproduce your code, with five probe strategies,
> decoy-canary controls, Levels 0 to 3 and a hash-chained experiment log; every finding states how sure it is
> (definitive, strong or lead); `trapr graph` maps where your code went; `trapr exposure` tracks model results over time;
> and the protect action protects a repo from your private vaults repo with nothing to download.
>
> **New in 1.0.0:** canaries are caught however a copy calls them, suspect repos are graded as a whole, the weekly
> hunt keeps a findings ledger and opens one issue per new suspect, the merge gate and sync are pinned actions,
> `trapr doctor` checks your setup, the key can live apart from the vault, TypeScript canaries are checked, and a
> `trapr.toml` policy and source plugins tune a hunt per project. See the [CHANGELOG](CHANGELOG.md).
> TrapR is also an **MCP server** for Claude Code, Claude Desktop, Cursor and other agents: see
> [Use it from your AI agent](#use-it-from-your-ai-agent-mcp).

## Protect your repo in one minute

Pick whichever way suits you. The tool always runs from **outside** your repo, so nothing of it stays behind.

**0. From your private vaults repo, with nothing to download**

Run the **TrapR protect** action from a private repo you own. It makes the secret key on GitHub's runner, commits
the vault to your private repo, and opens a pull request with the markers and canaries on the repo you protect.
TrapR never sees or stores your key.

```yaml
- uses: actions/checkout@v7
- uses: jaykrishna316/TrapR/protect@v2.0.1
  with:
    repo: you/your-project
    license: MIT
    copyright-owner: "Your Name"
    push-token: ${{ secrets.TRAPR_PUSH_TOKEN }}   # fine-grained: Contents + Pull requests, read and write
```

Copy [`examples/vaults-repo/.github/workflows/trapr-protect.yml`](examples/vaults-repo/.github/workflows/trapr-protect.yml)
into your private vaults repo and run it from the Actions tab, once per project. The action refuses to run in a public
repo, and refuses a repo that's already protected.

**1. Ask your AI coding agent** (Claude Code, Codex, Cursor, Devin…)
> Set up TrapR on this repo using github.com/jaykrishna316/TrapR

The agent follows [`AGENTS.md`](AGENTS.md): it confirms the license, runs a dry run, protects the repo, helps wire in the canaries, and tells you where your vault is.

**2. One file, no install**
```bash
curl -fsSLo ~/trapr.py https://raw.githubusercontent.com/jaykrishna316/TrapR/v2.0.1/trapr.py
cd ~/code/my-project
python3 ~/trapr.py protect --license MIT --owner "Your Name"
git diff --stat                     # review, then commit and push
```

**3. As a command**
```bash
pip install git+https://github.com/jaykrishna316/TrapR      # or: pipx install git+https://github.com/jaykrishna316/TrapR
trapr protect --license MIT --owner "Your Name"
```

Add `pip install tree-sitter "tree-sitter-language-pack<2"` for AST fingerprints in non-Python repos.

One command does everything:

| What it plants or records | Where it goes |
|---|---|
| A signed marker comment in every source file, e.g. `# rev: 565e0bf5-1a2b3c4d` (label varies per project) | your repo |
| SPDX license headers (optional) | your repo |
| **3 behavioral canaries** (up to 4), each a different kind of useful helper (rollout bucket, colour index, shard router, checksum) with secret constants | your repo, spread over core files |
| Structural fingerprints of every file (token + AST winnowing) | the vault |
| Search queries, marker table, canary probes, secret key | the vault |
| **A playbook any AI agent can follow to hunt for copies** | the vault |
| A secret-free **commitment**, timestamped in Bitcoin via OpenTimestamps | next to the vault (`.trapr-commitment.json` + `.ots`) |

The **vault** is a single Markdown file written *outside* your repo (`../neo.trapr-vault.md`). Keep it private.

## Hunting for copies

**Option A: let an AI agent do it.** Open the vault in Claude Code (or any agent with GitHub access) and say:

> Follow the playbook in this file.

The vault tells the agent which lines to read, which searches to run (`gh`, GitHub search, grep.app), how to verify each hit, how to grade the evidence, what not to do (never run suspect code, never leak the vault), and the exact report format to return.

**Option B: the CLI.**
```bash
trapr hunt   --vault neo.trapr-vault.md            # GitHub code search + forks + PyPI + npm, verifies every hit
trapr verify --vault neo.trapr-vault.md <target>   # a file, folder, git URL, or GitHub file URL
trapr hunt   --vault neo.trapr-vault.md --summary neo-summary.json --graph neo-provenance
trapr graph  --vault neo.trapr-vault.md --ledger trapr-findings.json   # rebuild the graph from saved summaries
trapr refresh --vault neo.trapr-vault.md --repo-dir ~/code/neo   # after big changes (same key)
trapr mark    --vault neo.trapr-vault.md --repo-dir ~/code/neo   # another branch, same key
trapr similarity --repo-dir ~/code/neo --target <folder|git URL>  # lead finder, works across languages
```
`similarity` compares your code with a suspect even after a port to another language: keywords map to neutral
tokens and distinctive string and number literals are compared separately. It returns a lead for review, never
proof. Calibrated on 36 unrelated repo pairs with 0 false leads; it misses short ports that share only one or two
distinctive literals.
`hunt` searches four places by default: GitHub code search, your **fork network** (forks aren't in code search; it
flags forks that removed your LICENSE or stripped markers), and **PyPI and npm** packages with similar names,
downloaded and scanned safely, never installed. `crates` (crates.io) is available too. Code search and forks need
`GITHUB_TOKEN` or a logged-in `gh`; registries need nothing. Pick sources with `--sources code,forks,pypi,npm,crates`.

When a search hit lands in a repo, `hunt` scans the rest of that repo too and **grades the repo as a whole**: a copier
who spreads your code over many files, or keeps a canary's constants in one file and your structure in another, is a
strong suspect even when no single file is. `--ledger trapr-findings.json` records every suspect repo and its
triage state (`trapr triage owner/repo credited|allowed|dismissed|known`), so the next hunt reports only what's new or
stronger than before.

**Tune a hunt per project** with an optional `trapr.toml` beside the vault ([example](examples/trapr.toml)): trusted
owners and allowed dependents to leave out, paths to skip, which sources to search, the grade thresholds, and a
stoplist folder of other people's code whose common patterns shouldn't count. On Python 3.10, write the same keys as
`trapr.json`. **Add your own source** (GitLab, an internal mirror, a registry TrapR doesn't know) with a plugin file:

```python
# gitlab_source.py: trapr hunt --vault neo.trapr-vault.md --source-plugin gitlab_source.py --sources code,gitlab
import trapr

def find(data, token, args, log):
    findings = []
    for repo, path, text in my_gitlab_search(data["name"]):      # your code
        r = trapr.scan_file(text, "." + path.rsplit(".", 1)[-1], data, args.min_score)
        if r:
            r.update(suspect=f"gitlab:{repo}: {path}", repo=f"gitlab:{repo}")
            findings.append(r)
    log.append(f"| GitLab | {len(findings)} file(s) |")
    return findings

trapr.register_source("gitlab", find, label="GitLab")
```
A plugin is your own code and runs with your permissions, like any script. A source that fails is reported and the
others still run.

**Option C: every week, automatically, with an email.** Use the **[TrapR hunt Action from the GitHub Marketplace](https://github.com/marketplace/actions/trapr-hunt)**. Keep your vaults in one **private** repo and add the workflow from
[`examples/vaults-repo`](examples/vaults-repo/.github/workflows/trapr-hunt.yml):

```yaml
# .github/workflows/trapr-hunt.yml in your PRIVATE vaults repo
name: trapr hunt
on:
  schedule:
    - cron: "17 14 * * 0"   # Sundays 14:17 UTC
  workflow_dispatch:
permissions:
  contents: write   # commits the findings ledger
  issues: write     # opens one issue per new suspect
jobs:
  hunt:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: jaykrishna316/TrapR@v2.0.1
        with:
          vaults: "vaults/*.trapr-vault.md"
          search-token: ${{ secrets.TRAPR_TOKEN }}   # fine-grained PAT; public read is enough
```

On your schedule (the example runs every Sunday) it hunts with **every vault in the repo**, so a new project is
covered as soon as you add its vault. It writes **one report per project**, uploads them, and comments on a single
**"TrapR weekly hunt"** issue with a row per project, all clear or not. Each **new** suspect repo gets its own issue,
once; label it `trapr:credited`, `trapr:allowed` or `trapr:dismissed` (or close it) and the next hunt reads that
decision into the ledger, which the action commits back to the vaults repo. A triaged repo is raised again only if
the evidence grows. GitHub emails you, so a quiet week still lands in your inbox.

Your tokens stay put: the search token goes only into API request headers, never into logs, reports or issues,
and the issues are posted with the repository's own `GITHUB_TOKEN`. The action refuses to run in a public
repository, because vaults hold secret keys.

## Use it from your AI agent (MCP)

`trapr mcp` runs TrapR as a local [Model Context Protocol](https://modelcontextprotocol.io) server, so your agent can
ask *"was this code copied from Neo?"* and get graded evidence back. It uses only the standard library, like the rest
of TrapR, and supports both current and older MCP clients.

| Tool | What it does |
|---|---|
| `trapr_list_vaults` | The projects this server can check (never the keys) |
| `trapr_verify` | Check a file, folder, git URL or GitHub file URL: 🔴 definitive, 🟠 strong, 🟡 moderate |
| `trapr_similarity` | Cross-language comparison, a lead for review (needs `--repo NAME=PATH`) |
| `trapr_hunt` | A quick, bounded hunt (code search, forks, PyPI, npm); keep weekly hunts in the GitHub Action |

**Claude Desktop (one click):** download `trapr-mcp.mcpb` from the
[latest release](https://github.com/jaykrishna316/TrapR/releases/latest) and open it. Claude Desktop asks for your
vault files (and, optionally, a read-only GitHub token for hunts) and stores the token securely. Needs Python 3.10+.
It's also listed in the [MCP Registry](https://registry.modelcontextprotocol.io) as `io.github.jaykrishna316/trapr`.

**Claude Code**
```bash
claude mcp add trapr -- python3 ~/.trapr/trapr.py mcp --vault ~/trapr-vaults/neo.trapr-vault.md
```

**Claude Desktop, Cursor and others** (`claude_desktop_config.json`, `~/.cursor/mcp.json`):
```json
{
  "mcpServers": {
    "trapr": {
      "command": "python3",
      "args": ["/Users/you/.trapr/trapr.py", "mcp",
               "--vault", "/Users/you/trapr-vaults/neo.trapr-vault.md",
               "--repo", "neo=/Users/you/code/neo"]
    }
  }
}
```

Add `--vault` once per project. For `trapr_hunt` to search GitHub, the server needs a token: a logged-in `gh` is
picked up automatically, so nothing secret goes in the config file.

**What it can't do, by design:** all four tools are read-only. The agent can only use the vaults you list, by
project name, never a path of its choosing. Results never include the vault's key. Nothing is written to disk.
Suspect code runs only inside TrapR's sanitized harness, and results mark third-party paths and names as untrusted
data. `protect`, `refresh`, `mark` and `probe-models` aren't exposed. Keep the server local (stdio): it reads your
vaults.

## Did an AI model learn your code? (ModelScope)

```bash
trapr probe-models --vault neo.trapr-vault.md                          # every local Ollama model, signature prompts
trapr probe-models --vault neo.trapr-vault.md --strategy all           # all five strategies
trapr probe-models --vault neo.trapr-vault.md --provider vllm          # or lmstudio, or any --base-url on your network
trapr probe-models --vault neo.trapr-vault.md --provider openai --model <model> --allow-cloud
trapr exposure     --vault neo.trapr-vault.md                          # history per model, across every run
```

ModelScope asks each model to reproduce a canary from limited information, runs what it writes on the canary's
secret probes in the sandbox, and grades the result:

| Level | Meaning |
|---|---|
| 3 | Definitive secret-probe match plus verbatim constants or near-verbatim code |
| 2 | Two or more secret probes or secret constants reproduced |
| 1 | Same kind of algorithm, or one probe or constant: could be general knowledge |
| 0 | Code ran, nothing reproduced. Not proof the model never saw your code |

- **Strategies:** `signature` (default), `description` (purpose only, no signature), `context` (a call site),
  `cross-language` (a Python canary asked for in JavaScript and TypeScript, and so on) and `progressive` (name, then
  signature, docstring, call site, then a skeleton with every secret constant masked; the report gives the first stage
  that reproduced it). The skeleton shows the function's shape, so at that stage only a secret probe or constant
  counts: a reply that just follows the skeleton stays at Level 0. Each comes with two prompt templates, with and
  without your project's name.
- **Controls:** every run mints a throwaway decoy canary. Shown in full and asked to repeat it, a model that can't is
  marked inconclusive instead of clean (positive control). Every reply is also scored against the decoy; a match there
  means a leak, and the reply is invalid (negative control).
- **Records:** every probe goes to `<name>.modelscope/experiments.jsonl` next to the vault: prompt, settings, model
  version, the raw reply and its hash (`--no-raw` keeps only the hash), scores, controls and a stable experiment id.
  Each line holds the hash of the one before, so `--check-log` detects an edited or removed record. `--rerun RUN_ID`
  repeats a run exactly; `--compare` and `trapr exposure` show the history: per model, the strongest result and when it
  was first seen, the latest result, the trend, how many repeated experiments gave the same answer, and the command
  that reproduces it.
- **What leaves your machine:** nothing, with Ollama, vLLM, LM Studio or a server on your private network. A cloud
  endpoint needs `--allow-cloud`, and TrapR first prints what is sent (signatures, docstrings, call sites, masked
  skeletons, your project name, the decoy) and what never is (your key, the secret probes and their outputs, the real
  canary bodies). API keys are never stored.
- **Providers:** built in are `ollama`, `vllm`, `lmstudio`, `openai` (any OpenAI-compatible API: OpenAI, OpenRouter,
  Groq, Together…) and `anthropic`. Add one with `--provider-plugin myprov.py`, a file that calls
  `trapr.register_provider("name", chat_fn, base_url=…)`.

A Level 2 or 3 shows the model can reproduce your code. It doesn't settle where it learned it: a model with web or
repository access may have fetched it live.

## Prove when your traps existed

`protect` hashes everything the vault can prove (marker tags, fingerprint hashes, canary specs, a hash of the key)
into a commitment and anchors it in Bitcoin through [OpenTimestamps](https://opentimestamps.org). The commitment
reveals nothing, so you can publish it. A few hours later, `ots upgrade` and `ots verify` (from
`pip install opentimestamps-client`) prove the date to anyone. `trapr timestamp --vault … --swh` re-stamps and asks
[Software Heritage](https://archive.softwareheritage.org) to archive your public repo as an independent witness.

## Keep it current: the merge gate

Every new file should carry a build reference before it reaches main. Two pieces, and your public repo never
holds the key:

1. In the protected repo, add the check `trapr gate-workflow` prints and make **trapr-gate** a required
   status check. It calls TrapR's pinned gate action (`jaykrishna316/TrapR/gate@v2.0.1`) and fails while any
   source file lacks a build reference. `--inline` prints a self-contained workflow instead.
2. In your private vaults repo, add [`trapr-sync.yml`](examples/vaults-repo/trapr-sync.yml), list your repos in
   `trapr-sync.json`, and give it a fine-grained token with write access to them. It calls TrapR's pinned sync
   action (`jaykrishna316/TrapR/sync@v2.0.1`), so there's no script to copy or keep up to date. When the gate fails,
   the sync marks the pull request's branch with a comment-only commit and the check passes. It also keeps the
   vault's fingerprints current.

```bash
trapr gate-workflow --vault neo.trapr-vault.md --vaults-repo you/trapr-vaults --branch main > .github/workflows/trapr-gate.yml
trapr doctor --vault neo.trapr-vault.md --vaults-repo you/trapr-vaults   # checks the whole setup, changes nothing
```
Pull requests from forks can't be marked by the bot (it can't push to someone else's fork). The gate says so in a
warning on the pull request and doesn't block it; mark the files locally with `trapr mark` before merging.

`trapr doctor` checks that the vault loads and has its key, that the protected repo has the gate workflow at the
current version and requires it, that the vaults repo is private, and when the last sync and hunt ran. In a workflow it
writes GitHub annotations and a step summary; `--strict` fails on warnings.

**Keep the key apart from the vault** if you like: `protect --split-key` (or `trapr split-vault` for an existing
vault) writes the key to `<vault>.trapr-key`, and every command finds it there, in `--key`, `TRAPR_KEY` or
`TRAPR_KEY_FILE`. The vault alone can still hunt and verify; signing new markers needs the key. The sync action takes
the key as a secret (`key:`), so the vaults repo never stores it.

**TrapR protects itself.** The `# build-id: 8113f5bb-…` line at the top of `trapr.py` is TrapR's own marker, and this
repo runs the same gate. It's a comment: copying TrapR under the MIT license is fine, just keep the attribution.

## Six layers of evidence

| Layer | Survives | Grade when it fires |
|---|---|---|
| **Signed marker**: HMAC of the file path under your key | copy-paste, forks, moved files | 🔴 Definitive with some of the file's code · 🟠 Strong alone |
| **Canary behavior**: 6 secret probes → 6 secret outputs per canary (≈1 in 2^186 by chance) | renaming, restyling, `reduce`/`forEach`/`while` rewrites, class methods with class constants, **porting to another language** (checked in Python, JavaScript and TypeScript), a different bucket count, a one-argument wrapper with the modulus built in, broken imports around it | 🔴 Definitive |
| **Canary constants**: each canary's secret constants, hex or decimal | rewrites that keep the math | 🟠 Strong |
| **Token winnowing**: MOSS's algorithm over normalized tokens | renamed identifiers, stripped comments/markers, reordering | 🟠 Strong ≥60% · 🟡 Moderate ≥35% |
| **AST winnowing**: tree shapes in language-neutral classes | `for`↔`while`, `+=`↔`= x +`, reformatting | same as above |
| **Function matching** (0.6.0): fingerprints of each function and method, ignoring layout | **partial copies**: a few functions pasted into someone else's file, renamed and reformatted | 🟡 Moderate · 🟠 Strong for 2+ functions |

Moderate evidence from two different layers adds up to 🟠 Strong. Function matching skips functions that are mostly
data (tool schemas, config tables) and fingerprints shared by many of your own functions, because those look alike in
every project.

**Make the canaries load-bearing.** `protect` prints an import and a real use for each (a rollout check, an avatar colour, a worker pick, an ETag). Wire them in, so a copier can't delete them without breaking their code, and has to find and rewrite every one.

## How sure is a finding?

Every finding in a report carries its confidence tier, the pieces of evidence behind it, and what it does and
doesn't show:

| Tier | Rests on | Chance of a coincidence |
|---|---|---|
| 🔴 Definitive: cryptographic match | a marker with its file's code, or a canary's secret behavior: both need your key | stated, e.g. about 1 in 2^124 for 4 of 6 canary probes |
| 🟠 Strong: structural or partial match | close structure, copied functions, two secret constants, a marker without its code, a repo-wide pattern | not claimed: structure has no exact bound |
| 🟡 Lead: weak similarity | moderate similarity only | not claimed: compare by hand |

Hunt summaries count findings per tier, MCP results include the tier, and ModelScope results use the same scale.

## Tested on Neo and Braxis

Retested on 2026-11-08 with v0.4.1, on fresh clones of Neo (`main`, 283 files protected) and Braxis (61 files),
3 canaries each.

| Copier did this | Result |
|---|---|
| Copied 2 Neo files verbatim | 🔴 2/2 definitive (markers) |
| Copied all 54 files of Neo's `core/`, stripped every marker and SPDX line | 🔴 1 definitive (canary) + 🟠 51 strong; the 2 misses are 13-line `__init__.py` files |
| Took the 3 Neo files carrying canaries, stripped markers (their imports don't resolve elsewhere) | 🔴 3/3 definitive, each by its own canary |
| Rewrote 3 Neo files with the AST: 37–87 identifiers renamed per file, docstrings and comments removed, reformatted | 🟠 3/3 strong (83–95% structural match) |
| Reimplemented each of Neo's 3 canaries by hand: a JavaScript port using `forEach`, a class method with class constants, a `while` loop, all with decimal constants | 🔴 3/3 definitive (6/6 probes each) |
| Took only `braxis.py`, stripped markers | 🔴 definitive (canary + 100% structure) |
| Prepended a booby-trapped `open("PWNED")` to a copied Neo canary file | 🔴 Caught. **The trap never ran.** |
| **False positives:** itsdangerous, uvicorn, rich, requests, click, typer, httpx, attrs, structlog, pip-tools, checked against both the Neo and Braxis vaults | **0 flagged across 20 checks.** Closest unrelated file: 32%, against a tiny archived Neo test fixture; every other file 13% or less (threshold 35%) |
| Neo and Braxis test suites after `protect` | Identical to before (Neo: 183 passed; Braxis: 26 passed; the same pre-existing failures on both sides) |
| **Registries, live:** pretended to own `itsdangerous` and `@sindresorhus/slugify` | The real PyPI and npm packages flagged (12 and 2 files, 100% match); 9 lookalikes such as `types-itsdangerous`, `more-itsdangerous`, `slugify` and `react-slugify` not flagged |
| **Model probes, live with Ollama** (`qwen2.5:3b`, `qwen3.5:4b`) on Neo's canaries | No false alarms: 6/6 probe runs cleared. Positive control: when the model was shown a canary and asked to copy it, TrapR caught 3/3, each 6/6 secret probes |
| Model probes against a server speaking the Ollama, OpenAI and Anthropic APIs | A model returning the canary: caught on every canary. A model that hadn't seen it: cleared. A model that returned no code: reported inconclusive |
| **Timestamp, live:** Neo's commitment submitted to OpenTimestamps | Accepted by all 4 public calendars |
| **Merge gate, live** on a throwaway GitHub repo: `main` requires a green `trapr-gate`, then a pull request adds an unmarked file | The check failed and named the file; the private sync marked the branch with a 3-line comment-only commit; the check passed. **34 seconds, nobody touched anything.** The key never left the private vaults repo |

### Accuracy benchmark

`python3 tests/benchmark.py` protects 14 Python standard-library modules as "your project", disguises every file the
way a copier would, and scans 58 unrelated modules that must never be flagged. It runs offline in CI on every push,
and the build fails if accuracy drops below the recorded floor.

| Copier did this | Caught before 0.6.0 | Caught in 0.6.0 |
|---|---|---|
| Stripped markers, comments and docstrings | 100% | 100% |
| Renamed every name and reformatted | 100% | 100% |
| Renamed and reordered every definition | 100% | 100% |
| Pasted about a third of the functions, renamed, into another module | 29% | **71%** |
| Pasted one function, renamed, into another module | 50% | **100%** |
| **Unrelated code flagged** | 0 of 58 | **0 of 58** |

"Caught" here includes 🟡 Moderate, a lead to review. In the benchmark the pasted single function is each module's
largest. On real code (2.0.1, one real project each in Python, JavaScript, TypeScript, Go, Rust, C and Ruby), one renamed
function pasted alone is a lead 81 to 100% of the time but 🟠 Strong only 3 to 41%; three functions are Strong 61 to
100% of the time; half of a file is Strong 49 to 79%. Across 11,284 unrelated files, 6 were leads and none was Strong.

On real code, the function layer was also checked against **4,700+ files from 23 unrelated open-source projects**
(Python, JavaScript and Java, including other rate limiters and circuit breakers), with Neo and Braxis as the
protected projects and against each other: **no false positives**. Five of those projects were held out until the
settings were final. With renamed, reformatted Neo functions pasted into those projects' files, three functions were
caught 83% of the time and a single function about half the time; very short functions stay below the evidence floor.

Since 1.0.0 the benchmark also protects 8 small modules (a constants table, short helpers) against all 451 other
standard-library modules, and npm's own JavaScript against 109 unrelated npm files: every disguised copy caught, no
false positives.

Test suites: `python3 tests/test_trapr.py` (53 checks), `python3 tests/test_similarity.py` (cross-language),
`python3 tests/test_constants.py` (canary-constant false positives), `python3 tests/test_units.py` (function
matching), `python3 tests/test_mcp.py` (the MCP server, both protocol eras), `python3 tests/test_canary_forms.py`
(canary call forms and TypeScript), `python3 tests/test_grades.py` (corroborated grades), `python3 tests/test_hunt.py`
(repo-level grading and the ledger), `python3 tests/test_workflow.py` (gate, sync, doctor, split key) and
`python3 tests/test_policy.py` (policy and source plugins). The main suite covers mocked GitHub search and forks, malicious archives,
three model-API wire formats, a timestamp proof parsed by the official OpenTimestamps library, and all 1,152 canary
kind × style combinations. CI runs it on Python 3.10–3.14, with and without tree-sitter, and passes on all 10 jobs.

**Tested live:** a full `hunt` from the GitHub Action across four projects (code search, fork crawl, PyPI, npm)
found the test fork that stripped the LICENSE and markers: 🔴 2 definitive by canary, 🟠 1 strong. It also surfaced
31 coincidental single-constant matches in unrelated data files, which led to the v0.5.3 fix that clears all of
them. The merge gate marks new files on push. **Not yet tested live:** probing cloud models.

## How verification stays safe

Checking a canary means running suspect code, so TrapR **never imports the suspect module**. It parses the file and keeps only definitions:
- functions and classes (decorators and call-containing defaults stripped)
- constants whose values make no calls
- absolute imports

Every top-level statement that would execute something is dropped. The result runs in a subprocess with a memory cap, a 2-second limit per function, an empty environment, and a temp directory. JavaScript and TypeScript run under Node's permission model when the installed Node supports it, which blocks file writes, child processes and network workers. This is defense in depth, not a perfect sandbox: for unattended `hunt` runs, use a container or CI.

## Options

```
protect  --license MIT --owner "Name"     SPDX headers (omit for markers only)
         --canaries 3                     how many canaries, 0-4, each a different kind
         --canary-into path/to/file.py    put every canary in one file (default: spread over core files)
         --no-timestamp                   don't submit the commitment to OpenTimestamps
         --canary-lang auto|py|js|ts|none
         --marker-label rev               the comment label (default: picked per project)
         --include-dir .claude            also protect a hidden folder (repeatable)
         --exclude-owner myorg            extra owners to ignore in results (repeatable)
         --vault PATH                     default: ../<repo>.trapr-vault.md
         --no-markers --no-spdx --dry-run --force
         --split-key                      write the key beside the vault, not in it
hunt     --sources code,forks,pypi,npm,crates --max-queries 40 --max-forks 300 --max-packages 15
         --pause 7                        (code search allows ~10 requests/minute)
         --ledger FILE --summary FILE     record suspect repos; report only new ones
         --expand-repos 10 --expand-files 80   scan the rest of each suspect repo
         --policy trapr.toml --source-plugin FILE
triage   owner/repo credited|allowed|dismissed|known   --ledger FILE   (or --from-issues FILE)
doctor   --vault … --vaults-repo you/trapr-vaults --strict
gate-workflow --inline --action-ref REF   gate-check --ptag … --strict
split-vault  --vault … [--key-out PATH]
hunt     --graph PATH                     also write a provenance graph (PATH.json, .md with Mermaid, .dot)
graph    --summary FILE --ledger FILE --out PATH   repos, forks, packages and AI models your code reached
probe-models --provider ollama|vllm|lmstudio|openai|anthropic --model NAME --base-url URL --samples 2
         --strategy signature|description|context|cross-language|progressive|all   --canary NAME
         --allow-cloud --no-raw --no-controls --provider-plugin FILE
         --compare --rerun RUN_ID --check-log
exposure --vault …                        AI exposure history per model
timestamp    --swh                        also ask Software Heritage to archive the public repo
```

**Dependencies:** none (Python 3.10+). Optional `pip install tree-sitter "tree-sitter-language-pack<2"` adds AST fingerprints for 18 languages and finer JavaScript parsing. Node.js is needed to run JS canary checks (without tree-sitter, top-level functions are still checked), and Node 22.6+ for TypeScript.

## Security model: what a copier who has read this README can do

TrapR is open source, so assume copiers know how it works. Its strength rests on your **secret key**, not on secrecy of the method:

- **Markers** use a label picked per project (`rev`, `src-ref`, `build-id`…), but the `xxxxxxxx-xxxxxxxx` pattern is greppable. Stripping them is easy; they catch the lazy majority.
- **The canary's** name, docstring, variable names and arithmetic style are chosen per project from your key, so there's no fixed string to search for. Its *shape* (a small multiply-xor hash) is still recognizable to someone who suspects it. Removing it means rewriting whatever depends on it, which is why it should be load-bearing.
- **Structural fingerprints** need no secrecy. Defeating them takes a real rewrite.
- **Without the key**, nobody can forge your markers, compute your canary's probe outputs, or prove a file is yours.

See [SECURITY.md](SECURITY.md) for the full threat model.

## Honest limits

- **Markers are visible.** A careful copier strips them, which is why the canary and structural layers exist. A
  marker quoted without any of its file's code (in an issue, a notice) is Strong, not Definitive.
- **Canary behavior is checked in Python, JavaScript and TypeScript only.** A port to Go, Java, Rust or C# is still
  caught by its constants (Strong, in any spelling: `0x2b4c_ffdf`, `123L`, `12_u64`) but not run; running those
  safely needs a sandboxed toolchain per language. A checksum canary has one constant, so its port is a lead.
- **A full reimplementation of non-canary code can get below the threshold.** Structural matching catches lazy and medium-effort disguise. The canary catches anything short of replacing the algorithm.
- **Very short copied functions aren't evidence.** A function needs enough distinctive code to tell it apart from
  coincidence; one copied single function is caught about half the time on real code. Vaults made before 0.6.0 gain
  function matching after `trapr refresh` (the private sync adds it on its next run).
- **GitHub code search only finds strings.** If a copier strips markers, renames everything, and drops the canary, `hunt` won't surface them. Run `verify` on suspects you find another way (forks, similar names, PyPI/npm).
- **Lead queries** (distinctive strings and identifiers) also match legitimate users of your project. They are leads, not evidence.
- **Model probes only catch memorization or live retrieval.** A model trained on your repo but unable to recite the
  canary passes. That's the expected outcome for most models and one repo; nothing today can prove that case.
- **ModelScope has run live against Ollama only.** vLLM, LM Studio and cloud APIs are tested against fake servers
  that speak their APIs, not yet against the real services. Please report problems.
- **A model's level is about the prompts tried.** A model that reproduces the canary only with tools or a longer
  context than ModelScope gives it shows as Level 0 or 1.
- **The provenance graph shows what TrapR searched.** It links your repo to the forks, repos, packages and models a
  hunt or ModelScope found, and links forks and packages to their parents where GitHub or the registry says so. It
  doesn't show private copies, sources TrapR doesn't search, or who copied from whom between two suspects.
- **`similarity` misses short ports** that share only one or two distinctive literals. It's precision-first on purpose.
- **The vault is large** (about 290 KB for Braxis and 910 KB for Neo with function matching) because it carries fingerprints. Agents are told to read only the first few hundred lines.
- **Lose the vault and you lose the proof.** Back it up. With `--force`, `protect` makes a new key and the old markers become unprovable.
- **MIT/Apache permit copying.** You're detecting missing attribution. This is evidence gathering, not legal advice.

## Related work

TrapR builds on decades of research and stands next to good tools. Use them too:

- **Similarity detection:** MOSS and its winnowing algorithm (Schleimer, Wilkerson & Aiken, 2003), [Dolos](https://dolos.ugent.be), JPlag, and Trail of Bits' [Vendetect](https://github.com/trailofbits/vendetect) (2025). TrapR's structural layers use the same winnowing idea.
- **Software watermarking:** Collberg & Thomborson's static and dynamic watermarks (late 1990s onward); research systems such as SrcMarker, CodeMark and CoProtector.
- **Canaries and honeytokens:** Thinkst Canarytokens, GitGuardian honeytokens, and the "AI Code Canaries" defensive publication (Technical Disclosure Commons, 2024).
- **License compliance:** ScanCode, FOSSology, and commercial snippet matchers.

What TrapR adds is the **maintainer-side workflow**: one command to plant everything, a secret-keyed behavioral canary verified safely in a sandbox, and a private vault that both a CLI and an AI agent can use to hunt for copies.

## Roadmap

- Go modules and Maven scanning (crates.io is in 1.0.0; more can be added as source plugins)
- Canary behavior checks for Go, Java, Rust and C# in a sandboxed toolchain
- More canary types (string normalizers)
- A cross-project vault index for one-command hunts across all your repos
- MCP tools that change files (`mark`, `refresh`), behind an explicit confirmation
- The merge gate (`gate/`, in 1.0.0) listed as its own Marketplace Action
- Function-level matching for the cross-language `similarity` command (verify and hunt have it since 0.6.0)
- More places to hunt: grep.app and Sourcegraph public search, GitLab, Bitbucket

## Contributing

Issues and PRs welcome. The rules are in [AGENTS.md](AGENTS.md#contributing-only-if-youre-working-on-TrapR-itself): one file, zero required dependencies, tests must pass, and detection changes need false-positive numbers.

---

<p align="center">
  <img src="assets/trapr-banner.svg" alt="Code fingerprinted: TrapR traceable markers and behavioral canaries" width="100%">
</p>
