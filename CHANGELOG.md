# Changelog

## Unreleased

- **Canaries in src-layout projects ship with the package.** When protect adds a new helper file for a canary in a
  `src/<package>/` project, it now goes inside the package (`src/mypkg/hashing.py`), not loose in `src/`, where it
  wasn't packaged and the suggested import didn't work.
- **A warning when tree-sitter is missing.** A vault made with tree-sitter and checked on a machine without it used to
  score the AST layer lower without saying so. Now every command says so and how to install it.

## 2.0.1 (2026-12-15)

Fixes from an independent end-to-end test of 2.0.0 (real code, AI rewrites, ports, and a live template run), then
eight rounds of accuracy work measured on real projects in seven languages, 11,284 unrelated files and
BigCloneBench.

**Accuracy loop**
- **Partial copies.** Ruby methods are matched one by one. Statements that do nothing (`void 0`, `pass`, `_ = 0`,
  unused literal locals) are ignored on both sides, so padding a copy no longer hides it. Two copied functions reach
  Strong at 16 matched fingerprints (was 40); none of 11,284 unrelated files matched even two functions.
- **Chance-corrected evidence.** File scores are measured against the share every suspect matches anyway, and a
  copied function must beat a binomial chance bound measured on the other files of your project. Evidence layers
  must point at the same original to add up to Strong. 64+ fingerprints above chance from one original are Strong.
  One-line interface stubs (Go's `Len`/`Swap`/`Less`, getters) count only when they are a minority of the suspect.
- **Short functions.** A short function copied whole counts on its own. One kept at 70% of its 12-token sequences,
  or 70% of its 8-token sequences for functions of 40 to 160 tokens, is a Moderate lead. Vaults grow about 50%;
  vaults from 2.0.0 scan as before, and `protect --update-existing` adds the new fields.
- **Generated-file headers** no longer hide copied functions: a pasted `Code generated ... DO NOT EDIT` line made
  the scanner skip the file. The vault still holds no generated code.
- **Text and code in strings.** Prose lines in strings (help text, messages) are a lead layer. Code kept in strings
  (shell completion scripts, SQL, HTML templates) is fingerprinted: 20+ shared lines are a lead, 40+ are Strong.
  Unrelated files share at most 4 such lines.
- **Comments are read the way the compiler does.** A `//` inside a template literal, a regex or a Rust raw string
  no longer cuts the line, which lost TypeScript functions (616 found in the test project, now 787). Signatures with
  object-typed parameters are found.
- Fixed: a canary that returns a float or a negative crashed the scan; the chance math overflowed on files with
  thousands of string lines.

Measured on the project suite, Strong or above, from the loop's first baseline: edited copies (functions dropped,
reordered, statements changed) Python 79 to 96%, Go 70 to 97%, C 77 to 93%, Ruby 88 to 95%, TypeScript 74 to 82%;
three functions pasted into another file Python 38 to 92%, Ruby 37 to 84%. BigCloneBench renamed copies 56 to 100%
found. On 11,284 unrelated files: 0 false Strong and 6 Moderate leads (0.05%). Still weak: half of a small file
(49 to 79% Strong) and one short function pasted alone (often only a lead).

**Detection (end-to-end test fixes)**
- **Canaries in files with `from __future__` imports are run again.** The sandbox wrapped the future import in
  try/except, which is a SyntaxError, so no canary in such a file was ever checked (Definitive fell to Strong or
  Lead). Protect itself places canaries in these files. Measured: 23 of 23 such host files Definitive, was 1 of 23.
- **A log line added inside a canary no longer hides it.** A name whose setup the sandbox drops (a logger, a metrics
  client) now stands in as an inert object, so `log.debug(...)` in a copied canary keeps it Definitive.
- **Constants are read in every spelling:** digit separators (`0x2b4c_ffdf`, `1_161_653_435`) and type suffixes
  (`123L`, `0xffu32`, `12_u64`, `99n`). Rust ports were missed entirely and Java ports partly.
- **A canary with three matching constants is Strong.** Only exactly two counted, so mixer canaries ported to Go,
  Java or Rust stayed Lead. Go, Java and Rust ports: 9 of 9 Strong, was 3 of 9.
- **TypeScript canaries that use module constants run.** TypeScript now goes through tree-sitter's TypeScript
  grammar when it is installed, and without it the fallback keeps numeric module constants and expression-bodied
  arrow functions. TypeScript ports: 3 of 3 Definitive, was 0 of 3.

**False suspects**
- **Generated files and re-export modules get no fingerprints**, on the vault side and the suspect side: files whose
  opening comment says they are generated (version files, protobuf output) and Python modules that only import and
  set `__all__` or `__version__`. Every project built with the same tool or layout has a near-identical one; a live
  hunt raised a generated `_version.py` as Strong and a test file matching an `__init__.py` as a Lead. Markers and
  canaries in these files work as before. Constants tables are still fingerprinted.

**Hunt and health check**
- Registry suspects link to their registry page (PyPI, npm, crates.io) instead of a broken GitHub address.
- When the token can't read Actions, the health check says it couldn't check the sync or hunt, instead of saying
  they don't run.

## 2.0.0 (2026-12-14)

ModelScope Phase 1 from the TrapR 2.0 PRD, plus evidence confidence, a provenance graph and AI exposure history.

**ModelScope (`probe-models`)**
- **Five probe strategies:** signature (default), description, context, cross-language and progressive disclosure,
  each with two prompt templates (with and without the project name). Progressive runs record the first stage that
  reproduced the canary; its last stage is a skeleton with every secret constant masked.
  At that last stage a reply in the skeleton's own shape is not counted as Level 1, since the prompt showed it;
  only a secret probe or constant counts there (evaluator 2.1).
- **Controls from a decoy canary minted per run:** a positive control (repeat the decoy; a model that can't has its
  misses marked inconclusive) and a negative control (a reply matching the decoy is invalid).
- **Levels 0 to 3** from secret-probe behavior, secret constants, and textual and structural similarity.
- **TypeScript canaries are probed too.**
- **Providers:** a registry with `ollama`, `vllm`, `lmstudio`, `openai`-compatible and `anthropic` built in,
  `--provider-plugin` for more. Model versions reported by the provider are recorded.
- **Experiment records:** every probe goes to `<name>.modelscope/experiments.jsonl`, append-only and hash-chained,
  with the prompt, settings, model version, raw reply (or only its hash with `--no-raw`), scores, controls and a stable
  experiment id. `--check-log` verifies the chain, `--rerun RUN_ID` repeats a run, `--compare` shows history.
  Reports are written as Markdown and JSON.
- **Cloud consent:** an endpoint outside this machine and your private network needs `--allow-cloud`, and TrapR prints
  what is and isn't sent first. API keys are never stored; secret probes, their outputs and real canary bodies are
  never sent.
- `--samples` now defaults to 2 per prompt (from 3 per canary), since each strategy sends more than one prompt.

**Evidence confidence**
- Every finding is tiered **definitive** (cryptographic: a marker with its code, or canary behavior), **strong**
  (structural or partial) or **lead** (weak), with each piece of evidence, a chance bound where one exists, what the
  tier doesn't show and the next step. Reports have a confidence table; hunt summaries count findings per tier; MCP
  results carry the tier; ModelScope rows use the same scale.

**Provenance graph**
- `trapr graph` and `hunt --graph PATH` link your repo to the forks, repos and packages a hunt found and to the models
  ModelScope saw reproduce your code, with fork parents from GitHub and package source repos from PyPI and npm,
  confidence and your triage decisions on each link. Output is JSON, Markdown with a Mermaid diagram and a timeline,
  and Graphviz DOT.

**AI exposure history**
- `trapr exposure` (and `probe-models --compare`) summarizes every run per model: strongest result and when, first
  exposure, latest result, trend, how many repeated experiments gave the same result, control results, evidence hashes
  and the command to reproduce it.

**Protect action**
- **`uses: jaykrishna316/TrapR/protect@v2.0.0`** protects a repository from your own private vaults repo with nothing
  to download: the action makes the key on GitHub's runner, commits the vault to your private repo first, then opens a
  pull request with markers and canaries on the protected repo. It refuses to run in a public repo, refuses a repo that
  already carries markers or already has a vault, never prints the key, and checks that no vault file ended up in the
  protected repo before pushing.
- Example workflow: `examples/vaults-repo/.github/workflows/trapr-protect.yml`.
- New test suite: `tests/test_protect.py` (15 checks against local bare repos), in CI and the release workflow.

**Safety**
- The Python harness now refuses file access, new processes and threads, sockets, native code and new imports with an
  audit hook and resource limits, on top of the existing isolation. Suspect code that tries any of these fails instead.
- Suspect JavaScript and TypeScript now run in an empty V8 context inside Node's permission sandbox, with no
  `process`, `require`, `fetch`, `eval` or imports, so they can't reach files, processes or the network. On a Node.js
  without the permission model (older than 20), TrapR no longer runs that code at all: it warns once and skips the
  canary behavior checks for those files. Markers, canary constants and fingerprints still count.
- Vaults, their `.md.bak` backups and split-off key files are created owner-only (mode 600) from the start, and an
  older vault is made owner-only the next time TrapR writes it.
- `--key` takes only the path to a key file. A key typed on the command line ends up in shell history and the process
  list; set `TRAPR_KEY` or `TRAPR_KEY_FILE` instead.
- The hunt action, like protect, asks GitHub whether the repo is private and stops unless it is. Scheduled runs carry no
  repository visibility, so the old check let them through.
- The release workflow and the hunt and protect actions install exact versions of their tools, the MCP publisher is
  checked against its known SHA-256 before it runs, and `SHA256SUMS` now covers the wheel and sdist too.
- `tree-sitter-language-pack` 2.0 dropped the `get_parser` function TrapR uses, so with it installed TrapR quietly ran
  without AST fingerprints. The `ast` extra, the docs and the actions now ask for a version below 2.

**Fixes**
- TrapR's own `.gitignore` now ignores `*.trapr-key` files too, next to the vault rule, so a split-off key can't be
  committed to TrapR's repo by accident.
- TrapR failed to start on Python 3.10 and 3.11 because of a nested f-string in `protect`'s summary.
- A hunt tries a code search once more when GitHub times out or has a server error, so one slow query no
  longer drops a canary from that week's hunt.
- A hunt no longer prints SyntaxWarnings for invalid escapes in the code it downloads to check.

### Also in 2.0.0: the November review (planned as 1.0.0, never released on its own)

The nine changes from the November review, for accuracy, workflow and adaptability.

**Accuracy**
- **Canaries are caught however a copy calls them.** Every candidate function is also called with common bucket counts
  (100, 1000, 10, 16, 256, 2^16, 2^31, 2^32) and with one argument (a wrapper with the modulus built in, or the raw
  hash), against 12 probes: the vault's 6 and 6 derived from them. The original form still needs 4 of 6; any other
  form needs all 12 and at least 40 bits of output, so a coincidence stays out of reach. Each function has its own
  2-second budget.
- **Suspect repos are graded as a whole.** `hunt` scans the rest of a repo that a search hit lands in (`--expand-repos`,
  `--expand-files`) and grades the repo: a definitive file, 5 or more of your files matched, or a canary's constants in
  one file with your structure in another make the repo a strong suspect, and its moderate files are raised to strong
  with the reason. `verify` on a folder does the same. Reports have a repositories table.
- **Grades need corroboration.** A marker is definitive only with some of its file's code, a canary, or when its file
  is too small to compare; a marker alone (quoted in an issue, left on a rewritten file) is strong. Small originals
  (under 40 fingerprints) need the token and AST layers to agree, and fingerprints shared by 4 or more of your own
  files (license headers, import blocks) don't count. This cleared the benchmark's only false positives on small
  originals (2 of 451).

**Workflow**
- **Findings ledger.** `hunt --ledger trapr-findings.json` records every suspect repo, its grade and triage state, and
  reports only repos that are new or have stronger evidence. `trapr triage owner/repo credited|allowed|dismissed|known`
  records a decision; `trapr alerts` writes one issue body per new suspect. The hunt action now opens **one issue per
  new suspect repo**, reads the `trapr:credited`, `trapr:allowed` and `trapr:dismissed` labels (or a closed issue) back
  into the ledger, and commits the ledger to the vaults repo. New inputs: `ledger`, `commit-ledger`; new output `new`.
- **Fork pull requests no longer dead-end at the gate.** The gate can't mark a fork's branch, so it warns on the pull
  request and doesn't fail it; mark those files with `trapr mark` before merging.
- **Pinned gate and sync actions.** `gate/action.yml` and `sync/action.yml` are composite actions; `trapr
  gate-workflow` now emits `uses: jaykrishna316/TrapR/gate@v1.0.0` (`--inline` for the old self-contained workflow,
  `--action-ref` to pin another). The vaults-repo example calls the sync action, so there's no script to copy.
  `trapr_sync.py` moved to `sync/`. New `trapr gate-check` lists unmarked files with no secret needed.
- **`trapr doctor`** checks the whole setup and changes nothing: the vault and its key, the gate workflow and its
  version, whether trapr-gate is a required check, that the vaults repo is private, and when the last sync and hunt
  ran. GitHub annotations and a step summary in workflows; `--strict` fails on warnings.
- The example workflows accept one `TRAPR_TOKEN` secret for search and sync (the old names still work). The gate's
  dispatch token stays separate, because it lives in public repos and needs only Actions access.

**Adaptability**
- **The key can live apart from the vault.** `protect --split-key` or `trapr split-vault` writes it to
  `<vault>.trapr-key` (mode 600). Commands find it there, or in `--key`, `TRAPR_KEY` or `TRAPR_KEY_FILE`, and check
  it against the vault. Hunting and verifying need no key; the sync action takes it as a secret.
- **TypeScript canaries are checked** (Node 22.6+ strips the types; no compiler), and JavaScript canaries are checked
  without tree-sitter, from top-level functions and arrow functions only. JavaScript and TypeScript run under Node's
  permission model where available. The benchmark adds npm's own JavaScript (8 originals, 109 unrelated files) and
  8 small Python modules against all 451 others: no false positives. Go, Java, Rust and C# canaries are still caught by
  their constants only; running them safely needs a sandboxed toolchain per language, which is left for later.
- **Pluggable sources.** Hunt sources live in a registry; a plugin file adds one with `trapr.register_source(name, fn)`
  (`--source-plugin FILE`). A source that fails is reported and the others still run. New built-in source: `crates`
  (crates.io), not searched by default.
- **Per-project policy.** An optional `trapr.toml` (or `trapr.json`) beside the vault sets the sources, owners and
  repos to leave out, paths to skip, the grade thresholds, and a stoplist folder of other people's code whose common
  fingerprints don't count. It is checked strictly: an unknown key or an out-of-range threshold stops the run.
  Example: `examples/trapr.toml`. The hunt action's `sources` input now defaults to empty, meaning the policy's.
- New test suites: `test_canary_forms.py` (20), `test_grades.py` (9), `test_hunt.py` (16), `test_workflow.py` (23),
  `test_policy.py` (23), all in CI and the release workflow.

## 0.7.0 (2026-11-25)

- **MCP server:** `trapr mcp` serves TrapR to AI agents (Claude Code, Claude Desktop, Cursor and others) over the
  Model Context Protocol, using only the standard library. Four read-only tools: `trapr_list_vaults`,
  `trapr_verify`, `trapr_similarity` and a bounded `trapr_hunt`.
- Supports the current protocol (2026-07-28: per-request `_meta`, `server/discover`) and older clients that start
  with `initialize` (2024-11-05 to 2025-11-25). Tested with the official MCP Inspector.
- **Safety:** agents can use only the vaults you configure, by project name; results never contain the vault key;
  nothing is written to disk; suspect code runs only in the sanitized harness; third-party paths and names are
  labelled as untrusted data. Everything else TrapR prints, including `git clone`, goes to stderr so it can't
  corrupt the protocol stream.
- **One-click install in Claude Desktop:** every release now attaches `trapr-mcp.mcpb`, a 100 KB bundle (TrapR plus
  a manifest, no dependencies). Claude Desktop asks for your vault files and an optional GitHub token, and stores the
  token securely. Built deterministically by `mcp/build_bundle.py` and checked with the official `mcpb validate`.
- **Listed in the official MCP Registry** as `io.github.jaykrishna316/trapr`. The release workflow publishes it with
  the repository's own GitHub identity, so no one else can publish under that name, and it checks the released
  bundle against the SHA-256 in `server.json` before publishing.
- `glama.json` names the maintainer for the Glama directory.
- New test suite: `tests/test_mcp.py` (23 checks, both protocol eras, same-named projects, the bundle's token
  placeholder), run in CI.

## 0.6.0 (2026-11-24)

- **Function matching, a sixth layer of evidence.** `verify` and `hunt` now fingerprint every function and method
  (Python via the AST, brace languages by matching braces) and catch **partial copies**: a few functions pasted into
  someone else's file, renamed and reformatted. One function is Moderate; two or more with enough matching code is
  Strong. Layout (brackets, commas, colons) is ignored, so reformatting doesn't hide a copy.
- **No look-alike boilerplate.** Functions that are mostly data (MCP tool schemas, config tables) are skipped, and
  fingerprints shared by four or more of your own functions count as boilerplate. Canary helpers are excluded, so two
  TrapR-protected projects never match each other through their canaries. Each of these was a false positive found
  while building this release, before it shipped.
- **Moderate evidence from two layers now counts as Strong**, so it reaches the weekly alert.
- **Accuracy benchmark** (`tests/benchmark.py`), run offline in CI with a floor. Partial copies caught: 29% → 71%;
  single pasted functions: 50% → 100%; unrelated modules flagged: 0 of 58, unchanged. On real code, 4,700+ files from
  23 unrelated projects in Python, JavaScript and Java gave no false positives (five held out until the settings were
  final).
- **Search rotation.** Marker and canary queries run on every hunt; string and identifier leads rotate week by week,
  so all of them get searched over a few weeks. Vaults now keep up to 30 of each (was 10 and 12).
- **The weekly report shows Moderate leads** in its table, next to Definitive and Strong.
- The agent playbook's grading table now matches the tool (function matching, the 9-digit rule for a lone constant).
- Existing vaults gain function data on the next `trapr refresh`, or automatically on the private sync's next run
  (`mark --update-existing` now fills it in). Old vaults keep working unchanged until then.
- Vaults grow by about a quarter (Neo: 734 KB → 911 KB). New regression test: `tests/test_units.py`.

## 0.5.3 (2026-11-21)

- **Fewer false positives from canary constants.** The first live hunt across four projects flagged 31 unrelated
  files (CSV captures, ID lists, decompiled C++) because one 7-digit canary constant appeared in them by chance.
  Constants now count only in source code, and a lone constant counts only if it has 9 or more digits; a real copy
  keeps the canary's math, so its constants travel together. All 31 now clear, and the real test copy is still
  definitive. New regression test: `tests/test_constants.py`.
- **First fully live hunt.** GitHub code search, the fork crawl, PyPI and npm ran live from the GitHub Action across
  Neo, Braxis, TrapR and a demo repo. The fork crawl found the test fork that removed the LICENSE and markers.

## 0.5.2 (2026-11-21)

- **Fix:** when a hunt found evidence, the Action's "Open an issue" step could fail with "Body is too long", because
  GitHub caps an issue at 65,536 characters. The issue now leads with a table per project, keeps each project's
  report short, and links to the run's `trapr-reports` artifact for the full reports.

## 0.5.1 (2026-11-21)

- **Scheduled hunts with a weekly email:** the GitHub Action now writes one report per project and comments on a
  single "TrapR weekly hunt" issue after every run, with a row per project, all clear or not. GitHub emails each
  comment to watchers. New input `report-issue` (default "TrapR weekly hunt"; empty turns it off).
- Every vault in the repo is hunted automatically, so new projects are covered as soon as their vault is added.
- The example workflow now runs every Sunday.

## 0.5.0 (2026-11-21)

- **New `similarity` command:** compares your code with any folder, git URL or GitHub file, including after a port
  to another language. Keywords map to language-neutral tokens, type and modifier words are ignored, and distinctive
  string and number literals are compared separately (ports keep literals). Output is a lead for human review, never
  proof. Stdlib only.
- **Calibration:** 22 unrelated popular repos (incl. Python, JavaScript and Java rate limiters and a circuit breaker)
  and 14 held-out unrelated repos gave 0 false leads. The highest unrelated containment was 0.21. A real copy (a fork
  with markers and LICENSE removed) scored 1.00 containment and was flagged.
- **Fix:** `refresh` now gives newly marked files the same SPDX header lines as `protect` and `mark`.
- **Known recall limit:** a clean port of a short module that shares only one or two distinctive literals is not
  reported as a lead. The rules are precision-first on purpose.

## 0.4.2 (2026-11-09)

- **New `mark` command:** protect other branches with the same key. Run it on a checkout of any branch: files
  get exactly the header they have on main (so the branches still merge cleanly), and files that exist only on
  that branch are added to the vault index so their markers stay definitive. Existing vault entries are never
  changed. Canaries are left to main; branches pick them up when they merge it.
- The SPDX copyright owner is now stored in the vault, so `mark` can reuse it.

## 0.4.1 (2026-11-07)

- **Fix:** in a git repo, `protect` and `refresh` now touch only files git tracks. Before, they also marked
  untracked local files (scratch scripts, experiments) and fingerprinted them into the vault.
- **Python 3.10+.** Python 3.9 reached end of life in October 2025 and is no longer available on GitHub's
  Ubuntu 26.04 runners. CI now covers 3.10–3.14. GitHub Actions updated to their current Node 24 versions.
- **`probe-models` is more honest about non-answers.** A model that never returns a function that runs is now
  reported as "inconclusive" instead of "not reproduced". Ollama requests turn off thinking mode (falling back
  for older servers), allow longer answers, and wait up to 15 minutes for slow local CPUs.

## 0.4.0 (2026-11-07)

Harder to escape: more traps, more places searched, AI models checked, and provable dates.

- **Multiple canaries.** `protect` plants 3 by default (`--canaries 0-4`), each a different kind of useful helper:
  rollout bucket, colour index, shard router and checksum. They're spread over different core files. Each kind's
  name, docstring, parameters and style vary per project; all 1,152 kind × style combinations are verified in tests.
- **Wider hunt.** `hunt --sources code,forks,pypi,npm`: GitHub code search, the fork network (flags forks that removed
  the LICENSE or stripped markers), and PyPI and npm packages with similar names, downloaded into a sandboxed folder
  with path-traversal and symlink protection, never installed.
- **`probe-models`.** Asks local (Ollama) or cloud (OpenAI-compatible, Anthropic) models to finish each canary from
  its signature, then runs the answer on the secret probes. A full match means the model saw the code.
- **Timestamps.** `protect` and `timestamp` anchor a secret-free commitment in Bitcoin via OpenTimestamps; `--swh`
  also requests a Software Heritage archive of the public repo.
- **Sturdier verification.** Each definition in a suspect file loads independently, so canaries are found next to
  unresolvable imports and missing base classes. Methods run on a bare instance, so canaries that use class
  constants are found. Each function gets its own 2-second budget, results stream so one hang can't hide others,
  and the runner works without POSIX-only features (Windows).
- Canaries are excluded from structural fingerprints, which removes a rare false positive against ordinary
  FNV-style hashes.
- Local servers (Ollama, LM Studio) are always reached without an HTTP proxy.

## 0.3.0 (2026-11-07)

First public release.

- `protect`: one command plants per-file HMAC markers, optional SPDX headers, and a secret-keyed
  behavioral canary; fingerprints the repo; and writes a private vault outside the repo.
- The vault includes an AI-agent playbook, GitHub search queries with links, a marker table, the canary
  reference and the evidence-grading rules.
- `hunt` runs GitHub code search with the vault's queries and verifies every hit. `verify` takes a file,
  folder, git URL or GitHub file URL. `refresh` re-fingerprints with the same key.
- Five evidence layers: signed markers, canary behavior, canary constants, token winnowing, AST winnowing
  (tree-sitter optional, with stdlib `ast` for Python).
- Safe verification: suspect modules are never imported; only definitions are extracted and run in a
  limited subprocess.
- Per-project marker labels and canary names, docstrings, variable names and arithmetic style, so the
  public source gives copiers nothing fixed to search for.
- A GitHub Action for scheduled hunts from a private vaults repo.
- Validated on Neo and Braxis: every copy scenario was caught, and 10 unrelated popular repos produced
  0 false positives.
