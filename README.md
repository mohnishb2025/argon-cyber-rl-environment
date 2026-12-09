# argon-crs

A command-line agent that finds vulnerable npm dependencies in a Node.js repository and proposes a fix it has tested.

1. It reads `package-lock.json` and looks up every installed package version in [OSV.dev](https://osv.dev). Advisory IDs, severities and fixed versions come from that data.
2. It parses the repository's JavaScript and TypeScript with `@babel/parser` to find where each vulnerable package is imported, and whether a function named in an advisory is called.
3. It builds candidate fixes: upgrade to the lowest fixed version in the same major, the lowest fixed version in any major, or the latest version; remove a dependency nothing imports; or suppress an alert whose vulnerable code is not used.
4. It first runs the repository's own tests unchanged; if they fail, it stops. Otherwise it tests candidates in a locked-down Docker container (install with scripts disabled, then `npm test` with no network) in the order a policy ranks them, and keeps the first one that passes. The default policy is a hand-written rule; `--policy linucb:results/linucb.json` uses the learned policy once `argon eval` has trained it.
5. It writes a report with the evidence, a verified `package.json` and `package-lock.json`, and a pull-request description. It opens a pull request only when asked, after the combined change passes the tests, and after you type the folder name to confirm.

Every decision is made by code. No language model is called.

This project was rebuilt in December 2026 from a hackathon prototype (October 2026). The prototype is kept at the local tag `hackathon-2026-10`; its server, dashboard and fixed-reward score table are gone.

## Status

| Part | State |
| --- | --- |
| Scanner, reachability, candidate actions, report | Working, tested (`argon scan`, `argon fix`) |
| Docker sandbox | Written and unit-tested; end-to-end Docker runs not yet done on this machine |
| Corpus | 150 generated repositories, 278 decisions, frozen advisory snapshot (2026-12-09) |
| Learned policy and baselines | Written and tested on small fixtures |
| Held-out evaluation | **Not run yet.** It needs the outcome table, which needs Docker. No results are claimed until [docs/evaluation.md](docs/evaluation.md) exists. |

## Quick start

Requirements: Python 3.12+, Node.js 22+, Docker (for `argon fix`).

```bash
python -m venv .venv && .venv/Scripts/pip install -e ".[dev]"     # .venv/bin/pip on Linux/macOS
(cd tools/reach && npm install --ignore-scripts)

argon scan path/to/repo --reach          # advisories, fix versions, where each package is used
argon fix path/to/repo --out results/r   # test candidate fixes in Docker; write report and patch
```

`argon scan` on the sample service in this repository (live data, 2026-12-09):

```text
js-yaml@3.13.0 (direct, prod): 6 advisories, max HIGH
  ...
  fix in same major: 3.15.2 | lowest fix: 3.15.2 | latest 5.6.0 (fixes)
  reachability: vulnerable_call (checkout.js:5 load)
lodash@4.17.15 (direct, prod): 5 advisories, max HIGH
  ...
  fix in same major: 4.18.1 | lowest fix: 4.18.1 | latest 4.18.1 (fixes)
  reachability: not_imported
```

## How each part works

**Advisories** (`src/argon_crs/advisories.py`, `fixes.py`, `registry.py`, `kev.py`). OSV `querybatch` for every package and version in the lockfile, then the full record for each advisory. For each vulnerable package it also asks OSV for every advisory on the package, whatever versions they affect. A version counts as fixed only when none of those advisories affects it; prerelease and deprecated versions are skipped. Severity is the GitHub Advisory level when OSV has it (CVSS vectors are not scored). An advisory is flagged when one of its CVE aliases is in the CISA Known Exploited Vulnerabilities catalog. Snapshot mode reads frozen copies of all three sources from a folder, so results can be reproduced.

**Reachability** (`tools/reach/reach.mjs`, `src/argon_crs/reachability.py`). Finds `require`, `import`, dynamic `import()`, TypeScript `import x = require()`, destructuring and aliases, and calls or member references through those bindings, including methods called on a named export (`marked.parse`). The code is looked up under the name it imports, so npm aliases work. A package named in a `package.json` script counts as used. OSV npm records do not say which function is vulnerable, so `data/vulnerable_symbols.json` lists, for 65 advisories, the functions their text names (each entry has its source and a note). The result for a package is `not_imported`, `imported`, or `vulnerable_call`. Without a curated entry for every advisory on a package, the result is import-level only. Bindings are tracked per file without scope analysis; re-exports through other files and calls inside other packages are not followed. If any file fails to parse, removal and suppression are not offered. Suppression is also not offered when a use cannot be tied to a named function (a computed member such as `_[name]()`, calling the module itself when the advisories do not name that, or a script), or after removing the package broke the tests.

**Sandbox** (`src/argon_crs/sandbox.py`, `sandbox/Dockerfile`). Each candidate runs on a fresh copy of the repository in two containers from `node:22-slim` pinned by digest. The copy leaves out `.git`, `node_modules`, the repository's npm config files (`.npmrc`, `.yarnrc`) and symbolic links. Install: `npm install --package-lock-only --ignore-scripts`, then `npm ci --ignore-scripts`, with npm's user and global config pinned to empty, so no package or repository code runs. After the tests, `package.json` and `package-lock.json` must be byte-identical to what the install produced; if the tests changed them, the result is rejected. Test: `--network none`, read-only root filesystem, `--cap-drop ALL`, `no-new-privileges`, user 65534, CPU, memory, process and time limits. Packages that need install scripts (native addons) cannot be verified.

**Policy** (`src/argon_crs/policy/`, `features.py`, `env.py`). Choosing which action to test first is a one-step decision, so it is treated as a contextual bandit, not reinforcement learning. Features known before any test runs: maximum severity, number of advisories, reachability level, call sites, dev or prod, and per action the size of the version jump, whether the target is ESM-only, and whether its `engines.node` excludes the sandbox's Node 22.24.0. The learner is LinUCB with one linear model per action. Reward: -1 if install or tests fail; +1 for a fix that removes the advisories, minus 0.1 for a minor or 0.3 for a major upgrade and 0.01 per changed lockfile package; +1 for removing an unused dependency; +0.3 for suppressing an alert that is truly unreachable and -1 for suppressing one that is reachable. Baselines: random, always the lowest fixed version, always latest, and a hand-written rule (remove or suppress unused packages, else the smallest upgrade).

**Corpus** (`corpus/`). 150 small repositories generated from 32 hand-written scenarios that use real packages at real vulnerable versions (for example `js-yaml@3.13.0`, `marked@2.0.0`, `minimatch@3.0.4`). Each package is called through a vulnerable function, used only through safe functions, used through an API a later major removed, or declared and never imported. Splits: 84 training repositories, 36 held-out repositories with the same packages, and 30 held-out repositories whose 11 packages never appear in training. Whether an upgrade breaks a repository is measured by running its tests, never assumed. The repositories are synthetic; see [corpus/README.md](corpus/README.md).

On this corpus the reachability analysis matched ground truth: precision and recall 1.0 for `imported` (all 278 decisions) and for `vulnerable_call` (the 243 decisions on packages with curated function data), in `results/reachability.json`. That only shows it handles the four import styles the generator writes; real code will be harder. The corpus ground truth uses the same curated function lists as the analysis, so it cannot catch mistakes in those lists.

## Limitations

- Direct dependencies only. Vulnerable transitive dependencies are reported, not fixed.
- No code changes: a fix that needs an API migration is out of scope; such upgrades fail the tests and are not kept.
- Reachability is syntactic and per file, and function-level only where `data/vulnerable_symbols.json` has entries.
- The policy is trained and evaluated on synthetic repositories.
- The Linux permission handling for the sandbox copy is untested; development so far has been on Windows.
- Opening a pull request pushes a branch with `git push` and calls `gh pr create` in the target repository.

## Layout

```text
src/argon_crs/        scanner, reachability wrapper, actions, sandbox, pipeline, report, policies, env, evaluation, CLI
tools/reach/          Node helper that parses JS/TS with @babel/parser
sandbox/Dockerfile    test container image
corpus/               scenarios, generated repositories, ground truth, splits
data/                 curated vulnerable functions, frozen OSV/npm/KEV snapshot
acme-checkout-service/  small sample service used in tests (pins js-yaml 3.13.0 and lodash 4.17.15 on purpose)
docs/design.md        design and decisions
```

## Development

```bash
.venv/Scripts/python -m pytest -q        # Python tests; Docker tests skip when Docker is not running
(cd tools/reach && npm test)             # parser helper tests
```
