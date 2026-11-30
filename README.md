# Argon CRS

A hackathon prototype from October 2026. It walks one known-vulnerable dependency through a fixed remediation flow: flag it, check whether the code imports it, apply the upgrade, run the unit tests, and open a pull request. The repository also holds a small benchmark that compares four language models on JavaScript security questions.

This is a demo, not a general-purpose scanner. Most of the pipeline is hardcoded to the sample service in this repository. The section [What is hardcoded](#what-is-hardcoded) lists exactly what.

## What the demo does

`crs-agent-backend/agent-server.js` is an Express server. A scan (`POST /api/run-scan`) runs four steps in order, inside one request handler:

1. **Scout.** Reads `package.json` and the `.js` files of the target folder. It reports two advisories, both written into the code:
   - `js-yaml@3.13.0`: code injection through `yaml.load()` ([GHSA-8j8c-7jfh-h6hx](https://github.com/advisories/GHSA-8j8c-7jfh-h6hx), fixed in 3.13.1)
   - `lodash@4.17.15`: prototype pollution ([CVE-2020-8203](https://github.com/advisories/GHSA-p6mc-m468-83gw), fixed in 4.17.19)
2. **Triage.** Searches each source line for `require('js-yaml')`, `yaml.load(` and `require('lodash')`. In the sample service, `js-yaml` is imported and called in `checkout.js`; `lodash` is declared but never imported, so its alert is treated as noise.
3. **Surgeon.** Rewrites `package.json` to set `js-yaml` to `^4.1.0`. In version 4, `yaml.load()` is safe by default, so `checkout.js` needs no code change.
4. **Verifier.** Runs `npm install` and `npm test` in the target folder with the patched `package.json`, records whether the tests pass, then restores the original file.

After a scan, the server can also:

- open a pull request with the patched `package.json` through the `gh` CLI (`POST /api/create-pr`);
- ask Gemini or OpenAI for a short written summary of the result, if an API key is set;
- email a report through Gmail SMTP or FormSubmit (`POST /api/send-report-email`);
- repeat the scan every 15 minutes while the server is running.

`public-dashboard.html` is served at `/`. It shows the target files, the four steps, the diff, the test output and the score table.

### The score table

Each scan updates a small table in `rl-memory.json`. For every pattern it stores a value `Q` and moves it toward the latest reward:

```text
Q <- Q + 0.25 * (reward - Q)
```

The reward is `+1.0` if the tests pass after the upgrade and `-1.0` if they fail, plus `+0.5` when `lodash` is found unimported. This is a running average of fixed rewards. The table never chooses between actions, so it is not a trained policy. The "confidence" figure on the dashboard depends only on how many scans have run.

## What is hardcoded

- **The two advisories.** `npm audit --json` is run, but its output is not used. The scan queries no advisory feed (CISA KEV, GitHub Advisory Database or NVD).
- **The reachability check.** It is a string match on three patterns, not a parse of the syntax tree.
- **The patch.** It is always `js-yaml` to `^4.1.0`.
- **Four extra rows in the score table** about `vercel/next.js`. They come from the one-off scan described below and receive the same fixed rewards on every run.

The four "agents" are four blocks of ordinary code. A language model is used only for the optional summary text.

## Model benchmark

`eval-benchmark.js` and `eval-gemini-argon.js` ask four models six hand-written questions (taint analysis, semver breakage, prototype-chain behaviour and similar) and score each JSON answer against a fixed answer key, 36 checks in total. One run, on 2026-10-26, is recorded in `eval-results.json`:

| Model | Checks passed |
| --- | --- |
| `gpt-4o-mini` | 19 / 36 |
| `gemini-3.8-flash` | 32 / 36 |
| `gemini-4-argon` | 33 / 36 |
| `gpt-6-astra` | 36 / 36 |

Six questions and a single run are too few to rank the models. Read the table as a record of one run.

## One-off scan of vercel/next.js

`scan-turbopack.js` reads dependency manifests from a local checkout of `vercel/next.js` (expected at `../../oss-targets/vercel-turbopack`, not included here) and looks the versions up in the [OSV.dev](https://osv.dev) API. It marks a package as reachable when its name appears in the source tree, when it is a production dependency of `packages/next`, or when it is on a short list of bundled packages.

The saved output, `turbopack-scan-results.json`, records 523 dependencies checked and 49 with advisories, 13 of them marked reachable. Those labels come from name matching and were not reviewed by hand.

`patch-and-verify-turbopack.js` writes version bumps for some of them into `turbopack-security-fix.patch`. Nothing was submitted to the upstream project; the only pull request is on a personal fork.

## Repository layout

```text
acme-checkout-service/        Sample service the demo scans
  package.json                Pins js-yaml@3.13.0 and lodash@4.17.15 on purpose
  checkout.js                 Calls yaml.load() on its input
  test.js                     Two test cases, run by `npm test`
crs-agent-backend/
  agent-server.js             Express server: scan, score table, pull requests, email, schedule
  public-dashboard.html       Dashboard served at /
  rl-memory.json              Score table and the last 20 scans
  eval-benchmark.js           Model benchmark (OpenAI models)
  eval-gemini-argon.js        Model benchmark (Gemini models)
  eval-results.json           Recorded benchmark run
  scan-turbopack.js           One-off scan of a vercel/next.js checkout
  patch-and-verify-turbopack.js
  turbopack-scan-results.json
Dockerfile                    Container image for the server
```

On `main`, `acme-checkout-service/package.json` stays on the vulnerable versions so the demo can be repeated.

## Run it locally

Requires Node.js 20 or later. Pull requests also need the `gh` CLI, signed in.

```bash
cd crs-agent-backend
cp .env.example .env    # optional: add OPENAI_API_KEY or GEMINI_API_KEY for the summary text
npm install
npm start
```

Open <http://localhost:4000>. To trigger a scan from a second terminal:

```bash
npm run scan
```

## Known issues

- **Wrong advisory ID.** The code, the dashboard and the titles of the pull requests it opened call the `js-yaml` flaw `CVE-2019-10766`. That ID belongs to an unrelated product. The correct advisory is GHSA-8j8c-7jfh-h6hx, which has no CVE.
- **No authentication.** Every endpoint is open, including the ones that save API keys to `.env`, run `npm` in a folder named in the request, open pull requests and send email. Run it on your own machine only, and do not expose it to the internet.
- **No real sandbox.** The patch is tested in place in the target folder and then reverted.
- **Duplicate pull requests.** The demo opened the same pull request many times against this repository.
