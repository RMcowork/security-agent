# Security Review Agent

A second reader that checks a small product for the usual security mistakes before a deploy. It
reviews code and live sites you are authorized to test, organized by the
[OWASP Top 10:2025](https://top10.owasp.org/2025/), and writes one report that says what to fix
first and what it did **not** check.

It is not a penetration test, a certificate or legal advice, and "no findings" does not mean secure.

> **Known gap: the scope gate can be bypassed by the agents.** The `secagent` harness refuses
> anything outside `scope.json`, but three agents also have a shell. A guard hook meant to limit
> them to `secagent` commands is included, and **it did not run when tried**. Until you have checked
> that it works (see [Agent guard](architecture.md#agent-guard-hooksagent_guardpy)), watch what the
> agents run, or run `secagent` yourself.

## What it does

| Part | What happens |
|---|---|
| Scope file | Records who authorized the test, until when, and which hosts and folders. The harness refuses to run without it. |
| Web checks | Read-only requests (GET, HEAD, OPTIONS), rate limited: headers, TLS, cookies, CORS, error pages, admin links and more |
| Code checks | Bandit and pip-audit when installed; Nikto for live sites in `active` mode |
| Read-only auditor | A Claude Code subagent that can only read: walks an OWASP checklist, drafts a data inventory and privacy questions |
| Report | Three fixes first, each finding with where, evidence, impact, fix and verify, then Passed and Not checked |

## Quick start

Needs Python 3.9 or newer. The built-in web checks use only the standard library.

```bash
cp scope.example.json scope.json
```

Fill in every `REPLACE` field in `scope.json`, then:

```bash
python3 -m secagent preflight
```

```bash
python3 -m secagent web --scope scope.json --target https://staging.yourdomain.tld --out reports/first
```

```bash
python3 -m secagent code --scope scope.json --path /path/to/your/repo --out reports/first
```

The report is written to `reports/first/report.md`.

`preflight` shows which optional scanners (Bandit, pip-audit, Nikto) are missing and how to install
them. A missing scanner is listed in the report as skipped.

In Claude Code, started in this folder, ask for the `security-reviewer` agent.

## Layout

| Path | Contents |
|---|---|
| [`spec.md`](spec.md) | Problem, users, requirements, acceptance criteria, known gaps |
| [`architecture.md`](architecture.md) | Agents and their tools, harness modules, decisions, trust boundaries, test strategy |
| [`docs/infographic.html`](docs/infographic.html) | One-page picture of the agent (download and open in a browser) |
| `.claude/agents/` | `security-reviewer`, `web-recon-scanner`, `code-auditor`, `security-auditor`, `finding-triager` |
| `secagent/` | The scope-gated harness |
| `hooks/` | Guard hook for the agents (see the known gap above) |
| `tests/` | Tests, two small test apps and the [blind-audit results](tests/fixtures/auditor_results.md) |

> `tests/fixtures/bakery_v1` is **deliberately vulnerable**, with fake keys and test card numbers.
> Run it on your own computer only. Never deploy it.

## Tests

```bash
PYTHONPATH=.:tests python3 -m unittest discover -s tests
```

The live tests start the test apps on `127.0.0.1` and are skipped if a local port cannot be opened.

## How well it works so far

In one blind run on the vulnerable test app, the read-only auditor found 24 of 26 planted flaws as
findings, caught one more only in its data inventory, and missed one (a CSS-hidden admin link, now
also covered by a web check). The flaws were chosen by the author of the agent, and Bandit, Nikto and
pip-audit have only been tested on sample output. Details are in
[the results](tests/fixtures/auditor_results.md).

## Background

The auditor's rules and report format follow AiDO's "Security and Privacy" lesson (Lesson 12). The
slides are third-party material and are not part of this repository.
