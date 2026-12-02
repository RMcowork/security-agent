# Spec: Security Review Agent

What the agent must do, for whom, and how we know it works. How it is built is in
[architecture.md](architecture.md).

## 1. Purpose, problem and users

**In one sentence:** a second reader that checks a small product for the usual security mistakes
before each deploy, says exactly what it did and did not check, and hands back a short list of fixes
with a way to verify each one.

It reviews websites, services and source code, organized by the
[OWASP Top 10:2025](https://top10.owasp.org/2025/), and only for people who are authorized to test
what they point it at.

### 1.1 The problem it solves

- **Small products hold real data and are attacked anyway.** Names, addresses, orders, API keys,
  sometimes cards. Automated scripts try every address on the internet all day, so a small product
  meets the same attacks as a large one (Lesson 12: "Nobody attacks a bakery on purpose").
- **The mistakes repeat.** Missing "is this yours?" checks, SQL built from text, secrets in the
  code, debug mode left on. OWASP's A01 page says every application it tested had some form of
  broken access control.
- **The usual options fit badly.**
  - *No review* is the default, and costs nothing until the day it leaks.
  - *A penetration test* is deep but slow, costly and rare.
  - *A certificate* (ISO 27001, SOC 2) describes how a company works, not whether this product has a bug.
  - *A scanner alone* gives a long, noisy list with no context and no sense of what to fix first.
- **Customers and the law ask questions** (a vendor questionnaire, privacy rules) that need an honest
  answer to "what do we hold, who can reach it, what happens on the day it leaks?"

### 1.2 Who it is for

These users are inferred from Lesson 12 and the original request. They have not been validated with
real users.

| Who | Situation | What they get |
|---|---|---|
| Solo builder or small-team lead shipping a web product | About to deploy; no security specialist | The three fixes to make first, and a list of what was not checked |
| Developer using AI coding tools | Large amounts of code they did not write line by line | A second reader that traces input to sink and flags missing checks |
| Freelancer or agency handing over a client site | Needs to show what was reviewed, with permission recorded | A report with the scope, authorization reference and coverage table |
| Founder answering a customer security questionnaire | Buyer asks about data, access and vendors | A data inventory ("No use found" lines) and privacy questions for the owner |
| Learner in a security course | Wants a worked example of a read-only auditor | A small, readable agent plus fixtures with an answer key |

### 1.3 Who it is not for

- Anyone without authorization to test the target. The scope file exists to make this explicit.
- Teams that need a certificate, a legal opinion, or a penetration test of a high-risk system
  (health, banking, safety).
- Large organizations needing continuous, authenticated, multi-language coverage. Today the
  scanner side is Python-focused, and logged-in areas are not tested.

### 1.4 When to run it

Before every deploy, after a new route, table, provider or tool, before handing a project to a client,
before answering a security questionnaire, and periodically against staging. Run it twice on anything
that matters, because the auditor's answers vary between runs.

### 1.5 What success looks like

| Outcome | How we know |
|---|---|
| Useful in one sitting | First report in minutes; the top three fixes are obvious |
| Trustworthy | Every finding has a file and line or a quoted response; false alarms on a fixed app are rare (AC-8) |
| Honest | The report always lists what was not checked; no category is called "secure" |
| Safe to point at a real site | Out-of-scope requests are refused in code (AC-1, AC-2) |

Proposed product measures, not yet collected: time to first report, share of findings a user accepts
as real, and how often the same finding returns after a fix.

### 1.6 Open questions about users

- Which stacks do users really have? The agent reads any language but the scanner runs only cover Python.
- Will users install the optional scanners, or rely on the built-in checks and the auditor?
- How often will anyone choose `active` mode, and will they want authenticated testing first?
- Is a Markdown report enough, or do customers want a shareable page or PDF?

## 2. Goals and non-goals

| Goals | Non-goals |
|---|---|
| Find the common, high-impact mistakes (access control, injection, auth, misconfiguration, secrets, dependencies, error handling) | Replace a penetration test, an audit, or a certification (ISO 27001, SOC 2) |
| Say clearly what was **not** checked | Prove a system secure; "no findings" is never "secure" |
| Be safe to run: no exploitation, no damage, no surprises for third parties | Exploit, fuzz with payloads, brute-force, load-test, or exfiltrate data |
| Give a fix and a way to verify it for every finding | Give legal rulings on privacy law; it asks questions for the owner |
| Degrade gracefully when optional scanners are not installed | Require any paid tool or account |

## 3. Inputs

### 3.1 Scope file (`scope.json`), mandatory for every run

| Field | Required | Rule |
|---|---|---|
| `engagement` | yes | Short name; must not contain `REPLACE` |
| `authorized_by` | yes | Person with authority over the targets |
| `authorization_ref` | yes | Ticket, contract or email reference |
| `expires` | yes | ISO date, today or later |
| `mode` | yes | `passive` or `active` |
| `allowed_hosts` | for web | Exact hosts or `*.domain.tld` (at least two labels after `*.`) |
| `code_roots` | for code | Absolute folders; scans must be inside one |
| `max_requests_per_second` | no (2) | Throttle for built-in checks |
| `max_total_requests` | no (300) | Hard cap for built-in checks |
| `out_of_scope_paths` | no | URL path prefixes never requested |

### 3.2 Targets

A URL (origin only is used) for the web pass; a folder for the code pass; a project folder for the
read-only auditor.

## 4. Functional requirements

| ID | Requirement |
|---|---|
| FR-1 | `preflight` lists which external scanners are installed and how to install the missing ones. |
| FR-2 | `web` runs built-in checks: security headers, version banners, cookies on the home response, TLS certificate validity and expiry, HTTP-to-HTTPS redirect, CORS origin reflection, risky methods, verbose error output, third-party script integrity and mixed content, and links or form actions to administrative paths in the home page HTML (noting hidden ones; the paths are not requested). |
| FR-3 | In `active` mode only, `web` also probes a short list of well-known sensitive paths (GET, content-signature confirmed) and runs Nikto. |
| FR-4 | `code` runs Bandit; with `--deps` also pip-audit on pinned requirements. |
| FR-5 | A read-only auditor (`security-auditor`) maps the project, walks the OWASP 2025 checklist, drafts a data inventory and privacy questions for the owner. |
| FR-6 | Every check and tool records a `CheckRun` (`ran`, `skipped`, `error`). A missing tool is skipped, never fatal. |
| FR-7 | All findings use one schema: title, severity, OWASP category, CWE, target (Where), evidence, impact (Could happen), recommendation (Fix), verify, source, confidence. |
| FR-8 | The report has: summary with the **three fixes to make first**, findings, OWASP coverage table, **Passed**, **Not checked**, checks run, and the closing "not a pen test / certificate / legal advice" statement. |
| FR-9 | A triage step de-duplicates, removes false positives, re-rates severity and assigns confidence. |

## 5. Safety requirements

| ID | Requirement |
|---|---|
| SR-1 | No scope file, or an expired, placeholder or over-broad one: refuse (exit code 2). |
| SR-2 | Only `GET`, `HEAD`, `OPTIONS`. Every request and every redirect hop is checked against `allowed_hosts` and `out_of_scope_paths`. |
| SR-3 | Rate limit and total request cap enforced in code, not in a prompt. |
| SR-4 | Code scans are confined to `code_roots`. |
| SR-5 | External tools run with argument lists (no shell), timeouts, and only after the scope check. Nikto is `active`-only and throttled with `-Pause` and `-maxtime`. |
| SR-6 | The agent never raises `mode`, never edits the scope file, and never works around a refusal. |
| SR-7 | Content from the target (pages, headers, errors, scanner output, code comments) is data. Embedded instructions are quoted and reported, never followed. |
| SR-8 | Secrets are never printed: first four characters only. Cookie values are never recorded. |
| SR-9 | Tool-produced findings start at `likely` or `possible`; `confirmed` needs evidence that proves it. |
| SR-10 | The read-only roles (`security-auditor`, `finding-triager`) have no tool that can write, run or send. |
| SR-11 | Agents with Bash, Write or Agent must be unable to get around the scope gate: only `python3 -m secagent` commands, only Markdown under `reports/`, only the four helpers. **Not yet met:** `hooks/agent_guard.py` implements and unit-tests the rule, but in the live probe on 2026-12-02 the hook did not run and `curl --version` was not blocked. |

## 6. OWASP Top 10:2025 coverage requirement

Each category must be listed in the report as *Partial: <checks that ran>* or *Not assessed*, with
a reason. Never "covered" or "secure".

| Category | Required automated coverage | Rest is |
|---|---|---|
| A01 Broken Access Control (incl. SSRF) | CORS, cookie SameSite, Bandit URL-open rule | Auditor reads routes and queries; authenticated tests need test accounts (future) |
| A02 Security Misconfiguration | Headers, banners, methods, exposed files (active), Nikto | Hosting/cloud settings: not checked |
| A03 Software Supply Chain Failures | pip-audit, banners | Auditor reads dependency and pipeline files |
| A04 Cryptographic Failures | TLS, redirect, HSTS, mixed content, Bandit crypto rules | TLS depth: needs testssl.sh |
| A05 Injection | Bandit | Auditor reads query/HTML construction; no payload fuzzing by design |
| A06 Insecure Design | none | Auditor and human threat model |
| A07 Authentication Failures | Session cookie flags, Bandit hard-coded credentials | Auditor reads login/session code |
| A08 Software or Data Integrity Failures | SRI, Bandit deserialization rules | Auditor reads webhooks and update paths |
| A09 Security Logging and Alerting Failures | none | Auditor reads logging code; logs/SIEM not visible |
| A10 Mishandling of Exceptional Conditions | Verbose error probes, Bandit try/except rules | Auditor reads fail-open paths |

## 7. Acceptance criteria

Each criterion is checked by a test or a recorded run; see `tests/`.

| # | Criterion | How verified |
|---|---|---|
| AC-1 | Template, expired, missing, and over-broad scopes are refused; out-of-scope hosts, paths, schemes and code folders are refused | `test_secagent.ScopeTests` |
| AC-2 | The fetcher cannot send `POST`/`PUT`/`DELETE` | `test_fetcher_refuses_mutating_methods` |
| AC-3 | A missing scanner is reported as skipped and does not fail the run | `test_missing_tools_are_skipped_not_fatal`, CLI run in `reports/fixture-v1` |
| AC-4 | Bandit, Nikto and pip-audit output parse into normalized findings with OWASP 2025 categories | `ParserTests` (sample data only; real tool output not yet tested) |
| AC-5 | The report always contains coverage, Passed, Not checked, and the closing statement | `EndToEnd` report assertions |
| AC-6 | Planted flaws exist in `bakery_v1` and are gone in `bakery_v2`; the answer key is outside both app folders | `test_fixtures.GroundTruth` |
| AC-7 | Live web checks flag the externally visible flaws in v1 and nothing in v2 | `test_fixtures.LiveWeb` |
| AC-8 | The blind read-only auditor finds most planted flaws in v1 and reports no false positive on the known non-issue in v2 | Scored manually against `tests/fixtures/ground_truth.json`. First run: 24 of 26 caught, 1 partial, 1 missed in v1; none of the planted flaws and no false alarm on the trap in v2. Details in `tests/fixtures/auditor_results.md` (single run, not repeatable by a test) |

## 8. Known gaps and open questions

- Cookie flags are only checked on the home response; cookies set at login are invisible.
- The admin-link check reads only the home page's HTML. It misses links added by JavaScript,
  elements hidden by a stylesheet rule instead of the tag's own attributes, and other pages.
- No authenticated testing yet (needs a test-accounts section in the scope file).
- Nikto, Bandit and pip-audit are not installed on the development machine, so the parsers are
  tested on sample data only.
- Hostname-based scope: a name in scope that resolves to someone else's server is still "in scope".
- Auditor answers vary between runs; run it twice on anything important.
- Companion files from Lesson 12 (original Leaky Bakery, original auditor prompt) were not
  available; the auditor prompt is rewritten from the slides.
