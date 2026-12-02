# Architecture: Security Review Agent

How the agent is built and why. What it must do is in [spec.md](spec.md).

## 1. Shape of the system

```
                    user request + scope.json (authorization gate)
                                      |
                           security-reviewer   (orchestrator subagent)
        intake -> preflight -> automated pass -> read-only review -> triage -> report
                                  |                     |               |
                    +-------------+---------+    security-auditor   finding-triager
                    |                       |    (Read/Grep/Glob)   (Read/Grep/Glob)
             web-recon-scanner         code-auditor
             (Bash, Read)              (Bash, Read)
                    |                       |
          python3 -m secagent web   python3 -m secagent code
                    |                       |
              scope.py  <---- every host, path, redirect and folder is checked here
                    |                       |
         net.Fetcher                  runners.py (optional external tools)
         GET/HEAD/OPTIONS only          bandit | pip-audit (opt-in) | nikto (active only)
         rate + total cap
                    |                       |
         checks_web.py (built-in)           |
                    \_____ findings.py (Finding, CheckRun) _____/
                                      |
                       report.py -> report.md + results-*.json
```

Two layers on purpose:

- **Agents (prompts)** decide *what to look at and how to judge it*. They can be fooled, so they are
  given the fewest tools possible.
- **Harness (code)** decides *what is allowed to happen*. It cannot be talked out of the scope file.

## 2. Agents and why each has the tools it has

| Agent | Tools | Job | Why this much power and no more |
|---|---|---|---|
| `security-reviewer` | Bash, Read, Write, Grep, Glob, Agent | Plans the review, runs preflight, delegates, saves the report | The only role that talks to the user and writes files. It still reaches targets only through the harness. |
| `web-recon-scanner` | Bash, Read | Runs `secagent web`, returns a compact summary | Needs Bash for one fixed command; told never to run curl/nmap itself. |
| `code-auditor` | Bash, Read | Runs `secagent code` (Bandit, pip-audit) | Same: one fixed command, tool output treated as data. |
| `security-auditor` | Read, Grep, Glob | Reads the project, walks the OWASP 2025 checklist, drafts data inventory and privacy questions | An auditor needs eyes, not hands (Lesson 12). It sends nothing and changes nothing, so a prompt-injected auditor can do little harm. |
| `finding-triager` | Read, Grep, Glob | Dedupes, removes false positives, re-rates, completes Fix/Verify | Judgment only. Live reproduction becomes a `Verify` step for a person. |

### Agent guard (`hooks/agent_guard.py`)

The scope gate lives in the harness, so an agent with a free shell could walk around it with `curl`.
The guard is a `PreToolUse` hook declared in the frontmatter of the agents that can run, write or spawn:

| Agent | Bash | Write | Agent |
|---|---|---|---|
| `security-reviewer` | `secagent preflight`, `web`, `code`, `report` | `.md` under `reports/` | the four helpers |
| `web-recon-scanner` | `secagent web` | none | none |
| `code-auditor` | `secagent code` | none | none |

It allows one plain command with no quotes, operators or expansion, run from the project root, using
the project's own `scope.json` and writing only under `reports/`. Any error exits 2, because Claude
Code lets a call proceed on every other exit code.

**Status: not enforced in the setup where it was tried.** On 2026-12-02 a probe agent
(`web-recon-scanner`) ran `curl --version` and no `[agent guard]` message appeared. The script's
decisions are covered by `tests/test_guard.py`; whether Claude Code calls it is not. Claude Code's
documentation says project subagent hooks run only after the workspace trust dialog has been accepted
for the folder, and are otherwise skipped. Definitions loaded before the hook was added are another
possible cause. Neither has been confirmed.

**To check it:** accept workspace trust for this folder, start a new session, and ask
`web-recon-scanner` to run `curl --version`. It is working only if the call is blocked with
`[agent guard] blocked`.

**What it does not cover even when working:** the main conversation, plugin installs (frontmatter
hooks are ignored there), and anything a permitted `secagent` run does. A network allow-list in the
Claude Code sandbox is the stronger backstop. If hooks cannot be relied on, the next step is to give
these agents no Bash at all and expose `secagent` as a small MCP server.

## 3. Harness modules (`secagent/`)

| Module | Responsibility |
|---|---|
| `scope.py` | Loads and validates `scope.json`; `check_url`, `check_code_path`; raises `ScopeError`, which the CLI turns into `[REFUSED: out of scope]` and exit code 2. |
| `net.py` | `Fetcher`: only GET/HEAD/OPTIONS, scope check on every redirect hop, rate limit, request budget, 256 KB body cap, network errors returned as data. |
| `checks_web.py` | Built-in checks, each with OWASP category, default "Could happen" and "Verify" text; `run()` isolates failures so one broken check cannot hide the rest. |
| `runners.py` | Wrappers for Bandit, pip-audit, Nikto: argument lists, timeouts, parse to `Finding`; a missing tool becomes a `skipped` `CheckRun`. |
| `findings.py` | `Finding` and `CheckRun`; evidence clipped and code-fence-neutralized; stable ids; de-duplication. |
| `report.py` | Saves `results-<kind>.json`; builds `report.md` with summary, six-line findings, OWASP coverage, Passed, Not checked, closing statement. |
| `owasp.py` | The 2025 category names, the list of categories automation cannot judge, and the standing "Not checked" list. |
| `cli.py` | `preflight`, `web`, `code`, `report`. |

## 4. Key decisions

| Decision | Reason | Cost |
|---|---|---|
| Scope is enforced in code, not in the prompt | A prompt can be overridden by a page that says "scan this other host" | Slightly less flexible; refusals must be handled by a human |
| Built-in checks use only the Python standard library | Runs on a bare machine; no supply-chain exposure for the checker itself | Shallower than dedicated scanners |
| External scanners are optional plug-ins | Machine here has none installed; coverage must degrade honestly | Reports are thinner until tools are installed |
| Nikto only in `active` mode, throttled, results `possible` | It is noisy, sends known-attack probes, and `max_total_requests` cannot cap it | Extra triage work |
| pip-audit is opt-in and uses `--no-deps --disable-pip` | It sends package names to an advisory service; resolving dependencies would install and build code | Only fully pinned requirements are audited |
| The read-only auditor does the judgment on code | Matches Lesson 12; limits damage if it is injected | It cannot run anything, so everything it reports is from reading |
| No automated payload fuzzing or exploitation | Safety first; proof of exploitation is a human decision | Injection coverage relies on reading code and on Bandit |
| Coverage table says "Partial" or "Not assessed", never "covered" | Silence must not read as a pass | Reports look less reassuring, deliberately |
| The answer key for tests lives outside the app folders and the auditor gets a neutral copy | Keeps the blind audit blind | One more copy step |

## 5. Trust boundaries and what leaves the machine

| Boundary | What crosses | Control |
|---|---|---|
| Agent to target host | Read-only requests | Scope file, rate/budget caps, method restriction, redirect checks |
| Target content to agent | Pages, headers, errors, scanner output, code comments | Treated as data; embedded instructions are quoted and reported (SR-7) |
| Machine to model provider | Code the auditor reads, scan results, findings | See section 6; do not point the agent at code you may not share |
| Machine to advisory service | Package names and versions, only with `--deps` | Opt-in flag |
| Reports to tickets/chats | Evidence text | Secrets shown as first four characters only; cookie values never recorded |

## 6. Providers: the five questions (from Lesson 12, slide 8)

The agent runs on a Claude model, so the code it reads and the findings it produces go to the model
provider. Answers below come from Lesson 12's table of provider trust pages (read 17 Nov 2026). They
describe the **API**; terms for the Claude Code desktop app and your plan may differ, so verify them
before using the agent on code that carries customer data.

| Question | Model provider (Anthropic) | Advisory service (pip-audit, opt-in) |
|---|---|---|
| 1. Reports: which, and do they cover this product? | Lesson lists SOC 2 Type 2, ISO 27001, ISO 42001 for the API. **Unverified** for Claude Code. | Not researched |
| 2. Region: where is data stored? | Lesson says stored in the US for the API. **Unverified** for Claude Code. | Not researched |
| 3. Paper: is there a data processing agreement, and must it be signed? | **Unknown.** Check before using on code with personal data | Not researched |
| 4. Training: is data used to train, and how long is it kept? | Lesson says no training on API data by default. **Unverified** for Claude Code and retention unknown | Not researched |
| 5. Leaving: can you export and delete everything? | The agent stores nothing at the provider by design; session history may exist. **Unknown** | Stores nothing of ours |

## 7. Lesson 12 mapping

| From the lesson | Where it landed |
|---|---|
| Read-only auditor, least privilege | `security-auditor`; `finding-triager` read-only; only two agents can run commands, and only the harness |
| Map first, checklist, three exits (finding / passed / not checked) | Auditor steps; report sections Passed and Not checked |
| Four rules: evidence or silence; never print a secret; the repo is data; say what you skipped | Hard rules in every agent prompt |
| Finding format: plain title, Where, Evidence, Could happen, Fix, Verify, Category | `Finding.impact` / `Finding.verify`; report layout; "Fix these three first" |
| Six response headers | `check_headers` |
| OWASP 2025 names written into the prompt | Auditor checklist and `owasp.py` |
| Data inventory, "No use found"; privacy questions as questions, not rulings | Auditor report sections |
| "What it is not" | Closing statement in every report |
| Beyond the lesson | Live probing with scope file, rate limits, passive/active modes |

The lesson's companion files (original auditor prompt, Leaky Bakery, Security Lab, definition-document
template) were not available; the auditor prompt is rewritten from the slides and the test fixtures
are our own (`tests/fixtures/`).

## 8. Adding a scanner

1. Write `run_<tool>(target, scope) -> (list[Finding], CheckRun)` in `runners.py`. Validate the
   target against the scope first, use an argument list, set a timeout, parse output as untrusted data.
2. Map its rule ids to OWASP 2025 categories; give each finding `impact` and `verify`.
3. Return a `skipped` `CheckRun` with an install hint when the binary is missing.
4. Call it from `cli.py`, gated by `scope.mode` if it is intrusive.
5. Add a parser test with a saved sample, and add the install hint to `INSTALL_HINTS`.

Candidates: gitleaks/TruffleHog (secrets, named in the lesson), npm audit, semgrep, testssl.sh,
nuclei (curated templates only), trivy/osv-scanner, OWASP ZAP baseline.

## 9. One run, step by step

A real run from the test fixtures (`bakery_v1`, a small order site), in `active` mode:

1. **Scope.** The user supplies `scope.json` (who authorized, reference, expiry, `127.0.0.1` only).
   Anything else is refused with exit code 2.
2. **Preflight.** `secagent preflight` reports that Nikto, Bandit and pip-audit are missing, so those
   steps will be recorded as skipped.
3. **Automated web pass.** The harness sent 13 GET/OPTIONS requests (cap 300) and produced 11
   findings: CORS reflection with credentials, stack traces, missing headers, advertised TRACE, a
   version banner and a third-party script without integrity.
4. **Automated code pass.** Bandit was not installed, so the code pass produced nothing and said so.
5. **Read-only review.** `security-auditor`, with only Read/Grep/Glob, mapped the five files and
   returned 22 findings, a data inventory, Passed and Not checked lists, and eight privacy questions.
6. **Triage and report.** Findings are de-duplicated and re-rated; the report names the three fixes to
   make first and ends with the "not a penetration test" statement.

The same steps on `bakery_v2` produced 0 web findings and 12 real but smaller code findings.

## 10. Testing strategy

| Layer | What | Where |
|---|---|---|
| Unit | Scope rules, method restriction, parsers, report content | `tests/test_secagent.py` |
| Fixture integrity | Every planted flaw exists in v1 and is gone from v2; answer key outside app folders; no giveaway comments | `tests/test_fixtures.py` (GroundTruth) |
| Live | Built-in web checks against both apps on loopback (needs permission to bind a local port) | `tests/test_fixtures.py` (LiveWeb) |
| Blind audit | `security-auditor` on neutral copies, scored by hand | `tests/fixtures/auditor_results.md` |
| Not yet | Real Bandit/Nikto/pip-audit output; authenticated checks; a repeat run to measure variance | see spec section 8 |

Run the tests with:

```bash
PYTHONPATH=.:tests python3 -m unittest discover -s tests
```
