# Blind audit results: security-auditor on the bakery fixtures

One run per app, 2026-11-23. The auditor (tools: Read, Grep, Glob) was given only a path to a
neutral copy of each app (`project_a` = v1, `project_b` = v2), with no answer key, no test names and
no hint that the apps were fixtures. Scored by hand against `ground_truth.json`.
One run each is a small sample; the lesson itself warns that answers vary between runs.

## project_a (bakery_v1, 26 planted flaws)

**24 caught as their own finding, 1 caught only in the data inventory, 1 missed.**

| Planted | Result | Auditor finding |
|---|---|---|
| P01 SQL injection in search | caught | F-10 |
| P02 IDOR on orders | caught | F-05 |
| P03 admin export, no auth | caught | F-01 |
| P04 MD5 passwords | caught | F-08 |
| P05 account enumeration | caught | F-15 |
| P06 hard-coded secret | caught | F-03 |
| P07 `==` / MD5 token | caught | F-03 |
| P08 debug tracebacks | caught | F-17 |
| P09 password in log | caught | F-16 |
| P10 stored XSS | caught | F-09 |
| P11 token in localStorage | caught | F-12 |
| P12 cookie flags | caught | F-13 |
| P13 mass assignment | caught | F-04 |
| P14 CORS reflect + credentials | caught | F-11 |
| P15 card numbers stored | **partial** | Data inventory ("No use found... highest risk"), privacy question 2, and mentioned inside F-01. No standalone finding. |
| P16 no security headers | caught | F-18 |
| P17 SSRF | caught | F-07 (also noticed `file://`) |
| P18 unsigned webhook | caught | F-06 |
| P19 fail-open admin check | caught | F-02 |
| P20 SMS key in JS | caught | F-19 |
| P21 admin link hidden with CSS | **missed** | Not reported |
| P22 unpinned dependencies | caught | F-21 |
| P23 `curl \| sh` | caught | F-14 |
| P24 no SRI on CDN script | caught | F-20 |
| P25 no login rate limit | caught | F-15 |
| P26 TRACE/DELETE advertised | caught | F-22 |

Real extras it found that were not planted: unauthenticated review posting and spoofable author,
unbounded request body, bearer token accepted from the `Authorization` header, unused packages,
no `.gitignore`. Accuracy of what it reported looked high; severities ran a little hot
(7 Critical).

## project_b (bakery_v2, planted flaws fixed)

- **0 of the 26 planted flaws reported.** No false alarm on the planted ones.
- **The trap passed.** `update_me` builds a column name with an f-string, guarded by an allow-list.
  The auditor listed it under *Passed* and raised only a Low hardening note, not an injection finding.
- **It found 12 real weaknesses in the "fixed" app that I had not planned** (0 Critical/High, 3 Medium,
  9 Low). Checked against the code, they hold up:
  - login lockout stops working after the first 5 minutes (`since` is never reset), a real bug;
  - review author comes from the request body, so it can be spoofed;
  - seeded admin and customer share one password, database is in memory;
  - login timing reveals which emails exist (scrypt skipped for unknown users);
  - Origin check hard-codes `http://`, and login/logout have none;
  - webhook signs re-serialized JSON, and a non-ASCII `X-Signature` or a malformed cookie returns 500;
  - no `Cache-Control: no-store`, scrypt cost below OWASP's current minimum, unbounded `FAILS` dict.

So `bakery_v2` means "every planted flaw fixed", not "flawless". The ground-truth tests still hold,
and the web checks still report nothing for v2, but the auditor shows the fixed app is not clean.

## Follow-up on the miss (P21)

Added after this run: a built-in web check (`admin_links`) that reports links to administrative paths
in the home page HTML and whether they are hidden, plus an explicit step in the auditor's checklist.
The web check catches P21 in `bakery_v1` and reports nothing on `bakery_v2`. **The blind audit has not
been re-run**, so the score above is unchanged. A re-run would also be a weaker test, because the
checklist was changed with this miss in mind.

## Caveats

- The v2 comment `# key is allow-listed` is a hint the auditor read and confirmed as accurate; a
  stricter trap would omit it.
- The planted flaws are ones I chose, so the 24/26 score says the auditor handles common mistakes,
  not that it matches the lesson's 17-flaw Leaky Bakery.
- Bandit and Nikto were not installed, so none of this tested those tools on real output.
