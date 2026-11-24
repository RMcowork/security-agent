"""Persist results and render the Markdown report.

Every check ends in one of three exits: a finding, passed, or not checked.
Silence is never a pass, so the report always lists what was not checked.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from .findings import SEVERITIES, CheckRun, Finding, dedupe, sort_key
from .owasp import MANUAL_ONLY, NOT_CHECKED_ALWAYS, OWASP_2025, label

CLOSING = ("*This is a second reader on a change, not a proof. It is an automated, scope-limited "
           "review: not a penetration test, not a certificate, and not legal advice. Its answers "
           "can vary between runs, so run it twice on anything that matters.*")


def save_results(out: Path, kind: str, meta: dict, findings: list[Finding], runs: list[CheckRun]) -> Path:
    out.mkdir(parents=True, exist_ok=True)
    path = out / f"results-{kind}.json"
    path.write_text(json.dumps({
        "meta": {**meta, "kind": kind, "finished": datetime.now(timezone.utc).isoformat()},
        "runs": [r.to_dict() for r in runs],
        "findings": [f.to_dict() for f in findings],
    }, indent=2))
    return path


def _load(out: Path) -> tuple[list[dict], list[CheckRun], list[Finding]]:
    metas, runs, findings = [], [], []
    for p in sorted(out.glob("results-*.json")):
        d = json.loads(p.read_text())
        metas.append(d["meta"])
        runs += [CheckRun(**r) for r in d["runs"]]
        findings += [Finding(**f) for f in d["findings"]]
    return metas, runs, dedupe(findings)


def _has_findings(run: CheckRun, findings: list[Finding]) -> bool:
    return any(f.source in (run.name, f"secagent.{run.name}") for f in findings)


def build_report(out: Path) -> Path:
    metas, runs, findings = _load(out)
    findings.sort(key=sort_key)
    lines: list[str] = ["# Security Review Report", ""]
    if metas:
        sc = metas[0].get("scope", {})
        lines += [
            f"- **Engagement:** {sc.get('engagement', '?')}",
            f"- **Authorized by:** {sc.get('authorized_by', '?')} (ref: {sc.get('authorization_ref', '?')})",
            f"- **Mode:** {sc.get('mode', '?')}   **Scope expires:** {sc.get('expires', '?')}",
            f"- **Targets:** {', '.join(m.get('target', '?') for m in metas)}",
            f"- **Generated:** {datetime.now(timezone.utc):%Y-%m-%d %H:%M UTC}",
            "",
        ]

    # ---- summary + the three fixes to make first
    counts = {s: sum(1 for f in findings if f.severity == s) for s in SEVERITIES}
    lines += ["## Summary", "", "| " + " | ".join(s.title() for s in SEVERITIES) + " |",
              "|" + "---|" * len(SEVERITIES),
              "| " + " | ".join(str(counts[s]) for s in SEVERITIES) + " |", ""]
    top = [f for f in findings if f.severity != "info"][:3]
    if top:
        lines += ["**Fix these three first:**", ""]
        lines += [f"{i}. `{f.id}` [{f.severity.upper()}] {f.title}: {f.recommendation}"
                  for i, f in enumerate(top, 1)]
        lines.append("")
    lines += ["> Findings with confidence `likely` or `possible` come from automated tools and are "
              "**unverified** until a person reproduces them.", ""]

    # ---- findings in the six-line format
    lines += ["## Findings", ""]
    if not findings:
        lines += ["No findings were produced by the checks that ran.", ""]
    for f in findings:
        lines += [
            f"### {f.id} · {f.severity.upper()} · {f.title}", "",
            f"- **Where:** `{f.target}`",
            "- **Evidence:**", "", "```text", f.evidence, "```", "",
            f"- **Could happen:** {f.impact or 'Not assessed for this check.'}",
            f"- **Fix:** {f.recommendation}",
            f"- **Verify (a person does this):** {f.verify or 'Re-run the check after the fix.'}",
            f"- **Category:** {label(f.owasp)} · {f.cwe or 'no CWE'} · source: {f.source} · "
            f"confidence: {f.confidence}", "",
        ]

    # ---- OWASP coverage
    lines += ["## OWASP Top 10:2025 coverage", "",
              "| Category | Automated coverage | Findings |", "|---|---|---|"]
    for cat, name in OWASP_2025.items():
        ran = sorted({r.name for r in runs if cat in r.categories and r.status == "ran"})
        n = sum(1 for f in findings if f.owasp == cat)
        if ran:
            cov = "Partial: " + ", ".join(ran)
        elif cat in MANUAL_ONLY:
            cov = "Not assessed. " + MANUAL_ONLY[cat]
        else:
            cov = "Not assessed (no check ran for this category)"
        lines.append(f"| {cat} {name} | {cov} | {n} |")
    lines += ["", "No findings in a category means *nothing was detected by these checks*, not that the "
              "category is secure.", ""]

    # ---- the three exits: finding (above), passed, not checked
    passed = [r for r in runs if r.status == "ran" and not _has_findings(r, findings)]
    lines += ["## Passed (check ran, nothing detected)", ""]
    lines += [f"- {r.name} ({', '.join(r.categories)})" for r in passed] or ["- None"]
    lines += ["", "## Not checked", ""]
    for r in runs:
        if r.status != "ran":
            lines.append(f"- **{r.name}** ({r.status}): {r.detail or 'no detail'}")
    lines += [f"- {item}" for item in NOT_CHECKED_ALWAYS]
    lines.append("")

    lines += ["## Checks and tools run", "", "| Check | Categories | Status | Detail |", "|---|---|---|---|"]
    for r in runs:
        lines.append(f"| {r.name} | {', '.join(r.categories)} | {r.status} | {r.detail} |")
    lines += ["", "---", "", CLOSING, ""]

    path = out / "report.md"
    path.write_text("\n".join(lines))
    return path
