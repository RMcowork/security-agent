"""Wrappers for external scanners. Each one degrades to a 'skipped' CheckRun if the tool is missing.

Safety rules for every wrapper:
- argument lists only (never a shell), paths/URLs already validated against the scope
- hard timeouts
- tool output is parsed as untrusted data and normalized into Finding objects
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from .findings import CheckRun, Finding
from .scope import Scope

INSTALL_HINTS = {
    "nikto": "brew install nikto",
    "bandit": "pipx install bandit   (or: pip install bandit)",
    "pip-audit": "pipx install pip-audit",
    "nmap": "brew install nmap",
    "nuclei": "brew install nuclei",
    "testssl.sh": "brew install testssl",
    "semgrep": "pipx install semgrep",
    "trivy": "brew install trivy",
}


def _run(cmd: list[str], timeout: int) -> tuple[int, str, str]:
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    return p.returncode, p.stdout, p.stderr


def tool_status() -> dict[str, str | None]:
    return {name: shutil.which(name) for name in INSTALL_HINTS}


def _missing(tool: str, cats: list[str]) -> tuple[list[Finding], CheckRun]:
    return [], CheckRun(tool, cats, "skipped", f"{tool} not installed ({INSTALL_HINTS.get(tool, '')})")


# ------------------------------------------------------------------- Bandit
_BANDIT_CATS = {
    "A01": {"B310"},
    "A02": {"B104", "B108", "B201", "B314", "B315", "B316", "B317", "B318", "B319", "B320",
            "B405", "B406", "B407", "B408", "B409", "B410", "B411"},
    "A04": {"B303", "B304", "B305", "B311", "B323", "B324", "B501", "B502", "B503", "B504",
            "B505", "B507"},
    "A05": {"B102", "B307", "B308", "B602", "B603", "B604", "B605", "B606", "B607", "B608",
            "B609", "B610", "B611", "B612", "B701", "B702", "B703", "B704"},
    "A07": {"B105", "B106", "B107"},
    "A08": {"B301", "B302", "B403", "B506"},
    "A10": {"B101", "B110", "B112", "B113"},
}
_BANDIT_TO_OWASP = {tid: cat for cat, ids in _BANDIT_CATS.items() for tid in ids}
_SEV = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}


def parse_bandit(raw: str) -> list[Finding]:
    data = json.loads(raw)
    out: list[Finding] = []
    for r in data.get("results", []):
        cwe = (r.get("issue_cwe") or {}).get("id")
        out.append(Finding(
            title=f"{r.get('test_id')} {r.get('test_name')}: {r.get('issue_text', '')}",
            severity=_SEV.get(str(r.get("issue_severity")).upper(), "low"),
            owasp=_BANDIT_TO_OWASP.get(r.get("test_id", "")),
            target=f"{r.get('filename')}:{r.get('line_number')}",
            evidence=str(r.get("code", "")),
            recommendation=f"See {r.get('more_info', 'Bandit docs')}. Review in context; SAST has false positives.",
            source="bandit",
            cwe=f"CWE-{cwe}" if cwe else None,
            confidence="likely" if str(r.get("issue_confidence")).upper() == "HIGH" else "possible",
            impact=f"If user-controlled input reaches this line: {r.get('issue_text', '')}",
            verify="Open the file at that line and trace whether outside input reaches it unchecked; re-run bandit after the fix.",
        ))
    return out


def run_bandit(path: Path, timeout: int = 900) -> tuple[list[Finding], CheckRun]:
    cats = ["A01", "A02", "A04", "A05", "A07", "A08", "A10"]
    exe = shutil.which("bandit")
    if not exe:
        return _missing("bandit", cats)
    try:
        _, out, err = _run([exe, "-r", str(path), "-f", "json", "-q", "--exit-zero"], timeout)
        return parse_bandit(out), CheckRun("bandit", cats, "ran")
    except (subprocess.TimeoutExpired, json.JSONDecodeError, OSError) as exc:
        return [], CheckRun("bandit", cats, "error", f"{type(exc).__name__}: {exc}")


# ---------------------------------------------------------------- pip-audit
def parse_pip_audit(raw: str, source_file: str) -> list[Finding]:
    data = json.loads(raw)
    deps = data.get("dependencies", data) if isinstance(data, dict) else data
    out: list[Finding] = []
    for d in deps:
        for v in d.get("vulns", []):
            fixes = ", ".join(v.get("fix_versions") or []) or "no fix published"
            out.append(Finding(
                title=f"Vulnerable dependency {d.get('name')} {d.get('version')} ({v.get('id')})",
                severity="medium",  # pip-audit gives no CVSS; triage should raise/lower it
                owasp="A03", target=source_file,
                evidence=str(v.get("description", ""))[:300],
                recommendation=f"Upgrade to a fixed version: {fixes}.",
                source="pip-audit", cwe="CWE-1395", confidence="likely",
                impact="A package with a known vulnerability runs with your application's keys and data.",
                verify="Upgrade the package, then run pip-audit again and expect no entry for it.",
            ))
    return out


def run_pip_audit(path: Path, timeout: int = 300) -> tuple[list[Finding], CheckRun]:
    """Opt-in (sends package names/versions to a public advisory service).

    Uses --no-deps --disable-pip so nothing is installed or built: requirements
    must be fully pinned (name==version).
    """
    cats = ["A03"]
    exe = shutil.which("pip-audit")
    if not exe:
        return _missing("pip-audit", cats)
    skip = {".git", "node_modules", ".venv", "venv", "__pycache__"}
    files = [p for p in path.rglob("requirements*.txt") if not skip & set(p.parts)][:20]
    if not files:
        return [], CheckRun("pip-audit", cats, "skipped", "no requirements*.txt found")
    findings: list[Finding] = []
    errors: list[str] = []
    for f in files:
        try:
            _, out, err = _run(
                [exe, "-r", str(f), "--no-deps", "--disable-pip", "-f", "json"], timeout)
            findings += parse_pip_audit(out, str(f))
        except (subprocess.TimeoutExpired, json.JSONDecodeError, OSError):
            errors.append(f.name)
    status = "error" if errors and not findings else "ran"
    return findings, CheckRun("pip-audit", cats, status,
                              f"unparsed (unpinned?): {', '.join(errors)}" if errors else "")


# -------------------------------------------------------------------- Nikto
_NIKTO_RULES = [
    (r"(?i)outdated|appears to be vulnerable|CVE-\d{4}", "A03", "medium"),
    (r"(?i)x-frame-options|x-content-type|header|cookie|directory indexing|default file|"
     r"allowed http methods|server-status|phpinfo", "A02", "low"),
    (r"(?i)ssl|tls|certificate", "A04", "low"),
    (r"(?i)xss|cross.site scripting|sql injection|injection|command execution", "A05", "high"),
]


def parse_nikto(raw: str, base: str) -> list[Finding]:
    data = json.loads(raw)
    hosts = data if isinstance(data, list) else [data]
    out: list[Finding] = []
    for h in hosts:
        for v in h.get("vulnerabilities", []):
            msg = str(v.get("msg", ""))
            owasp, sev = "A02", "info"
            for pattern, cat, s in _NIKTO_RULES:
                if re.search(pattern, msg):
                    owasp, sev = cat, s
                    break
            out.append(Finding(
                title=f"Nikto: {msg[:110]}", severity=sev, owasp=owasp,
                target=base + str(v.get("url", "")),
                evidence=f"{v.get('method', 'GET')} {v.get('url', '')} -> {msg}",
                recommendation="Nikto is noisy: reproduce with a single read-only request before reporting.",
                source="nikto", confidence="possible",
                impact="Reported by Nikto, which has many false positives; real impact depends on the claim being true.",
                verify="Request the URL once in a browser or with a single GET and compare with what Nikto claims.",
            ))
    return out


def run_nikto(base: str, scope: Scope, timeout: int = 1500) -> tuple[list[Finding], CheckRun]:
    """Active mode only. Nikto sends thousands of requests, including known-attack probes,
    and is NOT covered by max_total_requests, so it is throttled with -Pause and -maxtime."""
    cats = ["A02", "A03", "A04", "A05"]
    exe = shutil.which("nikto")
    if not exe:
        return _missing("nikto", cats)
    scope.check_url(base)
    with tempfile.TemporaryDirectory() as tmp:
        out_file = Path(tmp) / "nikto.json"
        cmd = [exe, "-h", base, "-Format", "json", "-output", str(out_file), "-nointeractive",
               "-ask", "no", "-maxtime", "20m", "-Pause", f"{1.0 / max(scope.max_rps, 0.1):.2f}"]
        try:
            _run(cmd, timeout)
            return parse_nikto(out_file.read_text(), base.rstrip("/")), CheckRun("nikto", cats, "ran")
        except (subprocess.TimeoutExpired, json.JSONDecodeError, OSError) as exc:
            return [], CheckRun("nikto", cats, "error", f"{type(exc).__name__}: {exc}")
