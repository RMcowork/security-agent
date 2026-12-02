"""OWASP Top 10:2025 categories (https://top10.owasp.org/2025/)."""

from __future__ import annotations

OWASP_2025 = {
    "A01": "Broken Access Control",  # includes SSRF (CWE-918) since 2025
    "A02": "Security Misconfiguration",
    "A03": "Software Supply Chain Failures",
    "A04": "Cryptographic Failures",
    "A05": "Injection",
    "A06": "Insecure Design",
    "A07": "Authentication Failures",
    "A08": "Software or Data Integrity Failures",
    "A09": "Security Logging and Alerting Failures",
    "A10": "Mishandling of Exceptional Conditions",
}

# Categories that cannot be judged from the outside by automated checks.
# The report always lists them as "needs manual review" rather than "clean".
MANUAL_ONLY = {
    "A06": "Insecure design needs threat modelling and business-logic review.",
    "A09": "Logging and alerting can only be assessed with access to the target's logs/SIEM.",
}


# Invisible from outside or from code alone. Listed in every report so silence never reads as a pass.
NOT_CHECKED_ALWAYS = [
    "Hosting and cloud settings (firewalls, storage permissions, who holds admin access)",
    "Backups, and whether a restore has ever been tested",
    "Git history (leaked keys); run gitleaks or TruffleHog",
    "Who can read the logs, and how long they are kept",
    "Production database roles and row-level security",
    "Anything behind a login (needs dedicated test accounts)",
    "Business logic and design flaws (A06)",
    "Legal compliance of personal-data handling (questions for the owner, not rulings)",
]


def label(cat: str | None) -> str:
    if not cat or cat not in OWASP_2025:
        return "Unmapped"
    return f"{cat}:2025 {OWASP_2025[cat]}"
