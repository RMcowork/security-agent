"""Passive and low-impact web checks, mapped to OWASP Top 10:2025.

passive mode: requests that look like ordinary browsing (home page, one 404, one
              OPTIONS, one TLS handshake, one http:// request, one Origin-header probe).
active mode:  additionally probes a short list of well-known sensitive paths (GET only).

No exploitation, no credential guessing, no fuzzing, no state-changing methods.
"""

from __future__ import annotations

import re
import secrets
import socket
import ssl
import time
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

from .findings import CheckRun, Finding, dedupe
from .net import BudgetExceeded, Fetcher, Response


_DEVTOOLS_HEADERS = "Browser dev tools > Network tab > click the page > read Response Headers."

# "Could happen" and "Verify" defaults per check. Verify steps are for a PERSON to run.
IMPACT = {
    "secagent.headers": "The browser applies fewer protections, so an injected script or a hostile page framing this site is more likely to succeed.",
    "secagent.banners": "Attackers can match the disclosed version against lists of known vulnerabilities.",
    "secagent.cookies": "A script injected into the page, someone on the network, or another website could use the session cookie.",
    "secagent.tls": "Visitors see warnings, or traffic could be read or altered on the network.",
    "secagent.https_redirect": "A visitor who types the plain http address can be intercepted before reaching HTTPS.",
    "secagent.cors": "Any website a signed-in visitor opens could read this site's responses as that visitor.",
    "secagent.methods": "Methods the app does not need widen the attack surface.",
    "secagent.error_handling": "Stack traces and file paths reveal internals that help an attacker plan the next step.",
    "secagent.page_integrity": "If the third-party host is compromised or the page is tampered with in transit, attacker code runs on your page.",
    "secagent.sensitive_paths": "Anyone on the internet can fetch this resource; it may hold secrets or source code.",
    "secagent.admin_links": "If the server relies on the link being hidden, anyone who reads the page source can open the admin function.",
}
VERIFY = {
    "secagent.headers": _DEVTOOLS_HEADERS,
    "secagent.banners": _DEVTOOLS_HEADERS,
    "secagent.cookies": "Dev tools > Application > Cookies: check the Secure, HttpOnly and SameSite columns.",
    "secagent.tls": "Click the padlock and read the certificate, or run testssl.sh against the host.",
    "secagent.https_redirect": "Run: curl -sI http://<host>/  and expect a 301/308 to https://.",
    "secagent.cors": "Run: curl -sI -H 'Origin: https://other.example' <url>  and read Access-Control-Allow-Origin.",
    "secagent.methods": "Run: curl -si -X OPTIONS <url>  and read the Allow header.",
    "secagent.error_handling": "Open a non-existent URL: expect a short message and a reference, not a trace.",
    "secagent.page_integrity": "View Source and search for <script and <link tags that point at other hosts.",
    "secagent.sensitive_paths": "Open the URL in a browser: expect 404 or a sign-in page.",
    "secagent.admin_links": "Open the path in a private window, signed out, then as a normal user: expect a refusal both times.",
}


@dataclass
class Ctx:
    f: Fetcher
    base: str  # scheme://host[:port]
    mode: str
    home: Response
    findings: list[Finding] = field(default_factory=list)

    def add(self, title, severity, owasp, cwe, evidence, rec, source, conf="confirmed", target=None):
        self.findings.append(Finding(
            title, severity, owasp, target or self.base, evidence, rec, source, cwe, conf,
            impact=IMPACT.get(source, ""), verify=VERIFY.get(source, ""),
        ))


# --------------------------------------------------------------------- headers
def check_headers(c: Ctx) -> None:
    r, src = c.home, "secagent.headers"
    ctype = (r.header("content-type") or "").lower()
    is_html = "text/html" in ctype
    https = c.base.startswith("https://")

    csp = r.header("content-security-policy")
    if is_html and not csp:
        c.add("Missing Content-Security-Policy header", "low", "A02", "CWE-693",
              "No Content-Security-Policy header on the home page.",
              "Define a CSP that restricts script-src, object-src and frame-ancestors.", src)
    elif csp and re.search(r"script-src[^;]*('unsafe-inline'|'unsafe-eval')", csp):
        c.add("Content-Security-Policy allows unsafe script execution", "low", "A02", "CWE-693",
              f"Content-Security-Policy: {csp}",
              "Remove 'unsafe-inline'/'unsafe-eval' from script-src; use nonces or hashes.", src)

    if https and not r.header("strict-transport-security"):
        c.add("Missing Strict-Transport-Security header", "low", "A04", "CWE-319",
              "HTTPS response without HSTS.",
              "Send Strict-Transport-Security: max-age=31536000; includeSubDomains.", src)

    if (r.header("x-content-type-options") or "").lower() != "nosniff":
        c.add("Missing X-Content-Type-Options: nosniff", "low", "A02", "CWE-693",
              "Header absent or not 'nosniff'.", "Send X-Content-Type-Options: nosniff.", src)

    if is_html and not (r.header("x-frame-options") or (csp and "frame-ancestors" in csp)):
        c.add("No clickjacking protection", "low", "A02", "CWE-1021",
              "Neither X-Frame-Options nor CSP frame-ancestors present.",
              "Send CSP frame-ancestors 'self' (or X-Frame-Options: SAMEORIGIN).", src)

    if is_html and not r.header("referrer-policy"):
        c.add("Missing Referrer-Policy header", "info", "A02", "CWE-200",
              "Referrer-Policy absent.", "Send Referrer-Policy: strict-origin-when-cross-origin.", src)

    if is_html and not r.header("permissions-policy"):
        c.add("Missing Permissions-Policy header", "info", "A02", "CWE-693",
              "Permissions-Policy absent.",
              "Send Permissions-Policy: geolocation=(), camera=(), microphone=() (adjust to the app).", src)


def check_banners(c: Ctx) -> None:
    src = "secagent.banners"
    for name in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
        val = c.home.header(name)
        if val and re.search(r"\d+\.\d+", val):
            c.add(f"Version disclosed in {name} header", "low", "A02", "CWE-200",
                  f"{name}: {val}",
                  "Remove version details from banners and verify the component is patched "
                  "(see A03 Software Supply Chain Failures).", src)


def check_cookies(c: Ctx) -> None:
    src = "secagent.cookies"
    https = c.base.startswith("https://")
    for raw in c.home.header_all("set-cookie"):
        name = raw.split("=", 1)[0].strip()
        attrs = raw.lower()
        sessionish = bool(re.search(r"sess|sid|token|auth|jwt|login", name, re.I))
        if https and "secure" not in attrs:
            c.add(f"Cookie '{name}' missing Secure flag", "medium" if sessionish else "low",
                  "A02", "CWE-614", f"Set-Cookie: {name}=<redacted>; ...",
                  "Set the Secure attribute on all cookies served over HTTPS.", src)
        if sessionish and "httponly" not in attrs:
            c.add(f"Session-like cookie '{name}' missing HttpOnly flag", "medium",
                  "A07", "CWE-1004", f"Set-Cookie: {name}=<redacted>; ...",
                  "Set HttpOnly so scripts cannot read session identifiers.", src)
        if "samesite" not in attrs:
            c.add(f"Cookie '{name}' missing SameSite attribute", "low", "A01", "CWE-1275",
                  f"Set-Cookie: {name}=<redacted>; ...",
                  "Set SameSite=Lax or Strict to reduce CSRF exposure.", src)


# ------------------------------------------------------------------------- TLS
def check_tls(c: Ctx) -> None:
    src = "secagent.tls"
    parts = urlsplit(c.base)
    host, port = parts.hostname, parts.port or 443
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
                version = tls.version()
    except ssl.SSLCertVerificationError as exc:
        c.add("TLS certificate failed validation", "high", "A04", "CWE-295",
              f"{exc.verify_message}", "Serve a valid, trusted certificate that matches the hostname.", src)
        return
    except (ssl.SSLError, OSError) as exc:
        c.add("TLS handshake failed", "medium", "A04", "CWE-326", f"{type(exc).__name__}: {exc}",
              "Confirm TLS 1.2+ is enabled with a valid certificate; run testssl.sh for detail.",
              src, conf="possible")
        return
    days = (ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) / 86400
    if days < 0:
        c.add("TLS certificate expired", "high", "A04", "CWE-298", f"notAfter={cert['notAfter']}",
              "Renew the certificate and automate renewal.", src)
    elif days < 21:
        c.add("TLS certificate expires soon", "low", "A04", "CWE-298",
              f"{days:.0f} days remaining (notAfter={cert['notAfter']})",
              "Renew the certificate and automate renewal.", src)
    if version in ("TLSv1", "TLSv1.1"):
        c.add("Legacy TLS version negotiated", "medium", "A04", "CWE-326", f"negotiated {version}",
              "Disable TLS 1.0/1.1; require TLS 1.2 or newer.", src)


def check_http_redirect(c: Ctx) -> None:
    src = "secagent.https_redirect"
    parts = urlsplit(c.base)
    http_url = f"http://{parts.hostname}/"
    r = c.f.request(http_url)
    if r.error:
        return  # port 80 closed is fine
    loc = r.header("location") or ""
    if r.status in (301, 302, 307, 308) and loc.lower().startswith("https://"):
        return
    c.add("HTTP does not redirect to HTTPS", "medium", "A04", "CWE-319",
          f"GET {http_url} -> {r.status} {loc}", "Redirect all HTTP traffic to HTTPS and enable HSTS.", src)


# ------------------------------------------------------------ access / CORS
def check_cors(c: Ctx) -> None:
    src = "secagent.cors"
    probe = "https://secagent-probe.invalid"
    r = c.f.request(c.base + "/", headers={"Origin": probe})
    acao = r.header("access-control-allow-origin")
    creds = (r.header("access-control-allow-credentials") or "").lower() == "true"
    if acao == probe:
        c.add("CORS reflects arbitrary Origin" + (" with credentials" if creds else ""),
              "high" if creds else "medium", "A01", "CWE-942",
              f"Origin: {probe} -> Access-Control-Allow-Origin: {acao}; credentials={creds}",
              "Use an explicit allowlist of trusted origins; never reflect Origin with credentials.", src)
    elif acao == "null" and creds:
        c.add("CORS allows 'null' origin with credentials", "high", "A01", "CWE-942",
              "Access-Control-Allow-Origin: null + Allow-Credentials: true",
              "Remove 'null' from the allowlist.", src)


def check_methods(c: Ctx) -> None:
    r = c.f.request(c.base + "/", method="OPTIONS")
    allow = (r.header("allow") or "").upper()
    risky = [m for m in ("TRACE", "PUT", "DELETE", "CONNECT") if m in allow]
    if risky:
        c.add("Risky HTTP methods advertised", "low", "A02", "CWE-749",
              f"Allow: {allow}", "Disable methods the application does not need.",
              "secagent.methods", conf="possible")


# ------------------------------------------------------------------- errors
_ERR_SIGS = [
    (r"Traceback \(most recent call last\)", "Python stack trace"),
    (r"at [\w$.]+\([\w]+\.java:\d+\)", "Java stack trace"),
    (r"System\.\w+Exception", ".NET exception"),
    (r"You're seeing this error because you have DEBUG = True", "Django debug page"),
    (r"Whitelabel Error Page", "Spring default error page"),
    (r"Werkzeug Debugger|werkzeug\.exceptions", "Werkzeug debugger"),
    (r"(ORA-\d{5}|SQLSTATE\[|You have an error in your SQL syntax|PG::\w+Error)", "Database error"),
    (r"(Fatal error|Warning|Notice): .+ in /[\w/.\-]+ on line \d+", "PHP error with file path"),
]


def check_error_handling(c: Ctx) -> None:
    src = "secagent.error_handling"
    for path in ("/secagent-" + secrets.token_hex(4), "/%ZZ"):
        r = c.f.request(c.base + path)
        for pattern, label in _ERR_SIGS:
            m = re.search(pattern, r.text)
            if m:
                c.add(f"Verbose error output ({label})", "medium", "A10", "CWE-209",
                      f"GET {path} -> {r.status}; matched: {m.group(0)[:120]}",
                      "Return generic error pages; log details server-side; disable debug mode.",
                      src, target=c.base + path)
                break


# ---------------------------------------------------------- integrity / mixed
_TAG = re.compile(r"<(script|link)\b[^>]*>", re.I)


def check_page_integrity(c: Ctx) -> None:
    src = "secagent.page_integrity"
    if "html" not in (c.home.header("content-type") or "").lower():
        return
    host = urlsplit(c.base).hostname
    for m in _TAG.finditer(c.home.text):
        tag = m.group(0)
        attr = re.search(r"""\b(?:src|href)\s*=\s*["']?(https?://[^"'\s>]+)""", tag, re.I)
        if not attr:
            continue
        if tag.lower().startswith("<link") and "stylesheet" not in tag.lower():
            continue
        url = attr.group(1)
        if c.base.startswith("https://") and url.lower().startswith("http://"):
            c.add("Mixed content: insecure subresource on HTTPS page",
                  "medium" if tag.lower().startswith("<script") else "low", "A04", "CWE-319",
                  tag[:200], "Load all subresources over HTTPS.", src, conf="likely")
        if urlsplit(url).hostname != host and "integrity=" not in tag.lower():
            c.add("Third-party resource without Subresource Integrity", "low", "A08", "CWE-829",
                  tag[:200], "Add integrity= and crossorigin= attributes or self-host the file.",
                  src, conf="likely")


# ------------------------------------------------------------- admin links
_ADMIN_SEGMENTS = {"admin", "administrator", "wp-admin", "adminer", "phpmyadmin", "backoffice",
                   "manage", "management", "superuser", "staff", "internal", "console", "debug",
                   "actuator"}
_HIDDEN_STYLE = re.compile(r"display\s*:\s*none|visibility\s*:\s*hidden", re.I)
_HIDDEN_CLASSES = {"hidden", "d-none", "is-hidden", "invisible"}
_VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source",
         "track", "wbr"}


class _LinkCollector(HTMLParser):
    """Collects link/form targets and whether the element or an ancestor hides them."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.stack: list[tuple[str, bool]] = []  # (tag, hidden here or above)
        self.links: list[tuple[str, bool]] = []  # (url, hidden)

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        hidden = (
            (self.stack[-1][1] if self.stack else False)
            or "hidden" in a
            or bool(_HIDDEN_STYLE.search(a.get("style", "")))
            or bool(_HIDDEN_CLASSES & set(a.get("class", "").lower().split()))
        )
        url = a.get("href") if tag in ("a", "area") else a.get("action") if tag == "form" else None
        if url:
            self.links.append((url.strip(), hidden))
        if tag not in _VOID:
            self.stack.append((tag, hidden))

    def handle_endtag(self, tag):
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i][0] == tag:
                del self.stack[i:]
                return


def find_admin_links(html: str, base: str) -> list[tuple[str, bool]]:
    """Same-host links to administrative-looking paths, as (path, hidden_in_browser)."""
    parser = _LinkCollector()
    parser.feed(html)
    host = urlsplit(base).hostname
    found: dict[str, bool] = {}
    for url, hidden in parser.links:
        try:
            parts = urlsplit(urljoin(base + "/", url))
            same_host = parts.hostname == host
        except ValueError:
            continue
        if parts.scheme not in ("http", "https") or not same_host:
            continue
        segments = {s.split(".")[0] for s in parts.path.lower().split("/") if s}
        if segments & _ADMIN_SEGMENTS:
            found[parts.path] = found.get(parts.path, False) or hidden
    return sorted(found.items())


def check_admin_links(c: Ctx) -> None:
    """Reads only the home page already fetched; the linked paths are never requested."""
    if "html" not in (c.home.header("content-type") or "").lower():
        return
    for path, hidden in find_admin_links(c.home.text, c.base)[:10]:
        title = (f"Admin link hidden only in the browser: {path}" if hidden
                 else f"Page links to an administrative path: {path}")
        c.add(title, "low" if hidden else "info", "A01", "CWE-425",
              f"Home page HTML links to {path}" + (" inside a hidden element." if hidden else "."),
              "Hiding or omitting a link protects nothing. Check on the server, on every request, "
              "that the caller is signed in and has the admin role.",
              "secagent.admin_links", conf="possible", target=c.base + path)


# ------------------------------------------------- sensitive paths (active)
_SENSITIVE = [
    ("/.git/HEAD", r"^ref: refs/", "Exposed .git repository", "high", "CWE-527"),
    ("/.env", r"(?m)^[A-Z][A-Z0-9_]{2,}=", "Exposed .env file", "high", "CWE-538"),
    ("/server-status", r"Apache Server Status", "Apache server-status exposed", "medium", "CWE-200"),
    ("/phpinfo.php", r"PHP Version", "phpinfo() page exposed", "medium", "CWE-200"),
    ("/actuator/env", r"propertySources|activeProfiles", "Spring Boot actuator env exposed", "high", "CWE-200"),
    ("/v3/api-docs", r'"openapi"\s*:', "OpenAPI document publicly exposed", "info", "CWE-200"),
    ("/openapi.json", r'"openapi"\s*:', "OpenAPI document publicly exposed", "info", "CWE-200"),
    ("/wp-json/wp/v2/users", r'"slug"\s*:', "WordPress user enumeration via REST API", "medium", "CWE-204"),
]


def check_sensitive_paths(c: Ctx) -> None:
    for path, sig, title, sev, cwe in _SENSITIVE:
        r = c.f.request(c.base + path)
        if r.status == 200 and re.search(sig, r.text):  # signature avoids SPA catch-all false positives
            c.add(title, sev, "A02", cwe, f"GET {path} -> 200 (signature matched)",
                  "Remove or restrict access to this resource.", "secagent.sensitive_paths",
                  target=c.base + path)


# ------------------------------------------------------------------ runner
# (name, function, categories, https_only, active_only)
CHECKS = [
    ("headers", check_headers, ["A02", "A04"], False, False),
    ("banners", check_banners, ["A02", "A03"], False, False),
    ("cookies", check_cookies, ["A01", "A02", "A07"], False, False),
    ("tls", check_tls, ["A04"], True, False),
    ("https_redirect", check_http_redirect, ["A04"], True, False),
    ("cors", check_cors, ["A01"], False, False),
    ("methods", check_methods, ["A02"], False, False),
    ("error_handling", check_error_handling, ["A10", "A02"], False, False),
    ("page_integrity", check_page_integrity, ["A08", "A04"], False, False),
    ("admin_links", check_admin_links, ["A01"], False, False),
    ("sensitive_paths", check_sensitive_paths, ["A02"], False, True),
]


def run(fetcher: Fetcher, base: str, mode: str) -> tuple[list[Finding], list[CheckRun]]:
    runs: list[CheckRun] = []
    home = fetcher.request(base + "/", follow=True)
    pre: list[Finding] = []
    if home.error and "CERTIFICATE_VERIFY_FAILED" in home.error:
        # Report the cert problem via check_tls, then continue unverified for the remaining checks.
        fetcher.disable_tls_verification()
        home = fetcher.request(base + "/", follow=True)
    if home.error:
        runs.append(CheckRun("connect", [], "error", home.error))
        return pre, runs

    ctx = Ctx(fetcher, base, mode, home)
    https = base.startswith("https://")
    for name, fn, cats, https_only, active_only in CHECKS:
        if https_only and not https:
            runs.append(CheckRun(name, cats, "skipped", "target is not https"))
            continue
        if active_only and mode != "active":
            runs.append(CheckRun(name, cats, "skipped", "requires scope mode 'active'"))
            continue
        try:
            fn(ctx)
            runs.append(CheckRun(name, cats, "ran"))
        except BudgetExceeded as exc:
            runs.append(CheckRun(name, cats, "error", str(exc)))
            break
        except Exception as exc:  # noqa: BLE001 - one broken check must not hide the others
            runs.append(CheckRun(name, cats, "error", f"{type(exc).__name__}: {exc}"))
    return dedupe(ctx.findings), runs
