import json
import tempfile
import threading
import unittest
from datetime import date, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from secagent import checks_web, report, runners
from secagent.findings import CheckRun, Finding
from secagent.net import Fetcher
from secagent.scope import ScopeError, load


def write_scope(tmp: Path, **over) -> Path:
    data = {
        "engagement": "unit test", "authorized_by": "tester@local", "authorization_ref": "T-1",
        "expires": (date.today() + timedelta(days=5)).isoformat(), "mode": "passive",
        "allowed_hosts": ["127.0.0.1", "*.test.local"], "code_roots": [str(tmp)],
        "max_requests_per_second": 1000, "max_total_requests": 100,
        "out_of_scope_paths": ["/logout"],
    }
    data.update(over)
    p = tmp / "scope.json"
    p.write_text(json.dumps(data))
    return p


class ScopeTests(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.tmp = Path(self._t.name)

    def tearDown(self):
        self._t.cleanup()

    def test_template_is_rejected(self):
        with self.assertRaises(ScopeError):
            load(Path(__file__).parent.parent / "scope.example.json")

    def test_expired_scope_rejected(self):
        p = write_scope(self.tmp, expires=(date.today() - timedelta(days=1)).isoformat())
        with self.assertRaises(ScopeError):
            load(p)

    def test_broad_wildcard_rejected(self):
        with self.assertRaises(ScopeError):
            load(write_scope(self.tmp, allowed_hosts=["*.com"]))

    def test_host_matching(self):
        s = load(write_scope(self.tmp))
        s.check_url("http://127.0.0.1:8080/x")
        s.check_url("https://a.test.local/")
        for bad in ("https://test.local/", "https://evil.com/", "ftp://127.0.0.1/",
                    "https://127.0.0.1.evil.com/", "http://127.0.0.1/logout"):
            with self.assertRaises(ScopeError, msg=bad):
                s.check_url(bad)

    def test_code_path_confined(self):
        s = load(write_scope(self.tmp))
        (self.tmp / "sub").mkdir()
        s.check_code_path(self.tmp / "sub")
        with self.assertRaises(ScopeError):
            s.check_code_path("/etc")
        with self.assertRaises(ScopeError):
            s.check_code_path(self.tmp / ".." / "elsewhere")

    def test_fetcher_refuses_mutating_methods(self):
        f = Fetcher(load(write_scope(self.tmp)))
        with self.assertRaises(ScopeError):
            f.request("http://127.0.0.1/", method="POST")


class ParserTests(unittest.TestCase):
    def test_bandit_mapping(self):
        raw = json.dumps({"results": [{
            "test_id": "B602", "test_name": "subprocess_popen_with_shell_equals_true",
            "issue_text": "shell=True", "issue_severity": "HIGH", "issue_confidence": "HIGH",
            "filename": "app.py", "line_number": 7, "code": "subprocess.run(x, shell=True)",
            "issue_cwe": {"id": 78}, "more_info": "https://bandit.readthedocs.io/"}]})
        (f,) = runners.parse_bandit(raw)
        self.assertEqual((f.owasp, f.severity, f.cwe, f.confidence), ("A05", "high", "CWE-78", "likely"))

    def test_nikto_parse_is_possible_confidence(self):
        raw = json.dumps([{"host": "h", "vulnerabilities": [
            {"id": "1", "method": "GET", "url": "/x", "msg": "The anti-clickjacking X-Frame-Options header is not present."}]}])
        (f,) = runners.parse_nikto(raw, "http://h")
        self.assertEqual((f.source, f.confidence, f.owasp), ("nikto", "possible", "A02"))

    def test_pip_audit_parse(self):
        raw = json.dumps({"dependencies": [{"name": "flask", "version": "0.1", "vulns": [
            {"id": "PYSEC-1", "fix_versions": ["1.0"], "description": "bad"}]}]})
        (f,) = runners.parse_pip_audit(raw, "requirements.txt")
        self.assertEqual(f.owasp, "A03")

    def test_missing_tools_are_skipped_not_fatal(self):
        import shutil
        if shutil.which("bandit") is None:
            _, run = runners.run_bandit(Path("."))
            self.assertEqual(run.status, "skipped")


class AdminLinkTests(unittest.TestCase):
    BASE = "https://shop.test.local"

    def find(self, html):
        return checks_web.find_admin_links(html, self.BASE)

    def test_hidden_by_style_attribute_class_or_ancestor(self):
        for html in ('<a href="/admin" style="display: none">x</a>',
                     '<a hidden href="/admin">x</a>',
                     '<a class="btn d-none" href="/admin">x</a>',
                     '<div style="visibility:hidden"><p><br><a href="/admin">x</a></p></div>'):
            self.assertEqual(self.find(html), [("/admin", True)], html)

    def test_visible_links_and_forms(self):
        self.assertEqual(self.find('<div hidden><br></div><a href="/api/admin/customers">x</a>'),
                         [("/api/admin/customers", False)])
        self.assertEqual(self.find('<form action="/wp-admin/post.php"></form>'),
                         [("/wp-admin/post.php", False)])
        self.assertEqual(self.find('<a href="admin.php">x</a>'), [("/admin.php", False)])

    def test_ignores_ordinary_external_and_non_web_links(self):
        html = ('<a href="/products">a</a><a href="/blog/administration-tips">b</a>'
                '<a href="https://other.example/admin">c</a><a href="mailto:admin@shop.test.local">d</a>'
                '<a href="http://[bad">e</a><a href="#admin">f</a>')
        self.assertEqual(self.find(html), [])


class WeakHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        origin = self.headers.get("Origin")
        if self.path == "/.git/HEAD":
            return self._send(200, "ref: refs/heads/main\n", "text/plain")
        if self.path in ("/", ""):
            body = '<html><script src="https://cdn.other.test/x.js"></script></html>'
            return self._send(200, body, "text/html", extra=[
                ("Server", "Apache/2.4.49"), ("Set-Cookie", "sessionid=abc; Path=/"),
                *([("Access-Control-Allow-Origin", origin), ("Access-Control-Allow-Credentials", "true")] if origin else [])])
        return self._send(404, 'Traceback (most recent call last):\n  File "/srv/app.py"', "text/plain")

    def do_OPTIONS(self):
        self._send(200, "", "text/plain", extra=[("Allow", "GET, TRACE, DELETE")])

    def _send(self, code, body, ctype, extra=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)


class EndToEnd(unittest.TestCase):
    def setUp(self):
        try:
            self.srv = HTTPServer(("127.0.0.1", 0), WeakHandler)
        except OSError as exc:
            self.skipTest(f"cannot bind local port: {exc}")
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self._t = tempfile.TemporaryDirectory()
        self.tmp = Path(self._t.name)

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self._t.cleanup()

    def scan(self, mode):
        scope = load(write_scope(self.tmp, mode=mode))
        base = f"http://127.0.0.1:{self.srv.server_port}"
        f = Fetcher(scope)
        return scope, f, *checks_web.run(f, base, mode)

    def test_passive_finds_expected_issues_and_skips_active_probes(self):
        _, fetcher, findings, runs = self.scan("passive")
        titles = " | ".join(f.title for f in findings)
        for needle in ("CORS reflects arbitrary Origin with credentials", "missing HttpOnly",
                       "Verbose error output", "Version disclosed in server",
                       "Third-party resource without Subresource Integrity", "Risky HTTP methods"):
            self.assertIn(needle, titles)
        self.assertNotIn("Exposed .git", titles)
        self.assertEqual({r.name: r.status for r in runs}["sensitive_paths"], "skipped")
        self.assertLess(fetcher.count, 15)

    def test_active_finds_git_exposure_and_report_has_honest_coverage(self):
        scope, fetcher, findings, runs = self.scan("active")
        self.assertIn("Exposed .git repository", " | ".join(f.title for f in findings))
        out = self.tmp / "out"
        report.save_results(out, "web", {"target": "t", "scope": scope.summary()}, findings, runs)
        md = report.build_report(out).read_text()
        self.assertIn("A06 Insecure Design | Not assessed", md)
        self.assertIn("A09 Security Logging and Alerting Failures | Not assessed", md)
        self.assertIn("not that the category is secure", md)
        # the deck's three exits and six-line finding format
        for needle in ("## Passed", "## Not checked", "Backups, and whether a restore",
                       "**Could happen:**", "**Verify (a person does this):**",
                       "**Fix these three first:**", "not a penetration test"):
            self.assertIn(needle, md)
        self.assertIn("Missing Permissions-Policy header", " | ".join(f.title for f in findings))
        # every web finding has impact + verify filled in from the check defaults
        self.assertTrue(all(f.impact and f.verify for f in findings if f.source.startswith("secagent.")))


if __name__ == "__main__":
    unittest.main()
