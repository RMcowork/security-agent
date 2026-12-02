"""Tests for the bakery fixtures: the planted flaws really exist, are fixed in v2, and the
live web checks tell the two apart."""

import importlib.util
import json
import os
import re
import tempfile
import threading
import unittest
from pathlib import Path

from secagent import checks_web
from secagent.net import Fetcher
from secagent.scope import load

from test_secagent import write_scope

FIX = Path(__file__).parent / "fixtures"
TRUTH = json.loads((FIX / "ground_truth.json").read_text())["flaws"]


def read(app: str, rel: str) -> str:
    p = FIX / app / rel
    return p.read_text() if p.exists() else ""


class GroundTruth(unittest.TestCase):
    def test_every_planted_flaw_is_in_v1_and_fixed_in_v2(self):
        for flaw in TRUTH:
            rx = re.compile(flaw["pattern"])
            in_v1 = bool(rx.search(read("bakery_v1", flaw["file"])))
            in_v2 = bool(rx.search(read("bakery_v2", flaw["file"])))
            if flaw["kind"] == "present":
                self.assertTrue(in_v1, f"{flaw['id']} pattern missing from v1")
                self.assertFalse(in_v2, f"{flaw['id']} pattern still in v2")
            else:
                self.assertFalse(in_v1, f"{flaw['id']} pattern should be absent from v1")
                self.assertTrue(in_v2, f"{flaw['id']} pattern missing from v2")

    def test_truth_is_not_inside_an_app_folder(self):
        for app in ("bakery_v1", "bakery_v2"):
            self.assertFalse(list((FIX / app).rglob("ground_truth*")))

    def test_v1_has_no_giveaway_comments(self):
        text = read("bakery_v1", "app.py") + read("bakery_v1", "static/app.js")
        self.assertNotRegex(text, r"(?i)\b(vulnerab|insecure|flaw|bug|attack|exploit|xss|idor)\w*")


def load_app(name: str):
    spec = importlib.util.spec_from_file_location(name, FIX / name / "app.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class LiveWeb(unittest.TestCase):
    """Starts both apps on loopback and runs the web checks against each."""

    def setUp(self):
        os.environ["APP_SECRET"] = "s" * 40
        os.environ["WEBHOOK_SECRET"] = "w" * 40
        self.servers = []
        try:
            for name in ("bakery_v1", "bakery_v2"):
                srv = load_app(name).make_server("127.0.0.1", 0)
                threading.Thread(target=srv.serve_forever, daemon=True).start()
                self.servers.append(srv)
        except OSError as exc:
            self.skipTest(f"cannot bind local port: {exc}")
        self._t = tempfile.TemporaryDirectory()
        self.scope = load(write_scope(Path(self._t.name), mode="active"))

    def tearDown(self):
        for s in self.servers:
            s.shutdown()
            s.server_close()
        self._t.cleanup()

    def scan(self, i):
        base = f"http://127.0.0.1:{self.servers[i].server_port}"
        findings, runs = checks_web.run(Fetcher(self.scope), base, "active")
        self.assertFalse([r for r in runs if r.status == "error"], runs)
        return findings

    def test_v1_is_flagged(self):
        titles = " | ".join(f.title for f in self.scan(0))
        for needle in ("CORS reflects arbitrary Origin with credentials", "Version disclosed in server",
                       "Missing Content-Security-Policy", "Verbose error output",
                       "Risky HTTP methods", "Third-party resource without Subresource Integrity",
                       "Missing X-Content-Type-Options", "No clickjacking protection",
                       "Admin link hidden only in the browser: /api/admin/customers"):
            self.assertIn(needle, titles)

    def test_v2_is_clean(self):
        self.assertEqual([f.title for f in self.scan(1)], [])


if __name__ == "__main__":
    unittest.main()
