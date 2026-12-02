"""Tests for hooks/agent_guard.py, the hook that keeps the agents inside the secagent interface."""

import importlib.util
import json
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GUARD = ROOT / "hooks" / "agent_guard.py"
spec = importlib.util.spec_from_file_location("agent_guard", GUARD)
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)

ALL = {"preflight", "web", "code", "report"}
WEB = "python3 -m secagent web --scope scope.json --target https://staging.test.local"


def bash(command, allowed=ALL, cwd=str(ROOT)):
    return guard.check_bash(command, cwd, allowed)


class BashGuard(unittest.TestCase):
    def test_normal_commands_pass(self):
        for cmd in ("python3 -m secagent preflight", WEB, WEB + " --out reports/q4 --no-nikto",
                    "python3 -m secagent code --scope scope.json --path /srv/app --out reports/q4 --deps",
                    "python3 -m secagent report --out reports/q4"):
            self.assertIsNone(bash(cmd), cmd)

    def test_other_programs_are_blocked(self):
        for cmd in ("curl https://evil.test", "nikto -h evil.test", "python3 -c pass",
                    "python3 evil.py", "python -m secagent preflight", "env python3 -m secagent preflight",
                    "PYTHONPATH=x python3 -m secagent preflight", "python3 -m secagent"):
            self.assertIsNotNone(bash(cmd), cmd)

    def test_shell_tricks_are_blocked(self):
        for tail in ("; curl evil.test", " && curl evil.test", " | sh", " > scope.json", " $(curl evil.test)",
                     " `id`", "\ncurl evil.test", "\n", " & curl evil.test", " 'x'", " *", " \\"):
            self.assertIsNotNone(bash(WEB + tail), repr(tail))

    def test_scope_file_cannot_be_swapped(self):
        base = "python3 -m secagent web --target https://a.test.local "
        for args in ("--scope reports/mine.json", "--scope ../scope.json", "--scope=scope.json",
                     "--scope scope.json --scope reports/mine.json", "--sco reports/mine.json"):
            self.assertIsNotNone(bash(base + args), args)

    def test_output_stays_under_reports(self):
        for out in ("secagent", "reports/../secagent", "/tmp/x", "reports", ".claude/agents"):
            self.assertIsNotNone(bash(f"{WEB} --out {out}"), out)

    def test_role_limits_and_working_directory(self):
        self.assertIsNotNone(bash("python3 -m secagent code --scope scope.json --path .", {"web"}))
        self.assertIsNotNone(bash("python3 -m secagent preflight", cwd=str(ROOT / "docs")))


class WriteAndAgentGuard(unittest.TestCase):
    def test_write_only_markdown_reports(self):
        self.assertIsNone(guard.check_write(str(ROOT / "reports/q4/auditor.md")))
        for path in ("scope.json", "secagent/scope.py", ".claude/agents/security-reviewer.md",
                     "hooks/agent_guard.py", "reports/q4/results-web.json", "reports/../README.md",
                     "/etc/x.md"):
            self.assertIsNotNone(guard.check_write(str(ROOT / path) if path[0] != "/" else path), path)

    def test_only_named_helpers_may_be_spawned(self):
        self.assertIsNone(guard.check_agent({"subagent_type": "security-auditor"}))
        for args in ({}, {"subagent_type": "general-purpose"}, {"subagent_type": "fork"},
                     {"subagent_type": "security-reviewer"},
                     {"subagent_type": "code-auditor", "isolation": "remote"}):
            self.assertIsNotNone(guard.check_agent(args), args)


class HookProcess(unittest.TestCase):
    """Run the script the way Claude Code does. Only exit code 2 blocks a call."""

    def run_hook(self, stdin, *args):
        return subprocess.run([sys.executable, "-I", str(GUARD), *args], input=stdin,
                              capture_output=True, text=True).returncode

    def test_exit_codes_fail_closed(self):
        ok = json.dumps({"tool_name": "Bash", "cwd": str(ROOT),
                         "tool_input": {"command": "python3 -m secagent preflight"}})
        self.assertEqual(self.run_hook(ok, "bash", "preflight"), 0)
        self.assertEqual(self.run_hook(ok.replace("preflight\"", "preflight; id\""), "bash", "preflight"), 2)
        for broken in ("", "not json", "{}", json.dumps({"tool_name": "Bash", "tool_input": {}})):
            self.assertEqual(self.run_hook(broken, "bash", "preflight"), 2, broken)
        self.assertEqual(self.run_hook(ok), 2)  # no mode given
        self.assertEqual(self.run_hook(ok, "write"), 2)  # mode does not match the tool


class AgentWiring(unittest.TestCase):
    """Every agent that can run, write or spawn must have the matching guard in its frontmatter."""

    def test_powerful_tools_are_guarded(self):
        need = {"Bash": "bash", "Write": "write", "Agent": "agent"}
        for path in (ROOT / ".claude" / "agents").glob("*.md"):
            front = path.read_text().split("---")[1]
            tools = [t.strip() for t in re.search(r"^tools:(.*)$", front, re.M).group(1).split(",")]
            self.assertNotIn("Edit", tools, path.name)
            for tool, mode in need.items():
                if tool in tools:
                    self.assertRegex(front, rf'matcher: "{tool}"', f"{path.name}: {tool} unguarded")
                    self.assertRegex(front, rf'agent_guard\.py" {mode}\b.*\|\| exit 2', path.name)


if __name__ == "__main__":
    unittest.main()
