#!/usr/bin/env python3
"""PreToolUse guard for the security agents.

The scope gate lives in `secagent`, so an agent with a free shell could simply walk around
it. This hook closes that door. It is wired into the agents' frontmatter and allows only:

  bash <subcommand...>  one plain `python3 -m secagent <subcommand>` command, nothing else
  write                 Markdown files under reports/
  agent                 spawning the four named helper agents

Exit 0 means "no objection" (normal permission rules still apply). Exit 2 blocks the call.
Claude Code lets a call through on any other exit code, so every error here exits 2.
"""

from __future__ import annotations

import json
import os
import re
import sys

PROJECT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))

# No quotes, no shell operators, no expansion, no globbing, no newlines, no "=".
SAFE_COMMAND = re.compile(r"[A-Za-z0-9_./: \-]+")

# subcommand -> (flags that take a value, flags that do not)
SUBCOMMANDS = {
    "preflight": (set(), set()),
    "web": ({"--scope", "--target", "--out"}, {"--no-nikto"}),
    "code": ({"--scope", "--path", "--out"}, {"--deps"}),
    "report": ({"--out"}, set()),
}

HELPERS = {"web-recon-scanner", "code-auditor", "security-auditor", "finding-triager"}


def _resolve(path: str) -> str:
    return os.path.realpath(os.path.join(PROJECT, path))


def _inside_reports(path: str) -> bool:
    return _resolve(path).startswith(os.path.join(PROJECT, "reports") + os.sep)


def check_bash(command: str, cwd: str, allowed: set[str]) -> str | None:
    """Return None if the command is allowed, otherwise the reason it is not."""
    if not SAFE_COMMAND.fullmatch(command):
        return "only a single plain secagent command is allowed (no pipes, chaining, quotes or expansion)"
    if os.path.realpath(cwd) != PROJECT:
        return f"commands must run from the project root {PROJECT}"
    tokens = command.split()
    if tokens[:3] != ["python3", "-m", "secagent"] or len(tokens) < 4:
        return "only `python3 -m secagent <subcommand>` is allowed"
    sub, rest = tokens[3], tokens[4:]
    if sub not in allowed or sub not in SUBCOMMANDS:
        return f"subcommand {sub!r} is not allowed for this agent"
    valued, switches = SUBCOMMANDS[sub]
    seen: set[str] = set()
    i = 0
    while i < len(rest):
        flag = rest[i]
        if flag in seen:
            return f"{flag} given twice"
        seen.add(flag)
        if flag in switches:
            i += 1
            continue
        if flag not in valued:
            return f"unexpected argument {flag!r}"
        if i + 1 >= len(rest) or rest[i + 1].startswith("-"):
            return f"{flag} needs a value"
        value = rest[i + 1]
        if flag == "--scope" and _resolve(value) != os.path.join(PROJECT, "scope.json"):
            return "only the project's own scope.json may be used"
        if flag == "--out" and not _inside_reports(value):
            return "--out must be a folder under reports/"
        i += 2
    return None


def check_write(file_path: str) -> str | None:
    if not (_inside_reports(file_path) and file_path.endswith(".md")):
        return "this agent may only write Markdown files under reports/ (never the scope file or code)"
    return None


def check_agent(tool_input: dict) -> str | None:
    if tool_input.get("subagent_type") not in HELPERS:
        return f"only these helpers may be spawned: {', '.join(sorted(HELPERS))}"
    if tool_input.get("isolation"):
        return "isolated or remote agents are not allowed"
    return None


def decide(mode: str, allowed: set[str], event: dict) -> str | None:
    tool, args = event["tool_name"], event["tool_input"]
    if mode == "bash" and tool == "Bash":
        return check_bash(args["command"], event["cwd"], allowed)
    if mode == "write" and tool == "Write":
        return check_write(args["file_path"])
    if mode == "agent" and tool in ("Agent", "Task"):
        return check_agent(args)
    return f"guard mode {mode!r} does not cover tool {tool!r}"


def main(argv: list[str]) -> int:
    try:
        reason = decide(argv[1], set(argv[2:]), json.load(sys.stdin))
    except Exception as exc:  # noqa: BLE001 - fail closed
        reason = f"guard could not evaluate the call ({type(exc).__name__})"
    if reason:
        print(f"[agent guard] blocked: {reason}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
