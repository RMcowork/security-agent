"""Command line entry point:  python3 -m secagent <preflight|web|code|report> ..."""

from __future__ import annotations

import argparse
import re
import sys
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

from . import __version__, checks_web, report, runners
from .net import Fetcher
from .scope import ScopeError, load


def _out_dir(arg: str | None, scope_engagement: str) -> Path:
    if arg:
        return Path(arg)
    slug = re.sub(r"[^a-z0-9]+", "-", scope_engagement.lower()).strip("-")[:40] or "review"
    return Path("reports") / f"{slug}-{datetime.now():%Y%m%d-%H%M%S}"


def cmd_preflight(_: argparse.Namespace) -> int:
    print(f"secagent {__version__} preflight\n")
    for name, path in runners.tool_status().items():
        print(f"  {'OK     ' if path else 'MISSING'} {name:12} {path or runners.INSTALL_HINTS[name]}")
    print("\nBuilt-in passive web checks need no external tools. Missing tools are skipped and "
          "recorded in the report's coverage table.")
    return 0


def cmd_web(a: argparse.Namespace) -> int:
    scope = load(a.scope)
    parts = urlsplit(a.target if "://" in a.target else "https://" + a.target)
    base = f"{parts.scheme}://{parts.netloc}"
    scope.check_url(base + "/")
    out = _out_dir(a.out, scope.engagement)
    print(f"[scope ok] {scope.engagement} | mode={scope.mode} | target={base} | out={out}")

    fetcher = Fetcher(scope)
    findings, runs = checks_web.run(fetcher, base, scope.mode)
    if scope.mode == "active" and not a.no_nikto:
        f, r = runners.run_nikto(base, scope)
        findings += f
        runs.append(r)
    elif scope.mode != "active":
        runs.append(runners.CheckRun("nikto", ["A02", "A03", "A04", "A05"], "skipped",
                                     "requires scope mode 'active'"))

    report.save_results(out, "web", {"target": base, "scope": scope.summary(),
                                     "requests_sent": fetcher.count}, findings, runs)
    path = report.build_report(out)
    print(f"[done] {len(findings)} findings, {fetcher.count} requests -> {path}")
    return 0


def cmd_code(a: argparse.Namespace) -> int:
    scope = load(a.scope)
    path = scope.check_code_path(a.path)
    out = _out_dir(a.out, scope.engagement)
    print(f"[scope ok] {scope.engagement} | code={path} | out={out}")

    findings, runs = [], []
    f, r = runners.run_bandit(path)
    findings += f
    runs.append(r)
    if a.deps:
        f, r = runners.run_pip_audit(path)
        findings += f
        runs.append(r)

    report.save_results(out, "code", {"target": str(path), "scope": scope.summary()}, findings, runs)
    rpt = report.build_report(out)
    print(f"[done] {len(findings)} findings -> {rpt}")
    return 0


def cmd_report(a: argparse.Namespace) -> int:
    print(report.build_report(Path(a.out)))
    return 0


def main(argv: list[str] | None = None) -> int:
    # allow_abbrev=False: flags must be spelled out, so the agent guard and the CLI read them alike.
    p = argparse.ArgumentParser(prog="secagent", description=__doc__, allow_abbrev=False)
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("preflight", help="list installed/missing scanners").set_defaults(fn=cmd_preflight)

    w = sub.add_parser("web", help="review a website/service (scope-gated)", allow_abbrev=False)
    w.add_argument("--scope", required=True)
    w.add_argument("--target", required=True)
    w.add_argument("--out")
    w.add_argument("--no-nikto", action="store_true", help="skip Nikto even in active mode")
    w.set_defaults(fn=cmd_web)

    c = sub.add_parser("code", help="review source code (scope-gated)", allow_abbrev=False)
    c.add_argument("--scope", required=True)
    c.add_argument("--path", required=True)
    c.add_argument("--out")
    c.add_argument("--deps", action="store_true",
                   help="also run pip-audit (sends package names/versions to a public advisory service)")
    c.set_defaults(fn=cmd_code)

    r = sub.add_parser("report", help="rebuild report.md from saved results", allow_abbrev=False)
    r.add_argument("--out", required=True)
    r.set_defaults(fn=cmd_report)

    args = p.parse_args(argv)
    try:
        return args.fn(args)
    except ScopeError as exc:
        print(f"[REFUSED: out of scope] {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
