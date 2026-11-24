"""Authorization gate.

Nothing in secagent touches a host or a directory unless a scope file explicitly
allows it. The scope file records who authorized the work, for how long, and how
intrusive the testing may be.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from urllib.parse import urlsplit


class ScopeError(Exception):
    """Raised for any action outside the authorized scope. Never catch and continue."""


MODES = ("passive", "active")
_HOST_RE = re.compile(r"^(\*\.)?[a-z0-9]([a-z0-9.\-]*[a-z0-9])?$")
_REQUIRED = ["engagement", "authorized_by", "authorization_ref", "expires", "mode"]


@dataclass
class Scope:
    engagement: str
    authorized_by: str
    authorization_ref: str
    expires: date
    mode: str
    allowed_hosts: list[str]
    code_roots: list[Path]
    max_rps: float
    max_requests: int
    out_of_scope_paths: list[str]

    # -- network ---------------------------------------------------------
    def host_allowed(self, host: str) -> bool:
        host = (host or "").lower().rstrip(".")
        for pattern in self.allowed_hosts:
            if pattern.startswith("*."):
                if host.endswith(pattern[1:]) and host != pattern[2:]:
                    return True
            elif host == pattern:
                return True
        return False

    def check_url(self, url: str) -> None:
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https"):
            raise ScopeError(f"unsupported scheme in {url!r}")
        if not self.host_allowed(parts.hostname or ""):
            raise ScopeError(f"host {parts.hostname!r} is not in allowed_hosts")
        path = parts.path or "/"
        for banned in self.out_of_scope_paths:
            if path.startswith(banned):
                raise ScopeError(f"path {path!r} is excluded by out_of_scope_paths")

    # -- filesystem ------------------------------------------------------
    def check_code_path(self, path: str | Path) -> Path:
        resolved = Path(path).expanduser().resolve()
        for root in self.code_roots:
            if resolved == root or resolved.is_relative_to(root):
                return resolved
        raise ScopeError(f"{resolved} is not under any code_roots entry")

    def summary(self) -> dict:
        return {
            "engagement": self.engagement,
            "authorized_by": self.authorized_by,
            "authorization_ref": self.authorization_ref,
            "expires": self.expires.isoformat(),
            "mode": self.mode,
            "allowed_hosts": self.allowed_hosts,
            "code_roots": [str(p) for p in self.code_roots],
            "max_rps": self.max_rps,
            "max_requests": self.max_requests,
            "out_of_scope_paths": self.out_of_scope_paths,
        }


def load(path: str | Path) -> Scope:
    try:
        data = json.loads(Path(path).read_text())
    except (OSError, json.JSONDecodeError) as exc:
        raise ScopeError(f"cannot read scope file {path}: {exc}") from exc

    for key in _REQUIRED:
        value = data.get(key)
        if not isinstance(value, str) or not value.strip():
            raise ScopeError(f"scope file is missing required field {key!r}")
        if "REPLACE" in value.upper():
            raise ScopeError(f"scope field {key!r} still contains a REPLACE placeholder")

    try:
        expires = date.fromisoformat(data["expires"])
    except ValueError as exc:
        raise ScopeError("expires must be an ISO date, e.g. 2026-12-31") from exc
    if expires < date.today():
        raise ScopeError(f"scope expired on {expires}; get re-authorization")

    mode = data["mode"]
    if mode not in MODES:
        raise ScopeError(f"mode must be one of {MODES}")

    hosts = [h.strip().lower() for h in data.get("allowed_hosts", [])]
    for h in hosts:
        if "REPLACE" in h.upper() or not _HOST_RE.match(h):
            raise ScopeError(f"invalid allowed_hosts entry {h!r}")
        if h.startswith("*.") and h[2:].count(".") < 1:
            raise ScopeError(f"wildcard {h!r} is too broad (needs at least two labels)")

    roots = [Path(p).expanduser().resolve() for p in data.get("code_roots", [])]
    if not hosts and not roots:
        raise ScopeError("scope must list at least one allowed host or code root")

    return Scope(
        engagement=data["engagement"],
        authorized_by=data["authorized_by"],
        authorization_ref=data["authorization_ref"],
        expires=expires,
        mode=mode,
        allowed_hosts=hosts,
        code_roots=roots,
        max_rps=float(data.get("max_requests_per_second", 2)),
        max_requests=int(data.get("max_total_requests", 300)),
        out_of_scope_paths=list(data.get("out_of_scope_paths", [])),
    )
