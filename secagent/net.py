"""Scope-enforcing HTTP client.

- Only GET / HEAD / OPTIONS are possible (no state-changing requests).
- Every request, including every redirect hop, is checked against the scope.
- Request rate and total request count are capped.
- Response bodies are size-limited and always treated as untrusted data.
"""

from __future__ import annotations

import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from urllib.parse import urljoin

from .scope import Scope, ScopeError

ALLOWED_METHODS = {"GET", "HEAD", "OPTIONS"}
MAX_BODY = 256 * 1024
USER_AGENT = "secagent/0.1 (authorized security review)"


class BudgetExceeded(Exception):
    pass


@dataclass
class Response:
    url: str
    status: int
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytes = b""
    error: str | None = None

    def header(self, name: str) -> str | None:
        name = name.lower()
        for k, v in self.headers:
            if k.lower() == name:
                return v
        return None

    def header_all(self, name: str) -> list[str]:
        name = name.lower()
        return [v for k, v in self.headers if k.lower() == name]

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # noqa: D401
        return None  # surface 3xx as a response so we can scope-check each hop


class Fetcher:
    def __init__(self, scope: Scope, verify_tls: bool = True, timeout: float = 10.0):
        self.scope = scope
        self.timeout = timeout
        self.count = 0
        self._last = 0.0
        self._set_opener(verify_tls)

    def _set_opener(self, verify: bool) -> None:
        ctx = ssl.create_default_context()
        if not verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        self.verify_tls = verify
        self._opener = urllib.request.build_opener(
            _NoRedirect, urllib.request.HTTPSHandler(context=ctx)
        )

    def disable_tls_verification(self) -> None:
        """Used only after the TLS check has already reported the certificate problem."""
        self._set_opener(False)

    def _throttle(self) -> None:
        if self.count >= self.scope.max_requests:
            raise BudgetExceeded(f"max_total_requests ({self.scope.max_requests}) reached")
        min_gap = 1.0 / max(self.scope.max_rps, 0.1)
        wait = self._last + min_gap - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        self._last = time.monotonic()
        self.count += 1

    def request(
        self,
        url: str,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        follow: bool = False,
    ) -> Response:
        if method not in ALLOWED_METHODS:
            raise ScopeError(f"method {method} is not permitted")
        hops = 0
        prev: Response | None = None
        while True:
            try:
                self.scope.check_url(url)
            except ScopeError as exc:
                if hops == 0:
                    raise
                assert prev is not None
                prev.error = f"redirect not followed: {exc}"
                return prev
            self._throttle()
            req = urllib.request.Request(
                url, method=method, headers={"User-Agent": USER_AGENT, **(headers or {})}
            )
            try:
                with self._opener.open(req, timeout=self.timeout) as r:
                    resp = Response(url, r.status, list(r.headers.items()), r.read(MAX_BODY))
            except urllib.error.HTTPError as e:
                body = b""
                try:
                    body = e.read(MAX_BODY)
                except Exception:  # noqa: BLE001
                    pass
                resp = Response(url, e.code, list(e.headers.items()), body)
            except Exception as e:  # noqa: BLE001 - network errors are data, not crashes
                return Response(url, 0, error=f"{type(e).__name__}: {e}")

            if follow and resp.status in (301, 302, 303, 307, 308) and hops < 5:
                loc = resp.header("location")
                if loc:
                    prev, url, hops = resp, urljoin(url, loc), hops + 1
                    continue
            return resp
