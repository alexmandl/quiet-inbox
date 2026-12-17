"""Hardened HTTP transport used for every outbound call.

All requests go through an opener that ignores proxy environment variables
and refuses automatic redirects, so an access token can never be forwarded
to a host that was not explicitly requested.
"""
from __future__ import annotations

import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Dict, Mapping, Optional

DEFAULT_TIMEOUT = 30.0
MAX_RESPONSE_BYTES = 10 * 1024 * 1024


class RedirectBlockedError(Exception):
    """Raised when a server answers with an HTTP redirect."""


class HttpError(Exception):
    """Non 2xx answer. Only a short prefix of the body is kept."""

    def __init__(self, status: int, body: bytes = b""):
        super().__init__("HTTP %d" % status)
        self.status = status
        self.body = body[:2048]


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Turns every 3xx answer into an error instead of following it."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise RedirectBlockedError("automatic redirect blocked (HTTP %d)" % code)


@dataclass
class Response:
    status: int
    headers: Dict[str, str]
    body: bytes


def build_opener() -> urllib.request.OpenerDirector:
    """Opener with an empty ProxyHandler and the redirect blocker."""
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirectHandler())


_OPENER: Optional[urllib.request.OpenerDirector] = None


def get_opener() -> urllib.request.OpenerDirector:
    global _OPENER
    if _OPENER is None:
        _OPENER = build_opener()
    return _OPENER


def request(
    method: str,
    url: str,
    *,
    headers: Optional[Mapping[str, str]] = None,
    data: Optional[bytes] = None,
    timeout: float = DEFAULT_TIMEOUT,
    max_bytes: int = MAX_RESPONSE_BYTES,
) -> Response:
    if not (url.startswith("https://") or url.startswith("http://")):
        raise ValueError("unsupported URL scheme")
    req = urllib.request.Request(url, data=data, method=method, headers=dict(headers or {}))
    try:
        with get_opener().open(req, timeout=timeout) as resp:
            body = resp.read(max_bytes + 1)
            if len(body) > max_bytes:
                raise HttpError(resp.status, b"response too large")
            return Response(resp.status, {k.lower(): v for k, v in resp.headers.items()}, body)
    except urllib.error.HTTPError as exc:
        body = exc.read(2048) if exc.fp is not None else b""
        raise HttpError(exc.code, body) from None
