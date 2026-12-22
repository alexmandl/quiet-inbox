"""Local viewer HTTP server.

Security model:
* binds to a loopback address only;
* every page needs a session cookie derived from a secret token (HMAC);
* identity headers set by proxies (for example X-Forwarded-User) are ignored;
* the Host header must be the loopback address (DNS rebinding defense);
* GET never changes state; actions are POST with a per action CSRF token.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import re
import secrets
import socket
import threading
import time
import urllib.parse
from dataclasses import dataclass
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Dict, Optional, Protocol

from .gmail import SpamBlocked
from .store import Store
from .viewer import page_csp, render_index, render_message_page

ACTIONS = ("archive", "mark-read", "unsubscribe", "spam")
ACTION_METHODS = {"archive": "archive", "mark-read": "mark_read", "unsubscribe": "unsubscribe", "spam": "mark_spam"}
SPAM_CONFIRM = ("Move this message to Spam in Gmail? Later suspected phishing from this sender that still passes "
                "DMARC may go straight to Spam, except for webmail, shared sending platforms and lookalike domains.")
SPAM_CONFIRM_ONCE = "Move this message to Spam in Gmail?"
COOKIE_NAME = "qi_session"
SESSION_TTL = 8 * 3600.0
MAX_SESSIONS = 32
MAX_POST_BYTES = 8192
MIN_TOKEN_LEN = 32
_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
STATIC_DIR = Path(__file__).resolve().parent / "static"
BASE_CSP = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"

LOGIN_PAGE = (
    "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>quiet-inbox login</title></head><body>"
    "<h1>quiet-inbox</h1><form method=\"post\" action=\"/login\">"
    "<label>Access token <input type=\"password\" name=\"token\" autocomplete=\"off\"></label> "
    "<button type=\"submit\">Open</button></form></body></html>"
)


class Actions(Protocol):
    def archive(self, message_id: str) -> str: ...

    def mark_read(self, message_id: str) -> str: ...

    def unsubscribe(self, message_id: str) -> str: ...

    def mark_spam(self, message_id: str) -> str: ...


@dataclass
class ServerOptions:
    host: str = "127.0.0.1"
    port: int = 8765
    token: str = ""
    allow_remote_images: bool = False
    # The "Yes, it's spam" button (spam.enabled) and whether it also remembers the sender (spam.learn_senders).
    allow_spam: bool = False
    spam_learning: bool = False


def is_loopback_host(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def cookie_name(port: int) -> str:
    """Cookies are shared by every port on a host, so the name carries the port."""
    return "%s_%d" % (COOKIE_NAME, port)


class Keys:
    """Login token check, random expiring sessions and CSRF tokens bound to a session.

    Session ids are random, live only in memory and expire, so a cookie seen by another
    local service never stays valid for long and dies when the viewer restarts.
    """

    def __init__(self, token: str, *, ttl: float = SESSION_TTL, clock=time.time):
        if len(token or "") < MIN_TOKEN_LEN:
            raise ValueError("server token must have at least %d characters" % MIN_TOKEN_LEN)
        self._token = token.encode("utf-8")
        self._secret = secrets.token_bytes(32)  # per run CSRF key
        self._ttl = ttl
        self._clock = clock
        self._sessions: Dict[str, float] = {}
        self._lock = threading.Lock()

    @property
    def ttl(self) -> int:
        return int(self._ttl)

    def new_session(self) -> str:
        sid = secrets.token_urlsafe(32)
        now = self._clock()
        with self._lock:
            for key, exp in list(self._sessions.items()):
                if exp <= now:
                    del self._sessions[key]
            while len(self._sessions) >= MAX_SESSIONS:
                del self._sessions[min(self._sessions, key=self._sessions.get)]
            self._sessions[hashlib.sha256(sid.encode("utf-8")).hexdigest()] = now + self._ttl
        return sid

    def check_session(self, candidate: str) -> bool:
        if not candidate:
            return False
        key = hashlib.sha256(candidate.encode("utf-8")).hexdigest()
        with self._lock:
            exp = self._sessions.get(key)
            if exp is None:
                return False
            if exp <= self._clock():
                del self._sessions[key]
                return False
            return True

    def csrf(self, session: str, action: str, message_id: str) -> str:
        msg = "csrf|%s|%s|%s" % (session, action, message_id)
        return hmac.new(self._secret, msg.encode("utf-8"), hashlib.sha256).hexdigest()

    def check_token(self, candidate: str) -> bool:
        return hmac.compare_digest(candidate.encode("utf-8"), self._token)

    def check_csrf(self, session: str, action: str, message_id: str, candidate: str) -> bool:
        return hmac.compare_digest(candidate.encode("utf-8"),
                                   self.csrf(session, action, message_id).encode("utf-8"))


def make_handler(opts: ServerOptions, store: Store, actions: Actions, keys: Keys):
    class Handler(BaseHTTPRequestHandler):
        server_version = "quiet-inbox"
        sys_version = ""
        timeout = 15  # per connection socket timeout

        def log_message(self, fmt, *args):  # no URLs or tokens in logs
            pass

        # helpers
        def _send(self, status: int, body: bytes = b"", ctype: str = "text/html; charset=utf-8",
                  csp: str = BASE_CSP, headers: Optional[Dict[str, str]] = None) -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Security-Policy", csp)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Cache-Control", "no-store")
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _allowed_hosts(self):
            port = self.server.server_address[1]
            host = opts.host if ":" not in opts.host else "[%s]" % opts.host
            return {"127.0.0.1:%d" % port, "localhost:%d" % port, "[::1]:%d" % port, "%s:%d" % (host, port)}

        def _host_ok(self) -> bool:
            hosts = self.headers.get_all("Host") or []
            return len(hosts) == 1 and hosts[0] in self._allowed_hosts()

        def _origin_ok(self) -> bool:
            origins = self.headers.get_all("Origin") or []
            sites = self.headers.get_all("Sec-Fetch-Site") or []
            if len(origins) > 1 or len(sites) > 1:
                return False
            if origins and origins[0] not in {"http://" + h for h in self._allowed_hosts()}:
                return False
            return not sites or sites[0] in ("same-origin", "none")

        def _session(self) -> str:
            """The valid session id from the cookie, or an empty string."""
            raw = self.headers.get("Cookie", "")
            try:
                jar = SimpleCookie(raw)
            except CookieError:
                return ""
            morsel = jar.get(cookie_name(self.server.server_address[1]))
            if morsel and keys.check_session(morsel.value):
                return morsel.value
            return ""

        def _authed(self) -> bool:
            return bool(self._session())

        def _form(self) -> Optional[Dict[str, str]]:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                return None
            if length < 0 or length > MAX_POST_BYTES:
                return None
            ctype = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
            if ctype != "application/x-www-form-urlencoded":
                return None
            raw = self.rfile.read(length).decode("utf-8", errors="replace")
            try:
                return {k: v[0] for k, v in urllib.parse.parse_qs(raw, max_num_fields=10).items()}
            except ValueError:
                return None

        def _deny(self, status: int, text: str) -> None:
            self._send(status, text.encode("utf-8"), "text/plain; charset=utf-8")

        # routes
        def do_GET(self):  # noqa: N802
            if not self._host_ok():
                return self._deny(400, "bad host")
            path = urllib.parse.urlsplit(self.path).path
            if path.startswith("/action/"):
                return self._send(405, b"use POST", "text/plain; charset=utf-8", headers={"Allow": "POST"})
            if path == "/login":
                return self._send(200, LOGIN_PAGE.encode("utf-8"))
            if not self._authed():
                return self._send(401, b"<p>Not signed in. <a href=\"/login\">Sign in</a></p>")
            if path == "/":
                return self._send(200, render_index(store.recent_messages(limit=200)).encode("utf-8"),
                                  csp=page_csp(False))
            if path == "/static/viewer.js":
                return self._send(200, (STATIC_DIR / "viewer.js").read_bytes(), "text/javascript; charset=utf-8")
            if path.startswith("/m/"):
                mid = path[3:]
                record = store.get_message(mid) if _ID.match(mid) else None
                if record is None:
                    return self._deny(404, "not found")
                sid = self._session()
                confirm = (SPAM_CONFIRM if opts.spam_learning else SPAM_CONFIRM_ONCE) if opts.allow_spam else ""
                page = render_message_page(record, lambda a, m: keys.csrf(sid, a, m),
                                           allow_remote_images=opts.allow_remote_images, spam_confirm=confirm)
                return self._send(200, page.encode("utf-8"), csp=page_csp(opts.allow_remote_images))
            return self._deny(404, "not found")

        do_HEAD = do_GET

        def do_POST(self):  # noqa: N802
            if not self._host_ok():
                return self._deny(400, "bad host")
            if not self._origin_ok():
                return self._deny(403, "cross origin request refused")
            path = urllib.parse.urlsplit(self.path).path
            form = self._form()
            if form is None:
                return self._deny(400, "bad form")
            if path == "/login":
                if not keys.check_token(form.get("token", "")):
                    return self._deny(403, "wrong token")
                cookie = "%s=%s; HttpOnly; SameSite=Strict; Path=/; Max-Age=%d" % (
                    cookie_name(self.server.server_address[1]), keys.new_session(), keys.ttl)
                return self._send(303, b"", headers={"Location": "/", "Set-Cookie": cookie})
            if not path.startswith("/action/"):
                return self._deny(404, "not found")
            sid = self._session()
            if not sid:
                return self._deny(401, "not signed in")
            action = path[len("/action/"):]
            mid = form.get("id", "")
            if action not in ACTIONS or not _ID.match(mid):
                return self._deny(404, "unknown action")
            if not keys.check_csrf(sid, action, mid, form.get("csrf", "")):
                return self._deny(403, "bad csrf token")
            record = store.get_message(mid)
            if record is None:
                return self._deny(404, "not found")
            if action == "unsubscribe" and record.get("suspicious"):
                return self._deny(403, "refusing to unsubscribe from suspected phishing")
            if action == "spam" and not (opts.allow_spam and record.get("suspicious")):
                return self._deny(403, "the spam button is disabled or the message is not suspected phishing")
            try:
                getattr(actions, ACTION_METHODS[action])(mid)
            except SpamBlocked as exc:
                return self._deny(409, "the move to Spam was refused: %s" % exc)
            except Exception as exc:
                return self._deny(502, "action failed: %s" % type(exc).__name__)
            return self._send(303, b"", headers={"Location": "/m/" + mid})

        def _method_not_allowed(self):
            self._send(405, b"method not allowed", "text/plain; charset=utf-8", headers={"Allow": "GET, POST"})

        do_PUT = do_DELETE = do_PATCH = _method_not_allowed

    return Handler


class _IPv6Server(ThreadingHTTPServer):
    address_family = socket.AF_INET6


def make_server(opts: ServerOptions, store: Store, actions: Actions) -> ThreadingHTTPServer:
    if not is_loopback_host(opts.host):
        raise ValueError("refusing to bind the viewer to a non loopback address")
    keys = Keys(opts.token)
    server_cls = _IPv6Server if ":" in opts.host else ThreadingHTTPServer
    server = server_cls((opts.host, opts.port), make_handler(opts, store, actions, keys))
    server.daemon_threads = True
    server.keys = keys  # type: ignore[attr-defined]
    return server
