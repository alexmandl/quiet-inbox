"""Local viewer HTTP server.

Security model:
* binds to a loopback address only;
* protected pages require a signed session cookie and a live server session;
* identity headers set by proxies (for example X-Forwarded-User) are ignored;
* the Host header must be the loopback address (DNS rebinding defense);
* GET never changes state; actions are POST with a per action CSRF token.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import sqlite3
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

from . import rules_chat, rules_chat_api, rules_chat_ui
from .config import Config
from .digest_calendar import digest_page
from .gmail import SpamBlocked
from .spam import SpamRefused
from .store import Store
from .viewer import page_csp, render_index, render_message_page

ACTION_METHODS = {"archive": "archive", "mark-read": "mark_read", "unsubscribe": "unsubscribe", "spam": "mark_spam",
                  "not-suspicious": "mark_not_suspicious"}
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

    def mark_not_suspicious(self, message_id: str) -> str: ...


@dataclass
class ServerOptions:
    host: str = "127.0.0.1"
    port: int = 8765
    token: str = ""
    allow_remote_images: bool = False
    # The "Yes, it's spam" button (spam.enabled) and whether it also remembers the sender (spam.learn_senders).
    allow_spam: bool = False
    spam_learning: bool = False
    dismissal_learning: bool = False
    digest_dir: Optional[Path] = None
    config: Optional[Config] = None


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

    def _signature(self, nonce: str) -> str:
        return hmac.new(self._secret, ("session|" + nonce).encode(), hashlib.sha256).hexdigest()

    def new_session(self) -> str:
        nonce = secrets.token_urlsafe(32)
        sid = nonce + "." + self._signature(nonce)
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
        if not candidate or not candidate.isascii():
            return False
        nonce, _, signature = candidate.partition(".")
        if not hmac.compare_digest(signature, self._signature(nonce)):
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
        timeout = 10  # Read requests with a deadline on each blocking read.

        def send_error(self, code, message=None, explain=None):
            # Parser errors may include raw request data or precede version parsing.
            self.close_connection = True
            self.request_version = "HTTP/1.0"
            self._deny(code, "request rejected")

        def parse_request(self):
            if not super().parse_request():
                return False
            if self.request_version == "HTTP/0.9" or not self._host_ok():
                self.send_error(400)
                return False
            try:
                self.route = urllib.parse.urlsplit(self.path).path
            except ValueError:
                self.send_error(400)
                return False
            self.chat_enabled = bool(opts.config and opts.config.rules_chat.enabled)
            self.chat_route = self.route == "/rules-chat" or self.route.startswith("/rules-chat/")
            if self.command not in ("GET", "HEAD", "POST"):
                if not self._authed():
                    self._deny(401, "not signed in")
                else:
                    self._send(405, b"method not allowed", "text/plain; charset=utf-8",
                               headers={"Allow": "GET, HEAD, POST"})
                return False
            return True

        def log_message(self, fmt, *args):  # no URLs or tokens in logs
            pass

        # helpers
        def _send(self, status: int, body: bytes = b"", ctype: str = "text/html; charset=utf-8",
                  csp: str = BASE_CSP, headers: Optional[Dict[str, str]] = None) -> None:
            self.connection.settimeout(30)  # Bound stalled writes while allowing slower downloads.
            self.send_response(status)
            if self.close_connection:
                self.send_header("Connection", "close")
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
            if origins and origins[0] != "http://" + self.headers["Host"]:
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

        def _body(self, media_type, limit):
            lengths = self.headers.get_all("Content-Length", [])
            if (len(lengths) != 1 or "Transfer-Encoding" in self.headers
                    or not re.fullmatch(r"[0-9]+", lengths[0])):
                return None
            try:
                length = int(lengths[0])
            except ValueError:
                return None
            if length > limit or len(self.headers.get_all("Content-Type", [])) != 1:
                return None
            ctype = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
            if ctype != media_type:
                return None
            data = self.rfile.read(length)
            if len(data) != length:
                self.close_connection = True
                return None
            return data

        def _form(self) -> Optional[Dict[str, str]]:
            data = self._body("application/x-www-form-urlencoded", MAX_POST_BYTES)
            if data is None:
                return None
            raw = data.decode("utf-8", errors="replace")
            try:
                return {k: v[0] for k, v in urllib.parse.parse_qs(raw, max_num_fields=10).items()}
            except ValueError:
                return None

        def _deny(self, status: int, text: str) -> None:
            self._send(status, text.encode("utf-8"), "text/plain; charset=utf-8")

        def _chat(self):
            sid = self._session()
            if not sid:
                return self._deny(401, "not signed in")
            if self.route == "/rules-chat" and self.command != "POST":
                page = rules_chat_ui.render(lambda action: keys.csrf(sid, "rules-chat", action))
                return self._send(200, page.encode(), csp=page_csp(False) + "; connect-src 'self'")
            command = self.route[len("/rules-chat/"):]
            data = {}
            try:
                if self.command == "POST":
                    if command not in rules_chat_api.COMMANDS:
                        return self._deny(404, "not found")
                    tokens = self.headers.get_all("X-CSRF-Token", [])
                    if ("Origin" not in self.headers or len(tokens) != 1
                            or not keys.check_csrf(sid, "rules-chat", command, tokens[0])):
                        return self._deny(403, "bad origin or csrf token")
                    raw = self._body("application/json", min(16384, opts.config.rules_chat.max_body_bytes))
                    if raw is None:
                        return self._deny(400, "bad request body")
                    data = rules_chat.parse_json(raw.decode("utf-8"))
                    if self._session() != sid:
                        return self._deny(401, "session expired")
                elif command not in ("list", "history"):
                    if command not in rules_chat_api.COMMANDS:
                        return self._deny(404, "not found")
                    return self._send(405, b"use POST", "text/plain; charset=utf-8", headers={"Allow": "POST"})
                result = rules_chat_api.run(store, opts.config, command, data)
            except rules_chat.LimitError as exc:
                return self._deny(429, str(exc))
            except ValueError as exc:
                return self._deny(400, str(exc))
            except sqlite3.Error:
                return self._deny(503, "local database unavailable")
            return self._send(200, json.dumps(result).encode(), "application/json")

        # routes
        def do_GET(self):  # noqa: N802
            path = self.route
            if path == "/login":
                return self._send(200, LOGIN_PAGE.encode("utf-8"))
            if not self._authed():
                return self._send(401, b"<p>Not signed in. <a href=\"/login\">Sign in</a></p>")
            if not self.chat_enabled and (self.chat_route or path == "/static/rules_chat.js"):
                return self._deny(404, "not found")
            if self.chat_route:
                return self._chat()
            if path == "/static/rules_chat.js":
                return self._send(200, (STATIC_DIR / "rules_chat.js").read_bytes(), "text/javascript; charset=utf-8")
            if path.startswith("/action/"):
                return self._send(405, b"use POST", "text/plain; charset=utf-8", headers={"Allow": "POST"})
            if path == "/":
                page = render_index(store.recent_messages(limit=200), rules_chat=self.chat_enabled)
                return self._send(200, page.encode("utf-8"), csp=page_csp(False))
            if path == "/digests" or path.startswith("/digest/"):
                directory = opts.digest_dir or store.path.parent / "digests"
                name = None if path == "/digests" else path[len("/digest/"):]
                query = urllib.parse.urlsplit(self.path).query
                page = digest_page(directory, name, query)
                if page is None:
                    return self._deny(404, "not found")
                return self._send(200, page.encode("utf-8"), csp=page_csp(False))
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
                                           allow_remote_images=opts.allow_remote_images, spam_confirm=confirm,
                                           dismissal_learning=opts.dismissal_learning)
                return self._send(200, page.encode("utf-8"), csp=page_csp(opts.allow_remote_images))
            return self._deny(404, "not found")

        do_HEAD = do_GET

        def do_POST(self):  # noqa: N802
            if not self._origin_ok():
                return self._deny(403, "cross origin request refused")
            path = self.route
            if path != "/login" and not self._authed():
                return self._deny(401, "not signed in")
            if not self.chat_enabled and (self.chat_route or path == "/static/rules_chat.js"):
                return self._deny(404, "not found")
            try:
                if self.chat_route:
                    return self._chat()
                form = self._form()
            except socket.timeout:
                self.close_connection = True
                return self._deny(408, "request timed out")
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
            if action not in ACTION_METHODS or not _ID.match(mid):
                return self._deny(404, "unknown action")
            if not keys.check_csrf(sid, action, mid, form.get("csrf", "")):
                return self._deny(403, "bad csrf token")
            record = store.get_message(mid)
            if record is None:
                return self._deny(404, "not found")
            if action == "unsubscribe" and record.get("suspicious"):
                return self._deny(403, "refusing to unsubscribe from suspected phishing")
            if action in ("not-suspicious", "spam") and (
                not record.get("suspicious") or record.get("archived") or record.get("dismissed")
            ):
                return self._deny(403, "no active warning for this message")
            if action == "spam" and not opts.allow_spam:
                return self._deny(403, "the spam button is disabled")
            try:
                getattr(actions, ACTION_METHODS[action])(mid)
            except SpamRefused as exc:
                return self._deny(409, str(exc))
            except SpamBlocked as exc:
                return self._deny(409, "the move to Spam was refused: %s" % exc)
            except Exception as exc:
                return self._deny(502, "action failed: %s" % type(exc).__name__)
            return self._send(303, b"", headers={"Location": "/m/" + mid})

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
