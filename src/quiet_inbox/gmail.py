"""Minimal Gmail API client with an endpoint allowlist and send guardrails.

Only the handful of endpoints quiet-inbox needs can be called. There is no
code path that deletes or trashes mail. Mail moves to Spam only through
move_to_spam, which stays blocked until spam.enabled is set in the config.
"""
from __future__ import annotations

import base64
import json
import re
import threading
import urllib.parse
from dataclasses import dataclass, field
from email.message import EmailMessage
from email.utils import getaddresses
from typing import Callable, Dict, Iterable, List, Optional, Sequence

from . import net
from .message import Message, parse_message

API_HOST = "gmail.googleapis.com"
API_ORIGIN = "https://" + API_HOST
USER_PATH = "/gmail/v1/users/me"
_ID = r"[A-Za-z0-9_-]{1,64}"

ALLOWED_ENDPOINTS = (
    ("GET", USER_PATH + r"/profile"),
    ("GET", USER_PATH + r"/labels"),
    ("POST", USER_PATH + r"/labels"),
    ("GET", USER_PATH + r"/messages"),
    ("GET", USER_PATH + r"/messages/" + _ID),
    ("POST", USER_PATH + r"/messages/" + _ID + r"/modify"),
    ("POST", USER_PATH + r"/messages/send"),
)

FORBIDDEN_ADD_LABELS = frozenset({"TRASH", "SPAM"})

# (method, url, headers, body) -> response body bytes
Transport = Callable[[str, str, Dict[str, str], Optional[bytes]], bytes]


class EndpointNotAllowed(Exception):
    pass


class SendBlocked(Exception):
    pass


class SpamBlocked(Exception):
    pass


def check_endpoint(method: str, url: str) -> None:
    try:
        parts = urllib.parse.urlsplit(url)
        port = parts.port
    except ValueError:
        raise EndpointNotAllowed("malformed URL") from None
    if parts.scheme != "https" or parts.hostname != API_HOST:
        raise EndpointNotAllowed("host or scheme not allowed")
    if port not in (None, 443) or parts.username or parts.password or parts.fragment:
        raise EndpointNotAllowed("URL form not allowed")
    path = parts.path
    if ".." in path or "//" in path or "%" in path:
        raise EndpointNotAllowed("suspicious path")
    for allowed_method, pattern in ALLOWED_ENDPOINTS:
        if method == allowed_method and re.fullmatch(pattern, path):
            return
    raise EndpointNotAllowed("%s %s is not in the allowlist" % (method, path))


@dataclass
class SendPolicy:
    """Sending is off unless explicitly enabled, and only to listed recipients."""

    enabled: bool = False
    allowed_recipients: Sequence[str] = field(default_factory=list)
    max_per_run: int = 1
    sent: int = 0

    def check(self, to: str, subject: str) -> str:
        if not self.enabled:
            raise SendBlocked("sending is disabled in config")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in to + subject):
            raise SendBlocked("control characters are not allowed in headers")
        addresses = [a for _, a in getaddresses([to]) if a]
        if len(addresses) != 1:
            raise SendBlocked("exactly one recipient is required")
        addr = addresses[0].strip().lower()
        allowed = {a.strip().lower() for a in self.allowed_recipients if a.strip()}
        if not allowed or addr not in allowed:
            raise SendBlocked("recipient is not in allowed_recipients")
        if self.sent >= self.max_per_run:
            raise SendBlocked("send limit for this run reached")
        return addr


@dataclass
class SpamPolicy:
    """Moving mail to Spam is off unless explicitly enabled. Even then only GmailClient.move_to_spam can do it,
    and it may only remove INBOX and one label under label_prefix."""

    enabled: bool = False
    label_prefix: str = ""

    def check(self, quiet_label: str) -> None:
        if not self.enabled:
            raise SpamBlocked("moving mail to Spam is disabled in config (spam.enabled)")
        if quiet_label and not (self.label_prefix and quiet_label.startswith(self.label_prefix + "/")):
            raise SpamBlocked("only a quiet-inbox label can be removed together with the move to Spam")


def _check_id(message_id: str) -> str:
    if not re.fullmatch(_ID, message_id or ""):
        raise EndpointNotAllowed("invalid message id")
    return message_id


class GmailClient:
    def __init__(
        self,
        token_provider: Callable[[], str],
        *,
        transport: Optional[Transport] = None,
        send_policy: Optional[SendPolicy] = None,
        timeout: float = 30.0,
        spam_policy: Optional[SpamPolicy] = None,
    ):
        self._token = token_provider
        self._transport = transport
        self._send_policy = send_policy or SendPolicy()
        self._spam_policy = spam_policy or SpamPolicy()
        self._timeout = timeout
        self._label_cache: Optional[Dict[str, str]] = None
        self._lock = threading.RLock()

    def _call(self, method: str, path: str, params: Optional[Dict] = None, body: Optional[Dict] = None) -> Dict:
        url = API_ORIGIN + path
        if params:
            url += "?" + urllib.parse.urlencode(params, doseq=True)
        check_endpoint(method, url)
        headers = {"Authorization": "Bearer " + self._token(), "Accept": "application/json"}
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if self._transport is not None:
            raw = self._transport(method, url, headers, data)
        else:
            raw = net.request(method, url, headers=headers, data=data, timeout=self._timeout).body
        return json.loads(raw.decode("utf-8")) if raw else {}

    # read
    def profile(self) -> Dict:
        return self._call("GET", USER_PATH + "/profile")

    def labels(self) -> Dict[str, str]:
        """Map of label name to label id."""
        with self._lock:
            if self._label_cache is None:
                data = self._call("GET", USER_PATH + "/labels")
                self._label_cache = {l["name"]: l["id"] for l in data.get("labels", [])}
            return dict(self._label_cache)

    def label_names(self, label_ids: Iterable[str]) -> List[str]:
        by_id = {v: k for k, v in self.labels().items()}
        return [by_id.get(i, i) for i in label_ids]

    def ensure_label(self, name: str) -> str:
        with self._lock:
            existing = self.labels()
            if name in existing:
                return existing[name]
            created = self._call(
                "POST",
                USER_PATH + "/labels",
                body={"name": name, "labelListVisibility": "labelShow", "messageListVisibility": "show"},
            )
            if self._label_cache is None:
                raise RuntimeError("label cache missing after listing labels")
            self._label_cache[name] = created["id"]
            return created["id"]

    def list_message_ids(self, query: str, max_results: int = 100) -> List[str]:
        ids: List[str] = []
        token = None
        while len(ids) < max_results:
            params = {"q": query, "maxResults": min(100, max_results - len(ids))}
            if token:
                params["pageToken"] = token
            data = self._call("GET", USER_PATH + "/messages", params=params)
            ids.extend(m["id"] for m in data.get("messages", []))
            token = data.get("nextPageToken")
            if not token:
                break
        return ids[:max_results]

    def get_message(self, message_id: str) -> Message:
        return parse_message(
            self._call("GET", USER_PATH + "/messages/" + _check_id(message_id), params={"format": "full"})
        )

    def get_label_ids(self, message_id: str) -> List[str]:
        data = self._call("GET", USER_PATH + "/messages/" + _check_id(message_id), params={"format": "minimal"})
        return list(data.get("labelIds", []))

    # write (labels only)
    def modify(self, message_id: str, add: Sequence[str] = (), remove: Sequence[str] = ()) -> Dict:
        if FORBIDDEN_ADD_LABELS.intersection(l.upper() for l in add):
            raise ValueError("quiet-inbox never moves mail to trash or spam here (see move_to_spam)")
        return self._call(
            "POST",
            USER_PATH + "/messages/" + _check_id(message_id) + "/modify",
            body={"addLabelIds": list(add), "removeLabelIds": list(remove)},
        )

    def archive(self, message_id: str) -> Dict:
        return self.modify(message_id, remove=["INBOX"])

    def mark_read(self, message_id: str) -> Dict:
        return self.modify(message_id, remove=["UNREAD"])

    def move_to_spam(self, message_id: str, quiet_label: str = "") -> Dict:
        """The only way to add SPAM. Needs spam.enabled; adds SPAM, removes INBOX and, if given, one quiet-inbox label."""
        self._spam_policy.check(quiet_label)
        remove = ["INBOX"]
        label_id = None
        if quiet_label:
            label_id = self.labels().get(quiet_label)
            if not label_id:  # the label may have been created after the cache was filled
                with self._lock:
                    self._label_cache = None
                label_id = self.labels().get(quiet_label)
        if label_id:
            remove.append(label_id)
        return self._call(
            "POST",
            USER_PATH + "/messages/" + _check_id(message_id) + "/modify",
            body={"addLabelIds": ["SPAM"], "removeLabelIds": remove},
        )

    def send_html(self, to: str, subject: str, html: str) -> Dict:
        with self._lock:
            return self._send_html(to, subject, html)

    def _send_html(self, to: str, subject: str, html: str) -> Dict:
        addr = self._send_policy.check(to, subject)
        msg = EmailMessage()
        msg["To"] = addr
        msg["Subject"] = subject
        msg.set_content("This message is best viewed as HTML.")
        msg.add_alternative(html, subtype="html")
        raw = base64.urlsafe_b64encode(msg.as_bytes()).decode("ascii")
        result = self._call("POST", USER_PATH + "/messages/send", body={"raw": raw})
        self._send_policy.sent += 1
        return result
