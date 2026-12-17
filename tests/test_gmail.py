import base64
import json

import pytest

from quiet_inbox.gmail import EndpointNotAllowed, GmailClient, SendBlocked, SendPolicy, check_endpoint
from quiet_inbox.message import parse_message

from factories import gmail_payload

BASE = "https://gmail.googleapis.com/gmail/v1/users/me"


@pytest.mark.parametrize("method,url", [
    ("GET", BASE + "/profile"),
    ("GET", BASE + "/labels"),
    ("POST", BASE + "/labels"),
    ("GET", BASE + "/messages?q=in%3Ainbox"),
    ("GET", BASE + "/messages/abc_123-X"),
    ("POST", BASE + "/messages/abc123/modify"),
    ("POST", BASE + "/messages/send"),
])
def test_allowed_endpoints(method, url):
    check_endpoint(method, url)


@pytest.mark.parametrize("method,url", [
    ("DELETE", BASE + "/messages/abc123"),
    ("POST", BASE + "/messages/abc123/trash"),
    ("POST", BASE + "/messages/batchDelete"),
    ("POST", BASE + "/settings/forwardingAddresses"),
    ("POST", BASE + "/settings/filters"),
    ("GET", "http://gmail.googleapis.com/gmail/v1/users/me/profile"),
    ("GET", "https://evil.example.com/gmail/v1/users/me/profile"),
    ("GET", "https://gmail.googleapis.com.evil.example.com/gmail/v1/users/me/profile"),
    ("GET", "https://user@gmail.googleapis.com/gmail/v1/users/me/profile"),
    ("GET", "https://gmail.googleapis.com:8443/gmail/v1/users/me/profile"),
    ("GET", BASE + "/messages/../settings"),
    ("GET", BASE + "/messages/%2e%2e"),
    ("GET", "https://gmail.googleapis.com/gmail/v1/users/other/profile"),
])
def test_blocked_endpoints(method, url):
    with pytest.raises(EndpointNotAllowed):
        check_endpoint(method, url)


class FakeTransport:
    def __init__(self, responses=None):
        self.calls = []
        self.responses = responses or {}

    def __call__(self, method, url, headers, body):
        self.calls.append((method, url, headers, body))
        for key, value in self.responses.items():
            if key in url:
                return json.dumps(value).encode()
        return b"{}"


def test_client_sends_bearer_and_parses_messages():
    t = FakeTransport({"/messages/msg001": gmail_payload()})
    c = GmailClient(lambda: "test-token", transport=t)
    msg = c.get_message("msg001")
    assert msg.subject == "Hello" and msg.body_text == "plain body" and msg.body_html == "<p>html body</p>"
    assert t.calls[0][2]["Authorization"] == "Bearer test-token"


def test_client_refuses_disallowed_id():
    c = GmailClient(lambda: "x", transport=FakeTransport())
    with pytest.raises(EndpointNotAllowed):
        c.get_message("../../settings")


def test_modify_never_adds_trash_or_spam():
    c = GmailClient(lambda: "x", transport=FakeTransport())
    for label in ("TRASH", "SPAM"):
        with pytest.raises(ValueError):
            c.modify("abc", add=[label])


def test_archive_removes_inbox_label():
    t = FakeTransport()
    GmailClient(lambda: "x", transport=t).archive("abc")
    body = json.loads(t.calls[0][3])
    assert body == {"addLabelIds": [], "removeLabelIds": ["INBOX"]}


def test_send_disabled_by_default():
    c = GmailClient(lambda: "x", transport=FakeTransport())
    with pytest.raises(SendBlocked):
        c.send_html("alice@example.org", "Digest", "<p>x</p>")


def test_send_policy_rules():
    p = SendPolicy(enabled=True, allowed_recipients=["alice@example.org"], max_per_run=1)
    with pytest.raises(SendBlocked):
        p.check("bob@example.org", "Digest")
    with pytest.raises(SendBlocked):
        p.check("alice@example.org", "Digest\r\nBcc: bob@example.org")
    with pytest.raises(SendBlocked):
        p.check("alice@example.org, bob@example.org", "Digest")
    assert p.check("Alice <ALICE@example.org>", "Digest") == "alice@example.org"
    with pytest.raises(SendBlocked):
        SendPolicy(enabled=True, allowed_recipients=[]).check("alice@example.org", "x")


def test_send_html_only_to_allowed_recipient_and_limit():
    t = FakeTransport()
    c = GmailClient(lambda: "x", transport=t,
                    send_policy=SendPolicy(enabled=True, allowed_recipients=["alice@example.org"]))
    c.send_html("alice@example.org", "Digest", "<p>x</p>")
    raw = json.loads(t.calls[0][3])["raw"]
    decoded = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)).decode()
    assert "To: alice@example.org" in decoded
    with pytest.raises(SendBlocked):
        c.send_html("alice@example.org", "Digest", "<p>x</p>")


def test_parse_skips_attachments_and_handles_missing_parts():
    msg = parse_message(gmail_payload())
    assert "invoice" not in msg.body_text
    empty = parse_message({"id": "x"})
    assert empty.id == "x" and empty.body_text == ""
