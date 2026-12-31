"""Tests for address parsing, archiving safety, sessions, retention and network edge cases."""
import base64
import http.client
import json
import threading

import pytest

from quiet_inbox.classifier import Classifier, parse_llm_output
from quiet_inbox.config import ConfigError, TriageSection, config_from_dict
from quiet_inbox.decision import decide
from quiet_inbox.gmail import GmailClient
from quiet_inbox.message import _charset
from quiet_inbox.net import HttpError
from quiet_inbox.phishing import AuthResults, Verdict, assess
from quiet_inbox.pipeline import triage
from quiet_inbox.rules import RuleEngine, RuleError
from quiet_inbox.server import Keys, ServerOptions, cookie_name, make_server
from quiet_inbox.store import Store
from quiet_inbox.unsubscribe import UnsubscribeError, is_public_ip, one_click_unsubscribe

from factories import gmail_payload, make_msg, ok_verdict

AUTH_OK = "mx.google.com; spf=pass; dkim=pass; dmarc=pass"
PROTECTED = ["safebank.example"]


def enc(text):
    return "=?utf-8?B?%s?=" % base64.b64encode(text.encode("utf-8")).decode("ascii")


def score(sender, reply=None, protected=PROTECTED):
    extra = {"Authentication-Results": AUTH_OK}
    if reply:
        extra["Reply-To"] = reply
    return assess(make_msg(sender=sender, extra_headers=extra), protected_domains=protected)


# address parsing and Reply-To

def test_reply_to_same_domain_is_clean():
    msg = make_msg(sender="Alice <alice@example.com>", extra_headers={"Reply-To": "Bob <bob@example.com>"})
    assert msg.reply_to_domain == "example.com"
    v = score("Alice <alice@example.com>", reply="bob@example.com")
    assert v.score == 0 and v.reasons == []


def test_reply_to_other_domain_is_flagged():
    v = score("Alice <alice@example.com>", reply="Help <help@other.example>")
    assert "Reply-To points to a different domain" in v.reasons


def test_encoded_word_that_looks_like_an_address_cannot_replace_the_sender():
    msg = make_msg(sender="%s <x@evil.example>" % enc("ceo@safebank.example"))
    assert msg.from_addresses == ["x@evil.example"] and msg.from_addr == "x@evil.example"
    assert msg.from_names == ["ceo@safebank.example"]
    v = assess(msg, protected_domains=PROTECTED)
    assert "display name shows a different email domain" in v.reasons


def test_quoted_encoded_word_with_angle_brackets_keeps_real_address():
    msg = make_msg(sender='"%s" <attacker@evil.example>' % enc("Boss <ceo@safebank.example>"))
    assert msg.from_addr == "attacker@evil.example" and msg.from_domains == ["evil.example"]


def test_adjacent_encoded_words_join_into_a_brand():
    sender = "=?utf-8?Q?Safe?= =?utf-8?Q?bank?= <a@evil.example>"
    msg = make_msg(sender=sender)
    assert msg.from_name == "Safebank"
    v = assess(msg, protected_domains=PROTECTED)
    assert "display name mentions a protected brand from another domain" in v.reasons


def test_encoded_parentheses_are_not_treated_as_a_comment():
    msg = make_msg(sender="Support %s <a@evil.example>" % enc("(Safebank)"))
    assert "(Safebank)" in msg.from_name and msg.from_addr == "a@evil.example"
    assert "display name mentions a protected brand from another domain" in assess(
        msg, protected_domains=PROTECTED).reasons


def test_multiple_from_checks_every_address_and_name():
    v = score("Alice <a@evil.example>, Safebank Support <b@safebank.example>")
    assert "display name mentions a protected brand from another domain" in v.reasons
    v = score("a@safebank.example, b@evil.example", reply="r@safebank.example")
    assert "Reply-To points to a different domain" in v.reasons
    v = score("\"ceo@safebank.example\" <a@safebank.example>, x@evil.example")
    assert "display name shows a different email domain" in v.reasons


def test_non_ascii_domain_and_protected_domain_without_dmarc_pass():
    msg = make_msg(sender="a@b\u00e4nk.example", extra_headers={"Authentication-Results": AUTH_OK})
    assert "sender domain has non ASCII characters" in assess(msg).reasons
    msg = make_msg(sender="a@safebank.example",
                   extra_headers={"Authentication-Results": "mx.google.com; spf=pass; dkim=pass; dmarc=none"})
    assert assess(msg, protected_domains=PROTECTED).suspicious


def test_body_charset_allowlist():
    def hdr(cs):
        return [{"name": "Content-Type", "value": "text/plain; charset=%s" % cs}]
    assert _charset(hdr("utf-7")) == "utf-8"
    assert _charset(hdr("unicode_escape")) == "utf-8"
    assert _charset(hdr("iso-8859-1")) == "iso-8859-1"


# archiving safety

def _archive_rule():
    return RuleEngine.from_yaml_text(
        "rules: [{name: r, match: {subject_contains: hello}, action: {category: newsletter, archive: true}}]")


def test_archiving_requires_trusted_dmarc_pass():
    t = TriageSection(auto_archive=True)
    msg = make_msg()
    rule = _archive_rule().match(msg)
    assert decide(msg, t, "qi", rule=rule).archive is False
    none = Verdict(auth=AuthResults(spf="pass", dkim="pass", dmarc="none", trusted=True))
    assert decide(msg, t, "qi", rule=rule, verdict=none).archive is False
    untrusted = Verdict(auth=AuthResults(dmarc="pass", trusted=False))
    assert decide(msg, t, "qi", rule=rule, verdict=untrusted).archive is False
    assert decide(msg, t, "qi", rule=rule, verdict=ok_verdict()).archive is True
    learned = make_msg(labels=["CATEGORY_PROMOTIONS"])
    assert decide(learned, t, "qi", learned="promotion").archive is False
    assert decide(learned, t, "qi", learned="promotion", verdict=ok_verdict()).archive is True


def test_empty_from_is_never_archived():
    t = TriageSection(auto_archive=True)
    msg = make_msg(sender="")
    assert msg.from_addresses == [] and msg.from_addr == ""
    rule = _archive_rule().match(msg)
    assert decide(msg, t, "qi", rule=rule, verdict=ok_verdict()).archive is False
    garbage = make_msg(sender="undisclosed recipients:;")
    assert decide(garbage, t, "qi", rule=_archive_rule().match(garbage), verdict=ok_verdict()).archive is False


def test_uppercase_custom_category_is_accepted():
    cfg = config_from_dict({"llm": {"categories": ["review", "Receipts"]}})
    assert "receipts" in cfg.llm.categories
    assert parse_llm_output('{"category": "Receipts", "confidence": 0.9, "reason": "test"}', cfg.llm.categories).category == "receipts"


# pipeline: offline model, deleted messages, retention

class Transport:
    def __init__(self, missing=()):
        self.calls = []
        self.missing = set(missing)
        p = gmail_payload("m1", sender="Alice <alice@example.org>", subject="Lunch?")
        p["payload"]["headers"].append({"name": "Authentication-Results", "value": AUTH_OK})
        self.payload = p

    def __call__(self, method, url, headers, body):
        self.calls.append((method, url))
        if url.endswith("/labels") and method == "GET":
            return json.dumps({"labels": []}).encode()
        if url.endswith("/labels") and method == "POST":
            return json.dumps({"id": "L1"}).encode()
        if "/messages?" in url:
            return json.dumps({"messages": [{"id": "m1"}]}).encode()
        if "/messages/m1" in url and "m1" in self.missing:
            raise HttpError(404, b"")
        if "/messages/m1?" in url:
            return json.dumps(self.payload).encode()
        return b"{}"


class OfflineLLM:
    def chat(self, system, user):
        raise ConnectionRefusedError("ollama is not running")


class OnlineLLM:
    def chat(self, system, user):
        return '{"category": "personal", "confidence": 0.9, "reason": "test"}'


def test_offline_model_leaves_message_for_a_later_run(tmp_path):
    cfg = config_from_dict({})
    store = Store(tmp_path / "db.sqlite3")
    transport = Transport()
    summary = triage(cfg, GmailClient(lambda: "x", transport=transport), store, RuleEngine([]),
                     Classifier(OfflineLLM(), cfg.llm.categories))
    assert summary.deferred == 1 and summary.processed == 0
    assert store.get_message("m1") is None
    assert not any(u.endswith("/modify") for _, u in transport.calls)
    again = triage(cfg, GmailClient(lambda: "x", transport=transport), store, RuleEngine([]),
                   Classifier(OnlineLLM(), cfg.llm.categories))
    assert again.processed == 1 and store.get_message("m1")["category"] == "personal"


def test_message_deleted_during_triage_is_skipped(tmp_path):
    cfg = config_from_dict({})
    store = Store(tmp_path / "db.sqlite3")
    summary = triage(cfg, GmailClient(lambda: "x", transport=Transport(missing={"m1"})), store, RuleEngine([]),
                     Classifier(OnlineLLM(), cfg.llm.categories))
    assert summary.skipped == 1 and summary.processed == 0 and store.get_message("m1") is None


def test_other_gmail_errors_still_raise(tmp_path):
    class Broken(Transport):
        def __call__(self, method, url, headers, body):
            if "/messages/m1?" in url:
                raise HttpError(500, b"")
            return super().__call__(method, url, headers, body)
    cfg = config_from_dict({})
    with pytest.raises(HttpError):
        triage(cfg, GmailClient(lambda: "x", transport=Broken()), Store(tmp_path / "db.sqlite3"), RuleEngine([]), None)


def test_body_retention_prunes_old_bodies(tmp_path):
    store = Store(tmp_path / "db.sqlite3")
    store.save_message({"id": "old", "subject": "S", "body_text": "secret", "body_html": "<p>x</p>", "received_at": 10})
    store.save_message({"id": "new", "subject": "S", "body_text": "keep", "received_at": 1000})
    assert store.prune_bodies(500) == 1
    old = store.get_message("old")
    assert old["body_text"] == "" and old["body_html"] == "" and old["subject"] == "S"
    assert store.get_message("new")["body_text"] == "keep"
    assert store.prune_bodies(500) == 0


def test_retention_zero_never_stores_bodies(tmp_path):
    cfg = config_from_dict({"triage": {"body_retention_days": 0}})
    store = Store(tmp_path / "db.sqlite3")
    triage(cfg, GmailClient(lambda: "x", transport=Transport()), store, RuleEngine([]),
           Classifier(OnlineLLM(), cfg.llm.categories), clock=lambda: 1767225600.0)
    rec = store.get_message("m1")
    assert rec["body_text"] == "" and rec["body_html"] == ""


def test_retention_and_limits_are_validated():
    with pytest.raises(ConfigError):
        config_from_dict({"triage": {"body_retention_days": -1}})
    for section, key in (("phishing", "threshold"), ("gmail", "max_messages"), ("llm", "max_body_chars"),
                         ("llm", "timeout_seconds"), ("digest", "lookback_hours")):
        with pytest.raises(ConfigError):
            config_from_dict({section: {key: 0}})
    with pytest.raises(ConfigError):
        config_from_dict({"gmail": {"label_prefix": " "}})


# rules

def test_rules_refuse_nested_quantifiers_and_system_labels():
    with pytest.raises(RuleError):
        RuleEngine.from_yaml_text("rules: [{name: r, match: {subject_regex: '(a+)+$'}, action: {category: x}}]")
    for label in ("TRASH", "inbox", "CATEGORY_SOCIAL"):
        with pytest.raises(RuleError):
            RuleEngine.from_yaml_text(
                "rules: [{name: r, match: {subject_contains: a}, action: {category: x, label: %s}}]" % label)


# viewer sessions

def test_sessions_are_random_expiring_and_bind_csrf():
    now = [1000.0]
    keys = Keys("k" * 40, ttl=60, clock=lambda: now[0])
    a, b = keys.new_session(), keys.new_session()
    assert a != b and keys.check_session(a) and keys.check_session(b)
    assert not keys.check_session("forged") and not keys.check_session("")
    tok = keys.csrf(a, "archive", "m1")
    assert keys.check_csrf(a, "archive", "m1", tok)
    assert not keys.check_csrf(b, "archive", "m1", tok)
    other = Keys("k" * 40)
    assert other.csrf(a, "archive", "m1") != tok  # per run secret
    now[0] += 61
    assert not keys.check_session(a)


def test_duplicate_host_header_and_restart_invalidate(tmp_path):
    store = Store(tmp_path / "db.sqlite3")
    store.save_message({"id": "m1", "subject": "Hi", "received_at": 1})

    class A:
        def archive(self, m): pass
        def mark_read(self, m): pass
        def unsubscribe(self, m): pass

    server = make_server(ServerOptions("127.0.0.1", 0, "k" * 40), store, A())
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        port = server.server_address[1]
        sid = server.keys.new_session()
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.putrequest("GET", "/", skip_host=True)
        conn.putheader("Host", "127.0.0.1:%d" % port)
        conn.putheader("Host", "attacker.example:%d" % port)
        conn.putheader("Cookie", "%s=%s" % (cookie_name(port), sid))
        conn.endheaders()
        assert conn.getresponse().status == 400
        conn.close()
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/", headers={"Host": "127.0.0.1:%d" % port,
                                          "Cookie": "%s=%s" % (cookie_name(port), sid)})
        assert conn.getresponse().status == 200
        conn.close()
        fresh = Keys("k" * 40)  # a restarted viewer does not know old sessions
        assert not fresh.check_session(sid)
    finally:
        server.shutdown()
        server.server_close()


# unsubscribe

def test_site_local_ipv6_is_blocked():
    assert not is_public_ip("fec0::1")
    assert not is_public_ip("feff::1")


class _Resp:
    def __init__(self, status):
        self.status = status

    def read(self, n=-1):
        raise AssertionError("the body must not be read")


class _Conn:
    def __init__(self, status):
        self.status = status

    def request(self, *a, **k):
        pass

    def getresponse(self):
        return _Resp(self.status)

    def close(self):
        pass


def _resolver(*a, **k):
    return [(2, 1, 6, "", ("93.184.216.34", 443))]


@pytest.mark.parametrize("status", [100, 101, 199])
def test_informational_status_is_rejected(status):
    with pytest.raises(UnsubscribeError):
        one_click_unsubscribe("https://example.com/u", resolver=_resolver,
                              connection_factory=lambda h, ip, t: _Conn(status))


def test_success_status_does_not_read_the_body():
    assert one_click_unsubscribe("https://example.com/u", resolver=_resolver,
                                 connection_factory=lambda h, ip, t: _Conn(200)) == 200
