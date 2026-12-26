"""Regression tests for archiving safety, rules and phishing heuristics."""
import json
import socket
import threading

import pytest

from quiet_inbox import oauth
from quiet_inbox.classifier import parse_llm_output
from quiet_inbox.config import DEFAULT_CATEGORIES, ConfigError, TriageSection, config_from_dict
from quiet_inbox.decision import decide
from quiet_inbox.files import file_mode, tighten_permissions
from quiet_inbox.gmail import EndpointNotAllowed, GmailClient, SendBlocked, SendPolicy
from quiet_inbox.phishing import assess, is_lookalike, parse_authentication_results
from quiet_inbox.rules import RuleAction, RuleMatch
from quiet_inbox.sanitize import sanitize_html
from quiet_inbox.store import Store
from quiet_inbox.unsubscribe import UnsubscribeError, is_public_ip, one_click_unsubscribe, resolve_public, validate_url
from quiet_inbox.viewer import render_message_page

from factories import make_msg, ok_verdict


# phishing parser
def test_crafted_mailfrom_cannot_fake_pass():
    header = ("mx.google.com; dkim=fail header.i=@example.com; "
              "spf=fail smtp.mailfrom=spf=pass.dkim=pass.dmarc=pass@evil.example; "
              "dmarc=fail header.from=example.com")
    res = parse_authentication_results([header], ["mx.google.com"])
    assert (res.spf, res.dkim, res.dmarc) == ("fail", "fail", "fail")


def test_nested_comments_removed():
    header = "mx.google.com; spf=fail (outer (dmarc=pass) still comment) smtp.mailfrom=a.example; dmarc=fail"
    res = parse_authentication_results([header], ["mx.google.com"])
    assert res.spf == "fail" and res.dmarc == "fail"


@pytest.mark.parametrize("result", ["spf=fail", "dkim=fail"])
def test_single_hard_failure_is_suspicious(result):
    header = "mx.google.com; %s; dmarc=none" % result
    assert assess(make_msg(sender="a@example.com", extra_headers={"Authentication-Results": header})).suspicious


def test_compound_suffix_lookalikes():
    # .zz is an unassigned two letter code, used here as a stand in for a ccTLD
    assert is_lookalike("safebamk.co.zz", "safebank.co.zz")
    v = assess(make_msg(sender="x@other.example.org",
                        extra_headers={"Authentication-Results": "mx.google.com; spf=pass; dkim=pass; dmarc=pass",
                                       "Reply-To": "y@safebank.example.net"}))
    assert any("Reply-To" in r for r in v.reasons)


# safe archive defaults
def test_rules_respect_auto_archive_master_switch():
    rule = RuleMatch("r", RuleAction(category="newsletter", archive=True))
    assert decide(make_msg(), TriageSection(), "qi", rule=rule, verdict=ok_verdict()).archive is False
    assert decide(make_msg(), TriageSection(auto_archive=True), "qi", rule=rule, verdict=ok_verdict()).archive is True


def test_learned_category_needs_gmail_corroboration():
    t = TriageSection(auto_archive=True)
    assert decide(make_msg(labels=["INBOX"]), t, "qi", learned="promotion", verdict=ok_verdict()).archive is False
    assert decide(make_msg(labels=["CATEGORY_PROMOTIONS"]), t, "qi", learned="promotion", verdict=ok_verdict()).archive is True


def test_example_files_archive_nothing_by_default():
    from conftest import ROOT
    from quiet_inbox.config import load_config
    from quiet_inbox.rules import RuleEngine
    cfg = load_config(ROOT / "config.example.yaml")
    engine = RuleEngine.from_file(ROOT / "rules.example.yaml")
    msg = make_msg(subject="[ci] build passed", labels=["CATEGORY_PROMOTIONS"],
                   extra_headers={"List-Unsubscribe": "<https://example.com/u>"})
    d = decide(msg, cfg.triage, "qi", rule=engine.match(msg), verdict=ok_verdict())
    assert d.archive is False


# sanitizer
def test_void_dangerous_tags_do_not_swallow_content():
    out = sanitize_html("<p>a</p><embed src='x'><p>b</p><frame src='y'><p>c</p><link rel=x><p>d</p>")
    assert all(x in out for x in ("a", "b", "c", "d")) and "embed" not in out


def test_stray_void_close_does_not_end_drop():
    out = sanitize_html("<svg></meta><script>alert(1)</script></svg><p>ok</p>")
    assert "alert" not in out and "ok" in out


def test_http_images_blocked_even_when_remote_allowed():
    out = sanitize_html('<img src="http://example.com/a.png">', allow_remote_images=True)
    assert "<img" not in out


# classifier
@pytest.mark.parametrize("raw", ['{"category": "finance", "confidence": Infinity}',
                                 '{"category": "finance", "confidence": NaN}',
                                 '{"category": "finance", "confidence": "inf"}'])
def test_non_finite_confidence_is_zero(raw):
    assert parse_llm_output(raw, DEFAULT_CATEGORIES).confidence == 0.0


def test_reason_with_brace_is_parsed():
    c = parse_llm_output('{"category": "finance", "confidence": 0.6, "reason": "has } brace"}', DEFAULT_CATEGORIES)
    assert c.category == "finance" and c.confidence == 0.6
    # text around the JSON is refused: only one complete object is accepted
    c = parse_llm_output('ok {"category": "finance", "confidence": 0.6} end', DEFAULT_CATEGORIES)
    assert c.category == "review" and c.source == "fallback"


# config
@pytest.mark.parametrize("data", [{"llm": {"base_url": "https://llm.example.com"}}, {"server": {"host": "0.0.0.0"}}])
def test_config_rejects_non_loopback(data):
    with pytest.raises(ConfigError):
        config_from_dict(data)


# gmail
def test_message_id_validated_before_url():
    c = GmailClient(lambda: "x", transport=lambda *a: b"{}")
    for bad in ("abc?format=raw", "abc#x", "a/b", ""):
        with pytest.raises(EndpointNotAllowed):
            c.get_message(bad)
        with pytest.raises(EndpointNotAllowed):
            c.modify(bad, remove=["INBOX"])


def test_forbidden_labels_case_insensitive():
    c = GmailClient(lambda: "x", transport=lambda *a: b"{}")
    with pytest.raises(ValueError):
        c.modify("abc", add=["trash"])


def test_send_rejects_any_control_character():
    p = SendPolicy(enabled=True, allowed_recipients=["alice@example.org"])
    with pytest.raises(SendBlocked):
        p.check("alice@example.org", "Digest\x00")


# store
def test_store_is_thread_safe(tmp_path):
    s = Store(tmp_path / "db.sqlite3")
    errors = []

    def worker(n):
        try:
            for i in range(50):
                s.save_message({"id": "m%d_%d" % (n, i), "subject": "s"})
                s.get_message("m%d_%d" % (n, i))
        except Exception as exc:  # pragma: no cover
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == [] and len(s.recent_messages(limit=1000)) == 400


def test_store_reopen(tmp_path):
    Store(tmp_path / "db.sqlite3").close()
    Store(tmp_path / "db.sqlite3").close()
    assert file_mode(tmp_path / "db.sqlite3") == 0o600


# unsubscribe
@pytest.mark.parametrize("ip", ["64:ff9b::7f00:1", "64:ff9b::a00:1", "2002:7f00:1::1", "fe80::1%en0",
                                "93.184.216.34%1"])
def test_more_blocked_addresses(ip):
    assert not is_public_ip(ip)


def test_invalid_port_is_unsubscribe_error():
    with pytest.raises(UnsubscribeError):
        validate_url("https://example.com:99999/u")


def test_ipv4_preferred_with_fallback():
    def resolver(host, port, family=0, type_=0):
        return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606:2800:220:1:248:1893:25c8:1946", port, 0, 0)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]
    assert resolve_public("example.com", resolver) == ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"]
    tried = []

    class Conn:
        def __init__(self, host, ip, timeout):
            self.ip = ip
            tried.append(ip)

        def request(self, *a, **k):
            if self.ip == "93.184.216.34":
                raise ConnectionRefusedError()

        def getresponse(self):
            class R:
                status = 200

                def read(self, n=-1):
                    return b""
            return R()

        def close(self):
            pass

    assert one_click_unsubscribe("https://example.com/u", resolver=resolver, connection_factory=Conn) == 200
    assert tried == ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"]


def test_no_unsubscribe_button_for_suspicious_mail():
    record = {"id": "m1", "subject": "s", "unsubscribe_url": "https://example.com/u", "suspicious": 1,
              "phishing_reasons": ["DMARC failed"]}
    page = render_message_page(record, lambda a, m: "tok")
    assert "/action/unsubscribe" not in page


def test_pipeline_does_not_store_unsubscribe_for_suspicious(tmp_path):
    from quiet_inbox.pipeline import triage
    from quiet_inbox.rules import RuleEngine
    from factories import gmail_payload
    p = gmail_payload("m9", sender="a@example.com")
    p["payload"]["headers"] += [
        {"name": "Authentication-Results", "value": "mx.google.com; spf=fail; dkim=fail; dmarc=fail"},
        {"name": "List-Unsubscribe", "value": "<https://example.com/u>"},
        {"name": "List-Unsubscribe-Post", "value": "List-Unsubscribe=One-Click"},
    ]

    def transport(method, url, headers, body):
        if "/messages?" in url:
            return json.dumps({"messages": [{"id": "m9"}]}).encode()
        if "/messages/m9?" in url:
            return json.dumps(p).encode()
        if url.endswith("/labels") and method == "POST":
            return b'{"id": "L1"}'
        if url.endswith("/labels"):
            return b'{"labels": []}'
        return b"{}"

    store = Store(tmp_path / "db.sqlite3")
    triage(config_from_dict({}), GmailClient(lambda: "x", transport=transport), store, RuleEngine([]), None)
    rec = store.get_message("m9")
    assert rec["suspicious"] == 1 and rec["unsubscribe_url"] == "" and rec["category"] == "suspicious"


# pipeline dry run
def test_dry_run_then_real_run_processes_messages(tmp_path):
    from test_pipeline import FakeGmailTransport, FakeLLM
    from quiet_inbox.classifier import Classifier
    from quiet_inbox.pipeline import triage
    from quiet_inbox.rules import RuleEngine
    cfg = config_from_dict({})
    store = Store(tmp_path / "db.sqlite3")
    t = FakeGmailTransport()
    dry = triage(cfg, GmailClient(lambda: "x", transport=t), store, RuleEngine([]), Classifier(FakeLLM(), cfg.llm.categories),
                 dry_run=True)
    assert dry.processed == 2 and store.recent_messages() == []
    real = triage(cfg, GmailClient(lambda: "x", transport=t), store, RuleEngine([]), Classifier(FakeLLM(), cfg.llm.categories))
    assert real.processed == 2


# permissions and oauth errors
def test_tighten_permissions(tmp_path):
    p = tmp_path / "credentials.json"
    p.write_text('{"installed": {"client_id": "c", "client_secret": "s"}}')
    p.chmod(0o644)
    oauth.load_client_config(p)
    assert file_mode(p) == 0o600
    assert tighten_permissions(p) is False


@pytest.mark.parametrize("content", [None, "not json", "[]"])
def test_client_config_errors_are_oauth_errors(tmp_path, content):
    p = tmp_path / "c.json"
    if content is not None:
        p.write_text(content)
    with pytest.raises(oauth.OAuthError):
        oauth.load_client_config(p)


def test_private_dirs_created_0700(tmp_path):
    from quiet_inbox.files import write_private_text
    out = write_private_text(tmp_path / "a" / "b" / "c.txt", "x")
    assert file_mode(tmp_path / "a") == 0o700 and file_mode(tmp_path / "a" / "b") == 0o700
    assert file_mode(out) == 0o600


def test_server_token_file_created_private(tmp_path, monkeypatch):
    from quiet_inbox.cli import _server_token
    monkeypatch.delenv("QUIET_INBOX_SERVER_TOKEN", raising=False)
    cfg = config_from_dict({}, base_dir=tmp_path)
    token = _server_token(cfg)
    assert len(token) >= 32 and file_mode(tmp_path / "secrets" / "server-token") == 0o600
    assert _server_token(cfg) == token
