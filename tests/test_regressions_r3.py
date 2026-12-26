"""Regression tests for From parsing, MIME depth, DKIM handling and error paths."""
import base64
import socket

import pytest

from quiet_inbox import net
from quiet_inbox.cli import main
from quiet_inbox.config import ConfigError, TriageSection, load_config
from quiet_inbox.decision import decide
from quiet_inbox.feedback import sync_corrections
from quiet_inbox.message import Message, decode_words, parse_message
from quiet_inbox.phishing import assess, parse_authentication_results
from quiet_inbox.rules import RuleAction, RuleEngine, RuleError, RuleMatch
from quiet_inbox.store import Store
from quiet_inbox.unsubscribe import UnsubscribeError, one_click_unsubscribe, resolve_public, validate_url

from factories import b64, make_msg, ok_verdict

PASS = "mx.google.com; spf=pass; dkim=pass; dmarc=pass"


def enc(text: str) -> str:
    return "=?UTF-8?B?" + base64.b64encode(text.encode("utf-8")).decode("ascii") + "?="


# 1 subject_regex keeps escapes
@pytest.mark.parametrize("pattern,subject,expected", [
    (r"order \d+", "Order 42", True),
    (r"order \D+", "Order 42", False),
    (r"^\S+$", "hello", True),
    (r"^\S+$", "hello world", False),
    (r"\W", "abc", False),
    (r"\B", "abc", True),
    (r"\Ahello", "hello there", True),
    (r"invoice\Z", "your INVOICE", True),
])
def test_subject_regex_preserves_escapes(pattern, subject, expected):
    engine = RuleEngine.from_yaml_text(
        "rules:\n  - name: r\n    match:\n      subject_regex: '%s'\n    action: {category: finance}\n" % pattern)
    assert (engine.match(make_msg(subject=subject)) is not None) is expected


# 2 DKIM worst result
@pytest.mark.parametrize("results,expected", [
    (["neutral", "fail"], "fail"),
    (["temperror", "fail"], "fail"),
    (["none", "permerror"], "permerror"),
    (["neutral", "temperror"], "temperror"),
    (["fail", "pass"], "pass"),
])
def test_dkim_multiple_results_use_worst(results, expected):
    header = "mx.google.com; " + "; ".join("dkim=%s header.i=@example.com" % r for r in results) + "; dmarc=none"
    assert parse_authentication_results([header], ["mx.google.com"]).dkim == expected


def test_dkim_fail_after_neutral_flags_message():
    header = "mx.google.com; dkim=neutral; dkim=fail; dmarc=none; spf=pass"
    v = assess(make_msg(sender="a@example.com", extra_headers={"Authentication-Results": header}))
    assert v.suspicious


# 3 RFC 2047 and multiple From
def test_decode_words():
    assert decode_words(enc("Safebank") + " Team") == "Safebank Team"
    assert decode_words("=?broken?X?zzz?=") == "=?broken?X?zzz?="
    assert decode_words("plain") == "plain"


def test_encoded_display_name_is_decoded_for_phishing_checks():
    msg = make_msg(sender="%s <help@other.example>" % enc('ceo@example.com'),
                   extra_headers={"Authentication-Results": PASS})
    assert msg.from_name == "ceo@example.com" and msg.from_addr == "help@other.example"
    v = assess(msg)
    assert any("display name" in r for r in v.reasons)


def test_encoded_from_header_and_subject():
    msg = make_msg(sender=enc("Alice") + " <alice@example.org>", subject=enc("caf\u00e9"))
    assert msg.from_name == "Alice" and msg.from_addr == "alice@example.org"
    assert msg.subject == "caf\u00e9"


def test_multiple_from_addresses_are_collected_and_flagged():
    msg = make_msg(sender="Trusted <trusted@example.org>, Attacker <evil@other.example>",
                   extra_headers={"Authentication-Results": PASS})
    assert msg.from_addresses == ["trusted@example.org", "evil@other.example"]
    v = assess(msg, protected_domains=["other.example".replace("other", "otherr")])
    assert any("more than one address" in r for r in v.reasons)


def test_second_from_address_lookalike_is_checked():
    msg = make_msg(sender="A <a@example.org>, B <b@safebamk.example>", extra_headers={"Authentication-Results": PASS})
    v = assess(msg, protected_domains=["safebank.example"])
    assert v.suspicious and any("looks like" in r for r in v.reasons)


def test_duplicate_from_headers_flagged():
    msg = Message(id="m1", headers={"from": ["a@example.org", "b@example.net"],
                                    "authentication-results": [PASS]})
    assert msg.from_addresses == ["a@example.org", "b@example.net"]
    assert any("more than one" in r for r in assess(msg).reasons)


@pytest.mark.parametrize("sender", ["a@example.org, b@example.net", "Desk <a@example.org>, Team <a@example.org>"])
def test_multiple_from_never_archived(sender):
    rule = RuleMatch("r", RuleAction(category="newsletter", archive=True))
    msg = make_msg(sender=sender)
    assert decide(msg, TriageSection(auto_archive=True), "qi", rule=rule, verdict=ok_verdict()).archive is False
    single = make_msg(sender="a@example.org")
    assert decide(single, TriageSection(auto_archive=True), "qi", rule=rule, verdict=ok_verdict()).archive is True


# 4 unsubscribe non ASCII and invalid IDNA
@pytest.mark.parametrize("url", ["https://ex\u00e4mple.com/u", "https://example.com/\u00fcnsub", "https://example.com/\u00a0"])
def test_non_ascii_unsubscribe_url_rejected(url):
    with pytest.raises(UnsubscribeError):
        validate_url(url)


def test_invalid_idna_label_is_clean_error():
    def bad_resolver(host, port, family=0, type_=0):
        raise UnicodeError("label too long")
    with pytest.raises(UnsubscribeError):
        resolve_public("a" * 70 + ".example", bad_resolver)
    with pytest.raises(UnsubscribeError):
        one_click_unsubscribe("https://" + "a" * 70 + ".example/u", resolver=bad_resolver)


# 5 learn skips deleted messages
class Gmail404:
    def __init__(self):
        self.seen = []

    def get_label_ids(self, mid):
        self.seen.append(mid)
        if mid == "gone":
            raise net.HttpError(404, b"not found")
        return ["L2"]

    def label_names(self, ids):
        return ["quiet-inbox/personal"]


def test_learn_skips_deleted_messages(tmp_path):
    s = Store(tmp_path / "db.sqlite3")
    for mid, ts in (("gone", 20), ("kept", 10)):
        s.save_message({"id": mid, "from_addr": "a@example.com", "subject": "Hi", "category": "promotion",
                        "label": "quiet-inbox/promotion", "received_at": ts})
    g = Gmail404()
    assert sync_corrections(g, s, "quiet-inbox") == 1
    assert g.seen == ["gone", "kept"] and s.get_message("kept")["category"] == "personal"


def test_learn_propagates_other_http_errors(tmp_path):
    class Gmail500(Gmail404):
        def get_label_ids(self, mid):
            raise net.HttpError(500, b"boom")
    s = Store(tmp_path / "db.sqlite3")
    s.save_message({"id": "m1", "label": "quiet-inbox/promotion", "received_at": 1})
    with pytest.raises(net.HttpError):
        sync_corrections(Gmail500(), s, "quiet-inbox")


# 6 malformed YAML
def test_malformed_config_yaml_is_config_error(tmp_path, capsys):
    cfg = tmp_path / "config.yaml"
    cfg.write_text("gmail: [unclosed\n  bad: :\n")
    with pytest.raises(ConfigError):
        load_config(cfg)
    assert main(["--config", str(cfg), "check"]) == 2
    err = capsys.readouterr().err
    assert "not valid YAML" in err and "Traceback" not in err


def test_malformed_rules_yaml_is_rule_error(tmp_path, capsys):
    cfg = tmp_path / "config.yaml"
    cfg.write_text("{}\n")
    (tmp_path / "rules.yaml").write_text("rules: [\n  - name: x\n")
    with pytest.raises(RuleError):
        RuleEngine.from_file(tmp_path / "rules.yaml")
    assert main(["--config", str(cfg), "check"]) == 2
    assert "not valid YAML" in capsys.readouterr().err


# 7 MIME depth
def nested(depth):
    part = {"mimeType": "text/plain", "body": {"data": b64("deep body")}}
    for _ in range(depth):
        part = {"mimeType": "multipart/mixed", "parts": [part]}
    return {"id": "m1", "payload": {"mimeType": "multipart/mixed", "parts": [part], "headers": []}}


def test_deeply_nested_mime_does_not_crash():
    msg = parse_message(nested(3000))
    assert msg.id == "m1" and msg.body_text == ""


def test_normal_nesting_still_parsed():
    assert parse_message(nested(5)).body_text == "deep body"
