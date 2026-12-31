"""Tests for the final hardening: read guards, regex safety, retention, isolation and strict parsing."""
import http.client
import json
import threading

import pytest

from quiet_inbox.classifier import Classifier, parse_llm_output
from quiet_inbox.config import DEFAULT_CATEGORIES, ConfigError, TriageSection, config_from_dict
from quiet_inbox.decision import decide
from quiet_inbox.gmail import GmailClient
from quiet_inbox.message import decode_words
from quiet_inbox.net import HttpError
from quiet_inbox.phishing import assess, is_homograph
from quiet_inbox.pipeline import triage
from quiet_inbox.rules import RuleEngine, RuleError, regex_risk
from quiet_inbox.server import ServerOptions, make_server
from quiet_inbox.store import Store
from quiet_inbox.unsubscribe import is_public_ip

from factories import gmail_payload, make_msg, ok_verdict

AUTH_OK = "mx.google.com; spf=pass; dkim=pass; dmarc=pass"
AUTH_FAIL = "mx.google.com; spf=fail; dkim=fail; dmarc=fail"


def _rule(action="{category: notification, mark_read: true}", match="{subject_contains: hello}"):
    return RuleEngine.from_yaml_text("rules: [{name: r, match: %s, action: %s}]" % (match, action))


# mark_read uses the archive guards

def test_mark_read_needs_authentication_and_single_sender():
    t = TriageSection(auto_archive=True)
    msg = make_msg()
    rule = _rule().match(msg)
    assert decide(msg, t, "qi", rule=rule).mark_read is False
    assert decide(msg, t, "qi", rule=rule, verdict=ok_verdict()).mark_read is True
    t2 = TriageSection(auto_archive=True, never_archive_domains=["example.org"])
    assert decide(msg, t2, "qi", rule=rule, verdict=ok_verdict()).mark_read is False
    two = make_msg(sender="a@example.org, b@example.net")
    assert decide(two, t, "qi", rule=_rule().match(two) or rule, verdict=ok_verdict()).mark_read is False


# regex safety and sender rules

@pytest.mark.parametrize("pattern", [
    "(a+)+$", "(a?a?)+$", "(a?){30}a{30}", "(a|a)*b", "(a|ab)+c", r"(\w+\s?)*$", "(.*a){3}", r"(a)\1", "a*b*c*d*e*", "(?:x+y?)+z",
])
def test_dangerous_regex_refused(pattern):
    assert regex_risk(pattern)
    with pytest.raises(RuleError):
        RuleEngine.from_yaml_text("rules: [{name: r, match: {subject_regex: '%s'}, action: {category: x}}]" % pattern)


@pytest.mark.parametrize("pattern", [r"^\[ci\] build (passed|fixed)", r"invoice #\d+", r"(?:order|receipt) \d{4}", "a.*b"])
def test_safe_regex_allowed(pattern):
    assert regex_risk(pattern) is None


def test_sender_rules_need_a_single_from():
    eng = RuleEngine.from_yaml_text("rules: [{name: r, match: {from_domain: example.org}, action: {category: x}}]")
    assert eng.match(make_msg(sender="a@example.org")) is not None
    assert eng.match(make_msg(sender="a@example.org, b@evil.example")) is None
    eng = RuleEngine.from_yaml_text("rules: [{name: r, match: {from: 'a@example.org'}, action: {category: x}}]")
    assert eng.match(make_msg(sender="a@example.org")) is not None
    assert eng.match(make_msg(sender="a@example.org", extra_headers={"From": "a@example.org"})) is None
    assert eng.match(make_msg(sender="a@example.org, c@evil.example")) is None


# retention

def test_prune_clears_snippet_with_secure_delete(tmp_path):
    store = Store(tmp_path / "db.sqlite3")
    assert store.conn.execute("PRAGMA secure_delete").fetchone()[0] == 1
    store.save_message({"id": "old", "subject": "S", "snippet": "private preview", "body_text": "x", "received_at": 1})
    store.save_message({"id": "snip", "subject": "S", "snippet": "only snippet", "received_at": 2})
    assert store.prune_bodies(100) == 2
    for mid in ("old", "snip"):
        rec = store.get_message(mid)
        assert rec["snippet"] == "" and rec["body_text"] == "" and rec["subject"] == "S"


# pipeline isolation

class Transport:
    def __init__(self, bad=None, auth=AUTH_OK, ids=("m1", "m2")):
        self.ids = list(ids)
        self.bad = bad or {}
        self.auth = auth
        self.calls = []

    def __call__(self, method, url, headers, body):
        self.calls.append((method, url))
        if url.endswith("/labels") and method == "GET":
            return json.dumps({"labels": []}).encode()
        if url.endswith("/labels") and method == "POST":
            return json.dumps({"id": "L1"}).encode()
        if "/messages?" in url:
            return json.dumps({"messages": [{"id": i} for i in self.ids]}).encode()
        for mid in self.ids:
            if "/messages/%s?" % mid in url:
                if mid in self.bad:
                    bad = self.bad[mid]
                    if isinstance(bad, Exception):
                        raise bad
                    return bad
                p = gmail_payload(mid, sender="Alice <alice@example.org>", subject="Lunch?")
                p["payload"]["headers"].append({"name": "Authentication-Results", "value": self.auth})
                return json.dumps(p).encode()
        return b"{}"


class CountingLLM:
    def __init__(self, fail=False):
        self.calls = 0
        self.fail = fail

    def chat(self, system, user):
        self.calls += 1
        if self.fail:
            raise ConnectionRefusedError("down")
        return '{"category": "personal", "confidence": 0.9, "reason": "test"}'


def _run(tmp_path, transport, llm=None, cfg=None):
    cfg = cfg or config_from_dict({})
    store = Store(tmp_path / "db.sqlite3")
    llm = llm or CountingLLM()
    s = triage(cfg, GmailClient(lambda: "x", transport=transport), store, RuleEngine([]),
               Classifier(llm, cfg.llm.categories))
    return s, store, llm


@pytest.mark.parametrize("bad", [HttpError(200, b"response too large"), b"not json", b'{"id": "m1", "payload": 5}'])
def test_one_bad_message_does_not_stop_the_run(tmp_path, bad):
    s, store, _ = _run(tmp_path, Transport(bad={"m1": bad}))
    assert s.skipped == 1 and s.processed == 1 and store.get_message("m2") is not None


@pytest.mark.parametrize("status", [401, 403, 429, 500, 503])
def test_auth_and_server_errors_still_stop_the_run(tmp_path, status):
    with pytest.raises(HttpError):
        _run(tmp_path, Transport(bad={"m1": HttpError(status, b"")}))


def test_suspicious_mail_is_labeled_without_the_model(tmp_path):
    llm = CountingLLM(fail=True)
    s, store, _ = _run(tmp_path, Transport(auth=AUTH_FAIL, ids=("m1",)), llm=llm)
    assert s.processed == 1 and s.deferred == 0 and llm.calls == 0
    rec = store.get_message("m1")
    assert rec["category"] == "suspicious" and rec["suspicious"] == 1


def test_model_is_not_retried_after_it_fails_in_a_run(tmp_path):
    llm = CountingLLM(fail=True)
    s, store, _ = _run(tmp_path, Transport(), llm=llm)
    assert s.deferred == 2 and llm.calls == 1 and store.get_message("m1") is None


def test_retention_zero_drops_snippet(tmp_path):
    cfg = config_from_dict({"triage": {"body_retention_days": 0}})
    _, store, _ = _run(tmp_path, Transport(ids=("m1",)), cfg=cfg)
    assert store.get_message("m1")["snippet"] == ""


# configuration

@pytest.mark.parametrize("section,key,value", [
    ("llm", "timeout_seconds", float("nan")), ("llm", "timeout_seconds", float("inf")),
    ("triage", "archive_min_confidence", float("nan")), ("llm", "few_shot_examples", -1),
    ("triage", "learned_min_corrections", 0), ("send", "max_per_run", 0), ("triage", "body_retention_days", float("inf")),
])
def test_config_rejects_bad_numbers(section, key, value):
    with pytest.raises(ConfigError):
        config_from_dict({section: {key: value}})


def test_config_accepts_zero_examples():
    assert config_from_dict({"llm": {"few_shot_examples": 0}}).llm.few_shot_examples == 0


# phishing

def test_protected_domain_without_dmarc_pass_even_without_trusted_results():
    v = assess(make_msg(sender="a@safebank.example"), protected_domains=["safebank.example"])
    assert "protected domain without a DMARC pass" in v.reasons and v.suspicious


def test_every_reply_to_address_is_checked():
    msg = make_msg(sender="a@example.com",
                   extra_headers={"Authentication-Results": AUTH_OK, "Reply-To": "b@example.com, c@evil.example"})
    assert msg.reply_to_domains == ["example.com", "evil.example"]
    assert "Reply-To points to a different domain" in assess(msg).reasons


def test_homograph_and_mixed_script_domains():
    puny = "xn--" + "s\u0430febank".encode("punycode").decode("ascii") + ".example"
    assert is_homograph(puny, "safebank.example")
    assert not is_homograph("safebank.example", "safebank.example")
    v = assess(make_msg(sender="a@%s" % puny, extra_headers={"Authentication-Results": AUTH_OK}),
               protected_domains=["safebank.example"])
    assert "sender domain is a homograph of a protected domain" in v.reasons and v.suspicious
    raw = make_msg(sender="a@s\u0430febank.example", extra_headers={"Authentication-Results": AUTH_OK})
    assert "sender domain mixes Latin and other scripts" in assess(raw).reasons


# unsubscribe, headers, model output

@pytest.mark.parametrize("ip", ["::808:808", "100::1", "2001:0:4136:e378:8000:63bf:3fff:fdd2"])
def test_more_ipv6_prefixes_blocked(ip):
    assert not is_public_ip(ip)


def test_exotic_charsets_stay_encoded_in_headers():
    raw = "=?utf-7?Q?+AGEAYgBj-?="
    assert decode_words(raw) == raw
    assert decode_words("=?iso-8859-1?Q?caf=E9?=") == "caf\u00e9"


@pytest.mark.parametrize("raw", [
    '{"category": "personal", "confidence": 0.9, "archive": true}',
    '{"category": "personal", "confidence": 0.9, "reason": 5}',
    '{"category": ["personal"], "confidence": 0.9, "reason": "test"}',
    '{"confidence": 0.9, "reason": "test"}',
    '[{"category": "personal"}]',
    '{"category": "personal", "confidence": 0.9, "reason": "test"} {"category": "promotion"}',
])
def test_model_output_must_match_the_schema(raw):
    c = parse_llm_output(raw, DEFAULT_CATEGORIES)
    assert c.category == "review" and c.source == "fallback"


def test_duplicate_origin_header_refused(tmp_path):
    store = Store(tmp_path / "db.sqlite3")

    class A:
        def archive(self, m): pass
        def mark_read(self, m): pass
        def unsubscribe(self, m): pass

    server = make_server(ServerOptions("127.0.0.1", 0, "k" * 40), store, A())
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        port = server.server_address[1]
        for extra in (("Origin", "http://127.0.0.1:%d" % port), ("Sec-Fetch-Site", "same-origin")):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.putrequest("POST", "/login", skip_host=True)
            conn.putheader("Host", "127.0.0.1:%d" % port)
            conn.putheader(extra[0], extra[1])
            conn.putheader(extra[0], "http://attacker.example" if extra[0] == "Origin" else "cross-site")
            body = b"token=" + b"k" * 40
            conn.putheader("Content-Type", "application/x-www-form-urlencoded")
            conn.putheader("Content-Length", str(len(body)))
            conn.endheaders(body)
            assert conn.getresponse().status == 403
            conn.close()
    finally:
        server.shutdown()
        server.server_close()

def test_oauth_callback_refuses_duplicate_host_and_bad_state(tmp_path):
    import urllib.parse
    from quiet_inbox import oauth

    urls = []
    seen = []
    statuses = []

    def printer(text):
        urls.append(text.split("\n", 1)[1])

    def transport(url, body):
        seen.append(urllib.parse.parse_qs(body.decode()))
        return {"access_token": "a", "refresh_token": "r", "expires_in": 3600}

    def browser():
        import time as _t
        while not urls:
            _t.sleep(0.01)
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(urls[0]).query)
        port = urllib.parse.urlsplit(q["redirect_uri"][0]).port
        state = q["state"][0]
        good_host = "127.0.0.1:%d" % port

        def get(path, hosts):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.putrequest("GET", path, skip_host=True)
            for h in hosts:
                conn.putheader("Host", h)
            conn.endheaders()
            statuses.append(conn.getresponse().status)
            conn.close()

        get("/callback?state=%s&code=c1" % state, [good_host, "attacker.example"])
        get("/callback?state=wrong&code=c1", [good_host])
        get("/other?state=%s&code=c1" % state, [good_host])
        get("/callback?state=%s&code=c1" % state, [good_host])

    t = threading.Thread(target=browser, daemon=True)
    t.start()
    token = oauth.run_local_flow(oauth.ClientConfig("cid", "s"), ["scope"], tmp_path / "token.json",
                                 open_browser=False, timeout=20, transport=transport, printer=printer)
    t.join(5)
    assert statuses == [400, 400, 400, 200]
    assert token["access_token"] == "a" and seen[0]["code"] == ["c1"] and "code_verifier" in seen[0]


def test_accented_latin_idn_is_not_mixed_script():
    for dom in ("caf\u00e9.example", "a\u00e7\u00e3o.example", "xn--exmple-cua.example", "m\u00fcnchen.example"):
        msg = make_msg(sender="news@%s" % dom, extra_headers={"Authentication-Results": AUTH_OK})
        v = assess(msg)
        assert "sender domain mixes Latin and other scripts" not in v.reasons and not v.suspicious
    puny = "xn--" + "s\u0430febank".encode("punycode").decode("ascii") + ".example"
    msg = make_msg(sender="a@%s" % puny, extra_headers={"Authentication-Results": AUTH_OK})
    assert "sender domain mixes Latin and other scripts" in assess(msg).reasons
