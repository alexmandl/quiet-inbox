"""Regression tests for hardening of address parsing, sessions and network checks."""
import http.client
import socket

import pytest

from quiet_inbox import oauth
from quiet_inbox.classifier import is_loopback_url, parse_llm_output
from quiet_inbox.cli import GmailActions, _viewer_url, main
from quiet_inbox.config import DEFAULT_CATEGORIES, TriageSection, config_from_dict
from quiet_inbox.decision import decide
from quiet_inbox.feedback import detect_correction
from quiet_inbox.files import file_mode
from quiet_inbox.gmail import EndpointNotAllowed, check_endpoint
from quiet_inbox.phishing import assess, parse_authentication_results, strip_quotes_and_comments
from quiet_inbox.rules import RuleAction, RuleEngine, RuleError, RuleMatch
from quiet_inbox.store import Store
from quiet_inbox.unsubscribe import UnsubscribeError, is_public_ip, one_click_unsubscribe, validate_url

from factories import make_msg, ok_verdict

PASS = "mx.google.com; spf=pass; dkim=pass; dmarc=pass"


def test_quoted_local_part_cannot_inject_clauses():
    header = ('mx.google.com; dkim=fail header.i=@example.com; '
              'spf=fail smtp.mailfrom="x; dkim=pass; dmarc=pass "@attacker.example; dmarc=fail header.from=example.com')
    res = parse_authentication_results([header], ["mx.google.com"])
    assert (res.spf, res.dkim, res.dmarc) == ("fail", "fail", "fail")


def test_parenthesis_inside_quotes_is_not_a_comment():
    assert "dmarc=fail" in strip_quotes_and_comments('a; spf=pass smtp.mailfrom="(x"@e.example; dmarc=fail')


def test_worst_result_wins_for_repeated_dmarc():
    res = parse_authentication_results(["mx.google.com; dmarc=pass; dmarc=fail"], ["mx.google.com"])
    assert res.dmarc == "fail"


def test_brand_mention_does_not_hide_lookalike_of_other_brand():
    v = assess(make_msg(sender="Alphabank Support <help@betabamk.example>", extra_headers={"Authentication-Results": PASS}),
               protected_domains=["alphabank.example", "betabank.example"])
    assert v.suspicious and len(v.reasons) == 2


def test_token_file_permissions_tightened_on_read(tmp_path):
    p = tmp_path / "token.json"
    p.write_text('{"access_token": "a", "expires_at": 99999999999}')
    p.chmod(0o644)
    oauth.TokenManager(oauth.ClientConfig("c", "s"), p).access_token()
    assert file_mode(p) == 0o600


@pytest.mark.parametrize("content", ["not json", "[1]"])
def test_corrupted_token_is_oauth_error(tmp_path, content):
    p = tmp_path / "token.json"
    p.write_text(content)
    with pytest.raises(oauth.OAuthError):
        oauth.TokenManager(oauth.ClientConfig("c", "s"), p).access_token()


def test_installed_section_must_be_object(tmp_path):
    p = tmp_path / "c.json"
    p.write_text('{"installed": "x"}')
    with pytest.raises(oauth.OAuthError):
        oauth.load_client_config(p)


def test_backend_refuses_unsubscribe_for_suspicious(tmp_path):
    s = Store(tmp_path / "db.sqlite3")
    s.save_message({"id": "m1", "suspicious": 1, "unsubscribe_url": "https://example.com/u"})
    with pytest.raises(ValueError):
        GmailActions(gmail=None, store=s).unsubscribe("m1")


def test_server_refuses_unsubscribe_for_suspicious(tmp_path):
    import threading
    import urllib.parse
    from quiet_inbox.server import ServerOptions, cookie_name, make_server
    store = Store(tmp_path / "db.sqlite3")
    store.save_message({"id": "m1", "suspicious": 1, "unsubscribe_url": "https://example.com/u"})
    calls = []

    class A:
        def archive(self, m): calls.append(m)
        def mark_read(self, m): calls.append(m)
        def unsubscribe(self, m): calls.append(m)

    token = "k" * 40
    server = make_server(ServerOptions("127.0.0.1", 0, token), store, A())
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        keys = server.keys
        sid = keys.new_session()
        port = server.server_address[1]
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        body = urllib.parse.urlencode({"id": "m1", "csrf": keys.csrf(sid, "unsubscribe", "m1")})
        conn.request("POST", "/action/unsubscribe", body=body, headers={
            "Host": "127.0.0.1:%d" % port, "Content-Type": "application/x-www-form-urlencoded",
            "Cookie": "%s=%s" % (cookie_name(port), sid)})
        assert conn.getresponse().status == 403 and calls == []
    finally:
        server.shutdown()
        server.server_close()


def test_ipv4_translated_prefix_blocked():
    assert not is_public_ip("::ffff:0:7f00:1")


def test_del_character_rejected():
    with pytest.raises(UnsubscribeError):
        validate_url("https://example.com/\x7f")


def resolver(*ips):
    def r(host, port, family=0, type_=0):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port)) for ip in ips]
    return r


def test_candidates_capped_and_http_exceptions_caught():
    tried = []

    class Conn:
        def __init__(self, host, ip, timeout):
            tried.append((ip, timeout))

        def request(self, *a, **k):
            raise http.client.BadStatusLine("garbage")

        def close(self):
            pass

    ips = ["93.184.216.%d" % i for i in range(1, 10)]
    with pytest.raises(UnsubscribeError):
        one_click_unsubscribe("https://example.com/u", resolver=resolver(*ips), connection_factory=Conn, timeout=5)
    assert len(tried) == 4 and all(t <= 5 for _, t in tried)


def test_viewer_url_brackets_ipv6():
    assert _viewer_url(config_from_dict({"server": {"host": "::1"}})) == "http://[::1]:8765"
    assert _viewer_url(config_from_dict({})) == "http://127.0.0.1:8765"


@pytest.mark.parametrize("url", ["http://[::1", "http://user:pw@localhost:11434", "http://127.0.0.1:11434/?x=1",
                                 "http://127.0.0.1:11434/#f", "http://127.0.0.1:99999"])
def test_loopback_url_rejects_odd_forms(url):
    assert not is_loopback_url(url)


def test_check_endpoint_bad_port():
    with pytest.raises(EndpointNotAllowed):
        check_endpoint("GET", "https://gmail.googleapis.com:99999/gmail/v1/users/me/profile")


def test_boolean_confidence_is_zero():
    assert parse_llm_output('{"category": "promotion", "confidence": true}', DEFAULT_CATEGORIES).confidence == 0.0


def test_trailing_dot_domains():
    msg = make_msg(sender="alice@example.org.")
    assert msg.from_domain == "example.org"
    engine = RuleEngine.from_yaml_text("rules: [{name: a, match: {from_domain: example.org.}, action: {category: personal}}]")
    assert engine.match(msg) is not None
    rule = RuleMatch("r", RuleAction(category="newsletter", archive=True))
    t = TriageSection(auto_archive=True, never_archive_domains=["example.org."])
    assert decide(make_msg(sender="a@example.org"), t, "qi", rule=rule, verdict=ok_verdict()).archive is False


@pytest.mark.parametrize("text", [
    "rules: [{name: x, match: {from: a@example.com}, action: {category: ''}}]",
    "rules: [{name: x, match: {from: a@example.com}, action: {category: a, label: 5}}]",
])
def test_rule_action_types(text):
    with pytest.raises(RuleError):
        RuleEngine.from_yaml_text(text)


def test_ambiguous_correction_ignored():
    assert detect_correction("qi/promotion", ["qi/finance", "qi/personal"], "qi") is None


def test_cli_clean_error_for_bad_llm_url(tmp_path, capsys):
    cfg = tmp_path / "config.yaml"
    cfg.write_text("llm:\n  base_url: https://llm.example.com\n")
    assert main(["--config", str(cfg), "check"]) == 2
    assert "localhost" in capsys.readouterr().err


def test_empty_server_token_file_is_regenerated(tmp_path, monkeypatch):
    from quiet_inbox.cli import _server_token
    monkeypatch.delenv("QUIET_INBOX_SERVER_TOKEN", raising=False)
    (tmp_path / "secrets").mkdir()
    (tmp_path / "secrets" / "server-token").write_text("\n")
    assert len(_server_token(config_from_dict({}, base_dir=tmp_path))) >= 32
