import html
import http.client
import json
import re
import socket
import threading

import pytest

from factories import gmail_payload
from quiet_inbox import rules_chat as chat, rules_chat_api as api
from quiet_inbox.pipeline import triage
from quiet_inbox.rules import RuleEngine
from quiet_inbox.server import ServerOptions, cookie_name, make_server
from test_rules_chat import RULE, activate, setup_chat
from test_spam import Transport, client

PASS = "mx.example.com; dmarc=pass; spf=pass; dkim=pass"


def deliver(store, cfg, mid, subject="Weekly", sender="news@example.com", auth=PASS, rules=None,
            text="plain body"):
    message = gmail_payload(mid, sender=sender, subject=subject, text=text)
    message["payload"]["headers"].append({"name": "Authentication-Results", "value": auth})
    transport = Transport({mid: message})
    summary = triage(cfg, client(transport), store, rules or RuleEngine([]))
    assert summary.processed == 1
    assert not transport.modifies()[0][1]["removeLabelIds"]
    return store.get_message(mid)


@pytest.mark.parametrize("bad", [
    *[dict(RULE, action={"category": "newsletter", key: True})
      for key in ("archive", "delete", "mark_read", "skip_phishing", "ignore_codes", "hide")],
    dict(RULE, action={"highlight": False}), dict(RULE, action={"category": "TRASH"}),
    dict(RULE, action={"category": "newsletter", "highlight": True}),
    dict(RULE, match={"subject_regex": ".*"}), dict(RULE, match={"from": "*@example.com"}),
    dict(RULE, match={"subject_contains": ".*weekly.*"}), dict(RULE, match={"subject_contains": "the"}),
    dict(RULE, match={"subject_contains": "verification code"}), dict(RULE, match={"subject_contains": "DMARC"}),
    dict(RULE, match={"subject_contains": "payment failed"}), dict(RULE, match={}),
    dict(RULE, match={"from_domain": "com"}), dict(RULE, mode="none"),
    dict(RULE, until="2000-01-01"), dict(RULE, override=True),
    dict(RULE, **{"except": RULE["match"]}), dict(RULE, action={"category": ["newsletter"]}),
])
def test_creation_and_forged_active_rule(setup_chat, bad):
    store, cfg = setup_chat
    cfg.triage.auto_archive = True
    with pytest.raises(ValueError):
        chat.preview(store, cfg, bad, draft=True)
    assert not chat.listing(store, True)
    # Forge both records so the runtime validator has to check the payload itself.
    with store.conn:
        raw = json.dumps(bad)
        store.conn.execute("INSERT INTO chat_rules VALUES (1,?,'active',1)", (raw,))
        store.conn.execute("INSERT INTO chat_history VALUES (1,1,'activate',?,1)", (raw,))
    assert deliver(store, cfg, "blocked")["category"] == "review"
    activate(store, cfg)
    assert deliver(store, cfg, "allowed")["category"] == "newsletter"


@pytest.mark.parametrize("key,value", [("protected_senders", "news@example.com"), ("protected_domains", "example.com")])
def test_protections_apply_to_existing_and_indirect_matches(setup_chat, key, value):
    store, cfg = setup_chat
    activate(store, cfg)
    activate(store, cfg, dict(RULE, match={"subject_contains": "Weekly"}))
    assert deliver(store, cfg, "before")["category"] == "newsletter"
    setattr(cfg.rules_chat, key, [value])
    with pytest.raises(ValueError):
        chat.preview(store, cfg, RULE)
    assert deliver(store, cfg, "after")["category"] == "review"


@pytest.mark.parametrize("auth", [
    PASS.replace("spf=pass", "spf=fail"), PASS.replace("dkim=pass", "dkim=fail"),
    PASS.replace("dmarc=pass", "dmarc=fail"), PASS.replace("spf=pass", "spf=softfail"),
    PASS.replace("dkim=pass", "dkim=temperror"), PASS.replace("mx.", "untrusted."), "",
])
def test_reductions_require_auth_even_below_threshold(setup_chat, auth):
    store, cfg = setup_chat
    cfg.phishing.threshold = 100
    activate(store, cfg)
    assert deliver(store, cfg, "blocked", auth=auth)["category"] == "review"
    assert deliver(store, cfg, "allowed")["category"] == "newsletter"


def test_learned_important_is_protected_in_preview_and_live_triage(setup_chat):
    store, cfg = setup_chat
    for i in range(cfg.triage.learned_min_corrections):
        store.add_correction(str(i), "news@example.com", "Weekly", "review", "important")
    before = deliver(store, cfg, "before")
    rule = dict(RULE, match={"from_domain": "example.com"})
    now = before["received_at"]
    assert chat.preview(store, cfg, rule, clock=lambda: now)["preview"]["protected"] == 1
    activate(store, cfg, rule, now)
    after = deliver(store, cfg, "after")
    assert (after["category"], after["source"]) == ("important", "learned")
    assert deliver(store, cfg, "other", sender="other@example.com")["category"] == "newsletter"


def test_preview_protects_legacy_trailing_dot_domain(setup_chat):
    store, cfg = setup_chat
    cfg.rules_chat.protected_domains = ["example.com"]
    store.save_message(dict(id="legacy", received_at=100, from_addr="news@updates.example.com.",
                            subject="Weekly", auth_ok=1, category="review"))
    rule = dict(RULE, match={"subject_contains": "Weekly"})
    assert chat.preview(store, cfg, rule, clock=lambda: 100)["preview"]["protected"] == 1


def test_pipeline_precedence_and_application_history(setup_chat):
    store, cfg = setup_chat
    cfg.phishing.payment_brands = {"Example Service": ["billing.example.com"]}
    cfg.triage.auto_archive = True
    rule = dict(RULE, match={"name_contains": "Updates"})
    sender = "Updates <news@updates.example.com>"
    rid = activate(store, cfg, rule)
    yaml = RuleEngine.from_yaml_text("""
rules:
  - match: {subject_contains: Weekly}
    action: {category: promotion, archive: true, mark_read: true}
""")
    assert deliver(store, cfg, "normal", sender=sender, rules=yaml)["category"] == "newsletter"
    assert deliver(store, cfg, "code", "Login code", sender)["source"] == "verification-code"
    assert deliver(store, cfg, "scam", "Example Service payment failed", sender)["category"] == "suspicious"
    fail = PASS.replace("dmarc=pass", "dmarc=fail")
    assert deliver(store, cfg, "both", "Login code", sender, fail)["category"] == "suspicious"
    cfg.triage.always_highlight_senders = ["news@updates.example.com"]
    highlighted = deliver(store, cfg, "highlight", sender=sender)
    assert highlighted["always_highlighted"] and highlighted["category"] == "review"
    assert api.run(store, cfg, "affected", {"id": rid})["items"] == ["normal"]
    cfg.triage.always_highlight_senders = []
    cfg.rules_chat.enabled = False
    assert deliver(store, cfg, "disabled", sender=sender)["category"] == "review"


def test_specificity_pause_and_positive_actions(setup_chat):
    store, cfg = setup_chat
    specific = activate(store, cfg)
    activate(store, cfg, {"match": {"from_domain": "example.com"}, "action": {"category": "important"}}, 200)
    assert deliver(store, cfg, "first")["category"] == "newsletter"
    chat.change(store, cfg, "pause", specific)
    assert deliver(store, cfg, "second")["category"] == "important"
    chat.change(store, cfg, "reactivate", specific, clock=lambda: 300)
    assert deliver(store, cfg, "third")["category"] == "newsletter"
    activate(store, cfg, dict(RULE, action={"highlight": True}), 400)
    assert deliver(store, cfg, "last")["always_highlighted"]
    assert not deliver(store, cfg, "failed", auth="")["always_highlighted"]


@pytest.fixture
def viewer(setup_chat):
    store, cfg = setup_chat
    server = make_server(ServerOptions(port=0, token="t" * 40, config=cfg), store, None)
    thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
    thread.start()
    port = server.server_port
    sid = server.keys.new_session()
    host = "127.0.0.1:%d" % port

    def request(path, body=None, *, method=None, **overrides):
        command = path.split("/")[-1]
        headers = {"Cookie": "%s=%s" % (cookie_name(port), sid), "Host": host, "Origin": "http://" + host,
                   "Content-Type": "application/json", "X-CSRF-Token": server.keys.csrf(sid, "rules-chat", command)}
        headers.update(overrides)
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
        if isinstance(body, dict):
            body = json.dumps(body)
        conn.request(method or ("GET" if body is None else "POST"), path, body=body,
                     headers={k: v for k, v in headers.items() if v is not None})
        if "Content-Length" in overrides:
            conn.sock.shutdown(socket.SHUT_WR)
        response = conn.getresponse()
        text = response.read().decode()
        conn.close()
        return response.status, text, response.headers

    yield request, cfg, store
    server.shutdown()
    server.server_close()
    thread.join()


@pytest.mark.parametrize("enabled", [False, True])
def test_chat_auth_and_origin_precede_feature_check(viewer, enabled):
    request, cfg, _ = viewer
    cfg.rules_chat.enabled = enabled
    for path in ("/rules-chat", "/rules-chat/draft", "/static/rules_chat.js"):
        assert request(path, Cookie=None)[0] == 401
        assert request(path, {}, Cookie=None)[0] == 401
        assert request(path, {}, Cookie=None, Origin="https://example.org")[0] == 403


@pytest.mark.parametrize("method", ["GET", "HEAD"])
def test_chat_post_only_routes(viewer, method):
    request, _, _ = viewer
    for command in api.COMMANDS:
        status, _, headers = request("/rules-chat/" + command, method=method)
        assert status == 405
        assert headers["Allow"] == "POST"
    assert request("/rules-chat/unknown", method=method)[0] == 404


def test_disabled_and_authenticated_assets(viewer):
    request, cfg, _ = viewer
    paths = ("/rules-chat", "/static/rules_chat.js", "/rules-chat/history", "/rules-chat/list")
    cfg.rules_chat.enabled = False
    for path in paths:
        assert request(path)[0] == 404
    assert request("/rules-chat/draft", {"rule": RULE})[0] == 404
    assert "/rules-chat" not in request("/")[1]
    cfg.rules_chat.enabled = True
    for path in paths:
        assert request(path, Cookie=None)[0] == 401
        assert request(path)[0] == 200
    assert "/rules-chat" in request("/")[1]
    _, page, headers = request("/rules-chat")
    assert "script-src 'self';" in headers["Content-Security-Policy"]
    assert "connect-src 'self'" in headers["Content-Security-Policy"]
    assert 'id="theme-toggle"' in page
    assert re.findall(r"<script.*?</script>", page, re.S) == [
        '<script src="/static/rules_chat.js"></script>', '<script src="/static/viewer.js"></script>']
    js = request("/static/rules_chat.js")[1]
    assert "textContent" in js and "createElement" in js
    assert not any(term in js for term in ("innerHTML", "eval(", "document.write", "outerHTML"))


def test_api_guards_body_and_lifecycle(viewer):
    request, cfg, store = viewer
    path = "/rules-chat/draft"
    body = json.dumps({"rule": RULE})
    tokens = json.loads(html.unescape(re.search('data-tokens="([^"]+)"', request("/rules-chat")[1])[1]))
    for headers, status in [
        ({"Host": "example.com"}, 400), ({"Cookie": ""}, 401), ({"Origin": "https://example.com"}, 403),
        ({"Origin": None}, 403), ({"Sec-Fetch-Site": "cross-site"}, 403), ({"X-CSRF-Token": None}, 403),
        ({"X-CSRF-Token": tokens["activate"]}, 403), ({"Content-Type": "text/plain"}, 400),
        ({"Content-Length": str(len(body) + 1)}, 400), ({"Transfer-Encoding": "chunked"}, 400),
    ]:
        assert request(path, body, **headers)[0] == status
    assert request(path, body.ljust(16385))[0] == 400
    assert request(path, '{"rule":null,' + body[1:])[0] == 400
    assert request(path)[0] == 405
    assert not chat.listing(store, True)
    cfg.rules_chat.max_body_bytes = len(body) - 1
    assert request(path, body)[0] == 400
    cfg.rules_chat.max_body_bytes = 16384
    code, data, _ = request(path, body.ljust(16384), **{"X-CSRF-Token": tokens["draft"]})
    assert code == 200
    payload = {"token": json.loads(data)["token"]}
    code, data, _ = request("/rules-chat/activate", payload)
    assert code == 200 and request("/rules-chat/activate", payload)[0] == 400
    for command in ("pause", "reactivate", "undo"):
        assert request("/rules-chat/" + command, {"id": json.loads(data)["id"]})[0] == 200
    assert len(json.loads(request("/rules-chat/history")[1])["items"]) == 5


@pytest.mark.parametrize("category,priority", [
    ("important", "normal"), ("suspicious", "normal"), ("personal", "high"),
])
def test_protective_yaml_rules_win(setup_chat, category, priority):
    store, cfg = setup_chat
    activate(store, cfg)
    rules = RuleEngine.from_yaml_text(
        "rules: [{match: {subject_contains: Weekly}, action: {category: %s, priority: %s}}]" % (category, priority))
    assert deliver(store, cfg, "protected", rules=rules)["category"] == category
    assert deliver(store, cfg, "ordinary", "Monthly", rules=rules)["category"] == "newsletter"


def test_model_api_never_activates_and_refuses_history(viewer, monkeypatch):
    from quiet_inbox.classifier import OllamaClient

    request, cfg, store = viewer
    calls = []

    def respond(self, system, user, **kwargs):
        calls.append(user)
        return json.dumps({"status": "proposal", "rule": RULE})

    monkeypatch.setattr(OllamaClient, "chat", respond)
    body = {"request": "Sort news@example.com into newsletter"}
    assert request("/rules-chat/chat", dict(body, history=[]))[0] == 400
    assert request("/rules-chat/chat", dict(body, message_id="one"))[0] == 400
    assert not calls
    code, result, _ = request("/rules-chat/chat", body)
    assert code == 200 and calls == [body["request"]]
    assert not chat.listing(store)
    assert request("/rules-chat/activate", {"token": json.loads(result)["token"]})[0] == 200
    assert len(chat.listing(store)) == 1
    cfg.rules_chat.max_changes_per_hour = 1
    assert request("/rules-chat/pause", {"id": 1})[0] == 200
    assert request("/rules-chat/reactivate", {"id": 1})[0] == 429


def test_expiration_activation_time_and_corruption(setup_chat):
    from datetime import date

    store, cfg = setup_chat
    today = date.fromtimestamp(100).isoformat()
    activate(store, cfg, dict(RULE, until=today))
    assert chat.listing(store, clock=lambda: 100)[0]["state"] == "active"
    assert chat.listing(store)[0]["state"] == "expired"
    assert deliver(store, cfg, "expired")["category"] == "review"
    activate(store, cfg, now=1767225601)
    assert deliver(store, cfg, "old")["category"] == "review"
    rid = activate(store, cfg)
    assert deliver(store, cfg, "new")["category"] == "newsletter"
    with store.conn:
        store.conn.execute("UPDATE chat_rules SET rule_json='{' WHERE id=?", (rid,))
    assert deliver(store, cfg, "invalid")["category"] == "review"
    assert chat.listing(store)[0]["rule_json"] is None


def test_ambiguous_sender_and_keep_inbox(setup_chat):
    store, cfg = setup_chat
    activate(store, cfg, {"match": {"subject_contains": "Weekly"}, "action": {"category": "newsletter"}})
    assert deliver(store, cfg, "ambiguous", sender="Group: news@example.com;")["category"] == "review"
    assert deliver(store, cfg, "single")["category"] == "newsletter"
    cfg.triage.auto_archive = True
    activate(store, cfg, dict(RULE, action={"keep_inbox": True}))
    rules = RuleEngine.from_yaml_text("""
rules:
  - match: {subject_contains: Weekly}
    action: {category: promotion, archive: true, mark_read: true}
""")
    kept = deliver(store, cfg, "kept", rules=rules)
    assert kept["category"] == "promotion" and kept["chat_rule_id"] == 2


def test_session_signature_and_csrf_are_bound_to_session():
    from quiet_inbox.server import Keys

    keys = Keys("t" * 40)
    sid, other = keys.new_session(), keys.new_session()
    nonce, signature = sid.split(".")
    assert keys.check_session(sid) and keys.check_session(other)
    assert not keys.check_session(nonce + "." + signature[::-1])
    token = keys.csrf(sid, "rules-chat", "activate")
    assert keys.check_csrf(sid, "rules-chat", "activate", token)
    assert not keys.check_csrf(other, "rules-chat", "activate", token)


@pytest.mark.parametrize("phrase", [
    "Card declined", "Payment declined", "Payment failed", "Billing issue", "Update payment",
    "Transaction was rejected", "Card expired",
])
def test_financial_alerts_resist_direct_and_indirect_rules(setup_chat, phrase):
    store, cfg = setup_chat
    direct = dict(RULE, match={"subject_contains": phrase})
    with pytest.raises(ValueError, match="protected"):
        chat.preview(store, cfg, direct, draft=True)
    with store.conn:
        for rid, rule in enumerate((direct, RULE), 1):
            raw = json.dumps(rule)
            store.conn.execute("INSERT INTO chat_rules VALUES (?,?,'active',1)", (rid, raw))
            store.conn.execute("INSERT INTO chat_history VALUES (?,?,'activate',?,1)", (rid, rid, raw))
    row = deliver(store, cfg, "alert", subject=phrase)
    assert row["safe_auth"] and not row["phishing_reasons"]
    assert row["category"] == "review" and row["chat_rule_id"] is None
    counts = chat.preview(store, cfg, RULE, clock=lambda: row["received_at"])["preview"]
    assert counts["protected"] == 1 and counts["changed"] == 0


def test_active_limit_survives_policy_changes_and_lowered_ceiling(setup_chat):
    store, cfg = setup_chat
    cfg.rules_chat.max_active_rules = 1
    activate(store, cfg)
    cfg.rules_chat.protected_senders = ["news@example.com"]
    second = dict(RULE, match={"from": "other@example.com"})
    with pytest.raises(chat.LimitError, match="Pause"):
        activate(store, cfg, second)
    cfg.rules_chat.protected_senders = []
    cfg.rules_chat.max_active_rules = 2
    activate(store, cfg, second)
    cfg.rules_chat.max_active_rules = 1
    assert deliver(store, cfg, "first")["category"] == "newsletter"
    assert deliver(store, cfg, "second", sender="other@example.com")["category"] == "review"


def test_preview_requires_strict_sender_and_safe_auth(setup_chat):
    store, cfg = setup_chat
    error = deliver(store, cfg, "error", auth=PASS.replace("dkim=pass", "dkim=temperror"))
    group = deliver(store, cfg, "group", sender="Group: news@example.com;")
    for row in (error, group):
        assert row["auth_ok"] and not row["safe_auth"]
    now = error["received_at"]
    store.save_message(dict(id="legacy", received_at=now, subject="Weekly", auth_ok=1))
    assert deliver(store, cfg, "valid")["safe_auth"]
    rule = dict(RULE, match={"subject_contains": "Weekly"})
    result = chat.preview(store, cfg, rule, clock=lambda: now)
    assert result["preview"]["protected"] == 3
    assert [item["id"] for item in result["examples"]] == ["valid"]


def test_payment_alert_beyond_snippet_survives_body_pruning(setup_chat):
    store, cfg = setup_chat
    activate(store, cfg)
    row = deliver(store, cfg, "alert", text="Details follow. " * 8 + "Card declined")
    assert row["payment_alert"] and not row["phishing_reasons"]
    assert row["category"] == "review" and "declined" not in row["snippet"]
    now = row["received_at"]
    store.prune_bodies(now + 1)
    assert chat.preview(store, cfg, RULE, clock=lambda: now)["preview"]["protected"] == 1
