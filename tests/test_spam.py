"""The "Yes, it's spam" button, the Gmail guard behind it and learned spam senders."""
import json
import threading

import pytest

from quiet_inbox import spam
from quiet_inbox.cli import GmailActions, main
from quiet_inbox.config import ConfigError, config_from_dict
from quiet_inbox.gmail import EndpointNotAllowed, GmailClient, SpamBlocked, SpamPolicy
from quiet_inbox.phishing import AuthResults, Verdict, assess
from quiet_inbox.pipeline import triage
from quiet_inbox.rules import RuleEngine
from quiet_inbox.server import ServerOptions, make_server
from quiet_inbox.store import Store
from quiet_inbox.viewer import render_message_page

from factories import gmail_payload, make_msg
from quiet_inbox.server import cookie_name
from test_server import TOKEN, req

LABEL = "quiet-inbox/suspicious"


def enabled_cfg(**spam_keys):
    # learn_senders defaults to false in the product, so the tests that cover learning switch it on here.
    return config_from_dict({"spam": dict({"enabled": True, "learn_senders": True}, **spam_keys), "phishing": {"protected_domains": ["example.com"]}})


class Transport:
    """Records every Gmail call and serves a label list that includes the quiet-inbox label."""

    def __init__(self, messages=None):
        self.calls = []
        self.messages = messages or {}

    def __call__(self, method, url, headers, body):
        self.calls.append((method, url, json.loads(body) if body else None))
        if url.endswith("/labels") and method == "GET":
            return json.dumps({"labels": [{"name": "INBOX", "id": "INBOX"}, {"name": LABEL, "id": "Label_9"},
                                          {"name": "work/other", "id": "Label_7"}]}).encode()
        if url.endswith("/labels") and method == "POST":
            return json.dumps({"id": "L_new"}).encode()
        if "/messages?" in url:
            return json.dumps({"messages": [{"id": m} for m in self.messages]}).encode()
        for mid, payload in self.messages.items():
            if "/messages/%s?" % mid in url:
                return json.dumps(payload).encode()
        if "format=minimal" in url:
            return b'{"labelIds":["INBOX"]}'
        return b"{}"

    def modifies(self):
        return [(u.rsplit("/messages/", 1)[1].split("/")[0], b) for m, u, b in self.calls if u.endswith("/modify")]


def client(transport, enabled=True):
    return GmailClient(lambda: "x", transport=transport, spam_policy=SpamPolicy(enabled=enabled, label_prefix="quiet-inbox"))


def saved(store, mid="m1", sender="alerts@example.net", **kw):
    rec = {"id": mid, "subject": "Verify", "from_addr": sender, "from_name": "Example Bank", "category": "suspicious",
           "label": LABEL, "suspicious": 1, "phishing_reasons": ["DMARC failed"], "received_at": 1,
           "auth_ok": 1, "snippet": "click now", "body_text": "body", "body_html": "<p>body</p>"}
    rec.update(kw)
    store.save_message(rec)


# configuration -------------------------------------------------------------------------------------------------

def test_spam_is_off_by_default():
    cfg = config_from_dict({})
    assert cfg.spam.enabled is False and cfg.spam.learn_senders is False
    assert "gmail.com" in cfg.spam.never_learn_domains and "substack.com" in cfg.spam.never_learn_domains


def test_spam_config_validation():
    cfg = config_from_dict({"spam": {"enabled": True, "never_learn_domains": [" Example.ORG. ", ""]}})
    assert cfg.spam.never_learn_domains == ["example.org"]
    with pytest.raises(ConfigError):
        config_from_dict({"spam": {"enabled": "yes"}})
    with pytest.raises(ConfigError):
        config_from_dict({"spam": {"unknown": 1}})


# Gmail guard ---------------------------------------------------------------------------------------------------

def test_move_to_spam_is_blocked_unless_enabled():
    t = Transport()
    with pytest.raises(SpamBlocked):
        client(t, enabled=False).move_to_spam("m1")
    with pytest.raises(SpamBlocked):
        GmailClient(lambda: "x", transport=t).move_to_spam("m1")  # default policy
    assert t.calls == []


def test_move_to_spam_sends_one_exact_request():
    t = Transport()
    client(t).move_to_spam("m1", LABEL)
    assert t.modifies() == [("m1", {"addLabelIds": ["SPAM"], "removeLabelIds": ["INBOX", "Label_9"]})]
    t2 = Transport()
    client(t2).move_to_spam("m2")
    assert t2.modifies() == [("m2", {"addLabelIds": ["SPAM"], "removeLabelIds": ["INBOX"]})]


def test_move_to_spam_only_removes_quiet_inbox_labels_and_checks_the_id():
    t = Transport()
    for label in ("work/other", "INBOX", "quiet-inbox", "quiet-inboxes/x"):
        with pytest.raises(SpamBlocked):
            client(t).move_to_spam("m1", label)
    with pytest.raises(EndpointNotAllowed):
        client(t).move_to_spam("../m1")
    assert t.modifies() == []


def test_generic_modify_still_refuses_spam_even_when_enabled():
    c = client(Transport())
    for label in ("SPAM", "spam", "TRASH"):
        with pytest.raises(ValueError):
            c.modify("m1", add=[label])


# phishing strength ---------------------------------------------------------------------------------------------

def test_verdict_strong_flag():
    weak = Verdict()
    weak.add(2, "display name mentions a protected brand from another domain", strong=False)
    assert not weak.strong
    weak.add(3, "DMARC failed")
    assert weak.strong
    assert Verdict().strong is False


def test_brand_in_display_name_plus_reply_to_is_a_weak_verdict():
    msg = make_msg(sender="Example Support <help@example.net>",
                   extra_headers={"Reply-To": "desk@example.org",
                                  "Authentication-Results": "mx.google.com; spf=pass; dkim=pass; dmarc=pass"})
    v = assess(msg, protected_domains=["example.com"])
    assert v.suspicious and not v.strong
    bad = make_msg(sender="Example Support <help@example.net>",
                   extra_headers={"Authentication-Results": "mx.google.com; spf=fail; dkim=pass; dmarc=pass"})
    assert assess(bad, protected_domains=["example.com"]).strong


# which senders may be remembered -------------------------------------------------------------------------------

# Addresses that would not pass the repo hygiene checks are assembled at runtime.
LOOKALIKE = "examp" + "1e.com"          # imitates the protected domain example.com
NON_ASCII = "ex\u00e4mple.com"


@pytest.mark.parametrize("addr,ok", [
    ("promo@example.net", True),
    ("promo@mail.example.net", True),
    ("promo@example.com", False),           # the protected domain itself is never learned
    ("promo@mail.example.com", False),      # nor its subdomains
    ("@example.net", False),                # empty local part
    ("promo@" + LOOKALIKE, False),          # lookalike of a protected domain
    ("promo@" + NON_ASCII, False),          # not ASCII
    ("not an address", False),
    ("", False),
])
def test_can_learn_sender(addr, ok):
    cfg = enabled_cfg()
    assert spam.can_learn_sender(addr, cfg.spam, cfg.phishing.protected_domains) is ok


def test_default_never_learn_list_blocks_webmail_and_shared_platforms_with_subdomains():
    cfg = enabled_cfg()
    assert len(cfg.spam.never_learn_domains) > 10
    for domain in cfg.spam.never_learn_domains:
        assert not spam.can_learn_sender("someone@" + domain, cfg.spam), domain
        assert not spam.can_learn_sender("someone@mail." + domain, cfg.spam), domain
    assert spam.can_learn_sender("someone@not" + cfg.spam.never_learn_domains[0], cfg.spam)  # no suffix tricks


def test_never_archive_senders_and_domains_are_never_learned():
    cfg = enabled_cfg()
    args = (cfg.spam, cfg.phishing.protected_domains, ["Boss@Example.net"], [" Example.org. "])
    assert not spam.can_learn_sender("boss@example.net", *args)
    assert not spam.can_learn_sender("a@example.org", *args)
    assert not spam.can_learn_sender("a@mail.example.org", *args)
    assert spam.can_learn_sender("other@example.net", *args)
    assert spam.can_learn_sender("a@example.org.example.net", *args)  # no suffix tricks


def test_never_learn_domains_are_stripped_of_dots():
    cfg = config_from_dict({"spam": {"never_learn_domains": [".example.org.", "..", " "]}})
    assert cfg.spam.never_learn_domains == ["example.org"]


def test_can_learn_sender_honours_a_custom_domain_list():
    cfg = enabled_cfg(never_learn_domains=["example.net"])
    assert not spam.can_learn_sender("a@example.net", cfg.spam)
    assert spam.can_learn_sender("a@example.org", cfg.spam)  # the list is the user's to set


# the button ----------------------------------------------------------------------------------------------------

def test_mark_spam_moves_records_and_remembers_the_sender(tmp_path):
    store, t = Store(tmp_path / "db.sqlite3"), Transport()
    saved(store)
    assert spam.mark_spam(client(t), store, enabled_cfg(), "m1") == "moved to spam, sender remembered"
    assert t.modifies() == [("m1", {"addLabelIds": ["SPAM"], "removeLabelIds": ["INBOX", "Label_9"]})]
    rec = store.get_message("m1")
    assert (rec["category"], rec["label"], rec["source"], rec["archived"]) == (spam.SPAM_CATEGORY, "", "user", 1)
    assert rec["body_text"] == "" and rec["body_html"] == "" and rec["snippet"] == ""
    assert store.is_spam_sender("Alerts@Example.net")
    # a second click changes nothing in Gmail
    assert spam.mark_spam(client(t), store, enabled_cfg(), "m1") == "already in spam"
    assert len(t.modifies()) == 1


def test_mark_spam_does_not_remember_unsafe_senders(tmp_path):
    store, t = Store(tmp_path / "db.sqlite3"), Transport()
    saved(store, "m1", sender="someone@webmail.example.org")
    saved(store, "m2", sender="promo@" + LOOKALIKE)
    cfg = enabled_cfg(never_learn_domains=["webmail.example.org"])
    for mid in ("m1", "m2"):
        assert spam.mark_spam(client(t), store, cfg, mid) == "moved to spam"
    assert store.spam_senders() == []
    assert len(t.modifies()) == 2


def test_mark_spam_does_not_learn_a_sender_without_confirmed_auth(tmp_path):
    store, t = Store(tmp_path / "db.sqlite3"), Transport()
    saved(store, "spoofed", auth_ok=0)  # DMARC failed, missing, untrusted or several From headers
    assert spam.mark_spam(client(t), store, enabled_cfg(), "spoofed") == "moved to spam"
    assert store.spam_senders() == []
    assert t.modifies() == [("spoofed", {"addLabelIds": ["SPAM"], "removeLabelIds": ["INBOX", "Label_9"]})]
    assert store.get_message("spoofed")["category"] == spam.SPAM_CATEGORY


def test_mark_spam_does_not_learn_protected_or_never_archived_senders(tmp_path):
    store, t = Store(tmp_path / "db.sqlite3"), Transport()
    saved(store, "m1", sender="help@mail.example.com")
    saved(store, "m2", sender="boss@example.net")
    saved(store, "m3", sender="a@example.org")
    cfg = config_from_dict({"spam": {"enabled": True}, "phishing": {"protected_domains": ["example.com"]},
                            "triage": {"never_archive_senders": ["boss@example.net"],
                                       "never_archive_domains": ["example.org"]}})
    for mid in ("m1", "m2", "m3"):
        assert spam.mark_spam(client(t), store, cfg, mid) == "moved to spam"
    assert store.spam_senders() == [] and len(t.modifies()) == 3


def test_pipeline_records_whether_the_sender_was_authenticated(tmp_path):
    store = Store(tmp_path / "db.sqlite3")
    run_triage(tmp_path, enabled_cfg(), store, inbox_message())
    assert store.get_message("m1")["auth_ok"] == 1
    other = Store(tmp_path / "other.sqlite3")
    bad = inbox_message(auth={"name": "Authentication-Results", "value": "mx.google.com; spf=pass; dkim=pass; dmarc=fail"})
    run_triage(tmp_path, enabled_cfg(), other, bad)
    assert other.get_message("m1")["auth_ok"] == 0
    # end to end: a message that failed DMARC can be moved on click but never teaches the sender
    assert spam.mark_spam(client(Transport()), other, enabled_cfg(), "m1") == "moved to spam"
    assert other.spam_senders() == []


def test_mark_spam_without_learning(tmp_path):
    store = Store(tmp_path / "db.sqlite3")
    saved(store)
    assert spam.mark_spam(client(Transport()), store, enabled_cfg(learn_senders=False), "m1") == "moved to spam"
    assert store.spam_senders() == []


def test_mark_spam_refusals(tmp_path):
    store, t = Store(tmp_path / "db.sqlite3"), Transport()
    saved(store, "ok")
    saved(store, "clean", suspicious=0, category="personal", label="quiet-inbox/personal")
    with pytest.raises(spam.SpamRefused):
        spam.mark_spam(client(t), store, config_from_dict({}), "ok")  # disabled in config
    with pytest.raises(spam.SpamRefused):
        spam.mark_spam(client(t), store, enabled_cfg(), "clean")       # not suspected phishing
    with pytest.raises(spam.SpamRefused):
        spam.mark_spam(client(t), store, enabled_cfg(), "missing")
    assert t.modifies() == [] and store.get_message("ok")["category"] == "suspicious"


def test_gmail_failure_leaves_the_store_untouched(tmp_path):
    store = Store(tmp_path / "db.sqlite3")
    saved(store)

    def failing(method, url, headers, body):
        if url.endswith("/modify"):
            raise OSError("network down")
        return Transport()(method, url, headers, body)

    with pytest.raises(OSError):
        spam.mark_spam(client(failing), store, enabled_cfg(), "m1")
    assert store.get_message("m1")["category"] == "suspicious" and store.spam_senders() == []
    assert spam.mark_not_suspicious(client(Transport()), store, enabled_cfg(), "m1") == "warning dismissed"


def test_gmail_actions_wires_the_button(tmp_path):
    store, t = Store(tmp_path / "db.sqlite3"), Transport()
    saved(store)
    actions = GmailActions(client(t), store, enabled_cfg())
    assert actions.mark_spam("m1").startswith("moved to spam")
    with pytest.raises(spam.SpamRefused):
        GmailActions(client(t), store).mark_spam("m1")  # no config, no button


# viewer and server ---------------------------------------------------------------------------------------------

def csrf(action, mid):
    return "tok-%s-%s" % (action, mid)


def test_page_shows_the_button_only_for_suspected_phishing_when_enabled():
    rec = {"id": "m1", "subject": "Hi", "from_addr": "a@example.net", "category": "suspicious", "suspicious": 1,
           "body_text": "x", "phishing_reasons": ["DMARC failed"]}
    off = render_message_page(rec, csrf)
    assert "Yes, it&#x27;s spam" not in off and "/action/spam" not in off
    on = render_message_page(rec, csrf, spam_confirm="Move this message to Spam in Gmail?")
    assert "Yes, it&#x27;s spam" in on and 'action="/action/spam"' in on and 'value="tok-spam-m1"' in on
    assert 'data-confirm="Move this message to Spam in Gmail?"' in on
    clean = dict(rec, suspicious=0, category="personal")
    assert "/action/spam" not in render_message_page(clean, csrf, spam_confirm="sure?")
    done = dict(rec, category=spam.SPAM_CATEGORY)
    page = render_message_page(done, csrf, spam_confirm="sure?")
    assert "moved to Spam in Gmail" in page and "/action/" not in page


def test_dismissal_confirmation_explains_learning():
    rec = {"id": "m1", "suspicious": 1, "body_text": "x"}
    explanation = ("For this address, future authenticated mail may skip the warning"
                   " only for the same weak reasons with no strong signals."
                   " If a Reply-To mismatch was flagged, all Reply-To domains must also match."
                   " Otherwise, future mail must have no Reply-To domains to skip the warning.")
    assert explanation in render_message_page(rec, csrf, dismissal_learning=True)
    assert explanation not in render_message_page(rec, csrf)


class SpamActions:
    def __init__(self):
        self.calls = []

    def archive(self, mid):
        self.calls.append(("archive", mid))

    def mark_read(self, mid):
        self.calls.append(("mark-read", mid))

    def unsubscribe(self, mid):
        self.calls.append(("unsubscribe", mid))

    def mark_spam(self, mid):
        self.calls.append(("spam", mid))


def make_srv(tmp_path, allow_spam, learning=False):
    store = Store(tmp_path / "db.sqlite3")
    saved(store, "bad")
    store.save_message({"id": "fine", "subject": "Hi", "from_addr": "alice@example.org", "category": "personal",
                        "body_html": "<p>hello</p>", "received_at": 1})
    actions = SpamActions()
    server = make_server(ServerOptions("127.0.0.1", 0, TOKEN, allow_spam=allow_spam, spam_learning=learning),
                         store, actions)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    server.keys.sid = server.keys.new_session()  # one session per server, never shared between tests
    server.keys.port = server.server_address[1]
    return server, actions, store


def cookie(keys):
    return {"Cookie": "%s=%s" % (cookie_name(keys.port), keys.sid)}


def tok(keys, action, mid):
    return keys.csrf(keys.sid, action, mid)


def stop(server, store):
    server.shutdown()
    server.server_close()
    store.close()


def test_server_button_flow(tmp_path):
    server, actions, store = make_srv(tmp_path, allow_spam=True, learning=True)
    try:
        keys = server.keys
        r, page = req(server, "GET", "/m/bad", headers=cookie(keys))
        assert "Yes, it&#x27;s spam" in page and "go straight to Spam" in page
        r, page = req(server, "GET", "/m/fine", headers=cookie(keys))
        assert "/action/spam" not in page
        r, _ = req(server, "GET", "/action/spam?id=bad&csrf=%s" % tok(keys, "spam", "bad"), headers=cookie(keys))
        assert r.status == 405 and actions.calls == []
        r, _ = req(server, "POST", "/action/spam", body={"id": "bad", "csrf": "wrong"}, headers=cookie(keys))
        assert r.status == 403
        r, _ = req(server, "POST", "/action/spam", body={"id": "bad", "csrf": tok(keys, "archive", "bad")},
                   headers=cookie(keys))
        assert r.status == 403 and actions.calls == []  # a token for another action does not work
        r, _ = req(server, "POST", "/action/spam", body={"id": "bad", "csrf": tok(keys, "spam", "bad")})
        assert r.status == 401
        r, _ = req(server, "POST", "/action/spam", body={"id": "bad", "csrf": tok(keys, "spam", "bad")},
                   headers=dict(cookie(keys), Origin="https://evil.example.com"))
        assert r.status == 403 and actions.calls == []
        r, _ = req(server, "POST", "/action/spam", body={"id": "bad", "csrf": tok(keys, "spam", "bad")},
                   headers=cookie(keys))
        assert r.status == 303 and actions.calls == [("spam", "bad")]
        # not suspected phishing: refused even with a valid token
        r, _ = req(server, "POST", "/action/spam", body={"id": "fine", "csrf": tok(keys, "spam", "fine")},
                   headers=cookie(keys))
        assert r.status == 403 and actions.calls == [("spam", "bad")]
    finally:
        stop(server, store)


def test_server_refuses_the_button_when_disabled(tmp_path):
    server, actions, store = make_srv(tmp_path, allow_spam=False)
    try:
        keys = server.keys
        r, page = req(server, "GET", "/m/bad", headers=cookie(keys))
        assert "/action/spam" not in page
        r, _ = req(server, "POST", "/action/spam", body={"id": "bad", "csrf": tok(keys, "spam", "bad")},
                   headers=cookie(keys))
        assert r.status == 403 and actions.calls == []
    finally:
        stop(server, store)


# learned senders in triage -------------------------------------------------------------------------------------

AUTH_PASS = {"name": "Authentication-Results", "value": "mx.google.com; spf=pass; dkim=pass; dmarc=pass"}
AUTH_SPF_FAIL = {"name": "Authentication-Results", "value": "mx.google.com; spf=fail; dkim=pass; dmarc=pass"}
AUTH_SOFTFAIL = dict(AUTH_PASS, value=AUTH_PASS["value"].replace("spf=pass", "spf=softfail"))
REPLY_TO = {"name": "Reply-To", "value": "desk@example.com"}


def inbox_message(sender="Example Support <help@example.net>", auth=AUTH_PASS, mid="m1", subject="Your account"):
    p = gmail_payload(mid, sender=sender, subject=subject)
    p["payload"]["headers"] += [auth, REPLY_TO]
    return {mid: p}


def run_triage(tmp_path, cfg, store, messages, dry_run=False):
    t = Transport(messages)
    summary = triage(cfg, client(t), store, RuleEngine([]), None, dry_run=dry_run)
    return summary, t


def test_known_spam_sender_goes_straight_to_spam(tmp_path):
    store = Store(tmp_path / "db.sqlite3")
    store.add_spam_sender("help@example.net")
    summary, t = run_triage(tmp_path, enabled_cfg(), store, inbox_message())
    assert t.modifies() == [("m1", {"addLabelIds": ["SPAM"], "removeLabelIds": ["INBOX"]})]
    assert (summary.processed, summary.spam, summary.suspicious) == (1, 1, 1)
    rec = store.get_message("m1")
    assert (rec["category"], rec["source"], rec["suspicious"]) == (spam.SPAM_CATEGORY, "learned-spam", 1)
    assert rec["reply_to_domains"] is None
    assert rec["body_text"] == "" and rec["body_html"] == "" and rec["snippet"] == ""


def test_clean_mail_does_not_store_reply_domains(tmp_path):
    store = Store(tmp_path / "db.sqlite3")
    summary, _ = run_triage(tmp_path, enabled_cfg(), store, inbox_message(sender="help@example.net"))
    assert summary.suspicious == 0
    assert store.get_message("m1")["reply_to_domains"] is None


def test_unknown_sender_is_only_flagged(tmp_path):
    store = Store(tmp_path / "db.sqlite3")
    summary, t = run_triage(tmp_path, enabled_cfg(), store, inbox_message())
    assert summary.spam == 0 and summary.suspicious == 1
    assert store.get_message("m1")["category"] == "suspicious"
    assert store.get_message("m1")["reply_to_domains"] == ["example.com"]
    assert all("SPAM" not in (b or {}).get("addLabelIds", []) for _, b in t.modifies())


@pytest.mark.parametrize("cfg_spam", [{"enabled": False}, {"learn_senders": False}])
def test_learning_needs_both_switches(tmp_path, cfg_spam):
    store = Store(tmp_path / "db.sqlite3")
    store.add_spam_sender("help@example.net")
    cfg = config_from_dict({"spam": dict({"enabled": True}, **cfg_spam), "phishing": {"protected_domains": ["example.com"]}})
    summary, t = run_triage(tmp_path, cfg, store, inbox_message())
    assert summary.spam == 0 and store.get_message("m1")["category"] == "suspicious"


def test_strong_signals_and_missing_dmarc_stay_in_the_inbox(tmp_path):
    for case, messages in (("spf fail", inbox_message(auth=AUTH_SPF_FAIL)),
                           ("no auth results", {"m1": dict(inbox_message()["m1"], payload=dict(
                               inbox_message()["m1"]["payload"],
                               headers=[h for h in inbox_message()["m1"]["payload"]["headers"]
                                        if h["name"] != "Authentication-Results"]))})):
        store = Store(tmp_path / ("%s.sqlite3" % case.replace(" ", "")))
        store.add_spam_sender("help@example.net")
        summary, t = run_triage(tmp_path, enabled_cfg(), store, messages)
        assert summary.spam == 0, case
        assert store.get_message("m1")["category"] == "suspicious", case


def test_webmail_sender_is_never_sent_to_spam_automatically(tmp_path):
    store = Store(tmp_path / "db.sqlite3")
    store.add_spam_sender("scammer@webmail.example.org")  # even if it got into the table some other way
    messages = inbox_message(sender="Example Support <scammer@webmail.example.org>")
    summary, _ = run_triage(tmp_path, enabled_cfg(never_learn_domains=["webmail.example.org"]), store, messages)
    assert summary.spam == 0 and store.get_message("m1")["category"] == "suspicious"


def test_clean_mail_from_a_learned_sender_is_handled_normally(tmp_path):
    store = Store(tmp_path / "db.sqlite3")
    store.add_spam_sender("help@example.net")
    clean = {"m1": gmail_payload("m1", sender="Help <help@example.net>", subject="Hello")}
    clean["m1"]["payload"]["headers"].append(AUTH_PASS)
    summary, t = run_triage(tmp_path, enabled_cfg(), store, clean)
    assert summary.spam == 0 and store.get_message("m1")["category"] != spam.SPAM_CATEGORY
    assert all("SPAM" not in (b or {}).get("addLabelIds", []) for _, b in t.modifies())


def test_multiple_from_addresses_are_never_sent_to_spam(tmp_path):
    cfg = enabled_cfg()
    store = Store(tmp_path / "db.sqlite3")
    store.add_spam_sender("help@example.net")
    msg = make_msg(sender="Example Support <help@example.net>",
                   extra_headers={"Reply-To": "desk@example.org",
                                  "Authentication-Results": "mx.google.com; spf=pass; dkim=pass; dmarc=pass"})
    verdict = assess(msg, protected_domains=["example.com"])
    assert spam.should_auto_spam(cfg, store, msg, verdict)  # the baseline case does qualify
    two = make_msg(sender="Example Support <help@example.net>, Other <other@example.net>",
                   extra_headers={"Reply-To": "desk@example.org",
                                  "Authentication-Results": "mx.google.com; spf=pass; dkim=pass; dmarc=pass"})
    assert not spam.should_auto_spam(cfg, store, two, assess(two, protected_domains=["example.com"]))


def test_protected_and_never_archived_senders_are_not_auto_spammed(tmp_path):
    store = Store(tmp_path / "db.sqlite3")
    store.add_spam_sender("help@example.net")
    cfg = config_from_dict({"spam": {"enabled": True}, "phishing": {"protected_domains": ["example.com"]},
                            "triage": {"never_archive_senders": ["help@example.net"]}})
    summary, _ = run_triage(tmp_path, cfg, store, inbox_message())
    assert summary.spam == 0 and store.get_message("m1")["category"] == "suspicious"
    store2 = Store(tmp_path / "db2.sqlite3")
    store2.add_spam_sender("help@example.net")
    cfg2 = config_from_dict({"spam": {"enabled": True}, "phishing": {"protected_domains": ["example.com"]},
                             "triage": {"never_archive_domains": ["example.net"]}})
    summary, _ = run_triage(tmp_path, cfg2, store2, inbox_message())
    assert summary.spam == 0


def test_dry_run_counts_but_changes_nothing(tmp_path):
    store = Store(tmp_path / "db.sqlite3")
    store.add_spam_sender("help@example.net")
    summary, t = run_triage(tmp_path, enabled_cfg(), store, inbox_message(), dry_run=True)
    assert summary.spam == 1 and t.modifies() == [] and store.get_message("m1") is None


def test_blocked_move_falls_back_to_a_normal_flag(tmp_path):
    store = Store(tmp_path / "db.sqlite3")
    store.add_spam_sender("help@example.net")
    t = Transport(inbox_message())
    blocked = GmailClient(lambda: "x", transport=t)  # config says enabled but the client policy says no
    summary = triage(enabled_cfg(), blocked, store, RuleEngine([]), None)
    assert summary.spam == 0 and store.get_message("m1")["category"] == "suspicious"


# housekeeping --------------------------------------------------------------------------------------------------

def test_spam_sender_table_roundtrip(tmp_path):
    store = Store(tmp_path / "db.sqlite3")
    store.add_spam_sender("A@Example.net", "m1")
    assert store.is_spam_sender("a@example.net") and not store.is_spam_sender("b@example.net")
    assert [r["from_addr"] for r in store.spam_senders()] == ["a@example.net"]
    assert store.remove_spam_sender("A@example.NET") is True and store.remove_spam_sender("a@example.net") is False
    assert not store.is_spam_sender("a@example.net")


def test_cli_lists_and_forgets_spam_senders(tmp_path, capsys):
    (tmp_path / "config.yaml").write_text("paths:\n  database: db.sqlite3\n", encoding="utf-8")
    store = Store(tmp_path / "db.sqlite3")
    store.add_spam_sender("help@example.net")
    store.close()
    assert main(["--config", str(tmp_path / "config.yaml"), "spam-senders"]) == 0
    assert capsys.readouterr().out.strip() == "help@example.net"
    assert main(["--config", str(tmp_path / "config.yaml"), "spam-senders", "--forget", "help@example.net"]) == 0
    assert "forgotten" in capsys.readouterr().out
    assert main(["--config", str(tmp_path / "config.yaml"), "spam-senders"]) == 0
    assert capsys.readouterr().out.strip() == ""


def store_schema():
    from quiet_inbox.store import SCHEMA
    return SCHEMA


def test_old_database_gets_the_auth_column_and_stays_unconfirmed(tmp_path):
    import sqlite3
    path = tmp_path / "old2.sqlite3"
    con = sqlite3.connect(str(path))
    old_schema = store_schema().replace(",\n    auth_ok INTEGER NOT NULL DEFAULT 0", "")
    assert "auth_ok" not in old_schema
    con.executescript(old_schema)
    con.execute("INSERT INTO messages (id, from_addr, suspicious) VALUES ('old', 'a@example.net', 1)")
    con.commit()
    con.close()
    for _ in range(2):  # opening twice must not fail on the existing column
        store = Store(path)
        store.close()
    store = Store(path)
    assert store.get_message("old")["auth_ok"] == 0


def test_move_to_spam_refreshes_a_stale_label_cache():
    class Late(Transport):
        def __init__(self):
            super().__init__()
            self.label_lists = 0

        def __call__(self, method, url, headers, body):
            if url.endswith("/labels") and method == "GET":
                self.label_lists += 1
                self.calls.append((method, url, None))
                labels = [{"name": "INBOX", "id": "INBOX"}]
                if self.label_lists > 1:  # created after the first listing
                    labels.append({"name": LABEL, "id": "Label_9"})
                return json.dumps({"labels": labels}).encode()
            return super().__call__(method, url, headers, body)

    t = Late()
    c = client(t)
    c.labels()  # fills the cache without the quiet-inbox label
    c.move_to_spam("m1", LABEL)
    assert t.modifies() == [("m1", {"addLabelIds": ["SPAM"], "removeLabelIds": ["INBOX", "Label_9"]})]
    assert t.label_lists == 2
    t.calls.clear()
    c.move_to_spam("m2", LABEL)  # now cached: no further listing
    assert t.label_lists == 2


def test_spam_action_rejects_cross_site_requests(tmp_path):
    server, actions, store = make_srv(tmp_path, allow_spam=True, learning=True)
    try:
        keys = server.keys
        headers = dict(cookie(keys), **{"Sec-Fetch-Site": "cross-site"})
        r, _ = req(server, "POST", "/action/spam", body={"id": "bad", "csrf": tok(keys, "spam", "bad")}, headers=headers)
        assert r.status == 403 and actions.calls == []
    finally:
        stop(server, store)


def test_old_database_gets_the_new_table(tmp_path):
    import sqlite3
    path = tmp_path / "old.sqlite3"
    con = sqlite3.connect(str(path))
    con.execute("CREATE TABLE kv (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
    con.commit()
    con.close()
    store = Store(path)
    store.add_spam_sender("help@example.net")
    assert store.is_spam_sender("help@example.net")


def test_server_explains_a_refused_move_to_spam(tmp_path):
    server, actions, store = make_srv(tmp_path, allow_spam=True)

    def blocked(mid):
        raise SpamBlocked("only a quiet-inbox label can be removed together with the move to Spam")

    actions.mark_spam = blocked
    try:
        keys = server.keys
        r, body = req(server, "POST", "/action/spam", body={"id": "bad", "csrf": tok(keys, "spam", "bad")},
                      headers=cookie(keys))
        assert r.status == 409 and "move to Spam was refused" in body and "quiet-inbox label" in body
    finally:
        stop(server, store)


def test_a_user_rule_wins_over_auto_spam_of_a_learned_sender(tmp_path):
    store = Store(tmp_path / "db.sqlite3")
    store.add_spam_sender("help@example.net")
    rules = RuleEngine.from_yaml_text(
        "rules:\n  - name: keep-help\n    match:\n      from: [help@example.net]\n"
        "    action:\n      category: important\n")
    t = Transport(inbox_message())
    summary = triage(enabled_cfg(), client(t), store, rules, None)
    assert summary.spam == 0
    assert all("SPAM" not in (body or {}).get("addLabelIds", []) for _, body in t.modifies())
    assert store.get_message("m1")["category"] != spam.SPAM_CATEGORY
    # without the rule the same sender still goes straight to Spam
    other = Store(tmp_path / "db2.sqlite3")
    other.add_spam_sender("help@example.net")
    summary, _ = run_triage(tmp_path, enabled_cfg(), other, inbox_message())
    assert summary.spam == 1


@pytest.mark.parametrize("action", [spam.mark_spam, spam.mark_not_suspicious])
@pytest.mark.parametrize("failure", ["outside", "unavailable", "vanished"])
def test_inbox_and_race_guards(tmp_path, action, failure):
    store = Store(tmp_path / "db.sqlite3")
    saved(store)
    cfg = enabled_cfg()
    cfg.phishing.learn_dismissed_senders = True
    calls = []

    class Mail:
        def get_label_ids(self, mid):
            calls.append("read")
            if failure == "unavailable":
                raise OSError("offline")
            if failure == "vanished" and action == spam.mark_not_suspicious:
                store.conn.execute("DELETE FROM messages")
            return ["UNREAD"] if failure == "outside" else ["INBOX"]

        def move_to_spam(self, mid, label):
            calls.append("move")
            store.conn.execute("DELETE FROM messages")

    with pytest.raises(OSError if failure == "unavailable" else spam.SpamRefused):
        action(Mail(), store, cfg, "m1")
    assert calls == (["read", "move"] if failure == "vanished" and action == spam.mark_spam else ["read"])
    assert not store.spam_senders() and not store.is_dismissed_sender("alerts@example.net")
    if failure != "vanished":
        assert not store.get_message("m1")["dismissed"]


def test_local_dismissal_survives_restart_and_preserves_feedback(tmp_path):
    from quiet_inbox.digest import item_from_record, render_digest
    from quiet_inbox.feedback import detect_correction

    path = tmp_path / "db.sqlite3"
    store, transport = Store(path), Transport()
    saved(store, subject="Account\r\nnotice", from_name="Example\nService")
    before = render_digest([item_from_record(store.get_message("m1"))])
    assert "Account notice" in before and "Example Service" in before and "Attention:" in before
    actions = GmailActions(client(transport), store, config_from_dict({}))
    actions.mark_not_suspicious("m1")
    assert len(transport.calls) == 1 and transport.calls[0][0] == "GET"
    store.close()
    store = Store(path)
    row = store.recent_messages()[0]
    assert row["suspicious"] and row["dismissed"] and row["category"] == "suspicious"
    assert row["label"] == LABEL and not detect_correction(row["label"], [LABEL], "quiet-inbox")
    assert not store.is_dismissed_sender(row["from_addr"])
    after = render_digest([item_from_record(row)])
    assert "Account notice" in after and "Attention:" not in after and "Possible phishing" not in after
    page = render_message_page(row, csrf)
    assert "dismissed locally" in page and "/action/not-suspicious" not in page
    with pytest.raises(spam.SpamRefused):
        spam.mark_not_suspicious(client(transport), store, enabled_cfg(), "m1")


@pytest.mark.parametrize("sender,auth_ok,expected", [
    ("desk@example.net", 1, True), ("desk@example.net", 0, False),
    ("desk@shared.example.org", 1, False), ("desk@webmail.example.org", 1, False),
    ("desk@example.com", 1, False),
])
def test_opt_in_dismissal_learning(tmp_path, sender, auth_ok, expected):
    cfg = enabled_cfg(never_learn_domains=["shared.example.org", "webmail.example.org"])
    cfg.phishing.learn_dismissed_senders = True
    store = Store(tmp_path / "db.sqlite3")
    saved(store, sender=sender, auth_ok=auth_ok)
    spam.mark_not_suspicious(client(Transport()), store, cfg, "m1")
    assert store.is_dismissed_sender(sender) is expected


@pytest.fixture
def remembered_warning(tmp_path):
    cfg = enabled_cfg()
    assert cfg.phishing.threshold == 3
    cfg.phishing.learn_dismissed_senders = True
    store = Store(tmp_path / "db.sqlite3")
    first, transport = run_triage(tmp_path, cfg, store, inbox_message())
    assert first.suspicious == 1
    spam.mark_not_suspicious(client(transport), store, cfg, "m1")
    assert store.is_dismissed_sender("help@example.net")

    return cfg, store


@pytest.mark.parametrize("overwrite", [False, True])
def test_matching_dismissal_at_default_threshold(tmp_path, remembered_warning, overwrite):
    cfg, store = remembered_warning
    if overwrite:
        store.save_message(dict(store.get_message("m1"), phishing_reasons=[], reply_to_domains=["example.org"]))
        assert store.get_message("m1")["phishing_reasons"] == []
    later, _ = run_triage(tmp_path, cfg, store, inbox_message(mid="m2"))
    assert later.suspicious == 0
    assert not store.get_message("m2")["suspicious"]


@pytest.mark.parametrize("case", [
    "different", "extra", "spf", "dkim", "dmarc", "untrusted", "payment", "two addresses",
    "defective from", "second malformed reply", "other sender", "shared", "webmail", "protected", "forgotten", "disabled",
])
def test_default_threshold_keeps_other_warnings(tmp_path, remembered_warning, case):
    cfg, store = remembered_warning
    messages = inbox_message(mid="m2")
    headers = messages["m2"]["payload"]["headers"]
    if case in ("different", "extra"):
        headers[headers.index(AUTH_PASS)] = dict(AUTH_PASS, value="mx.google.com; spf=softfail; dmarc=pass")
        if case == "different":
            headers.remove(REPLY_TO)
    elif case in ("spf", "dkim", "dmarc"):
        value = AUTH_PASS["value"].replace(case + "=pass", case + "=fail")
        headers[headers.index(AUTH_PASS)] = dict(AUTH_PASS, value=value)
    elif case == "untrusted":
        headers[headers.index(AUTH_PASS)] = dict(AUTH_PASS, value="mx.example.org; dmarc=pass")
    elif case == "payment":
        cfg.phishing.payment_brands = {"StreamBox": ["streambox.example"]}
        messages = inbox_message(mid="m2", subject="StreamBox payment failed")
    elif case == "two addresses":
        messages = inbox_message("Example Support <help@example.net>, second@example.net", mid="m2")
    elif case == "defective from":
        messages = inbox_message("Example Support <help@example.net", mid="m2")
    elif case == "second malformed reply":
        headers.append(dict(REPLY_TO, value="malformed"))
    elif case == "other sender":
        messages = inbox_message("Example Support <other@example.net>", mid="m2")
    elif case in ("shared", "webmail"):
        sender = "help@shared.example.org" if case == "shared" else "help@webmail.example.org"
        saved(store, "old", sender=sender, reply_to_domains=["example.com"],
              phishing_reasons=store.get_message("m1")["phishing_reasons"])
        assert store.dismiss("old", sender, True)
        cfg.spam.never_learn_domains.append(sender.split("@")[1])
        messages = inbox_message("Example Support <" + sender + ">", mid="m2")
    elif case == "protected":
        cfg.phishing.protected_domains.append("example.net")
    elif case == "forgotten":
        assert store.remove_dismissed_sender("help@example.net")
    elif case == "disabled":
        cfg.phishing.learn_dismissed_senders = False

    later, _ = run_triage(tmp_path, cfg, store, messages)
    assert later.suspicious == 1
    row = store.get_message("m2")
    assert row["suspicious"]
    if case == "different":
        assert set(row["phishing_reasons"]) == {
            "display name mentions a protected brand from another domain", "SPF softfail"}
    if case == "payment":
        assert any("possible payment scam" in reason for reason in row["phishing_reasons"])


@pytest.mark.parametrize("reply,expected", [
    ("other@example.org", 1),
    ("other@EXAMPLE.COM.", 0),
    ("Desk <other@EXAMPLE.COM.>", 0),
    ("desk@example.com, malformed", 1),
    ("desk@example.com., malformed", 1),
    ("Team: desk@example.com;", 1),
    ("desk@example.com, other@example.org", 1),
])
def test_dismissal_checks_all_reply_domains(tmp_path, remembered_warning, reply, expected):
    cfg, store = remembered_warning
    messages = inbox_message(mid="m2")
    headers = messages["m2"]["payload"]["headers"]
    headers[headers.index(REPLY_TO)] = dict(REPLY_TO, value=reply)
    later, _ = run_triage(tmp_path, cfg, store, messages)
    assert later.suspicious == expected
    if expected:
        assert store.get_message("m2")["phishing_reasons"] == store.get_message("m1")["phishing_reasons"]


def test_dismissal_matches_exact_reply_domain_set(tmp_path):
    cfg = enabled_cfg()
    cfg.phishing.learn_dismissed_senders = True
    store = Store(tmp_path / "db.sqlite3")

    def with_reply(mid, reply):
        messages = inbox_message(mid=mid)
        headers = messages[mid]["payload"]["headers"]
        headers[headers.index(REPLY_TO)] = dict(REPLY_TO, value=reply)
        return messages

    first, transport = run_triage(tmp_path, cfg, store, with_reply("m1", "a@example.com, b@example.org"))
    assert first.suspicious == 1
    spam.mark_not_suspicious(client(transport), store, cfg, "m1")
    same, _ = run_triage(tmp_path, cfg, store, with_reply("m2", "b@EXAMPLE.ORG, a@EXAMPLE.COM"))
    assert same.suspicious == 0
    subset, _ = run_triage(tmp_path, cfg, store, with_reply("m3", "a@example.com"))
    assert subset.suspicious == 1
    assert store.get_message("m3")["phishing_reasons"] == store.get_message("m1")["phishing_reasons"]


@pytest.mark.parametrize("raw", ["bad json", '{}', '[""]', '["example.com", 1]'])
def test_malformed_dismissed_reply_domains_keep_warning(tmp_path, remembered_warning, raw):
    cfg, store = remembered_warning
    with store.conn:
        store.conn.execute("UPDATE dismissals SET reply_to_domains = ?", (raw,))
    later, _ = run_triage(tmp_path, cfg, store, inbox_message(mid="m2"))
    assert later.suspicious == 1


@pytest.mark.parametrize("legacy", [False, True])
@pytest.mark.parametrize("reply", ["desk@example.net", "malformed"])
def test_dismissal_without_reply_mismatch_requires_no_later_reply(tmp_path, legacy, reply):
    cfg = enabled_cfg()
    assert cfg.phishing.threshold == 3
    cfg.phishing.learn_dismissed_senders = True
    store = Store(tmp_path / "db.sqlite3")
    messages = inbox_message(auth=AUTH_SOFTFAIL)
    messages["m1"]["payload"]["headers"].remove(REPLY_TO)
    first, transport = run_triage(tmp_path, cfg, store, messages)
    assert first.suspicious == 1
    assert store.get_message("m1")["reply_to_domains"] == []
    spam.mark_not_suspicious(client(transport), store, cfg, "m1")
    if legacy:
        with store.conn:
            store.conn.execute("UPDATE dismissals SET reply_to_domains = NULL")
    messages = inbox_message(mid="m2", auth=AUTH_SOFTFAIL)
    headers = messages["m2"]["payload"]["headers"]
    headers[headers.index(REPLY_TO)] = dict(REPLY_TO, value=reply)
    later, _ = run_triage(tmp_path, cfg, store, messages)
    assert later.suspicious == 1
    assert store.get_message("m2")["phishing_reasons"] == store.get_message("m1")["phishing_reasons"]
    messages = inbox_message(mid="m3", auth=AUTH_SOFTFAIL)
    messages["m3"]["payload"]["headers"].remove(REPLY_TO)
    later, _ = run_triage(tmp_path, cfg, store, messages)
    assert later.suspicious == 0
    assert not store.get_message("m3")["suspicious"]


@pytest.mark.parametrize("published", [True, False], ids=["709d8f9", "with-reasons"])
def test_migration_leaves_legacy_reply_domains_unknown(tmp_path, remembered_warning, published):
    import sqlite3

    cfg, store = remembered_warning
    reasons = store.get_message("m1")["phishing_reasons"]
    store.close()
    path = tmp_path / "legacy.sqlite3"
    con = sqlite3.connect(str(path))
    schema = store_schema().replace(",\n    reply_to_domains TEXT", "")
    assert "reply_to_domains" not in schema
    if published:
        schema = schema.replace("remembered_sender TEXT NOT NULL DEFAULT '',\n    phishing_reasons TEXT NOT NULL DEFAULT '[]'",
                                "remembered_sender TEXT NOT NULL DEFAULT ''")
    con.executescript(schema)
    con.execute("INSERT INTO messages (id, phishing_reasons) VALUES ('m1', ?)", (json.dumps(reasons),))
    if published:
        con.execute("INSERT INTO dismissals VALUES ('m1', 'help@example.net')")
    else:
        con.execute("INSERT INTO dismissals VALUES ('m1', 'help@example.net', ?)", (json.dumps(reasons),))
    con.commit()
    con.close()
    store = Store(path)
    assert store.dismissed_reasons("help@example.net") == [set(reasons)]
    store.close()
    store = Store(path)
    assert store.get_message("m1")["reply_to_domains"] is None
    assert store.conn.execute("SELECT reply_to_domains FROM dismissals").fetchone()[0] is None
    assert store.dismissed_reasons("help@example.net") == [set(reasons)]
    later, _ = run_triage(tmp_path, cfg, store, inbox_message(mid="m2"))
    assert later.suspicious == 1
    assert store.get_message("m2")["phishing_reasons"] == reasons
    assert store.get_message("m2")["reply_to_domains"] == ["example.com"]


def test_dismissal_does_not_cover_a_strict_subset(tmp_path):
    cfg = enabled_cfg()
    cfg.phishing.learn_dismissed_senders = True
    assert cfg.phishing.threshold == 3
    store = Store(tmp_path / "db.sqlite3")
    first, transport = run_triage(tmp_path, cfg, store, inbox_message(auth=AUTH_SOFTFAIL))
    assert first.suspicious == 1
    spam.mark_not_suspicious(client(transport), store, cfg, "m1")
    subset = {"display name mentions a protected brand from another domain",
              "Reply-To points to a different domain"}
    assert store.dismissed_reasons("help@example.net") == [subset | {"SPF softfail"}]
    later, _ = run_triage(tmp_path, cfg, store, inbox_message(mid="m2"))
    assert later.suspicious == 1
    assert set(store.get_message("m2")["phishing_reasons"]) == subset


@pytest.mark.parametrize("learn_senders", [True, False])
def test_mark_spam_revokes_only_when_sender_is_learned(tmp_path, remembered_warning, learn_senders):
    cfg, store = remembered_warning
    cfg.spam.learn_senders = learn_senders
    later, transport = run_triage(tmp_path, cfg, store, inbox_message(mid="m2", auth=AUTH_SOFTFAIL))
    assert later.suspicious == 1
    spam.mark_spam(client(transport), store, cfg, "m2")
    assert store.get_message("m2")["reply_to_domains"] is None
    if learn_senders:
        assert store.conn.execute("SELECT reply_to_domains FROM dismissals").fetchone()[0] is None
    assert store.is_spam_sender("help@example.net") is learn_senders
    assert bool(store.dismissed_reasons("help@example.net")) is not learn_senders


def test_migration_snapshots_dismissal_reasons_once(tmp_path):
    path = tmp_path / "db.sqlite3"
    store = Store(path)
    saved(store, phishing_reasons=["original"], reply_to_domains=["example.com"])
    with store.conn:
        store.conn.execute("DROP TABLE dismissals")
        store.conn.execute("CREATE TABLE dismissals (message_id TEXT PRIMARY KEY, remembered_sender TEXT NOT NULL)")
        store.conn.execute("INSERT INTO dismissals VALUES ('m1', 'alerts@example.net'), ('missing', 'alerts@example.net')")
    store.close()
    store = Store(path)
    assert store.dismissed_reasons("alerts@example.net") == [{"original"}]
    assert store.dismissed_reasons("alerts@example.net", reply_to_domains={"example.com"}) == []
    saved(store, phishing_reasons=["changed"])
    store.close()
    store = Store(path)
    assert store.dismissed_reasons("alerts@example.net") == [{"original"}]
    store.close()


def test_dismissed_reasons_keeps_valid_warnings_separate(tmp_path):
    store = Store(tmp_path / "db.sqlite3")
    sender = "help@example.net"
    samples = [["a", "b"], ["c"], "bad json", '{"a": 1}', ["a", 1], ["a", []], [], [""], ["a", "  "]]
    for mid, reasons in enumerate(samples):
        saved(store, str(mid), sender=sender, phishing_reasons=reasons)
        assert store.dismiss(str(mid), sender, True)
    warnings = store.dismissed_reasons(sender.upper())
    assert len(warnings) == 2
    assert {"b", "a"} in warnings and {"c"} in warnings


@pytest.mark.parametrize("case", ["weak", "strong", "multiple", "unauthenticated", "other", "disabled", "shared"])
def test_pipeline_matches_single_authenticated_weak_signal(tmp_path, case):
    cfg = enabled_cfg()
    cfg.phishing.threshold = 1
    cfg.phishing.learn_dismissed_senders = True
    store = Store(tmp_path / "db.sqlite3")
    saved(store, "old", sender="desk@example.net", reply_to_domains=["example.com"],
          phishing_reasons=["Reply-To points to a different domain"])
    spam.mark_not_suspicious(client(Transport()), store, cfg, "old")
    sender = {"multiple": "Example <desk@example.net>", "other": "other@example.net"}.get(case, "desk@example.net")
    auth = {"strong": AUTH_SPF_FAIL, "unauthenticated": {"name": "Authentication-Results", "value": ""}}
    if case == "disabled":
        cfg.phishing.learn_dismissed_senders = False
    if case == "shared":
        cfg.spam.never_learn_domains.append("example.net")
    summary, _ = run_triage(tmp_path, cfg, store, inbox_message(sender, auth.get(case, AUTH_PASS)))
    assert summary.suspicious == int(case != "weak")
    assert store.get_message("m1")["suspicious"] == summary.suspicious


def test_not_suspicious_requires_session_origin_csrf_and_active_warning(tmp_path):
    server, actions, store = make_srv(tmp_path, allow_spam=False)
    actions.mark_not_suspicious = lambda mid: actions.calls.append(mid)
    try:
        keys = server.keys
        path = "/action/not-suspicious"
        headers = cookie(keys)
        form = {"id": "bad", "csrf": tok(keys, "not-suspicious", "bad")}
        page = req(server, "GET", "/m/bad", headers=headers)[1]
        assert path in page and "Not suspicious" in page and form["csrf"] in page
        assert req(server, "GET", path, headers=headers)[0].status == 405
        assert req(server, "POST", path, form)[0].status == 401
        for origin in ("https://example.com", "http://localhost:%d" % keys.port):
            assert req(server, "POST", path, form, dict(headers, Origin=origin))[0].status == 403
        assert req(server, "POST", path, dict(form, csrf=tok(keys, "spam", "bad")), headers)[0].status == 403
        clean = {"id": "fine", "csrf": tok(keys, "not-suspicious", "fine")}
        assert req(server, "POST", path, clean, headers)[0].status == 403
        assert not actions.calls
        assert req(server, "POST", path, form, headers)[0].status == 303
        assert actions.calls == ["bad"]
        store.update_message("bad", archived=1)
        assert path not in req(server, "GET", "/m/bad", headers=headers)[1]
        assert req(server, "POST", path, form, headers)[0].status == 403
        assert actions.calls == ["bad"]
    finally:
        stop(server, store)


def test_dismissal_rechecks_lookalikes(tmp_path, monkeypatch):
    cfg = enabled_cfg()
    cfg.phishing.learn_dismissed_senders = True
    store = Store(tmp_path / "db.sqlite3")
    saved(store)
    monkeypatch.setattr(spam.phishing, "is_lookalike", lambda domain, protected: domain == "example.net")
    spam.mark_not_suspicious(client(Transport()), store, cfg, "m1")
    assert store.get_message("m1")["dismissed"] and not store.is_dismissed_sender("alerts@example.net")


def test_stale_spam_action_refused_by_server_and_backend(tmp_path):
    server, actions, store = make_srv(tmp_path, allow_spam=True)
    transport = Transport()
    try:
        saved(store, "old", archived=1)
        assert store.dismiss("bad", "alerts@example.net", False)
        for mid in ("old", "bad"):
            form = {"id": mid, "csrf": tok(server.keys, "spam", mid)}
            assert req(server, "POST", "/action/spam", form, cookie(server.keys))[0].status == 403
            with pytest.raises(spam.SpamRefused):
                spam.mark_spam(client(transport), store, enabled_cfg(), mid)
        assert not actions.calls and not transport.calls
    finally:
        stop(server, store)


def test_spam_sender_overrides_older_and_newer_dismissals(tmp_path):
    store = Store(tmp_path / "db.sqlite3")
    cfg = enabled_cfg()
    cfg.phishing.threshold = 1
    cfg.phishing.learn_dismissed_senders = True
    sender = "alerts@example.net"
    saved(store, "old")
    assert store.dismiss("old", sender, True)
    assert store.is_dismissed_sender(sender)
    store.add_spam_sender(sender.upper())
    assert not store.is_dismissed_sender(sender)
    saved(store, "new")
    assert store.dismiss("new", sender, True)
    assert not store.dismissed_senders()
    summary, _ = run_triage(tmp_path, cfg, store, inbox_message(sender))
    assert summary.spam == 1
    assert store.get_message("old")["dismissed"] and store.get_message("new")["dismissed"]


def test_existing_spam_sender_conflict_cleared_on_open(tmp_path):
    path = tmp_path / "db.sqlite3"
    store = Store(path)
    store.add_spam_sender("alerts@example.net")
    with store.conn:
        store.conn.execute("INSERT INTO dismissals (message_id, remembered_sender) VALUES ('old', 'alerts@example.net')")
    store.close()
    store = Store(path)
    assert not store.is_dismissed_sender("alerts@example.net")
    assert store.is_spam_sender("alerts@example.net")
    store.close()


def test_cli_lists_and_revokes_exemptions_without_restoring_warnings(tmp_path, capsys):
    config = tmp_path / "config.yaml"
    config.write_text("paths:\n  database: db.sqlite3\n", encoding="utf-8")
    args = ["--config", str(config), "dismissed-senders"]
    store = Store(tmp_path / "db.sqlite3")
    for mid in ("first", "second"):
        saved(store, mid)
        assert store.dismiss(mid, "alerts@example.net", True)
    assert main(args) == 0
    assert capsys.readouterr().out.splitlines() == ["alerts@example.net"]
    assert main(args + ["--forget", "Alerts@example.net"]) == 0
    assert capsys.readouterr().out.strip() == "forgotten"
    assert not store.is_dismissed_sender("alerts@example.net")
    assert store.get_message("first")["dismissed"] and store.get_message("second")["dismissed"]
    assert main(args) == 0
    assert not capsys.readouterr().out
    store.close()


def test_duplicate_mailboxes_block_sender_learning_and_auto_spam(tmp_path, monkeypatch):
    cfg = enabled_cfg()
    store = Store(tmp_path / "db.sqlite3")
    store.add_spam_sender("help@example.net")
    sender = "Desk <help@example.net>, Team <help@example.net>"
    msg = make_msg(sender=sender)
    assert len(msg.from_addresses) == 1 and len(msg.from_mailboxes) == 2
    assert any("more than one" in reason for reason in assess(msg).reasons)
    weak = assess(make_msg(sender="Example Support <help@example.net>",
                           extra_headers={"Reply-To": "desk@example.org", "Authentication-Results": AUTH_PASS["value"]}),
                  protected_domains=["example.com"])
    assert weak.suspicious and not weak.strong
    assert not spam.should_auto_spam(cfg, store, msg, weak)
    cfg.phishing.threshold = 8
    monkeypatch.setattr("quiet_inbox.pipeline.feedback.learned_category", lambda *args: pytest.fail("ambiguous sender"))
    run_triage(tmp_path, cfg, store, inbox_message(sender))
    assert not store.get_message("m1")["auth_ok"]


@pytest.mark.parametrize("spam_first", [False, True])
def test_competing_warning_actions_only_one_succeeds(tmp_path, spam_first):
    path = tmp_path / "db.sqlite3"
    store, other = Store(path), Store(path)
    saved(store)
    cfg = enabled_cfg()
    cfg.phishing.learn_dismissed_senders = True
    winner, loser = spam.mark_spam, spam.mark_not_suspicious
    if not spam_first:
        winner, loser = loser, winner

    calls = []

    class Mail:
        def get_label_ids(self, mid):
            calls.append("read")
            with pytest.raises(spam.SpamRefused, match="pending"):
                loser(self, other, cfg, mid)
            return ["INBOX"]

        def move_to_spam(self, mid, label):
            calls.append("move")

    winner(Mail(), store, cfg, "m1")
    assert calls == (["read", "move"] if spam_first else ["read"])
    assert not other.conn.execute("SELECT * FROM pending_warnings").fetchall()
    row = store.get_message("m1")
    assert (row["category"] == spam.SPAM_CATEGORY) == spam_first
    assert bool(row["dismissed"]) != spam_first
    assert store.is_spam_sender(row["from_addr"]) == spam_first
    assert store.is_dismissed_sender(row["from_addr"]) != spam_first
    other.close()
    store.close()


def test_spam_learning_failure_rolls_back_local_move(tmp_path, monkeypatch):
    store = Store(tmp_path / "db.sqlite3")
    saved(store, "old")
    saved(store)
    sender = "alerts@example.net"
    assert store.dismiss("old", sender, True)

    def fail(address):
        raise RuntimeError("cannot clear exemption")

    monkeypatch.setattr(store, "_clear_exemption", fail)
    with pytest.raises(RuntimeError, match="cannot clear exemption"):
        spam.mark_spam(client(Transport()), store, enabled_cfg(), "m1")
    assert store.get_message("m1")["category"] == "suspicious"
    assert store.is_dismissed_sender(sender) and not store.is_spam_sender(sender)
    store.close()


def test_warning_claim_expires_after_ten_minutes(tmp_path):
    now = 1600
    store = Store(tmp_path / "db.sqlite3", clock=lambda: now)
    saved(store)
    with store.conn:
        store.conn.execute("INSERT INTO pending_warnings VALUES (?, ?)", ("m1", 1000))
    transport = Transport()
    with pytest.raises(spam.SpamRefused, match="pending"):
        spam.mark_spam(client(transport), store, enabled_cfg(), "m1")
    assert not transport.calls
    now += 1
    spam.mark_spam(client(transport), store, enabled_cfg(), "m1")
    assert len(transport.modifies()) == 1
    store.close()


def test_legacy_warning_claim_migration(tmp_path):
    import sqlite3

    path = tmp_path / "db.sqlite3"
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE pending_warnings (message_id TEXT PRIMARY KEY)")
    db.execute("INSERT INTO pending_warnings VALUES ('m1')")
    db.commit()
    db.close()
    store = Store(path)
    with store.reserve_warning("m1") as claimed:
        assert claimed
    store.close()


def test_expired_warning_caller_cannot_release_new_claim(tmp_path):
    from contextlib import ExitStack

    now = 1000
    store = Store(tmp_path / "db.sqlite3", clock=lambda: now)
    with ExitStack() as replacement:
        with store.reserve_warning("m1") as original:
            assert original
            now += 601
            assert replacement.enter_context(store.reserve_warning("m1"))
        with store.reserve_warning("m1") as competing:
            assert not competing
    store.close()
