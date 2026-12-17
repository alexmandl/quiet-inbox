import json

from quiet_inbox.classifier import Classifier
from quiet_inbox.config import config_from_dict
from quiet_inbox.gmail import GmailClient
from quiet_inbox.pipeline import triage
from quiet_inbox.rules import RuleEngine
from quiet_inbox.store import Store

from factories import gmail_payload

AUTH_OK = {"name": "Authentication-Results", "value": "mx.google.com; spf=pass; dkim=pass; dmarc=pass"}


class FakeGmailTransport:
    def __init__(self):
        self.calls = []
        p1 = gmail_payload("m1", sender="News <news@example.com>", subject="Weekly", labels=["INBOX", "CATEGORY_PROMOTIONS"])
        p2 = gmail_payload("m2", sender="Alice <alice@example.org>", subject="Lunch?")
        for p in (p1, p2):
            p["payload"]["headers"].append(AUTH_OK)
        self.messages = {"m1": p1, "m2": p2}

    def __call__(self, method, url, headers, body):
        self.calls.append((method, url, json.loads(body) if body else None))
        if url.endswith("/labels") and method == "GET":
            return json.dumps({"labels": [{"name": "INBOX", "id": "INBOX"}]}).encode()
        if url.endswith("/labels") and method == "POST":
            return json.dumps({"id": "L_" + json.loads(body)["name"].split("/")[-1]}).encode()
        if "/messages?" in url:
            return json.dumps({"messages": [{"id": "m1"}, {"id": "m2"}]}).encode()
        for mid, payload in self.messages.items():
            if "/messages/%s?" % mid in url:
                return json.dumps(payload).encode()
        return b"{}"


class FakeLLM:
    def chat(self, system, user):
        return '{"category": "personal", "confidence": 0.9, "reason": "from a person"}'


def test_end_to_end_triage(tmp_path):
    cfg = config_from_dict({"triage": {"auto_archive": True}})
    rules = RuleEngine.from_yaml_text(
        "rules: [{name: news, match: {from_domain: example.com}, action: {category: newsletter, archive: true}}]")
    transport = FakeGmailTransport()
    store = Store(tmp_path / "db.sqlite3")
    summary = triage(cfg, GmailClient(lambda: "x", transport=transport), store, rules,
                     Classifier(FakeLLM(), cfg.llm.categories))
    assert summary.processed == 2 and summary.archived == 1
    assert store.get_message("m1")["category"] == "newsletter"
    assert store.get_message("m2")["category"] == "personal"
    modifies = [c for c in transport.calls if c[1].endswith("/modify")]
    assert {"INBOX"} == set(modifies[0][2]["removeLabelIds"])
    assert modifies[1][2]["removeLabelIds"] == []
    again = triage(cfg, GmailClient(lambda: "x", transport=transport), store, rules, None)
    assert again.processed == 0


def test_dry_run_changes_nothing(tmp_path):
    cfg = config_from_dict({})
    transport = FakeGmailTransport()
    triage(cfg, GmailClient(lambda: "x", transport=transport), Store(tmp_path / "db.sqlite3"), RuleEngine([]),
           Classifier(FakeLLM(), cfg.llm.categories), dry_run=True)
    assert all(m == "GET" for m, _, _ in transport.calls)
