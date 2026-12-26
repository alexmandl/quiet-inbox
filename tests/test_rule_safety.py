"""Exercise safety checks through real YAML rules and the full triage path."""
import pytest

from factories import gmail_payload
from quiet_inbox.classifier import Classification
from quiet_inbox.config import config_from_dict
from quiet_inbox.pipeline import triage
from quiet_inbox.rules import RuleEngine
from quiet_inbox.store import Store
from test_spam import Transport, client

RULE = """
rules:
  - name: routine
    match: {subject_contains: Account}
    action: {category: promotion, archive: true, mark_read: true}
"""
PASS = "mx.example.com; dmarc=pass; spf=pass; dkim=pass"


class Model:
    calls = 0

    def classify(self, msg, examples):
        self.calls += 1
        return Classification("promotion", 1, "routine")


def run(tmp_path, source, subject="Account notice", auth=PASS, sender="desk@example.com", body="",
        categories=None, **settings):
    cfg = config_from_dict({
        "triage": dict({"auto_archive": True}, **settings),
        "phishing": {"trusted_authserv_ids": ["mx.example.com"], "threshold": 3,
                     "payment_brands": {"StreamBox": ["example.net"]},
                     "payment_phrases": ["renewal blocked"]},
        "spam": {"enabled": True, "learn_senders": True},
    })
    if categories:
        cfg.llm.categories = categories
    store = Store(tmp_path / "db.sqlite3")
    msg = gmail_payload("m1", sender=sender, subject=subject, text=body,
                        labels=["INBOX", "UNREAD", "CATEGORY_PROMOTIONS"])
    msg["payload"]["headers"].append({"name": "Authentication-Results", "value": auth})
    transport = Transport({"m1": msg})
    model = Model()
    rules = RuleEngine.from_yaml_text(RULE) if source == "rule" else RuleEngine([])
    if source == "learned":
        for mid in ("old1", "old2"):
            store.add_correction(mid, "desk@example.com", "", "review", "promotion")
    if source == "spam":
        store.add_spam_sender("desk@example.com")
    result = triage(cfg, client(transport), store, rules, model)
    assert result.processed == 1 and not result.spam
    record = store.get_message("m1")
    store.close()
    return record, transport.modifies()[0][1]["removeLabelIds"], model.calls


@pytest.mark.parametrize("source", ["rule", "learned", "llm"])
@pytest.mark.parametrize("enabled", [True, False])
def test_code_precedes_every_archive_path_with_positive_controls(tmp_path, source, enabled):
    record, removed, calls = run(tmp_path, source, "Account login code", protect_verification_codes=enabled)
    if enabled:
        assert record["category"] == "important" and not removed and not calls
    else:
        assert record["category"] == "promotion" and "INBOX" in removed
        assert ("UNREAD" in removed) == (source == "rule")
        assert calls == int(source == "llm")


def test_code_without_important_or_authentication(tmp_path):
    record, removed, calls = run(tmp_path, "llm", "Account access code", auth="", categories=["review"])
    assert record["label"] == "quiet-inbox/review" and not removed and not calls


@pytest.mark.parametrize("source", ["rule", "learned", "llm", "spam"])
@pytest.mark.parametrize("options", [
    {"subject": "Account login code", "auth": "mx.example.com; dmarc=fail"},
    {"subject": "Account StreamBox verification code", "body": "Renewal blocked"},
    {"subject": "Account StreamBox payment declined"},
    {"auth": "mx.example.com; spf=fail; dmarc=pass"},
])
def test_phishing_wins_even_without_the_archive_authentication_guard(tmp_path, source, options):
    record, removed, calls = run(tmp_path, source, require_authentication_for_archive=False, **options)
    assert record["suspicious"] and record["category"] == "suspicious"
    assert not removed and not calls


@pytest.mark.parametrize("options", [
    {"auth": "mx.example.com; spf=pass (dmarc=pass)"},
    {"auth": "untrusted.example.org; dmarc=pass"},
    {"never_archive_domains": ["example.com"]},
    {"never_archive_senders": ["desk@example.com"]},
    {"sender": "first@example.com, second@example.org"},
])
def test_broad_rule_cannot_hide_protected_or_unverified_mail(tmp_path, options):
    record, removed, _ = run(tmp_path, "rule", **options)
    assert not removed and not record["archived"]


def test_disabling_suspicious_hold_does_not_turn_phishing_into_a_protected_code(tmp_path):
    record, removed, _ = run(tmp_path, "rule", "Account verification code", auth="mx.example.com; dmarc=fail",
                             keep_suspicious_in_inbox=False, require_authentication_for_archive=False)
    assert record["suspicious"] and record["category"] == "promotion" and "INBOX" in removed


@pytest.mark.parametrize("source", ["rule", "learned", "llm"])
@pytest.mark.parametrize("pattern", ["Desk@example.com", "@example.com", "other@example.com"])
def test_highlights_persist_across_archive_paths(tmp_path, source, pattern):
    from quiet_inbox.digest import item_from_record, render_digest

    record, removed, _ = run(tmp_path, source, always_highlight_senders=[pattern])
    expected = pattern != "other@example.com"
    assert bool(record["always_highlighted"]) == expected
    assert bool(removed) != expected
    assert ("Highlighted sender" in render_digest([item_from_record(record)])) == expected


@pytest.mark.parametrize("subject,auth,expected", [
    ("Account login code", PASS, True),
    ("Account login code", "mx.example.com; dmarc=pass; spf=fail", False),
    ("Account notice", "untrusted.example.com; dmarc=pass", False),
    ("Account notice", "mx.example.com; dmarc=fail", False),
])
def test_highlight_respects_phishing_and_code_policy(tmp_path, subject, auth, expected):
    record, _, _ = run(tmp_path, "rule", subject, auth=auth, always_highlight_senders=["desk@example.com"])
    assert bool(record["always_highlighted"]) == expected
    if "fail" in auth:
        assert record["suspicious"] and record["category"] == "suspicious"
