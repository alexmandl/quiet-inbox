import pytest

from quiet_inbox.rules import RuleEngine, RuleError

from factories import make_msg

RULES = r"""
rules:
  - name: team
    match:
      from_domain: example.com
      subject_contains: ["weekly update"]
    action: {category: important, priority: high}
  - name: receipts
    match:
      from: ["billing@example.net", "receipts@*.example.net"]
    action: {category: finance, label: quiet-inbox/money}
  - name: promos
    match:
      has_header: List-Unsubscribe
      gmail_label: CATEGORY_PROMOTIONS
    action: {category: promotion, archive: true}
  - name: ci
    match:
      subject_regex: "^\\[ci\\] build (passed|fixed)"
    action: {category: notification, archive: true, mark_read: true}
"""


@pytest.fixture
def engine():
    return RuleEngine.from_yaml_text(RULES)


def test_domain_and_subject(engine):
    m = engine.match(make_msg(sender="Bob <bob@team.example.com>", subject="Weekly Update #4"))
    assert m.rule_name == "team" and m.action.priority == "high"
    assert engine.match(make_msg(sender="bob@example.com.example.net", subject="weekly update")) is None


def test_glob_sender(engine):
    m = engine.match(make_msg(sender="receipts@shop.example.net"))
    assert m.action.category == "finance" and m.action.label == "quiet-inbox/money"


def test_headers_and_labels(engine):
    msg = make_msg(labels=["INBOX", "CATEGORY_PROMOTIONS"], extra_headers={"List-Unsubscribe": "<https://example.com/u>"})
    assert engine.match(msg).action.archive is True
    assert engine.match(make_msg(labels=["CATEGORY_PROMOTIONS"])) is None


def test_regex(engine):
    assert engine.match(make_msg(subject="[CI] Build passed")).rule_name == "ci"


def test_first_match_wins():
    e = RuleEngine.from_yaml_text("""
rules:
  - {name: a, match: {from_domain: example.org}, action: {category: personal}}
  - {name: b, match: {from_domain: example.org}, action: {category: promotion}}
""")
    assert e.match(make_msg()).rule_name == "a"


@pytest.mark.parametrize("text", [
    "rules: [{name: x, match: {colour: red}, action: {category: a}}]",
    "rules: [{name: x, match: {from: a@example.com}, action: {}}]",
    "rules: [{name: x, match: {from: a@example.com}, action: {category: a, archive: 'yes'}}]",
    "rules: [{name: x, match: {subject_regex: '('}, action: {category: a}}]",
    "rules: [{name: x, match: {}, action: {category: a}}]",
    "rules: [{name: x, match: {from: a@example.com}, action: {category: a, delete: true}}]",
    "rules: [{name: x, match: {from: a@example.com}, action: {category: a}, run: 'rm'}]",
])
def test_invalid_rules_rejected(text):
    with pytest.raises(RuleError):
        RuleEngine.from_yaml_text(text)


def test_yaml_is_loaded_safely():
    with pytest.raises(Exception):
        RuleEngine.from_yaml_text("rules: !!python/object/apply:os.system ['true']")


def test_example_rules_file_is_valid():
    from conftest import ROOT
    engine = RuleEngine.from_file(ROOT / "rules.example.yaml")
    assert len(engine.rules) >= 3


def test_duplicate_sender_mailboxes_do_not_match(engine):
    sender = "Desk <billing@example.net>, Team <billing@example.net>"
    assert engine.match(make_msg(sender=sender)) is None
