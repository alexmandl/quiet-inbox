"""Deterministic YAML rule engine. First matching rule wins."""
from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from .message import Message

MATCH_KEYS = frozenset(
    {"from", "from_domain", "to", "subject_contains", "subject_regex", "body_contains", "has_header", "gmail_label"}
)
ACTION_KEYS = frozenset({"category", "label", "archive", "mark_read", "priority"})
PRIORITIES = frozenset({"low", "normal", "high"})
MAX_REGEX_LEN = 300
BODY_SCAN_CHARS = 20000
SUBJECT_SCAN_CHARS = 300
MAX_UNBOUNDED_REPEATS = 3
try:  # Python 3.11+
    from re import _parser as _sre  # type: ignore[attr-defined]
except ImportError:  # pragma: no cover - Python 3.9 and 3.10
    import sre_parse as _sre  # type: ignore[no-redef]
_REPEATS = tuple(op for op in (getattr(_sre, "MAX_REPEAT", None), getattr(_sre, "MIN_REPEAT", None),
                               getattr(_sre, "POSSESSIVE_REPEAT", None)) if op is not None)


def regex_risk(pattern: str) -> Optional[str]:
    """Return why a pattern could backtrack badly, or None when it looks safe.

    Refused: any repeat (also ? and bounded ones) inside another repeat, alternation inside a repeat,
    backreferences, conditional groups and more than a few unbounded repeats.
    """
    try:
        parsed = _sre.parse(pattern, re.IGNORECASE)
    except re.error:
        return None  # re.compile reports the syntax error
    unbounded = [0]

    def walk(items, in_repeat: bool) -> Optional[str]:
        for op, av in items:
            if op in _REPEATS:
                lo, hi, item = av
                many = hi == _sre.MAXREPEAT or hi > 1
                if hi == _sre.MAXREPEAT or hi > 100:
                    unbounded[0] += 1
                if in_repeat:
                    return "nested repeat"  # even an optional item inside a repeat can backtrack
                found = walk(item, in_repeat or many)
                if found:
                    return found
            elif op == _sre.BRANCH:
                if in_repeat:
                    return "alternation inside a repeat"
                for branch in av[1]:
                    found = walk(branch, in_repeat)
                    if found:
                        return found
            elif op == _sre.SUBPATTERN:
                found = walk(av[-1], in_repeat)
                if found:
                    return found
            elif op in (_sre.ASSERT, _sre.ASSERT_NOT):
                found = walk(av[1], in_repeat)
                if found:
                    return found
            elif op in (_sre.GROUPREF, _sre.GROUPREF_EXISTS):
                return "backreference or conditional group"
            elif op == getattr(_sre, "ATOMIC_GROUP", object()):
                found = walk(av, in_repeat)
                if found:
                    return found
        return None

    reason = walk(parsed, False)
    if reason is None and unbounded[0] > MAX_UNBOUNDED_REPEATS:
        reason = "more than %d unbounded repeats" % MAX_UNBOUNDED_REPEATS
    return reason
SYSTEM_LABELS = frozenset({"INBOX", "SPAM", "TRASH", "UNREAD", "STARRED", "IMPORTANT", "SENT", "DRAFT", "CHAT"})


class RuleError(ValueError):
    pass


@dataclass(frozen=True)
class RuleAction:
    category: str
    label: Optional[str] = None
    archive: bool = False
    mark_read: bool = False
    priority: str = "normal"


@dataclass(frozen=True)
class Rule:
    name: str
    match: Dict[str, List[str]]
    action: RuleAction
    regex: Optional["re.Pattern[str]"] = None


@dataclass(frozen=True)
class RuleMatch:
    rule_name: str
    action: RuleAction


def _as_list(value: Any, where: str) -> List[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list) and all(isinstance(v, str) for v in value):
        return list(value)
    raise RuleError("%s must be a string or a list of strings" % where)


def _parse_rule(raw: Any, index: int) -> Rule:
    if not isinstance(raw, dict):
        raise RuleError("rule #%d must be a mapping" % index)
    name = raw.get("name") or "rule-%d" % index
    unknown = set(raw) - {"name", "match", "action"}
    if unknown:
        raise RuleError("rule %r has unknown keys: %s" % (name, sorted(unknown)))
    match_raw = raw.get("match")
    if not isinstance(match_raw, dict) or not match_raw:
        raise RuleError("rule %r needs a non empty match block" % name)
    bad = set(match_raw) - MATCH_KEYS
    if bad:
        raise RuleError("rule %r has unknown match keys: %s" % (name, sorted(bad)))
    # subject_regex keeps its case: lowercasing would invert escapes such as \D, \S, \W and \B.
    match = {
        k: [s for s in _as_list(v, "%s.match.%s" % (name, k))] if k == "subject_regex"
        else [s.lower() for s in _as_list(v, "%s.match.%s" % (name, k))]
        for k, v in match_raw.items()
    }
    regex = None
    if "subject_regex" in match:
        pattern = match.pop("subject_regex")
        if len(pattern) != 1 or len(pattern[0]) > MAX_REGEX_LEN:
            raise RuleError("rule %r: subject_regex must be one pattern up to %d chars" % (name, MAX_REGEX_LEN))
        try:
            risk = regex_risk(pattern[0])
            if risk:
                raise RuleError("rule %r: subject_regex refused (%s), it could hang the matcher" % (name, risk))
            regex = re.compile(pattern[0], re.IGNORECASE)
        except re.error as exc:
            raise RuleError("rule %r: invalid subject_regex: %s" % (name, exc)) from None
    action_raw = raw.get("action")
    if not isinstance(action_raw, dict) or "category" not in action_raw:
        raise RuleError("rule %r needs an action with a category" % name)
    bad = set(action_raw) - ACTION_KEYS
    if bad:
        raise RuleError("rule %r has unknown action keys: %s" % (name, sorted(bad)))
    for flag in ("archive", "mark_read"):
        if flag in action_raw and not isinstance(action_raw[flag], bool):
            raise RuleError("rule %r: %s must be true or false" % (name, flag))
    if not isinstance(action_raw["category"], str) or not action_raw["category"].strip():
        raise RuleError("rule %r: category must be a non empty string" % name)
    if "label" in action_raw and (not isinstance(action_raw["label"], str) or not action_raw["label"].strip()):
        raise RuleError("rule %r: label must be a non empty string" % name)
    if "label" in action_raw and (action_raw["label"].strip().upper() in SYSTEM_LABELS
                                  or action_raw["label"].strip().upper().startswith("CATEGORY_")):
        raise RuleError("rule %r: label may not be a Gmail system label" % name)
    priority = action_raw.get("priority", "normal")
    if priority not in PRIORITIES:
        raise RuleError("rule %r: priority must be one of %s" % (name, sorted(PRIORITIES)))
    action = RuleAction(
        category=str(action_raw["category"]),
        label=action_raw.get("label"),
        archive=action_raw.get("archive", False),
        mark_read=action_raw.get("mark_read", False),
        priority=priority,
    )
    return Rule(name=str(name), match=match, action=action, regex=regex)


def _domain_matches(domain: str, wanted: str) -> bool:
    domain, wanted = domain.rstrip("."), wanted.rstrip(".")
    return domain == wanted or domain.endswith("." + wanted)


def _rule_matches(rule: Rule, msg: Message) -> bool:
    m = rule.match
    if ("from" in m or "from_domain" in m) and (len(msg.from_mailboxes) != 1 or len(msg.header_all("from")) != 1):
        return False  # sender rules only apply to a single, unambiguous From address
    if "from" in m and not any(fnmatch.fnmatchcase(msg.from_addr, p) for p in m["from"]):
        return False
    if "from_domain" in m and not any(_domain_matches(msg.from_domain, d) for d in m["from_domain"]):
        return False
    if "to" in m:
        recipients = msg.recipients
        if not any(fnmatch.fnmatchcase(r, p) for r in recipients for p in m["to"]):
            return False
    if "subject_contains" in m:
        subject = msg.subject.lower()
        if not any(s in subject for s in m["subject_contains"]):
            return False
    if rule.regex is not None and not rule.regex.search(msg.subject[:SUBJECT_SCAN_CHARS]):
        return False
    if "body_contains" in m:
        body = msg.body_text[:BODY_SCAN_CHARS].lower()
        if not any(s in body for s in m["body_contains"]):
            return False
    if "has_header" in m and not any(msg.header_all(h) for h in m["has_header"]):
        return False
    if "gmail_label" in m:
        labels = {l.lower() for l in msg.label_ids}
        if not any(l in labels for l in m["gmail_label"]):
            return False
    return True


class RuleEngine:
    def __init__(self, rules: List[Rule]):
        self.rules = rules

    @classmethod
    def from_yaml_text(cls, text: str) -> "RuleEngine":
        try:
            data = yaml.safe_load(text) or {}
        except yaml.YAMLError as exc:
            raise RuleError("rules file is not valid YAML: %s" % str(exc).splitlines()[0]) from None
        if not isinstance(data, dict):
            raise RuleError("rules file must be a mapping with a 'rules' list")
        raw_rules = data.get("rules", [])
        if not isinstance(raw_rules, list):
            raise RuleError("'rules' must be a list")
        return cls([_parse_rule(r, i) for i, r in enumerate(raw_rules, 1)])

    @classmethod
    def from_file(cls, path) -> "RuleEngine":
        p = Path(path)
        if not p.exists():
            return cls([])
        return cls.from_yaml_text(p.read_text(encoding="utf-8"))

    def match(self, msg: Message) -> Optional[RuleMatch]:
        for rule in self.rules:
            if _rule_matches(rule, msg):
                return RuleMatch(rule.name, rule.action)
        return None
