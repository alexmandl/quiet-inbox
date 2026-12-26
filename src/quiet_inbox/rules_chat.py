"""Local rule proposals, previews and explicit activation. No Gmail operations."""
from __future__ import annotations

import hashlib
import json
import logging
import re
import secrets
import sqlite3
import time
from datetime import date
from typing import NamedTuple, Optional

from . import phishing
from .classifier import _unique_object
from .codes import is_verification_code
from .config import DEFAULT_CATEGORIES

FIELDS = ("from", "from_domain", "subject_contains", "name_contains", "snippet_contains")
SENSITIVE = re.compile(
    r"security|password|passcode|verification|verify|authentication|login|sign in|one time|"
    r"dmarc|dkim|phishing|fraud|payment|billing|account alert|bank|\b(?:spf|otp|2fa|mfa|code|pin)\b"
)
TRANSITIONS = {"pause": (("active",), "paused"), "reactivate": (("paused",), "active"),
               "undo": (("paused", "active"), "undone")}


def safe_auth(verdict):
    auth = verdict.auth if verdict else None
    return bool(auth and auth.trusted and auth.dmarc == "pass" and auth.spf in ("pass", "none")
                and auth.dkim in ("pass", "none"))


class ChatMatch(NamedTuple):
    rule_id: int
    category: Optional[str]
    highlight: bool


class LimitError(ValueError):
    pass


def parse_json(raw):
    try:
        return json.loads(raw, object_pairs_hook=_unique_object)
    except (ValueError, RecursionError, TypeError):
        raise ValueError("Expected valid JSON with unique keys.") from None


def _under(domain, parent):
    return domain == parent or domain.endswith("." + parent)


def _protected(cfg, address, domain, *, whole_domain=False):
    domain = domain.rstrip(".")
    senders = cfg.rules_chat.protected_senders + cfg.triage.never_archive_senders
    domains = (cfg.rules_chat.protected_domains + cfg.triage.never_archive_domains
               + cfg.phishing.protected_domains + cfg.phishing.billing_domains
               + list(phishing._BILLING_DOMAINS))
    for group in (phishing._PAYMENT_BRANDS, cfg.phishing.payment_brands):
        for values in group.values():
            domains.extend(values)
    for pattern in cfg.triage.always_highlight_senders:
        if pattern.startswith("@"):
            domains.append(pattern[1:])
        else:
            senders = senders + [pattern]
    for sender in senders:
        sender = sender.lower().strip()
        if sender == address or (whole_domain and sender.partition("@")[2] == domain):
            return True
    return any(_under(domain, d) or _under(d, domain)
               for d in (item.lower().strip().strip(".") for item in domains) if d)


def _sensitive(cfg, text):
    text = " ".join(text.lower().split())
    terms = [*cfg.phishing.payment_brands, *phishing._PAYMENT_BRANDS]
    normalized = re.sub(r"[-_.]+", " ", text)
    return (SENSITIVE.search(normalized) or phishing.payment_problem(text, cfg.phishing.payment_phrases)
            or phishing.payment_problem(normalized) or any(t.lower() in text for t in terms))


def _conditions(cfg, block, reducing):
    if not isinstance(block, dict) or set(block).difference(FIELDS):
        raise ValueError("Unknown matcher.")
    result = {}
    for key, raw in block.items():
        if not isinstance(raw, str) or not raw.isprintable() or not 1 <= len(raw.strip()) <= 200:
            raise ValueError("Use a short literal value for each matcher.")
        value = raw.strip().lower()
        if key in ("from", "from_domain"):
            local, sep, domain = value.partition("@")
            if key == "from_domain":
                domain = value
                if any(_under(domain, d) for d in cfg.spam.never_learn_domains):
                    raise ValueError("Use an exact sender on a shared domain.")
            elif not sep or not re.fullmatch(r"[a-z0-9_+%-]+(?:\.[a-z0-9_+%-]+)*", local):
                raise ValueError("Use an exact sender address.")
            parts = domain.split(".")
            if (len(parts) < 2 or not re.fullmatch("[a-z]{2,63}", parts[-1])
                    or (len(parts) == 2 and len(parts[-1]) == 2 and parts[0] in phishing._SECOND_LEVELS)
                    or not all(re.fullmatch("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", p) for p in parts)):
                raise ValueError("Use an exact domain.")
            if reducing and _protected(cfg, value, domain, whole_domain=key == "from_domain"):
                raise ValueError("A protected sender cannot be downgraded.")
        elif (sum(c.isalnum() for c in value) < 3 or re.search(r"[\\*?^$|{}\[\]()]", value)
              or value in {"all", "any", "the", "and", "from", "com", "mail", "email", "www", "http", "https"}):
            raise ValueError("Use specific text without patterns.")
        if "dmarc" in value or (reducing and _sensitive(cfg, value)):
            raise ValueError("This matcher targets protected mail.")
        result[key] = value
    return result


def validate_rule(cfg, rule, now):
    if not isinstance(rule, dict) or set(rule) - {"match", "mode", "except", "action", "until"}:
        raise ValueError("Unknown rule fields.")
    action = rule.get("action")
    if not isinstance(action, dict) or not action or set(action) - {"category", "highlight", "keep_inbox"}:
        raise ValueError("Choose a category, highlight or keep_inbox.")
    for flag in ("highlight", "keep_inbox"):
        if flag in action and action[flag] is not True:
            raise ValueError("Only positive actions are allowed.")
    category = action.get("category")
    if "category" in action and (category not in DEFAULT_CATEGORIES or category not in cfg.llm.categories):
        raise ValueError("Unknown category.")
    reducing = category not in (None, "important")
    if reducing and action.get("highlight"):
        raise ValueError("A highlighted message cannot be downgraded.")
    match = _conditions(cfg, rule.get("match"), reducing)
    exclude = _conditions(cfg, rule.get("except", {}), False)
    mode = rule.get("mode", "all")
    if not match or mode not in ("all", "any") or match.items() & exclude.items():
        raise ValueError("Use distinct conditions with mode all or any.")
    if mode == "all" and "from" in match and "from_domain" in match:
        if match["from"].partition("@")[2] != match["from_domain"]:
            raise ValueError("Sender and domain disagree.")
    result = {"match": match, "mode": mode, "except": exclude, "action": dict(action)}
    if "until" in rule:
        until = rule["until"]
        if (not isinstance(until, str) or not re.fullmatch(r"\d{4}-\d\d-\d\d", until)
                or date.fromisoformat(until) < date.fromtimestamp(now)):
            raise ValueError("Use a current or future end date.")
        result["until"] = until
    return result


def _matches(rule, row):
    address = row["from_addr"].lower()
    fields = {"from": address, "from_domain": address.partition("@")[2], "name_contains": row["from_name"],
              "subject_contains": row["subject"], "snippet_contains": row["snippet"]}

    def tests(block):
        for key, value in block.items():
            yield value in fields[key].lower() if key.endswith("_contains") else fields[key] == value

    combine = all if rule["mode"] == "all" else any
    return combine(tests(rule["match"])) and not any(tests(rule["except"]))


def _allowed(cfg, rule, row):
    if (row["suspicious"] or row["always_highlighted"] or is_verification_code(row["subject"])
            or row["category"] == "suspicious" or "dmarc" in (row["subject"] + row["from_addr"]).lower()):
        return False
    if rule["action"].get("highlight") and not row["safe_auth"]:
        return False
    if rule["action"].get("category") in (None, "important"):
        return True
    address = row["from_addr"].lower()
    return (row["safe_auth"] == 1 and not row["payment_alert"] and row["category"] != "important"
            and not _protected(cfg, address, address.partition("@")[2])
            and not _sensitive(cfg, " ".join(row[k] for k in ("from_addr", "from_name", "subject", "snippet"))))


def _active(db, cfg, now):
    candidates = []
    for row in db.execute("""
        SELECT r.* FROM chat_rules r JOIN chat_history h ON h.id = (
            SELECT max(id) FROM chat_history WHERE rule_id=r.id
        ) WHERE r.state='active' AND r.active_since <= ? AND h.event IN ('activate','reactivate')
          AND r.rule_json=h.rule_json AND r.active_since=h.created_at
        ORDER BY r.active_since, r.id LIMIT ?
    """, (now, cfg.rules_chat.max_active_rules)):
        try:
            rule = validate_rule(cfg, parse_json(row["rule_json"]), now)
        except ValueError:
            continue
        candidates.append((row["id"], row["active_since"], rule))
    return candidates


def _winner(cfg, candidates, row):
    def rank(item):
        rid, since, rule = item
        match = rule["match"]
        return ("from" in match, "from_domain" in match, len(match), since, rid)

    return max((item for item in candidates if _matches(item[2], row) and _allowed(cfg, item[2], row)),
               key=rank, default=None)


def evaluate(store, cfg, msg, verdict, yaml_rule, now, *, category):
    if (not cfg.rules_chat.enabled or verdict.suspicious or verdict.strong or verdict.reasons
            or (yaml_rule and (yaml_rule.action.priority == "high"
                               or yaml_rule.action.category.lower() in ("important", "suspicious")))):
        return None
    safe = safe_auth(verdict)
    row = dict(from_addr=msg.from_addr, from_name=msg.from_name, subject=msg.subject, snippet=msg.snippet,
               suspicious=False, always_highlighted=False, category=category, safe_auth=safe,
               payment_alert=verdict.payment_alert)
    try:
        with store.chat_transaction() as db:
            candidates = [item for item in _active(db, cfg, now) if (msg.internal_date or 0) >= item[1]]
    except sqlite3.Error:
        logging.getLogger("quiet_inbox").warning("Chat rules unavailable for this message")
        return None
    winner = _winner(cfg, candidates, row)
    if winner:
        rid, _, rule = winner
        action = rule["action"]
        return ChatMatch(rid, action.get("category"), bool(action.get("highlight") and safe))
    return None


def _revision(db):
    return db.execute("SELECT coalesce(max(id),0) FROM chat_history WHERE event != 'draft'").fetchone()[0]


def _audit(db, rid, event, raw, now):
    db.execute("INSERT INTO chat_history(rule_id,event,rule_json,created_at) VALUES(?,?,?,?)",
               (rid, event, raw, now))


def _token(nonce, raw, revision, expires):
    data = json.dumps([nonce, raw, revision, expires]).encode()
    return nonce + hashlib.sha256(data).hexdigest()


def preview(store, cfg, rule, *, draft=False, clock=time.time):
    if not cfg.rules_chat.enabled:
        raise ValueError("Rules chat is disabled.")
    with store.chat_transaction(write=draft) as db:
        now = clock()
        rule = validate_rule(cfg, rule, now)
        active = _active(db, cfg, now)
        candidate = (float("inf"), now, rule)
        counts = dict(total=0, matched=0, protected=0, overridden=0, changed=0)
        examples = []
        for row in db.execute("""SELECT id,from_addr,from_name,subject,snippet,category,suspicious,
                                 always_highlighted,safe_auth,payment_alert,archived,phishing_reasons FROM messages
                                 WHERE received_at BETWEEN ? AND ? ORDER BY received_at DESC""",
                              (now - 30 * 86400, now)):
            counts["total"] += 1
            if not _matches(rule, row):
                continue
            counts["matched"] += 1
            if row["phishing_reasons"] != "[]" or not _allowed(cfg, rule, row):
                counts["protected"] += 1
                continue
            if _winner(cfg, active + [candidate], row) is not candidate:
                counts["overridden"] += 1
                continue
            category = rule["action"].get("category", row["category"])
            if category != row["category"] or row["archived"] or rule["action"].get("highlight"):
                counts["changed"] += 1
                if len(examples) < 5:
                    examples.append(dict(id=row["id"], before=row["category"], after=category))
        result = dict(rule=rule, preview=counts, examples=examples)
        if draft:
            raw = json.dumps(rule, sort_keys=True)
            revision = _revision(db)
            expires = now + cfg.rules_chat.draft_ttl_minutes * 60.0
            token = _token(secrets.token_hex(16), raw, revision, expires)
            db.execute("INSERT INTO chat_drafts(token,rule_json,revision,expires_at) VALUES(?,?,?,?)",
                       (token, raw, revision, expires))
            _audit(db, None, "draft", raw, now)
            result.update(token=token, expires_at=expires)
        return result


def change(store, cfg, event, target, *, clock=time.time):
    if not cfg.rules_chat.enabled:
        raise ValueError("Rules chat is disabled.")
    with store.chat_transaction(write=True) as db:
        now = clock()
        settings = cfg.rules_chat
        if event in ("activate", "reactivate"):
            active = db.execute("SELECT count(*) FROM chat_rules WHERE state='active'").fetchone()[0]
            if active >= settings.max_active_rules:
                raise LimitError("Pause a rule before activating another.")
            count = db.execute("SELECT count(*) FROM chat_history WHERE created_at > ? "
                               "AND event IN ('activate','reactivate')", (now - 3600,)).fetchone()[0]
            if count >= settings.max_changes_per_hour:
                raise LimitError("Hourly activation limit reached.")
        if event == "activate":
            if not isinstance(target, str) or not re.fullmatch("[a-f0-9]{96}", target):
                raise ValueError("Invalid draft token.")
            row = db.execute("SELECT * FROM chat_drafts WHERE token=?", (target,)).fetchone()
            if (not row or row["consumed"] or now >= row["expires_at"] or row["revision"] != _revision(db)
                    or target != _token(target[:32], row["rule_json"], row["revision"], row["expires_at"])):
                raise ValueError("Draft unavailable or out of date. Preview it again.")
            raw = row["rule_json"]
            validate_rule(cfg, parse_json(raw), now)
            db.execute("UPDATE chat_drafts SET consumed=1 WHERE token=?", (target,))
            rid = db.execute("INSERT INTO chat_rules(rule_json,state,active_since) VALUES(?,'active',?)",
                             (raw, now)).lastrowid
            state = "active"
        else:
            if event not in TRANSITIONS or type(target) is not int or not 0 < target < 2**63:
                raise ValueError("Invalid rule change.")
            rid = target
            states, state = TRANSITIONS[event]
            row = db.execute("SELECT * FROM chat_rules WHERE id=?", (rid,)).fetchone()
            if not row or row["state"] not in states:
                raise ValueError("Rule unavailable for this action.")
            raw = row["rule_json"]
            if state == "active":
                validate_rule(cfg, parse_json(raw), now)
            db.execute("UPDATE chat_rules SET state=?,active_since=? WHERE id=?",
                       (state, now if state == "active" else row["active_since"], rid))
        _audit(db, rid, event, raw, now)
        return dict(id=rid, state=state)


def listing(store, history=False, *, clock=time.time):
    sql = ("SELECT * FROM chat_history ORDER BY id DESC" if history else
           "SELECT * FROM chat_rules WHERE state != 'undone' ORDER BY id DESC")
    with store.chat_transaction() as db:
        items = [dict(row) for row in db.execute(sql)]
    today = date.fromtimestamp(clock()).isoformat()
    for item in items:
        try:
            rule = parse_json(item["rule_json"])
            if not isinstance(rule, dict) or not isinstance(rule.get("match"), dict):
                raise ValueError
            if not history and rule.get("until") and rule["until"] < today:
                item["state"] = "expired"
        except (TypeError, ValueError):
            item["rule_json"] = None
    return items
