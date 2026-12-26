"""One triage pass: fetch, check, classify, label, store."""
from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field, replace
from typing import Dict, Optional

from . import feedback, phishing, rules_chat, spam
from .config import Config
from .decision import authenticated, decide, highlight_sender, protect_code, unambiguous_sender
from .gmail import SpamBlocked
from .horizon import Shadow
from .rules import RuleEngine
from .net import HttpError
from .store import Store
from .unsubscribe import one_click_target

log = logging.getLogger("quiet_inbox")


@dataclass
class TriageSummary:
    fetched: int = 0
    processed: int = 0
    archived: int = 0
    suspicious: int = 0
    spam: int = 0
    deferred: int = 0
    skipped: int = 0
    pruned: int = 0
    by_category: Dict[str, int] = field(default_factory=dict)


class _Skip(Exception):
    """One message could not be handled; the run goes on with the next one."""


def _fatal_http(exc: HttpError) -> bool:
    status = getattr(exc, "status", 0) or 0
    return status in (401, 403, 429) or status >= 500


def triage(cfg: Config, gmail, store: Store, rules: RuleEngine, classifier=None, *, dry_run: bool = False,
           clock=time.time) -> TriageSummary:
    shadow = Shadow(cfg) if cfg.horizon.enabled and not dry_run else None
    try:
        return _run(cfg, gmail, store, rules, classifier, dry_run, clock, shadow)
    finally:
        if shadow:
            shadow.close()


def _run(cfg, gmail, store, rules, classifier, dry_run, clock, shadow):
    summary = TriageSummary()
    ids = gmail.list_message_ids(cfg.gmail.query, cfg.gmail.max_messages)
    summary.fetched = len(ids)
    examples = feedback.few_shot_examples(store, cfg.llm.few_shot_examples)
    keep_bodies = cfg.triage.body_retention_days > 0
    state = {"llm_down": False}
    for mid in ids:
        if store.has_message(mid):
            continue
        try:
            _triage_one(mid, cfg, gmail, store, rules, classifier, examples, keep_bodies, state, summary,
                        dry_run, clock, shadow)
        except HttpError as exc:
            if _fatal_http(exc):
                raise  # auth, quota and server errors stop the run
            summary.skipped += 1
            log.warning("skipped message %s: Gmail answered HTTP %s", mid, getattr(exc, "status", "?"))
        except _Skip:
            summary.skipped += 1
        except (ValueError, KeyError, TypeError, IndexError, AttributeError, UnicodeError, RecursionError) as exc:
            summary.skipped += 1  # one malformed message must not block the whole inbox
            log.warning("skipped message %s: %s", mid, type(exc).__name__)
    if not dry_run:
        days = cfg.triage.body_retention_days
        summary.pruned = store.prune_bodies(clock() - days * 86400.0)
    return summary


def _auto_spam(mid, msg, verdict, gmail, store, summary, dry_run, clock) -> bool:
    """A sender you confirmed as spam: weakly suspicious mail from it goes straight to Spam.
    Returns False when the move is blocked, so the message is handled like any other suspected phishing."""
    if not dry_run:
        try:
            gmail.move_to_spam(mid)
        except SpamBlocked:
            return False
        except HttpError as exc:
            if getattr(exc, "status", None) == 404:
                raise _Skip() from None
            raise
    summary.processed += 1
    summary.suspicious += 1
    summary.spam += 1
    summary.archived += int(not dry_run)
    summary.by_category[spam.SPAM_CATEGORY] = summary.by_category.get(spam.SPAM_CATEGORY, 0) + 1
    if not dry_run:  # no body or snippet is kept for mail the user already called spam
        store.save_message({
            "id": mid, "thread_id": msg.thread_id, "received_at": msg.internal_date or clock(),
            "from_addr": msg.from_addr, "from_name": msg.from_name, "subject": msg.subject,
            "category": spam.SPAM_CATEGORY, "label": "", "source": "learned-spam", "confidence": 1.0,
            "archived": 1, "suspicious": 1, "phishing_reasons": verdict.reasons,
            "auth_ok": 1,
        })
    return True


def _triage_one(mid, cfg, gmail, store, rules, classifier, examples, keep_bodies, state, summary, dry_run, clock, shadow):
    try:
        msg = gmail.get_message(mid)
    except HttpError as exc:
        if getattr(exc, "status", None) == 404:
            raise _Skip() from None  # deleted between listing and fetching
        raise
    if shadow:
        shadow.submit(msg)
    verdict = phishing.assess(
        msg,
        trusted_authserv_ids=cfg.phishing.trusted_authserv_ids,
        protected_domains=cfg.phishing.protected_domains,
        threshold=cfg.phishing.threshold,
        payment_brands=cfg.phishing.payment_brands,
        billing_domains=cfg.phishing.billing_domains,
        payment_phrases=cfg.phishing.payment_phrases,
        shared_domains=cfg.spam.never_learn_domains,
    )
    policy = cfg.triage
    dismissed = spam.dismissed_sender_matches(cfg, store, msg, verdict)
    if dismissed:
        policy = replace(policy, always_highlight_senders=[])
        verdict.score = 0
        verdict.reasons.clear()
    code = protect_code(msg, cfg.triage, verdict)
    rule = None if code else rules.match(msg)
    # a user rule always wins over auto spam: the normal rule path decides
    if rule is None and spam.should_auto_spam(cfg, store, msg, verdict) and _auto_spam(
            mid, msg, verdict, gmail, store, summary, dry_run, clock):
        return
    learned = llm_result = chat = None
    held = verdict.suspicious and cfg.triage.keep_suspicious_in_inbox
    sender_ok = unambiguous_sender(msg)
    if held or code:
        rule = None
    else:
        if rule is None and sender_ok:
            learned = feedback.learned_category(store, msg.from_addr, cfg.triage.learned_min_corrections)
        if (cfg.rules_chat.enabled and not dismissed and sender_ok
                and not highlight_sender(msg, policy, verdict)):
            category = rule.action.category if rule else learned or "review"
            chat = rules_chat.evaluate(store, cfg, msg, verdict, rule, clock(), category=category)
        needs_category = rule is None and not (chat and chat.category)
        if needs_category and learned is None and classifier is not None and cfg.llm.enabled:
            if state["llm_down"]:
                summary.deferred += 1  # the model already failed in this run: do not wait on it again
                return
            llm_result = classifier.classify(msg, examples)
            if getattr(llm_result, "transient", False):
                state["llm_down"] = True
                summary.deferred += 1  # model offline: leave untouched so a later run retries
                return
    d = decide(msg, policy, cfg.gmail.label_prefix, rule=rule, learned=learned, llm=llm_result,
               verdict=verdict, categories=cfg.llm.categories, chat=chat)
    if not dry_run:
        add = [gmail.ensure_label(d.label)]
        remove = []
        if d.archive:
            remove.append("INBOX")
        if d.mark_read:
            remove.append("UNREAD")
        try:
            gmail.modify(mid, add=add, remove=remove)
        except HttpError as exc:
            if getattr(exc, "status", None) == 404:
                raise _Skip() from None
            raise
    summary.processed += 1
    summary.archived += int(d.archive and not dry_run)
    summary.suspicious += int(verdict.suspicious)
    summary.by_category[d.category] = summary.by_category.get(d.category, 0) + 1
    if dry_run:
        return  # a dry run changes nothing, not even the local store
    active_warning = verdict.suspicious and d.category == "suspicious" and not d.archive
    store.save_message(
        {
            "id": mid,
            "thread_id": msg.thread_id,
            "received_at": msg.internal_date or clock(),
            "from_addr": msg.from_addr,
            "from_name": msg.from_name,
            "subject": msg.subject,
            "snippet": msg.snippet if keep_bodies else "",
            "category": d.category,
            "label": d.label,
            "source": d.source,
            "chat_rule_id": chat.rule_id if chat else None,
            "confidence": d.confidence,
            "archived": int(d.archive),
            "always_highlighted": int(d.always_highlighted),
            "suspicious": int(verdict.suspicious),
            "phishing_reasons": verdict.reasons,
            "reply_to_domains": sorted(msg.reply_to_domains) if active_warning else None,
            "payment_alert": int(verdict.payment_alert),
            "safe_auth": int(sender_ok and rules_chat.safe_auth(verdict)),
            "auth_ok": int(authenticated(verdict) and len(msg.from_mailboxes) == 1
                           and len(msg.header_all("from")) == 1),
            "body_text": msg.body_text if keep_bodies else "",
            "body_html": msg.body_html if keep_bodies else "",
            # unsubscribe only for authenticated, non suspicious mail: a click confirms the address
            "unsubscribe_url": (one_click_target(msg) or "")
            if authenticated(verdict) and not verdict.suspicious else "",
        }
    )
