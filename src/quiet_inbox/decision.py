"""Combines rules, learned corrections, the local model and phishing checks."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional

from .classifier import Classification
from .config import TriageSection
from .message import Message
from .phishing import Verdict
from .rules import RuleMatch

GMAIL_CATEGORY_LABELS = {
    "promotion": {"CATEGORY_PROMOTIONS"},
    "social": {"CATEGORY_SOCIAL"},
    "notification": {"CATEGORY_UPDATES"},
    "newsletter": {"CATEGORY_PROMOTIONS", "CATEGORY_UPDATES", "CATEGORY_FORUMS"},
}


@dataclass
class Decision:
    category: str
    label: str
    source: str
    confidence: float = 0.0
    archive: bool = False
    mark_read: bool = False
    notes: List[str] = field(default_factory=list)


def _never_archive(msg: Message, triage: TriageSection) -> bool:
    if len(msg.from_addresses) != 1 or len(msg.header_all("from")) != 1:
        return True  # missing or ambiguous sender: keep it in the inbox
    senders = {s.lower().strip() for s in triage.never_archive_senders}
    domains = [d.lower().strip().rstrip(".") for d in triage.never_archive_domains]
    dom = msg.from_domain
    return msg.from_addr in senders or any(dom == d or dom.endswith("." + d) for d in domains)


def authenticated(verdict: Optional[Verdict]) -> bool:
    """True only when a trusted server reported DMARC pass for the message."""
    return bool(verdict is not None and verdict.auth is not None and verdict.auth.trusted
                and verdict.auth.dmarc == "pass")


def decide(
    msg: Message,
    triage: TriageSection,
    label_prefix: str,
    *,
    rule: Optional[RuleMatch] = None,
    learned: Optional[str] = None,
    llm: Optional[Classification] = None,
    verdict: Optional[Verdict] = None,
) -> Decision:
    if rule is not None:
        # auto_archive gates archiving (also for rules); mark_read on a rule is still checked by the shared guards below
        d = Decision(rule.action.category, rule.action.label or "", "rule:" + rule.rule_name, 1.0,
                     triage.auto_archive and rule.action.archive, rule.action.mark_read)
        if rule.action.archive and not triage.auto_archive:
            d.notes.append("rule asks to archive but auto_archive is off")
    elif learned:
        d = Decision(learned, "", "learned", 1.0)
        d.archive = (
            triage.auto_archive
            and learned in triage.archive_categories
            and (not triage.require_gmail_category_corroboration
                 or bool(GMAIL_CATEGORY_LABELS.get(learned, set()) & set(msg.label_ids)))
        )
    elif llm is not None:
        d = Decision(llm.category, "", llm.source, llm.confidence)
        if triage.auto_archive and llm.category in triage.archive_categories:
            if llm.confidence < triage.archive_min_confidence:
                d.notes.append("confidence below archive threshold")
            elif triage.require_gmail_category_corroboration and not (
                GMAIL_CATEGORY_LABELS.get(llm.category, set()) & set(msg.label_ids)
            ):
                d.notes.append("Gmail category does not corroborate the model")
            else:
                d.archive = True
    else:
        d = Decision("review", "", "none", 0.0)

    if verdict is not None and verdict.suspicious and triage.keep_suspicious_in_inbox:
        d.category, d.label, d.archive, d.mark_read = "suspicious", "", False, False
        d.notes.append("phishing checks failed: " + "; ".join(verdict.reasons))
    # Archiving and marking as read share the same guards: both hide mail from the user.
    if d.archive or d.mark_read:
        if triage.require_authentication_for_archive and not authenticated(verdict):
            d.archive = d.mark_read = False
            d.notes.append("sender is not authenticated (no trusted DMARC pass)")
        elif _never_archive(msg, triage):
            d.archive = d.mark_read = False
            d.notes.append("sender is on the never archive list or is missing or ambiguous")
    if not d.label:
        d.label = "%s/%s" % (label_prefix, d.category)
    return d
