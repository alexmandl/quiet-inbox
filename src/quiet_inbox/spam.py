"""Confirmed spam: the "Yes, it's spam" button and sender learning.

Everything here is off until spam.enabled is true. Moving mail to Spam is reversible in Gmail, but it hides
the message, so it needs an explicit click, and learned senders are limited to cases that are safe to automate.
"""
from __future__ import annotations

from typing import Iterable, Optional

from . import phishing
from .config import Config, SpamSection
from .decision import authenticated
from .message import Message
from .phishing import Verdict
from .store import Store

# Stored category of a message that was moved to Spam. Kept apart from rule categories on purpose.
SPAM_CATEGORY = "moved-to-spam"


class SpamRefused(ValueError):
    pass


def _domain(addr: str) -> str:
    return addr.rsplit("@", 1)[-1].lower().strip(".") if addr.count("@") == 1 else ""


def _listed(domain: str, domains: Iterable[str]) -> bool:
    return any(domain == d or domain.endswith("." + d) for d in domains if d)


def can_learn_sender(addr: str, spam_cfg: SpamSection, protected_domains: Iterable[str] = (),
                     never_archive_senders: Iterable[str] = (), never_archive_domains: Iterable[str] = ()) -> bool:
    """False for webmail, shared sending platforms, protected or never archived senders and domains, and
    domains that imitate a protected domain: remembering those addresses could later hide legitimate mail."""
    addr = (addr or "").lower().strip()
    domain = _domain(addr)
    if not domain or not addr.isascii() or " " in addr or not addr.split("@", 1)[0]:
        return False
    if _listed(domain, spam_cfg.never_learn_domains):
        return False
    if addr in {str(s).lower().strip() for s in never_archive_senders}:
        return False
    if _listed(domain, [str(d).lower().strip().strip(".") for d in never_archive_domains]):
        return False
    for protected in protected_domains:
        p = protected.lower().strip().strip(".")
        if p and (_listed(domain, [p]) or phishing.is_lookalike(domain, p) or phishing.is_homograph(domain, p)):
            return False
    return True


def _can_learn(cfg: Config, addr: str) -> bool:
    return can_learn_sender(addr, cfg.spam, cfg.phishing.protected_domains,
                            cfg.triage.never_archive_senders, cfg.triage.never_archive_domains)


def should_auto_spam(cfg: Config, store: Store, msg: Message, verdict: Verdict) -> bool:
    """A sender confirmed as spam sends mail that is still only weakly suspicious, with a trusted DMARC pass."""
    if not (cfg.spam.enabled and cfg.spam.learn_senders):
        return False
    if not verdict.suspicious or verdict.strong or not authenticated(verdict):
        return False  # strong signals (failed checks, impersonation) always stay in the inbox with a warning
    if len(msg.from_addresses) != 1 or len(msg.header_all("from")) != 1:
        return False
    addr = msg.from_addr
    return store.is_spam_sender(addr) and _can_learn(cfg, addr)


def mark_spam(gmail, store: Store, cfg: Config, message_id: str) -> str:
    """The button: move one suspected phishing message to Spam and remember its sender when that is safe."""
    if not cfg.spam.enabled:
        raise SpamRefused("the spam button is disabled (spam.enabled is false)")
    record: Optional[dict] = store.get_message(message_id)
    if record is None:
        raise SpamRefused("unknown message")
    if record.get("category") == SPAM_CATEGORY:
        return "already in spam"
    if not record.get("suspicious"):
        raise SpamRefused("only suspected phishing can be marked as spam")
    gmail.move_to_spam(message_id, record.get("label") or "")
    # like the pipeline, keep no body or snippet for mail the user called spam
    store.update_message(message_id, category=SPAM_CATEGORY, label="", source="user", archived=1,
                         body_text="", body_html="", snippet="")
    sender = record.get("from_addr") or ""
    # only a message with a trusted DMARC pass and a single From proves the sender is not spoofed
    if record.get("auth_ok") and cfg.spam.learn_senders and _can_learn(cfg, sender):
        store.add_spam_sender(sender, message_id)
        return "moved to spam, sender remembered"
    return "moved to spam"
