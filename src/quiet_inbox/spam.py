"""Review local phishing warnings and optionally move confirmed spam in Gmail."""
from __future__ import annotations

from email import policy
import re
from typing import Iterable, Optional, Set

from . import phishing
from .config import Config, SpamSection
from .decision import authenticated, unambiguous_sender
from .message import Message, parse_mailboxes
from .phishing import Verdict
from .store import SPAM_CATEGORY, Store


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
    if len(msg.from_mailboxes) != 1 or len(msg.header_all("from")) != 1:
        return False
    addr = msg.from_addr
    return store.is_spam_sender(addr) and _can_learn(cfg, addr)


def mark_spam(gmail, store: Store, cfg: Config, message_id: str) -> str:
    """The button: move one suspected phishing message to Spam and remember its sender when that is safe."""
    if not cfg.spam.enabled:
        raise SpamRefused("the spam button is disabled (spam.enabled is false)")
    with store.reserve_warning(message_id) as claimed:
        if not claimed:
            raise SpamRefused("another action is pending for this message")
        record: Optional[dict] = store.get_message(message_id)
        if record is None:
            raise SpamRefused("unknown message")
        if record.get("category") == SPAM_CATEGORY:
            return "already in spam"
        if not _active_warning(record):
            raise SpamRefused("only suspected phishing can be marked as spam")
        _require_inbox(gmail, message_id)
        gmail.move_to_spam(message_id, record.get("label") or "")
        sender = record["from_addr"]
        remember = bool(record["auth_ok"] and cfg.spam.learn_senders and _can_learn(cfg, sender))
        if not store.mark_spam(message_id, sender, remember):
            raise SpamRefused("Gmail moved the message but the local warning is no longer available")
        return "moved to spam, sender remembered" if remember else "moved to spam"


def _active_warning(record: dict) -> bool:
    return (record["category"] == "suspicious" and record["suspicious"]
            and not record["archived"] and not record["dismissed"])


def _require_inbox(gmail, message_id: str) -> None:
    if "INBOX" not in gmail.get_label_ids(message_id):
        raise SpamRefused("the message is no longer in the inbox")


def mark_not_suspicious(gmail, store: Store, cfg: Config, message_id: str) -> str:
    """Dismiss a local warning without changing the Gmail labels used for feedback."""
    with store.reserve_warning(message_id) as claimed:
        if not claimed:
            raise SpamRefused("another action is pending for this message")
        record = store.get_message(message_id)
        if not record or not _active_warning(record):
            raise SpamRefused("no active warning for this message")
        _require_inbox(gmail, message_id)
        remember = (cfg.phishing.learn_dismissed_senders and record["auth_ok"]
                    and _can_learn(cfg, record["from_addr"]))
        if not store.dismiss(message_id, record["from_addr"], bool(remember)):
            raise SpamRefused("the local warning is no longer available")
        return "warning dismissed"


def _strict_reply_to(msg: Message, domains: Set[str]) -> bool:
    """Require the strict parser to agree with the recovered mailbox count and domains."""
    if not domains:
        return False
    headers = msg.header_all("reply-to")
    addresses = []
    try:
        for value in headers:
            parsed = policy.default.header_factory("Reply-To", value)
            if parsed.defects:
                # The header parser rejects a DNS root dot. Retry only without that dot.
                normalized = re.sub(r"(@[a-zA-Z0-9.-]+)\.(?=[ \t]*(?:[,>]|$))", r"\1", value)
                if normalized == value:
                    return False
                parsed = policy.default.header_factory("Reply-To", normalized)
            if parsed.defects or not parsed.addresses or any(g.display_name is not None for g in parsed.groups):
                return False
            addresses.extend(parsed.addresses)
        strict_domains = {a.domain.lower().rstrip(".") for a in addresses}
    except Exception:
        return False
    return len(addresses) == len(parse_mailboxes(headers)) and strict_domains == domains


def dismissed_sender_matches(cfg: Config, store: Store, msg: Message, verdict: Verdict) -> bool:
    """Exempt authenticated mail only when its weak reasons exactly match a dismissal for this sender."""
    if not (cfg.phishing.learn_dismissed_senders and verdict.suspicious and not verdict.strong
            and verdict.reasons and authenticated(verdict)
            and unambiguous_sender(msg)
            and store.is_dismissed_sender(msg.from_addr) and _can_learn(cfg, msg.from_addr)):
        return False
    reasons = set(verdict.reasons)
    domains = set(msg.reply_to_domains)
    if phishing.REPLY_TO_MISMATCH in reasons:
        return (_strict_reply_to(msg, domains)
                and reasons in store.dismissed_reasons(msg.from_addr, reply_to_domains=domains))
    return (not domains and not any(v.strip() for v in msg.header_all("reply-to"))
            and reasons in store.dismissed_reasons(msg.from_addr))
