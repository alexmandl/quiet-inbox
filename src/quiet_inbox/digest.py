"""Daily HTML digest. Every value is escaped and the file is written 0600."""
from __future__ import annotations

import html
import re
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, Iterable, List, Optional, Sequence

from .codes import digest_preview
from .files import write_private_text
from .sanitize import safe_url
from .spam import SPAM_CATEGORY

DIGEST_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; base-uri 'none'; "
    "form-action 'none'; frame-ancestors 'none'"
)
_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
GMAIL_WEB = "https://mail.google.com/mail/u/0/#all/"

STYLE = """
body{font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;max-width:760px;margin:24px auto;padding:0 16px;color:#222}
h1{font-size:22px}h2{font-size:16px;margin-top:28px;border-bottom:1px solid #ddd;padding-bottom:4px}
.item{margin:10px 0}.from{color:#555;font-size:13px}.snippet{color:#666;font-size:13px}
.warn{color:#a40000;font-weight:600}.meta{color:#888;font-size:12px}
"""
ATTENTION_STYLE = ".attention{background:#fff4e5;color:#9a3412;padding:8px 12px;border-radius:6px}\n"


@dataclass
class DigestItem:
    message_id: str
    sender: str
    subject: str
    snippet: str
    category: str
    received_at: float = 0.0
    suspicious: bool = False
    archived: bool = False
    from_addr: str = ""
    reasons: List[str] = field(default_factory=list)
    always_highlighted: bool = False


def _e(value: str) -> str:
    return html.escape(value or "", quote=True)


def gmail_link(message_id: str) -> Optional[str]:
    return GMAIL_WEB + message_id if _ID.match(message_id or "") else None


def item_from_record(record: Dict) -> DigestItem:
    sender = record.get("from_name") or record.get("from_addr") or ""
    category = record.get("category", "review")
    if record.get("dismissed") and category == "suspicious":
        category = "review"
    return DigestItem(
        message_id=record.get("id", ""),
        sender=sender,
        subject=record.get("subject", ""),
        snippet=record.get("snippet", ""),
        category=category,
        received_at=float(record.get("received_at") or 0),
        suspicious=bool(record.get("suspicious") and not record.get("dismissed")),
        always_highlighted=bool(record.get("always_highlighted") and not record.get("suspicious")),
        archived=bool(record.get("archived")),
        from_addr=record.get("from_addr") or "",
        reasons=[str(r) for r in (record.get("phishing_reasons") or [])],
    )


def format_when(ts: float, timezone: str = "") -> str:
    """Date and time for the digest, in the configured IANA time zone or this machine's local time."""
    if not ts or ts <= 0:
        return "date unknown"
    try:
        tz = None
        if timezone.strip():
            from zoneinfo import ZoneInfo
            tz = ZoneInfo(timezone.strip())
        when = datetime.fromtimestamp(ts, tz) if tz else datetime.fromtimestamp(ts).astimezone()
    except (ImportError, ValueError, OverflowError, OSError, KeyError):
        return "date unknown"
    return when.strftime("%Y-%m-%d %H:%M %Z").strip()


def _sender_line(it: DigestItem) -> str:
    name = " ".join((it.sender or "").split())
    addr = " ".join((it.from_addr or "").split())
    if addr and name and name.lower() != addr.lower():
        return "%s <%s>" % (name, addr)
    return addr or name


def render_digest(
    items: Iterable[DigestItem],
    *,
    title: str = "Daily digest",
    generated_at: Optional[float] = None,
    category_order: Sequence[str] = (),
    viewer_base: Optional[str] = None,
    suspicious_details: bool = True,
    timezone: str = "",
) -> str:
    items = [it for it in items if it.category != SPAM_CATEGORY]  # mail moved to Spam stays out of the digest
    base = safe_url(viewer_base) if viewer_base else None
    groups: Dict[str, List[DigestItem]] = {}
    for it in items:
        groups.setdefault("suspicious" if it.suspicious else it.category, []).append(it)
    order = ["suspicious"] + [c for c in category_order if c != "suspicious"]
    order += sorted(c for c in groups if c not in order)
    now = generated_at if generated_at is not None else time.time()
    stamp = time.strftime("%Y-%m-%d %H:%M", time.localtime(now))
    if timezone.strip():
        try:
            from zoneinfo import ZoneInfo
            stamp = datetime.fromtimestamp(now, ZoneInfo(timezone.strip())).strftime("%Y-%m-%d %H:%M")
        except (ImportError, ValueError, OverflowError, OSError, KeyError):
            pass
    n_susp = len(groups.get("suspicious", []))
    attention = bool(n_susp and suspicious_details)  # with details off the page is as before apart from the heading
    parts = [
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">",
        "<meta http-equiv=\"Content-Security-Policy\" content=\"%s\">" % _e(DIGEST_CSP),
        "<meta name=\"referrer\" content=\"no-referrer\">",
        "<title>%s</title><style>%s</style></head><body>" % (_e(title), STYLE + (ATTENTION_STYLE if attention else "")),
        "<h1>%s</h1><p class=\"meta\">%d messages, generated %s</p>" % (_e(title), len(items), _e(stamp)),
    ]
    if attention:
        kept = not any(it.archived for it in groups["suspicious"])
        parts.append(
            "<p class=\"attention\">Attention: %d %s failed phishing checks%s. "
            "<a href=\"#suspicious\">See the list</a>.</p>" % (
                n_susp, "message" if n_susp == 1 else "messages", " and stayed in your inbox" if kept else ""))
    for category in order:
        group = groups.get(category)
        if not group:
            continue
        parts.append("<h2%s>%s (%d)</h2>" % (' id="suspicious"' if category == "suspicious" and suspicious_details else "",
                                             "Suspected phishing" if category == "suspicious"
                                             else _e(category.capitalize()), len(group)))
        for it in group:
            link = gmail_link(it.message_id)
            subject, snippet = digest_preview(it.subject or "", it.snippet or "")
            subject = _e(" ".join((subject or "(no subject)").split()))
            if link:
                subject = "<a href=\"%s\" rel=\"noopener noreferrer\">%s</a>" % (_e(link), subject)
            local = ""
            if base and _ID.match(it.message_id or ""):
                local = " <a class=\"meta\" href=\"%s/m/%s\" rel=\"noopener noreferrer\">open locally</a>" % (
                    _e(base.rstrip("/")), _e(it.message_id))
            warn = "<span class=\"warn\">Possible phishing. </span>" if it.suspicious else ""
            if it.always_highlighted and not it.suspicious and category != "suspicious":
                warn = "<strong>Highlighted sender</strong> "
            state = " <span class=\"meta\">(archived)</span>" if it.archived else ""
            sender, detail = _e(" ".join(it.sender.split())), ""
            if it.suspicious and suspicious_details:
                sender = _e(_sender_line(it))
                bits = [_e(format_when(it.received_at, timezone))]
                if it.reasons:
                    bits.append("Reason: " + _e("; ".join(it.reasons)))
                if link:
                    bits.append("<a href=\"%s\" rel=\"noopener noreferrer\">Open in Gmail</a>" % _e(link))
                detail = "<div class=\"meta\">%s</div>" % " | ".join(bits)
            parts.append(
                "<div class=\"item\">%s<div>%s%s%s</div><div class=\"from\">%s</div>%s<div class=\"snippet\">%s</div></div>"
                % (warn, subject, state, local, sender, detail, _e(snippet[:300]))
            )
    parts.append("</body></html>")
    return "".join(parts)


def write_digest(path, markup: str):
    return write_private_text(path, markup)
