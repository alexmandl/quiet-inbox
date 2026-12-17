"""Daily HTML digest. Every value is escaped and the file is written 0600."""
from __future__ import annotations

import html
import re
import time
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Sequence

from .files import write_private_text
from .sanitize import safe_url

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


def _e(value: str) -> str:
    return html.escape(value or "", quote=True)


def gmail_link(message_id: str) -> Optional[str]:
    return GMAIL_WEB + message_id if _ID.match(message_id or "") else None


def item_from_record(record: Dict) -> DigestItem:
    sender = record.get("from_name") or record.get("from_addr") or ""
    return DigestItem(
        message_id=record.get("id", ""),
        sender=sender,
        subject=record.get("subject", ""),
        snippet=record.get("snippet", ""),
        category=record.get("category", "review"),
        received_at=float(record.get("received_at") or 0),
        suspicious=bool(record.get("suspicious")),
        archived=bool(record.get("archived")),
    )


def render_digest(
    items: Iterable[DigestItem],
    *,
    title: str = "Daily digest",
    generated_at: Optional[float] = None,
    category_order: Sequence[str] = (),
    viewer_base: Optional[str] = None,
) -> str:
    items = list(items)
    base = safe_url(viewer_base) if viewer_base else None
    groups: Dict[str, List[DigestItem]] = {}
    for it in items:
        groups.setdefault("suspicious" if it.suspicious else it.category, []).append(it)
    order = ["suspicious"] + [c for c in category_order if c != "suspicious"]
    order += sorted(c for c in groups if c not in order)
    stamp = time.strftime("%Y-%m-%d %H:%M", time.localtime(generated_at if generated_at is not None else time.time()))
    parts = [
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">",
        "<meta http-equiv=\"Content-Security-Policy\" content=\"%s\">" % _e(DIGEST_CSP),
        "<meta name=\"referrer\" content=\"no-referrer\">",
        "<title>%s</title><style>%s</style></head><body>" % (_e(title), STYLE),
        "<h1>%s</h1><p class=\"meta\">%d messages, generated %s</p>" % (_e(title), len(items), _e(stamp)),
    ]
    for category in order:
        group = groups.get(category)
        if not group:
            continue
        parts.append("<h2>%s (%d)</h2>" % (_e(category.capitalize()), len(group)))
        for it in group:
            link = gmail_link(it.message_id)
            subject = _e(it.subject or "(no subject)")
            if link:
                subject = "<a href=\"%s\" rel=\"noopener noreferrer\">%s</a>" % (_e(link), subject)
            local = ""
            if base and _ID.match(it.message_id or ""):
                local = " <a class=\"meta\" href=\"%s/m/%s\" rel=\"noopener noreferrer\">open locally</a>" % (
                    _e(base.rstrip("/")), _e(it.message_id))
            warn = "<span class=\"warn\">Possible phishing. </span>" if it.suspicious else ""
            state = " <span class=\"meta\">(archived)</span>" if it.archived else ""
            parts.append(
                "<div class=\"item\">%s<div>%s%s%s</div><div class=\"from\">%s</div><div class=\"snippet\">%s</div></div>"
                % (warn, subject, state, local, _e(it.sender), _e(it.snippet[:300]))
            )
    parts.append("</body></html>")
    return "".join(parts)


def write_digest(path, markup: str):
    return write_private_text(path, markup)
