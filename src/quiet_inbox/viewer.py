"""HTML pages for the local viewer. Email bodies are always sanitized."""
from __future__ import annotations

import html
from typing import Callable, Dict, Iterable

from .digest import gmail_link
from .sanitize import sanitize_html, text_to_html
from .spam import SPAM_CATEGORY

CsrfFactory = Callable[[str, str], str]

PAGE_STYLE = """
body{font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;max-width:860px;margin:24px auto;padding:0 16px;color:#222}
.meta{color:#666;font-size:13px}.warn{background:#fde8e8;color:#a40000;padding:8px;border-radius:6px}
.actions form{display:inline-block;margin-right:8px}.body{border-top:1px solid #ddd;margin-top:16px;padding-top:16px;overflow-wrap:anywhere}
.qi-img-blocked{color:#999;font-size:12px}
"""


def page_csp(allow_remote_images: bool) -> str:
    img = "https:" if allow_remote_images else "'none'"
    return (
        "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; img-src %s; "
        "form-action 'self'; base-uri 'none'; frame-ancestors 'none'" % img
    )


def _e(value) -> str:
    return html.escape(str(value or ""), quote=True)


def _layout(title: str, body: str) -> str:
    return (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"referrer\" content=\"no-referrer\"><title>%s</title><style>%s</style></head>"
        "<body>%s<script src=\"/static/viewer.js\"></script></body></html>" % (_e(title), PAGE_STYLE, body)
    )


def _form(action: str, message_id: str, label: str, csrf: CsrfFactory, confirm: str = "") -> str:
    confirm_attr = " data-confirm=\"%s\"" % _e(confirm) if confirm else ""
    return (
        "<form method=\"post\" action=\"/action/%s\"%s>"
        "<input type=\"hidden\" name=\"id\" value=\"%s\">"
        "<input type=\"hidden\" name=\"csrf\" value=\"%s\">"
        "<button type=\"submit\">%s</button></form>"
        % (_e(action), confirm_attr, _e(message_id), _e(csrf(action, message_id)), _e(label))
    )


def render_index(records: Iterable[Dict]) -> str:
    rows = []
    for r in records:
        rows.append(
            "<li><a href=\"/m/%s\">%s</a> <span class=\"meta\">%s, %s</span></li>"
            % (_e(r["id"]), _e(r.get("subject") or "(no subject)"), _e(r.get("from_name") or r.get("from_addr")),
               _e(r.get("category")))
        )
    return _layout("quiet-inbox", "<h1>Recent messages</h1><ul>%s</ul>" % "".join(rows))


def render_message_page(record: Dict, csrf: CsrfFactory, *, allow_remote_images: bool = False,
                        spam_confirm: str = "") -> str:
    """spam_confirm is the confirmation text of the "Yes, it's spam" button; empty hides the button."""
    mid = record["id"]
    if record.get("body_html"):
        body = sanitize_html(record["body_html"], allow_remote_images=allow_remote_images)
    else:
        body = text_to_html(record.get("body_text") or record.get("snippet") or "")
    warn = ""
    if record.get("suspicious"):
        reasons = "; ".join(record.get("phishing_reasons") or [])
        warn = "<p class=\"warn\">Possible phishing: %s</p>" % _e(reasons)
    actions = [_form("archive", mid, "Archive", csrf), _form("mark-read", mid, "Mark read", csrf)]
    if record.get("unsubscribe_url") and not record.get("suspicious"):
        actions.append(_form("unsubscribe", mid, "Unsubscribe", csrf, "Send a one click unsubscribe request?"))
    if record.get("category") == SPAM_CATEGORY:
        warn += "<p class=\"meta\">This message was moved to Spam in Gmail.</p>"
        actions = []
    elif spam_confirm and record.get("suspicious"):
        actions.append(_form("spam", mid, "Yes, it's spam", csrf, spam_confirm))
    link = gmail_link(mid)
    gmail = "<a data-gmail-url=\"%s\">Open in Gmail</a>" % _e(link) if link else ""
    content = (
        "<p><a href=\"/\">Back</a></p><h1>%s</h1><p class=\"meta\">%s &lt;%s&gt; | %s</p>%s"
        "<div class=\"actions\">%s %s</div><div class=\"body\">%s</div>"
        % (
            _e(record.get("subject") or "(no subject)"),
            _e(record.get("from_name")),
            _e(record.get("from_addr")),
            _e(record.get("category")),
            warn,
            "".join(actions),
            gmail,
            body,
        )
    )
    return _layout(record.get("subject") or "message", content)
