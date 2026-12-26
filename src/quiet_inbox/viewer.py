"""HTML pages for the local viewer. Email bodies are always sanitized."""
from __future__ import annotations

import html
from typing import Callable, Dict, Iterable

from .digest import gmail_link
from .sanitize import sanitize_html, text_to_html
from .spam import SPAM_CATEGORY

CsrfFactory = Callable[[str, str], str]

_DARK = "color-scheme:dark;--bg:#17191c;--fg:#eee;--muted:#b8bec7;--link:#94caff;--warn:#52252b;--alert:#ffd5d5"
PAGE_STYLE = """
:root{color-scheme:light;--bg:#fff;--fg:#222;--muted:#666;--link:#164ea0;--warn:#fde8e8;--alert:#a40000}
@media (prefers-color-scheme:dark){:root:not([data-theme]){%s}}
:root[data-theme="dark"]{%s}
a{color:var(--link)}
#theme-toggle{float:right}
.rules-chat{overflow-wrap:anywhere}
.rules-chat textarea{width:100%%;box-sizing:border-box;font:inherit}
.rules-chat button{padding:8px;margin:4px}
.rules-chat article{border-top:1px solid var(--muted);padding:12px 0}
.calendar{width:100%%;text-align:center;table-layout:fixed}
.calendar td{padding:6px 0;color:var(--muted)}
.calendar a{display:block;overflow-wrap:anywhere}
.calendar [aria-current]{background:var(--fg);color:var(--bg)}
.digest .item{margin:1em 0}.digest .from,.digest .snippet{color:var(--muted)}
.digest .attention{background:var(--warn);color:var(--alert);padding:8px}
body{font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;max-width:860px;margin:24px auto;padding:0 16px;color:var(--fg);background:var(--bg)}
.meta{color:var(--muted);font-size:13px}.warn{background:var(--warn);color:var(--alert);padding:8px;border-radius:6px}
.actions form{display:inline-block;margin-right:8px}.body{border-top:1px solid var(--muted);margin-top:16px;padding-top:16px;overflow-wrap:anywhere}
.qi-img-blocked{color:var(--muted);font-size:12px}
""" % (_DARK, _DARK)


def page_csp(allow_remote_images: bool) -> str:
    img = "https:" if allow_remote_images else "'none'"
    return (
        "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; img-src %s; "
        "form-action 'self'; base-uri 'none'; frame-ancestors 'none'" % img
    )


def _e(value) -> str:
    return html.escape(str(value or ""), quote=True)


def layout(title: str, body: str) -> str:
    return (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        "<meta name=\"referrer\" content=\"no-referrer\"><title>%s</title><style>%s</style></head>"
        '<body><button type="button" id="theme-toggle" hidden>Dark mode</button>'
        "%s<script src=\"/static/viewer.js\"></script></body></html>" % (_e(title), PAGE_STYLE, body)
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


def render_index(records: Iterable[Dict], *, rules_chat=False) -> str:
    rows = []
    for r in records:
        rows.append(
            "<li><a href=\"/m/%s\">%s</a> <span class=\"meta\">%s, %s</span></li>"
            % (_e(r["id"]), _e(r.get("subject") or "(no subject)"), _e(r.get("from_name") or r.get("from_addr")),
               _e(r.get("category")))
        )
    body = '<a href="/digests">Digests</a><h1>Recent messages</h1><ul>%s</ul>' % "".join(rows)
    if rules_chat:
        body = '<a href="/rules-chat">Rules chat</a> | ' + body
    return layout("quiet-inbox", body)


def render_message_page(record: Dict, csrf: CsrfFactory, *, allow_remote_images: bool = False,
                        spam_confirm: str = "", dismissal_learning: bool = False) -> str:
    """spam_confirm is the confirmation text of the "Yes, it's spam" button; empty hides the button."""
    mid = record["id"]
    if record.get("body_html"):
        body = sanitize_html(record["body_html"], allow_remote_images=allow_remote_images)
    else:
        body = text_to_html(record.get("body_text") or record.get("snippet") or "")
    warn = ""
    if record.get("dismissed"):
        warn = '<p class="meta">Warning dismissed locally. Gmail labels are unchanged.</p>'
    elif record.get("suspicious"):
        reasons = "; ".join(record.get("phishing_reasons") or [])
        warn = "<p class=\"warn\">Possible phishing: %s</p>" % _e(reasons)
    actions = [_form("archive", mid, "Archive", csrf), _form("mark-read", mid, "Mark read", csrf)]
    if record.get("unsubscribe_url") and not record.get("suspicious"):
        actions.append(_form("unsubscribe", mid, "Unsubscribe", csrf, "Send a one click unsubscribe request?"))
    if record.get("category") == SPAM_CATEGORY:
        warn += "<p class=\"meta\">This message was moved to Spam in Gmail.</p>"
        actions = []
    elif record.get("suspicious") and not record.get("archived") and not record.get("dismissed"):
        confirm = "Dismiss this warning locally and leave Gmail labels unchanged?"
        if dismissal_learning:
            confirm += (" For this address, future authenticated mail may skip the warning"
                        " only for the same weak reasons with no strong signals."
                        " If a Reply-To mismatch was flagged, all Reply-To domains must also match."
                        " Otherwise, future mail must have no Reply-To domains to skip the warning.")
        actions.append(_form("not-suspicious", mid, "Not suspicious", csrf, confirm))
        if spam_confirm:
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
    return layout(record.get("subject") or "message", content)
