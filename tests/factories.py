"""Synthetic test data only. Every address uses reserved example domains."""
import base64

from quiet_inbox.message import Message


def b64(text: str) -> str:
    return base64.urlsafe_b64encode(text.encode("utf-8")).decode("ascii").rstrip("=")


def make_msg(
    mid="msg001",
    sender="Alice Example <alice@example.org>",
    subject="Hello",
    body="Just saying hi.",
    html="",
    labels=None,
    extra_headers=None,
):
    headers = {"from": [sender], "subject": [subject], "to": ["reader@example.com"]}
    for k, v in (extra_headers or {}).items():
        headers.setdefault(k.lower(), []).append(v)
    return Message(
        id=mid,
        thread_id="t" + mid,
        label_ids=list(labels or ["INBOX", "UNREAD"]),
        headers=headers,
        snippet=body[:100],
        body_text=body,
        body_html=html,
        internal_date=1767225600.0,
    )


def gmail_payload(mid="msg001", sender="Alice Example <alice@example.org>", subject="Hello",
                  text="plain body", html="<p>html body</p>", labels=None):
    return {
        "id": mid,
        "threadId": "t" + mid,
        "labelIds": labels or ["INBOX"],
        "snippet": text[:50],
        "internalDate": "1767225600000",
        "payload": {
            "mimeType": "multipart/alternative",
            "headers": [{"name": "From", "value": sender}, {"name": "Subject", "value": subject},
                        {"name": "To", "value": "reader@example.com"}],
            "parts": [
                {"mimeType": "text/plain", "headers": [{"name": "Content-Type", "value": "text/plain; charset=utf-8"}],
                 "body": {"data": b64(text)}},
                {"mimeType": "text/html", "body": {"data": b64(html)}},
                {"mimeType": "application/pdf", "filename": "invoice.pdf", "body": {"attachmentId": "a1"}},
            ],
        },
    }


def ok_verdict():
    """A clean phishing verdict with a trusted DMARC pass, as archiving requires."""
    from quiet_inbox.phishing import AuthResults, Verdict
    return Verdict(auth=AuthResults(spf="pass", dkim="pass", dmarc="pass", trusted=True))
