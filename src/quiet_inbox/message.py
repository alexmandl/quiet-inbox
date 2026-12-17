"""Parsing of Gmail API message resources into a small dataclass."""
from __future__ import annotations

import base64
import codecs
import re
from dataclasses import dataclass, field
from email.header import decode_header, make_header
from email.utils import getaddresses, parseaddr
from typing import Dict, List, Optional, Tuple

MAX_BODY_CHARS = 1_000_000
MAX_MIME_DEPTH = 20
_ENCODED_WORD = re.compile(r"=\?[^?\s]+\?[bBqQ]\?[^?]*\?=")
_ANGLE_ADDR = re.compile(r"<\s*([^<>\s]+@[^<>\s]+)\s*>")


def decode_display_words(value: str) -> str:
    """Decode only the encoded words of a display name and quote it when it decodes to
    something address like (for example ceo@example.com), so the real address in angle
    brackets is still found. Plain text around the encoded words is left untouched.
    """
    def repl(m):
        decoded = decode_words(m.group(0))
        if decoded != m.group(0) and any(c in decoded for c in '@<>,;:"'):
            return '"%s"' % decoded.replace("\\", "").replace('"', "")
        return decoded
    return _ENCODED_WORD.sub(repl, value or "")


def decode_words(value: str) -> str:
    """Decode RFC 2047 encoded words, falling back to the raw value when malformed."""
    if not value or "=?" not in value:
        return value
    try:
        parts = decode_header(value)
        for _, charset in parts:
            if charset and not _CHARSET_OK.match(charset.lower()):
                return value  # exotic codecs such as utf-7 or unicode_escape stay encoded
        return str(make_header(parts))
    except Exception:  # malformed encoding, unknown charset
        return value


def _domain_of(addr: str) -> str:
    return addr.rsplit("@", 1)[1].rstrip(".") if "@" in addr else ""


def parse_mailboxes(values: List[str]) -> List[Tuple[str, str]]:
    """Split address headers on their raw form, then decode each display name."""
    pairs: List[Tuple[str, str]] = []
    for value in values:
        value = value or ""
        found = [(n, a) for n, a in getaddresses([value]) if a and "@" in a]
        if not found:
            found = [("", a) for a in _ANGLE_ADDR.findall(value)]
        for name, addr in found:
            pairs.append((decode_words(name).strip(), addr.strip().lower()))
    return pairs


@dataclass
class Message:
    id: str
    thread_id: str = ""
    label_ids: List[str] = field(default_factory=list)
    headers: Dict[str, List[str]] = field(default_factory=dict)
    snippet: str = ""
    body_text: str = ""
    body_html: str = ""
    internal_date: float = 0.0

    def header(self, name: str, default: str = "") -> str:
        values = self.headers.get(name.lower())
        return values[0] if values else default

    @property
    def from_header(self) -> str:
        return decode_display_words(self.header("from"))

    @property
    def from_mailboxes(self) -> List[Tuple[str, str]]:
        """(display name, address) pairs of every From header.

        The structure is parsed on the raw header first and only the display names are
        decoded afterwards, so an encoded word can never change how the header splits.
        """
        return parse_mailboxes(self.header_all("from"))

    @property
    def from_addresses(self) -> List[str]:
        """Every address in every From header, lowercased, without duplicates."""
        out: List[str] = []
        for _, addr in self.from_mailboxes:
            if addr not in out:
                out.append(addr)
        return out

    @property
    def from_names(self) -> List[str]:
        """Every decoded display name of every From header."""
        return [name for name, _ in self.from_mailboxes if name]

    @property
    def from_domains(self) -> List[str]:
        return [_domain_of(a) for a in self.from_addresses if _domain_of(a)]

    def header_all(self, name: str) -> List[str]:
        return list(self.headers.get(name.lower(), []))

    @property
    def subject(self) -> str:
        return decode_words(self.header("subject"))

    @property
    def from_name(self) -> str:
        names = self.from_names
        return names[0] if names else ""

    @property
    def from_addr(self) -> str:
        addresses = self.from_addresses
        return addresses[0] if addresses else ""

    @property
    def from_domain(self) -> str:
        return _domain_of(self.from_addr)

    @property
    def reply_to_domains(self) -> List[str]:
        out: List[str] = []
        for _, addr in parse_mailboxes(self.header_all("reply-to")):
            dom = _domain_of(addr)
            if dom and dom not in out:
                out.append(dom)
        return out

    @property
    def reply_to_domain(self) -> str:
        pairs = parse_mailboxes(self.header_all("reply-to"))
        return _domain_of(pairs[0][1]) if pairs else ""

    @property
    def recipients(self) -> List[str]:
        raw = self.header_all("to") + self.header_all("cc") + self.header_all("delivered-to")
        return [a.lower() for _, a in getaddresses(raw) if a]


def _b64url_decode(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


_CHARSET_OK = re.compile(
    r"^(utf-?8|utf-?16(-?[bl]e)?|us-ascii|ascii|latin-?1|iso-8859-\d{1,2}|windows-125\d|cp125\d|"
    r"gb2312|gbk|gb18030|big5|shift_jis|euc-jp|euc-kr|iso-2022-jp|koi8-[ru])$")


def _charset(headers: List[Dict[str, str]]) -> str:
    for h in headers or []:
        if str(h.get("name", "")).lower() == "content-type":
            for piece in str(h.get("value", "")).split(";")[1:]:
                key, _, value = piece.strip().partition("=")
                if key.lower() == "charset":
                    name = value.strip().strip('"')
                    if not _CHARSET_OK.match(name.lower()):
                        return "utf-8"  # exotic codecs such as utf-7 or unicode_escape are refused
                    try:
                        codecs.lookup(name)
                        return name
                    except LookupError:
                        return "utf-8"
    return "utf-8"


def _walk(part: Dict, out: Dict[str, Optional[str]], depth: int = 0) -> None:
    if depth > MAX_MIME_DEPTH or not isinstance(part, dict):
        return  # deeply nested MIME is ignored instead of risking RecursionError
    children = part.get("parts") or []
    if children:
        for child in children:
            _walk(child, out, depth + 1)
        return
    if part.get("filename"):
        return  # attachments are never decoded
    mime = str(part.get("mimeType", "")).lower()
    if mime not in ("text/plain", "text/html") or out["text" if mime == "text/plain" else "html"] is not None:
        return
    data = (part.get("body") or {}).get("data")
    if not data:
        return
    try:
        text = _b64url_decode(data).decode(_charset(part.get("headers", [])), errors="replace")
    except (ValueError, LookupError):
        return
    if mime == "text/plain" and out["text"] is None:
        out["text"] = text[:MAX_BODY_CHARS]
    elif mime == "text/html" and out["html"] is None:
        out["html"] = text[:MAX_BODY_CHARS]


def parse_message(data: Dict) -> Message:
    payload = data.get("payload") or {}
    headers: Dict[str, List[str]] = {}
    for h in payload.get("headers", []) or []:
        headers.setdefault(str(h.get("name", "")).lower(), []).append(str(h.get("value", "")))
    out: Dict[str, Optional[str]] = {"text": None, "html": None}
    _walk(payload, out)
    try:
        internal = int(data.get("internalDate", 0)) / 1000.0
    except (TypeError, ValueError):
        internal = 0.0
    return Message(
        id=str(data.get("id", "")),
        thread_id=str(data.get("threadId", "")),
        label_ids=list(data.get("labelIds", []) or []),
        headers=headers,
        snippet=str(data.get("snippet", "")),
        body_text=out["text"] or "",
        body_html=out["html"] or "",
        internal_date=internal,
    )
