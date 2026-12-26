"""Allowlist HTML sanitizer for rendering untrusted email bodies locally.

Written from scratch for quiet-inbox. Anything not explicitly allowed is
dropped: scripts, styles, forms, frames, event handlers, inline CSS and
every URL scheme other than http and https. Remote images are blocked by
default so opening a digest never pings a tracking server.
"""
from __future__ import annotations

import html
import re
import urllib.parse
from html.parser import HTMLParser
from typing import Dict, List, Optional, Tuple

SAFE_SCHEMES = frozenset({"http", "https"})
MAX_INPUT_CHARS = 2_000_000

ALLOWED_TAGS = frozenset(
    {
        "a", "abbr", "b", "blockquote", "br", "caption", "center", "code", "div", "em",
        "h1", "h2", "h3", "h4", "h5", "h6", "hr", "i", "img", "li", "ol", "p", "pre",
        "s", "small", "span", "strong", "sub", "sup", "table", "tbody", "td", "tfoot",
        "th", "thead", "tr", "u", "ul",
    }
)
VOID_TAGS = frozenset({"br", "hr", "img"})
DROP_WITH_CONTENT = frozenset(
    {
        "script", "style", "iframe", "object", "embed", "noscript", "template", "svg",
        "math", "head", "title", "form", "textarea", "select", "button", "frameset",
        "frame", "applet", "audio", "video", "canvas", "picture",
    }
)
# Dangerous elements without content or closing tag: removed, nothing else dropped.
DROP_VOID = frozenset({"link", "meta", "base", "embed", "frame", "input", "keygen", "param", "source", "track"})
GLOBAL_ATTRS = frozenset({"title", "dir", "lang"})
TAG_ATTRS: Dict[str, frozenset] = {
    "a": frozenset({"href"}),
    "img": frozenset({"src", "alt", "width", "height"}),
    "td": frozenset({"colspan", "rowspan", "align", "valign"}),
    "th": frozenset({"colspan", "rowspan", "align", "valign"}),
    "table": frozenset({"width", "align"}),
    "ol": frozenset({"start"}),
}
NUMERIC_ATTRS = frozenset({"width", "height", "colspan", "rowspan", "start"})
TRACKING_PREFIXES = ("utm_",)
TRACKING_PARAMS = frozenset(
    {"fbclid", "gclid", "dclid", "msclkid", "yclid", "igshid", "mc_eid", "mc_cid", "_hsenc", "_hsmi", "mkt_tok"}
)
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def safe_url(value: Optional[str]) -> Optional[str]:
    """Return the URL when its scheme is http or https, otherwise None."""
    if value is None:
        return None
    # Browsers ignore tabs and newlines inside URLs and strip leading and
    # trailing control characters, so normalize the same way before checking.
    cleaned = re.sub(r"[\t\n\r]", "", value).strip("\x00\x01\x02\x03\x04\x05\x06\x07\x08\x0b\x0c\x0e\x0f"
                                                    "\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b"
                                                    "\x1c\x1d\x1e\x1f\x20")
    if not cleaned or _CONTROL.search(cleaned) or len(cleaned) > 4096:
        return None
    try:
        parts = urllib.parse.urlsplit(cleaned)
    except ValueError:
        return None
    if parts.scheme.lower() not in SAFE_SCHEMES or not parts.netloc or "\\" in parts.netloc:
        return None
    return cleaned


def strip_tracking(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    if not parts.query:
        return url
    kept = [
        (k, v)
        for k, v in urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
        if k.lower() not in TRACKING_PARAMS and not k.lower().startswith(TRACKING_PREFIXES)
    ]
    return urllib.parse.urlunsplit(parts._replace(query=urllib.parse.urlencode(kept)))


def _esc(value: str) -> str:
    return html.escape(value, quote=True)


class _Sanitizer(HTMLParser):
    def __init__(self, allow_remote_images: bool):
        super().__init__(convert_charrefs=True)
        self.allow_remote_images = allow_remote_images
        self.out: List[str] = []
        self.stack: List[str] = []
        self.drop_stack: List[str] = []
        self.blocked_images = 0

    def _attrs(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> Dict[str, str]:
        allowed = GLOBAL_ATTRS | TAG_ATTRS.get(tag, frozenset())
        result: Dict[str, str] = {}
        for name, value in attrs:
            name = (name or "").lower()
            if name not in allowed or value is None:
                continue
            if name in NUMERIC_ATTRS and not value.strip().rstrip("%").isdigit():
                continue
            result[name] = value
        return result

    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        if tag in DROP_VOID:
            return
        if self.drop_stack or tag in DROP_WITH_CONTENT:
            if tag in DROP_WITH_CONTENT:
                self.drop_stack.append(tag)
            return
        if tag not in ALLOWED_TAGS:
            return
        clean = self._attrs(tag, attrs)
        if tag == "img":
            self._image(clean)
            return
        if tag == "a":
            href = safe_url(clean.pop("href", None))
            if href:
                clean["href"] = strip_tracking(href)
                clean["rel"] = "noopener noreferrer nofollow"
                clean["target"] = "_blank"
        rendered = "".join(' %s="%s"' % (k, _esc(v)) for k, v in clean.items())
        self.out.append("<%s%s>" % (tag, rendered))
        if tag not in VOID_TAGS:
            self.stack.append(tag)

    def handle_startendtag(self, tag, attrs):
        tag = tag.lower()
        if tag in DROP_WITH_CONTENT or tag in DROP_VOID or self.drop_stack:
            return
        self.handle_starttag(tag, attrs)
        if tag in ALLOWED_TAGS and tag not in VOID_TAGS and self.stack and self.stack[-1] == tag:
            self.stack.pop()
            self.out.append("</%s>" % tag)

    def _image(self, attrs: Dict[str, str]) -> None:
        src = safe_url(attrs.get("src"))
        alt = attrs.get("alt", "")
        if self.allow_remote_images and src and src.lower().startswith("https://"):
            parts = ['src="%s"' % _esc(src), 'alt="%s"' % _esc(alt), 'referrerpolicy="no-referrer"', 'loading="lazy"']
            for key in ("width", "height"):
                if key in attrs:
                    parts.append('%s="%s"' % (key, _esc(attrs[key])))
            self.out.append("<img %s>" % " ".join(parts))
            return
        self.blocked_images += 1
        label = "[image blocked" + (": " + alt[:80] if alt else "") + "]"
        self.out.append('<span class="qi-img-blocked">%s</span>' % _esc(label))

    def handle_endtag(self, tag):
        tag = tag.lower()
        if self.drop_stack:
            if tag in self.drop_stack:
                while self.drop_stack and self.drop_stack.pop() != tag:
                    pass
            return
        if tag in self.stack:
            while self.stack:
                top = self.stack.pop()
                self.out.append("</%s>" % top)
                if top == tag:
                    break

    def handle_data(self, data):
        if not self.drop_stack:
            self.out.append(_esc(data))

    def handle_comment(self, data):
        pass

    def handle_decl(self, decl):
        pass

    def handle_pi(self, data):
        pass

    def unknown_decl(self, data):
        pass

    def result(self) -> str:
        while self.stack:
            self.out.append("</%s>" % self.stack.pop())
        return "".join(self.out)


def sanitize_html(markup: str, *, allow_remote_images: bool = False) -> str:
    parser = _Sanitizer(allow_remote_images)
    parser.feed((markup or "")[:MAX_INPUT_CHARS])
    parser.close()
    return parser.result()


def text_to_html(text: str) -> str:
    return "<pre>%s</pre>" % _esc(text or "")
