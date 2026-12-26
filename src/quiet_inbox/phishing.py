"""Phishing checks for authentication, impersonation and payment scams."""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urlsplit
from typing import Iterable, List, Mapping, Optional, Sequence

from .config import DEFAULT_NEVER_LEARN_DOMAINS
from .message import Message

REPLY_TO_MISMATCH = "Reply-To points to a different domain"

# A result must start a clause ("spf=pass ..."); values inside properties such
# as smtp.mailfrom=... are never read, so a crafted address cannot fake a pass.
_CLAUSE = re.compile(r"^\s*(spf|dkim|dmarc)\s*=\s*([a-z]+)(?:\s|$)", re.IGNORECASE)
# Two letter country code TLDs that use a second level such as com.br or co.uk.
_SECOND_LEVELS = frozenset({"com", "net", "org", "gov", "edu", "co", "ac", "or", "ne", "go", "mil", "nom", "ltd", "plc", "gob"})
_EMAIL_IN_NAME = re.compile(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)")
_MAX_DISPLAY_NAME = 256
_HOMOGLYPHS = (("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("i", "l"), ("5", "s"), ("3", "e"))


@dataclass
class AuthResults:
    spf: str = "none"
    dkim: str = "none"
    dmarc: str = "none"
    trusted: bool = False


@dataclass
class Verdict:
    score: int = 0
    reasons: List[str] = field(default_factory=list)
    threshold: int = 3
    auth: AuthResults = field(default_factory=AuthResults)
    # True when any signal is more than a weak hint (failed authentication, impersonation, odd headers).
    strong: bool = False
    payment_alert: bool = False

    @property
    def suspicious(self) -> bool:
        return self.score >= self.threshold

    def add(self, points: int, reason: str, strong: bool = True) -> None:
        self.score += points
        self.reasons.append(reason)
        self.strong = self.strong or strong


def strip_quotes_and_comments(value: str) -> str:
    """Replace quoted strings and (nested) comments with spaces in one pass.

    Quoted local parts such as "x; dkim=pass"@host must never be split into
    clauses, and parentheses inside quotes must not open a comment.
    """
    out = []
    depth = 0
    in_quote = False
    escaped = False
    for ch in value:
        if escaped:
            escaped = False
            out.append(" ")
            continue
        if ch == "\\" and (in_quote or depth):
            escaped = True
            out.append(" ")
            continue
        if in_quote:
            if ch == '"':
                in_quote = False
            out.append(" ")
            continue
        if depth:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            out.append(" ")
            continue
        if ch == '"':
            in_quote = True
            out.append(" ")
        elif ch == "(":
            depth = 1
            out.append(" ")
        else:
            out.append(ch)
    return "".join(out)


def _worst(results: List[str]) -> str:
    """Most severe result first: fail and permerror, then softfail and temperror, then the rest."""
    for bad in ("fail", "permerror", "softfail", "temperror"):
        if bad in results:
            return bad
    return results[0]


def parse_authentication_results(values: Iterable[str], trusted_ids: Sequence[str]) -> AuthResults:
    """Use only the first Authentication-Results header added by a trusted server.

    Headers lower in the message can be forged by the sender, so anything not
    stamped by one of trusted_ids is ignored.
    """
    trusted = {t.lower() for t in trusted_ids}
    for value in values:
        authserv = value.split(";", 1)[0].strip().split()
        if not authserv or authserv[0].lower() not in trusted:
            continue
        cleaned = strip_quotes_and_comments(value)
        found = {"spf": [], "dkim": [], "dmarc": []}
        for clause in cleaned.split(";")[1:]:
            m = _CLAUSE.match(clause)
            if m:
                found[m.group(1).lower()].append(m.group(2).lower())
        res = AuthResults(trusted=True)
        # SPF and DMARC appear once; if a header ever lists several, the worst wins.
        if found["spf"]:
            res.spf = _worst(found["spf"])
        if found["dmarc"]:
            res.dmarc = _worst(found["dmarc"])
        if found["dkim"]:
            # several signatures are normal; one valid signature is enough
            res.dkim = "pass" if "pass" in found["dkim"] else _worst(found["dkim"])
        return res
    return AuthResults()


def _registrable(domain: str) -> str:
    """Approximate registrable domain without a public suffix list.

    Handles plain TLDs (example.com) and two letter country codes with a
    common second level (example.com.br, example.co.uk).
    """
    labels = [l for l in domain.lower().strip(".").split(".") if l]
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVELS:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:]) if len(labels) >= 2 else domain.lower()


def _skeleton(text: str) -> str:
    out = text.lower()
    for src, dst in _HOMOGLYPHS:
        out = out.replace(src, dst)
    return out


def _edit_distance(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def is_lookalike(domain: str, protected: str) -> bool:
    cand, real = _registrable(domain), _registrable(protected)
    if not cand or cand == real:
        return False
    if _skeleton(cand) == _skeleton(real):
        return True
    return len(real) >= 6 and _edit_distance(cand, real) <= 1


# Letters from other scripts that render like Latin ones (a small, conservative table).
_CONFUSABLES = {
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0443": "y",
    "\u0445": "x", "\u0456": "i", "\u0458": "j", "\u0455": "s", "\u0501": "d", "\u04cf": "l",
    "\u0261": "g", "\u03bf": "o", "\u03b1": "a", "\u03bd": "v", "\u03c1": "p", "\u03b9": "i",
    "\u03ba": "k", "\u03c5": "u", "\u0131": "i",
}


def _unicode_domain(domain: str) -> str:
    """Decode punycode labels (xn--) so the real letters can be compared."""
    out = []
    for label in domain.lower().split("."):
        if label.startswith("xn--"):
            try:
                label = label[4:].encode("ascii").decode("punycode").lower()
            except (UnicodeError, ValueError):
                pass
        out.append(label)
    return ".".join(out)


def _confusable_skeleton(domain: str) -> str:
    text = unicodedata.normalize("NFKC", _unicode_domain(domain))
    return "".join(_CONFUSABLES.get(ch, ch) for ch in text)


def is_homograph(domain: str, protected: str) -> bool:
    """True when a domain that is not ASCII (or is punycode) renders like a protected domain."""
    uni = _unicode_domain(domain)
    if uni.isascii():
        return False
    cand = _registrable(_confusable_skeleton(domain))
    real = _registrable(protected.lower())
    return bool(cand) and (_skeleton(cand) == _skeleton(real) or
                           (len(real) >= 6 and _edit_distance(cand, real) <= 1))


def _mixed_scripts(domain: str) -> bool:
    for label in _unicode_domain(domain).split("."):
        has_latin = any("a" <= ch <= "z" for ch in label)
        # accented Latin letters (as in many legitimate IDN domains) are not another script
        has_other = any(ch.isalpha() and not ch.isascii() and not unicodedata.name(ch, "").startswith("LATIN ")
                        for ch in label)
        if has_latin and has_other:
            return True
    return False


def _related(a: str, b: str) -> bool:
    return bool(a) and bool(b) and _registrable(a) == _registrable(b)


_PAYMENT_BRANDS = {
    name: (name + ".com",)
    for name in ("netflix", "spotify", "apple", "amazon", "paypal", "microsoft", "google", "adobe", "dropbox", "github")
}
_BILLING_DOMAINS = ("stripe.com", "paddle.com", "paddle.net", "chargebee.com", "recurly.com",
                    "fastspring.com", "braintreepayments.com", "braintreegateway.com")
_STATE = r"(?:(?:was|has been|is|will be) )?"
_SERVICE = r"(?:account|subscription)(?: (?:for|to) [\w.-]+)? " + _STATE
_INTERRUPTION = (
    _SERVICE + r"(?:suspended|on hold|paused|cancelled|canceled|expired|interrupted|restricted|locked)"
    r"|avoid (?:account |service |subscription )?(?:suspension|cancellation|interruption)"
)
_PROBLEM = re.compile(
    r"\b(?:(?:payment(?: method)?(?: (?:for|of|to) (?:your )?[\w.+-]+(?: [\w.+-]+){0,2})?|card|billing|charge|transaction) "
    + _STATE + r"(?:declined|refused|rejected|failed|unsuccessful|could not be processed|"
    r"not (?:approved|authorized|processed)|has not been (?:approved|authorized|processed))|"
    r"(?:failed|declined|unsuccessful|rejected) payment|payment (?:didn't|did not) go through|"
    r"(?:payment|billing) (?:issue|problem|error|failure)|card (?:has |is )?(?:expired|invalid)|"
    r"(?:could not|couldn't|unable to|failed to) (?:process|charge|renew|verify|bill|complete) "
    r"(?:your )?(?:payment|card|subscription|billing|renewal)|"
    r"(?:update|verify|confirm|change|review) (?:your |the )?(?:payment|billing|card) "
    r"(?:method|details|information|info)|update (?:your )?(?:credit |debit )?card|"
    r"subscription (?:has been |was |is |will be )?suspended|"
    r"(?:" + _INTERRUPTION + r")[^.\n]{0,60}(?:payment|billing|card)|"
    r"(?:payment|billing|card)[^.\n]{0,60}(?:" + _INTERRUPTION + r"))\b"
)
_CALL = re.compile(r"\b(?:pay|update|review|retry|renew|reactivate|fix|resolve|confirm|verify|manage payment|"
                   r"click here|sign in|log in|continue|manage account|restore access|go to billing|billing|account)\b", re.I)
_FOOTER = re.compile(r"\b(?:unsubscribe|email preferences|privacy policy|all rights reserved|follow us)\b", re.I)
_NON_PAYMENT_IMAGE = re.compile(
    r"\b(?:unsubscribe|preferences|privacy|footer|social|facebook|instagram|linkedin|twitter|youtube|"
    r"support|help|track|tracking|pixel|unsub|tiktok|pinterest)\b", re.I
)
_BADGE = re.compile(r"\b(?:apple (?:pay|card|app store)|google (?:pay|play|wallet)|amazon (?:pay|visa)|"
                    r"paypal (?:credit|debit) card)\b")
_URL = re.compile(r"""https?://[^\s"'<>]+""", re.I)


class _PaymentHTML(HTMLParser):
    """Collect visible text and destinations of payment buttons without fetching links."""

    def __init__(self):
        super().__init__()
        self.text = []
        self.links = []
        self.href = ""
        self.start = 0
        self.image = False
        self.has_text = False
        self.hidden = False

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self.hidden = True
        elif tag == "a":
            self.href = dict(attrs).get("href") or ""
            self.start = len(self.text)
            self.image = False
            self.has_text = False
        elif tag == "img" and self.href and not self.hidden:
            self.image = True
            self.text.append(dict(attrs).get("alt") or "")

    def handle_data(self, data):
        if not self.hidden:
            if self.href and data.strip():
                self.has_text = True
            self.text.append(data)

    def handle_endtag(self, tag):
        if tag in ("script", "style"):
            self.hidden = False
        elif tag == "a" and self.href:
            label = " ".join(" ".join(self.text[self.start:]).split())
            image_button = (self.image and not self.has_text and not _NON_PAYMENT_IMAGE.search(label)
                            and not _NON_PAYMENT_IMAGE.search(self.href.split("?", 1)[0]))
            if (_CALL.search(label) or image_button) and not _FOOTER.search(label):
                self.links.append(self.href)
            self.href = ""


def _matches_domain(host, domains):
    return any(d and (host == d or host.endswith("." + d)) for d in domains)


def _payment_hosts(links, body, cited):
    for match in _URL.finditer(body):
        prefix = body[max(0, match.start() - 100):match.start()]
        line, separator, context = prefix.rpartition("\n")
        if separator and not context.strip():
            context = line.rsplit("\n", 1)[-1].rstrip(" \t\r.!?")
        context = re.split(r"[.!?]", context)[-1]
        # A preheader can share a line with the actual payment prompt.
        context = _FOOTER.split(context)[-1]
        brand_only = context.lower().strip(" :(-)") in cited
        if brand_only or _CALL.search(context) or _PROBLEM.search(context.lower()):
            links.append(match.group().rstrip(".,;:!?)]}"))
    for link in links:
        link = re.sub(r"[\t\r\n]", "", link).strip()
        authority = re.match(r"^(?:https?:)?//([^/?#]*)", link, re.I)
        # Browsers end the authority at a backslash, even before userinfo's @.
        if authority and "\\" in authority[1]:
            yield ""
            continue
        try:
            host = urlsplit(link.replace("\\", "/")).hostname
        except ValueError:
            if authority and "@" in authority[1]:
                yield ""
            continue
        if host:
            yield host.rstrip(".")
        elif authority and "@" in authority[1]:
            yield ""


def _brand_key(text):
    return _skeleton(_confusable_skeleton(text.lower())).translate(str.maketrans("47", "at"))


def _payment_text(value):
    return " ".join(value.lower().split()).replace("\u2019", "'")


def _payment_excerpt(value):
    # Keep line boundaries for payment prompts and footer detection.
    text = re.sub(r"\s+", lambda m: "\n" if "\n" in m[0] else " ", value).strip()
    return text if len(text) <= 8000 else text[:4000] + "\n" + text[-4000:]


def payment_problem(value, payment_phrases=()):
    text = _payment_text(value)
    return bool(_PROBLEM.search(text) or any(p.lower().strip() in text for p in payment_phrases if p.strip()))


def _payment_scam(msg, verdict, payment_brands, billing_domains, payment_phrases, shared_domains):
    auth = verdict.auth
    subject = _payment_text(msg.subject[:500])
    page = _PaymentHTML()
    if msg.body_html:
        try:
            page.feed(msg.body_html[:262144])
        except (ValueError, AssertionError):
            pass  # Malformed markup must not disable the plain text or header checks.
    parts = [_payment_excerpt(msg.body_text), _payment_excerpt(" ".join(page.text))]
    body = "\n".join(parts)
    verdict.payment_alert = payment_problem(subject, payment_phrases) or payment_problem(body, payment_phrases)
    if not verdict.payment_alert:
        return False
    text = _payment_text(body)

    # Only omit trailing boilerplate from brand identification. Keep all link context.
    for index, part in enumerate(parts):
        footer = _FOOTER.search(part, max(len(part) // 2, part.rstrip().rfind("\n") + 1))
        if footer and not payment_problem(part[footer.end():], payment_phrases):
            parts[index] = part[:footer.start()]
    brand_text = _payment_text(" ".join(parts))

    domain = msg.from_domain
    verified = (auth.trusted and auth.dmarc == "pass" and "fail" not in (auth.spf, auth.dkim)
                and len(msg.from_mailboxes) == len(msg.header_all("from")) == 1)
    billing = _BILLING_DOMAINS + tuple(d.strip().lower().strip(".") for d in billing_domains)
    shared = _matches_domain(domain, DEFAULT_NEVER_LEARN_DOMAINS) or _matches_domain(domain, shared_domains)

    brands = dict(_PAYMENT_BRANDS)
    for name, domains in payment_brands.items():
        name = name.lower().strip()
        brands[name] = brands.get(name, ()) + tuple(d.lower().strip().strip(".") for d in domains)
    official = {name for name, domains in brands.items() if _matches_domain(domain, domains)}

    brand_keys = {name: _brand_key(name) for name in brands}

    def mentions(value):
        key = _brand_key(value)
        return {name for name in brands if re.search(r"(?<![a-z0-9])" + re.escape(brand_keys[name])
                                                     + r"(?![a-z0-9])", key)}

    display = mentions(" ".join(n[:_MAX_DISPLAY_NAME] for n in msg.from_names[:10]))
    subject_brands = mentions(_BADGE.sub(" ", subject))
    cited = mentions(_BADGE.sub(" ", _URL.sub(" ", brand_text)))
    provider = verified and not shared and _matches_domain(domain, billing)
    if display - official and not provider:
        return True
    if verified and not shared and (official or provider):
        # Authentication covers the sender. Check each payment destination separately.
        names = official or (display | subject_brands | cited)
        allowed = billing + tuple(d for name in names for d in brands[name])
        return any(not _matches_domain(host, allowed) for host in _payment_hosts(page.links, body, names))
    if (official and not verified) or mentions(domain) - official:
        return True
    for token in re.findall(r"[a-z0-9]+", _brand_key(domain)):
        if any(name not in official and len(bkey) >= 7 and abs(len(token) - len(bkey)) <= 1
               and _edit_distance(token, bkey) <= 1 for name, bkey in brand_keys.items()):
            return True
    educational = verified and not shared and re.search(
        r"\b(?:scam alert|beware of|how to spot|avoid scams|anti[- ]scam|phishing awareness|"
        r"payment scams?|phishing scams?)\b", subject
    )
    if not educational and subject_brands - official:
        return True

    if cited - official and (not verified or shared):
        return True
    cited.update(subject_brands | official)
    if cited:
        for host in _payment_hosts(page.links, body, cited):
            for name in cited:
                if _matches_domain(host, brands[name] + billing):
                    continue
                # A card issuer can name the merchant and link to its own account page.
                if not (educational or shared) and _related(host, domain) and re.search(
                    r"\bcard (?:was )?(?:declined|refused) (?:at|by) " + re.escape(name) + r"\b", text
                ):
                    continue
                return True
    return False


def assess(
    msg: Message,
    *,
    trusted_authserv_ids: Sequence[str] = ("mx.google.com",),
    protected_domains: Sequence[str] = (),
    threshold: int = 3,
    payment_brands: Optional[Mapping[str, Sequence[str]]] = None,
    billing_domains: Sequence[str] = (),
    payment_phrases: Sequence[str] = (),
    shared_domains: Sequence[str] = (),
) -> Verdict:
    verdict = Verdict(threshold=threshold)
    auth = parse_authentication_results(msg.header_all("authentication-results"), trusted_authserv_ids)
    verdict.auth = auth
    if _payment_scam(msg, verdict, payment_brands or {}, billing_domains, payment_phrases, shared_domains):
        verdict.add(max(3, threshold), "possible payment scam: unverified brand or mismatched payment link")
    if not auth.trusted:
        verdict.add(1, "no Authentication-Results from a trusted server", strong=False)
    else:
        if auth.dmarc == "fail":
            verdict.add(3, "DMARC failed")
        if auth.spf == "fail":
            verdict.add(3, "SPF failed")
        elif auth.spf == "softfail":
            verdict.add(1, "SPF softfail", strong=False)
        if auth.dkim == "fail":
            verdict.add(3, "DKIM failed")
    domain = msg.from_domain
    from_domains = msg.from_domains or ([domain] if domain else [])
    if len(msg.from_mailboxes) > 1 or len(msg.header_all("from")) > 1:
        verdict.add(2, "From header lists more than one address or appears more than once")
    if any(label.startswith("xn--") for d in from_domains for label in d.split(".")):
        verdict.add(1, "internationalized (punycode) sender domain")
    elif any(not d.isascii() for d in from_domains):
        verdict.add(1, "sender domain has non ASCII characters")
    if not from_domains:
        verdict.add(1, "From header has no usable address")
    names = msg.from_names
    joined = " ".join(names).lower()
    for name in names:
        embedded = _EMAIL_IN_NAME.search(name[:_MAX_DISPLAY_NAME])
        if embedded and not all(_related(embedded.group(1).lower(), d) for d in from_domains):
            verdict.add(2, "display name shows a different email domain")
            break
    lookalike_added = brand_added = protected_added = homograph_added = False
    for protected in protected_domains:
        p = protected.lower().strip().rstrip(".")
        if not p:
            continue
        if not homograph_added and any(is_homograph(d, p) for d in from_domains):
            verdict.add(3, "sender domain is a homograph of a protected domain")
            homograph_added = True
        if not lookalike_added and any(is_lookalike(d, p) for d in from_domains):
            verdict.add(3, "sender domain looks like a protected domain")
            lookalike_added = True
        brand = _registrable(p).split(".")[0]
        if (not brand_added and brand and len(brand) >= 4 and brand in joined
                and not all(_related(d, p) for d in from_domains)):
            verdict.add(2, "display name mentions a protected brand from another domain", strong=False)
            brand_added = True
        # a protected domain must carry a DMARC pass, whether or not a trusted server reported it
        if (not protected_added and auth.dmarc not in ("pass", "fail")
                and any(_related(d, p) for d in from_domains)):
            verdict.add(3, "protected domain without a DMARC pass")
            protected_added = True
    if any(_mixed_scripts(d) for d in from_domains):
        verdict.add(2, "sender domain mixes Latin and other scripts")
    for reply in msg.reply_to_domains:
        if from_domains and not all(_related(reply, d) for d in from_domains):
            verdict.add(1, REPLY_TO_MISMATCH, strong=False)
            break
    return verdict
