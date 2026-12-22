"""Header based phishing checks: SPF, DKIM, DMARC and lookalike domains."""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from email.utils import parseaddr
from typing import Iterable, List, Optional, Sequence

from .message import Message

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


def assess(
    msg: Message,
    *,
    trusted_authserv_ids: Sequence[str] = ("mx.google.com",),
    protected_domains: Sequence[str] = (),
    threshold: int = 3,
) -> Verdict:
    verdict = Verdict(threshold=threshold)
    auth = parse_authentication_results(msg.header_all("authentication-results"), trusted_authserv_ids)
    verdict.auth = auth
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
    if len(msg.from_addresses) > 1 or len(msg.header_all("from")) > 1:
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
            verdict.add(1, "Reply-To points to a different domain", strong=False)
            break
    return verdict
