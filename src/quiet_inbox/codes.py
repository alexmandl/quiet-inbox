"""Recognize account access codes in English subjects and snippets."""
import re

_OTHER = re.compile(
    r"\b(?:coupon|promo(?:tional)?|discount|tracking|invoice|bar\s*code|qr|referral|booking|order|"
    r"reservation|delivery|shipment|purchase (?:confirmation|order|receipt)|voucher|gift card|invite|zip|source|cashback|"
    r"newsletter|digest|guide|tutorial|tips|how to|what is|learn about|explained|scam alert|"
    r"login alert|sign in alert|without (?:a )?(?:verification |security )?code|"
    r"code (?:review|analysis|audit|scams?|fraud|theft)|weekly|why|free shipping|redeem)\b|\d\s*%"
)
_CODE = re.compile(
    r"\b(?:verification|verify|login|log in|sign in|signin|access|security|authentication|"
    r"confirmation|password reset|two factor|2fa|mfa|single use|one time)(?: (?:login|access|verification|security))?"
    r" (?:code|passcode|pin)\b|\bone time password\b|\botp(?: code)?\b|"
    r"\bcode (?:to|for) (?:log in|sign in|login|verify|access|verification)\b"
)
# An explicit credential with a value outweighs surrounding order or invoice text.
# Keep generic confirmation codes subject to the transactional exclusions.
_AUTH = re.compile(
    r"\b(?:passcode|otp|one time password|(?:verification|verify|login|log in|sign in|signin|"
    r"access|security|authentication|password reset|two factor|2fa|mfa|single use|one time) (?:code|pin))\b"
)
_VALUE = re.compile(r"\b(?:(?=[a-z0-9]*\d)[a-z0-9]{4,16}|\d{3} \d{3})\b")
_PERSONAL_CODE = re.compile(
    r"\byour (?:\w+ ){0,2}code(?: is)?[ :#]*(?:\d{4,8}|\d{3} \d{3})\b|"
    r"\b(?:\d{4,8}|\d{3} \d{3}) (?:is )?your (?:\w+ ){0,2}code\b"
)


def is_verification_code(subject: str) -> bool:
    return _contains_code(subject[:500])


def _contains_code(value: str) -> bool:
    text = re.sub(r"[-\s]+", " ", value.lower())
    if _AUTH.search(text) and _VALUE.search(text):
        return True
    return bool(not _OTHER.search(text) and (_CODE.search(text) or _PERSONAL_CODE.search(text)))


_DIGEST_NUMBER = re.compile(r"\b(?:\d{4,8}|\d{3} \d{3})\b")
_DIGEST_HINT = re.compile(r"\b(?:code|passcode|otp|pin|sign ?in|log ?in|verify|verification|confirm)\b")
_NON_CREDENTIAL = re.compile(
    r"\b(?:(?:zip|promo(?:tional)?|coupon|discount) code|tracking|order (?:number|no))\b"
)
_DIGEST_AUTH = re.compile(r"\b(?:sign ?in|log ?in|verify your (?:identity|account)|authentication)\b")


def _digest_code(value: str) -> bool:
    if _contains_code(value):
        return True
    text = re.sub(r"[-\s]+", " ", value.lower())
    for number in _DIGEST_NUMBER.finditer(text):
        before = text[max(0, number.start() - 48):number.start()]
        after = text[number.end():number.end() + 48]
        context = before + number[0] + after
        if not _DIGEST_HINT.search(context):
            continue
        if re.search(r"(?:[$\u20ac\u00a3]|\b(?:usd|eur|gbp)|\d[.,]) *$", before) or re.match(
            r" *(?:%|[.,]\d|(?:usd|eur|gbp)\b)", after
        ):
            continue
        if not _NON_CREDENTIAL.search(context) or _AUTH.search(context) or _DIGEST_AUTH.search(context):
            return True
        if re.search(r"\b(?:your code is|use this code)\W*$", before) or re.match(r" is your code\b", after):
            return True
    return False


def digest_preview(subject: str, snippet: str) -> tuple[str, str]:
    if _digest_code(subject) or _digest_code(snippet):
        return "Verification code (open in Gmail)", ""
    return subject, snippet
