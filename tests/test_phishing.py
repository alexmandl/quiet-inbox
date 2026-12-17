import time

from quiet_inbox.phishing import assess, is_lookalike, parse_authentication_results

from factories import make_msg

GOOD = ("mx.google.com; dkim=pass header.i=@example.com header.s=s1; "
        "spf=pass (google.com: domain of a@example.com designates 192.0.2.1) smtp.mailfrom=a@example.com; "
        "dmarc=pass (p=REJECT) header.from=example.com")
BAD = "mx.google.com; dkim=fail header.i=@example.com; spf=fail smtp.mailfrom=example.com; dmarc=fail header.from=example.com"


def test_parse_trusted_header_only():
    forged = "attacker.example.net; dkim=pass; spf=pass; dmarc=pass"
    res = parse_authentication_results([BAD, forged], ["mx.google.com"])
    assert (res.spf, res.dkim, res.dmarc, res.trusted) == ("fail", "fail", "fail", True)
    res = parse_authentication_results([forged], ["mx.google.com"])
    assert res.trusted is False


def test_comments_do_not_confuse_parser():
    res = parse_authentication_results(["mx.google.com; spf=pass (note: dmarc=fail is a comment) smtp.mailfrom=x"],
                                       ["mx.google.com"])
    assert res.spf == "pass" and res.dmarc == "none"


def test_clean_message_is_not_suspicious():
    v = assess(make_msg(sender="Alice <alice@example.com>", extra_headers={"Authentication-Results": GOOD}))
    assert not v.suspicious and v.score == 0


def test_failed_auth_is_suspicious():
    v = assess(make_msg(sender="alice@example.com", extra_headers={"Authentication-Results": BAD}))
    assert v.suspicious and any("DMARC" in r for r in v.reasons)


def test_lookalike_domains():
    assert is_lookalike("5afebank.example", "safebank.example")
    assert is_lookalike("safebarnk.example", "safebamk.example")
    assert is_lookalike("safebankk.example", "safebank.example")
    assert not is_lookalike("mail.safebank.example", "safebank.example")
    assert not is_lookalike("unrelated.example", "safebank.example")
    v = assess(make_msg(sender="Safebank Support <help@5afebank.example>", extra_headers={"Authentication-Results": GOOD}),
               protected_domains=["safebank.example"])
    assert v.suspicious


def test_display_name_spoof_and_reply_to():
    v = assess(make_msg(sender='"ceo@example.com" <attacker@example.net>' ,
                        extra_headers={"Authentication-Results": GOOD, "Reply-To": "x@example.org"}))
    assert v.suspicious
    assert any("display name" in r for r in v.reasons)


def test_punycode_flag():
    v = assess(make_msg(sender="a@xn--exmple-cua.example", extra_headers={"Authentication-Results": GOOD}))
    assert any("punycode" in r for r in v.reasons)

def test_display_name_length_is_bounded():
    huge = "a" * 100000
    t0 = time.monotonic()
    v = assess(make_msg(sender=f'"{huge}" <alice@example.com>', extra_headers={"Authentication-Results": GOOD}))
    assert time.monotonic() - t0 < 1.0
    assert "display name shows a different email domain" not in v.reasons

    v2 = assess(make_msg(sender='"ceo@example.org" <alice@example.com>', extra_headers={"Authentication-Results": GOOD}))
    assert "display name shows a different email domain" in v2.reasons
