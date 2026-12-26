"""Payment claims require both a payment problem and evidence of impersonation."""
import pytest

from factories import make_msg
from quiet_inbox.config import ConfigError, config_from_dict
from quiet_inbox.phishing import assess

BRANDS = {"StreamBox": ["example.org"], "Example Bank": ["bank.example.net"]}
PASS = "mx.example.com; spf=pass; dkim=pass; dmarc=pass"


def check(sender="desk@example.com", subject="Payment declined", body="", html="", auth=PASS, **options):
    msg = make_msg(sender=sender, subject=subject, body=body, html=html,
                   extra_headers={"Authentication-Results": auth})
    return assess(msg, trusted_authserv_ids=["mx.example.com"], payment_brands=BRANDS,
                  shared_domains=["shared.example.net"], threshold=8, **options)


@pytest.mark.parametrize("case", [
    {"sender": "StreamBox <desk@example.com>"},
    {"sender": "Netf1ix <desk@example.com>", "subject": "Your card was refused"},
    {"sender": "desk@streamb0x.example.com"},
    {"sender": "desk@streamboz.example.com"},
    {"subject": "StreamBox: update your payment method"},
    {"subject": "StreamBox: payment did not go through"},
    {"subject": "Your payment for StreamBox was declined"},
    {"subject": "Review your billing details for StreamBox"},
    {"subject": "StreamBox: billing issue"},
    {"subject": "StreamBox: failed payment"},
    {"subject": "StreamBox: unable to renew your subscription"},
    {"subject": "StreamBox: avoid account suspension by updating billing"},
    {"subject": "StreamBox account on hold due to a payment"},
    {"subject": "Your payment was not authorized by StreamBox"},
    {"body": "StreamBox: https://example.net/pay"},
    {"subject": "StreamBox subscription suspended for non-payment"},
    {"subject": "StreamBox", "body": "We could not process your payment"},
    {"subject": "StreamBox", "html": "<p>Payment <b>failed</b></p>"},
    {"body": "StreamBox. Update: https://example.net/pay"},
    {"body": "StreamBox", "html": '<a href="//example.net/pay"><b>Pay now</b></a>'},
    {"body": "StreamBox", "html": '<a href="https://example.org.example.net">Retry</a>'},
    {"body": "StreamBox", "auth": ""},
    {"body": "StreamBox", "sender": "desk@shared.example.net"},
    {"sender": "desk@example.org", "auth": "mx.example.com; dmarc=fail"},
    {"sender": "desk@example.org", "auth": "mx.example.com; spf=pass (dmarc=pass)"},
    {"sender": "desk@example.org", "auth": "mx.example.com; dmarc=pass; dkim=fail"},
    {"sender": "StreamBox <desk@example.net>", "subject": "Scam alert: card refused"},
    {"sender": "desk@bill.example.net", "billing_domains": ["bill.example.net"],
     "auth": "mx.example.com; dmarc=fail", "subject": "StreamBox payment failed"},
    {"subject": "StreamBox renewal incomplete", "payment_phrases": ["Renewal incomplete"]},
])
def test_payment_scam_is_first_and_strong(case):
    verdict = check(**case)
    assert verdict.suspicious and verdict.strong and verdict.score >= 8
    assert "payment scam" in verdict.reasons[0]


@pytest.mark.parametrize("case", [
    {"sender": "StreamBox <desk@news.example.org>"},
    {"sender": "Example Bank <desk@bank.example.net>", "subject": "Card declined at StreamBox"},
    {"sender": "desk@bill.example.net", "billing_domains": ["bill.example.net"],
     "subject": "StreamBox payment failed"},
    {"body": "Your card was declined at StreamBox. Review: https://bank.example.com/account"},
    {"body": "StreamBox. Pay now: https://pay.example.org/bill"},
    {"body": "StreamBox", "html": '<a href="https://example.net">Update email preferences</a>'},
    {"body": "StreamBox", "html": '<a href="https://[/">Retry</a>'},
    {"body": "Update your payment method. Unsubscribe | StreamBox", "auth": ""},
    {"body": "Apple Pay, Google Pay, Apple Card, Google Play, Apple App Store", "auth": ""},
    {"body": "https://streambox.example.net/logo", "auth": ""},
    {"subject": "Scam alert: fake StreamBox payment declined notices"},
    {"subject": "StreamBox subscription canceled"},
    {"subject": "Update your payment method", "auth": ""},
    {"subject": "Payment failed", "auth": "mx.example.com; spf=fail"},
])
def test_no_payment_signal_for_legitimate_mail(case):
    assert not any("payment scam" in reason for reason in check(**case).reasons)


@pytest.mark.parametrize("mapping", ["bad", {"Service": "example.org"}, {"": ["example.org"]},
                                     {"Service": [""]}, {"Service": [1]}])
def test_invalid_payment_brand_config(mapping):
    with pytest.raises(ConfigError):
        config_from_dict({"phishing": {"payment_brands": mapping}})


@pytest.mark.parametrize("case", [
    {"body": "Email preferences | StreamBox payment declined - Pay now: https://example.net/pay"},
    {"body": "Unsubscribe\nStreamBox payment declined. Pay now: https://example.net/pay"},
    {"html": '<span style="display:none">Email preferences</span>StreamBox payment failed.'
             '<a href="https://example.net">Retry</a>'},
    {"html": "<style>" + " " * 70000 + "</style>StreamBox payment failed."
             '<a href="https://example.net">Pay now</a>'},
])
def test_payment_content_after_preheader(case):
    assert check(subject="Action required", **case).suspicious


@pytest.mark.parametrize("label", [
    '<img alt="Pay now">', "Click here", "Sign&nbsp;in", "Sign in", "Log in", "Continue", "Manage account",
    "Restore access", "Go to billing", "Billing", "Account",
])
def test_payment_button_labels(label):
    assert check(html='StreamBox <a href="https://example.net/pay">%s</a>' % label).suspicious


@pytest.mark.parametrize("prefix", ["Fraud alert", "Scam warning"])
def test_payment_lures_are_not_educational(prefix):
    assert check(subject=prefix + ": StreamBox payment declined").suspicious


def test_educational_subject_still_checks_payment_links():
    subject = "How to spot fake StreamBox payment declined notices"
    assert check(subject=subject, body="Pay now: https://example.net").suspicious
    assert not check(subject=subject, body="Pay now: https://example.org").suspicious
    assert check(subject="Scam alert: payment declined", body="StreamBox. Pay: https://example.net").suspicious


def test_shared_official_sender_still_checks_payment_links():
    def shared(host):
        msg = make_msg(sender="StreamBox <desk@streambox.example>", subject="StreamBox payment declined",
                       body="StreamBox. Pay now: https://" + host, extra_headers={"Authentication-Results": PASS})
        return assess(msg, trusted_authserv_ids=["mx.example.com"], shared_domains=["streambox.example"],
                      payment_brands={"StreamBox": ["streambox.example"]}, billing_domains=["bill.example"])

    assert shared("outside.example").suspicious
    assert not shared("pay.streambox.example").suspicious
    assert not shared("bill.example").suspicious


def test_payment_header_scan_limits():
    assert not check(subject="Payment declined " + "x" * 500 + " StreamBox").suspicious
    assert not check(sender="x" * 256 + " StreamBox <desk@example.com>").suspicious
    assert not check(sender="Desk <desk@example.com>, " * 10 + "StreamBox <desk@example.com>").suspicious


def test_edit_distance_uses_normalized_brand_length():
    msg = make_msg(sender="desk@strembox.example", subject="Payment declined")
    assert assess(msg, payment_brands={"StrearnBox": ["example.org"]}).suspicious


@pytest.mark.parametrize("domain", ["https://bank.example", "bank.example/pay", "bank .example", "bank.example\t"])
def test_payment_brand_requires_bare_domains(domain):
    with pytest.raises(ConfigError):
        config_from_dict({"phishing": {"payment_brands": {"Bank": [domain]}}})


def test_payment_brand_domains_are_copied():
    brands = {"Bank": ["bank.example"]}
    cfg = config_from_dict({"phishing": {"payment_brands": brands}})
    brands["Bank"].append("other.example")
    brands.clear()
    assert cfg.phishing.payment_brands == {"Bank": ["bank.example"]}


@pytest.mark.parametrize("html", [False, True])
def test_payment_warning_after_mid_message_footer_marker(html):
    intro = "Here is your monthly account summary. " * 4
    warning = "StreamBox payment failed. Pay now: https://outside.example/pay"
    case = ({"html": intro + "<p>Privacy policy</p><p>" + warning + "</p>"} if html else
            {"body": intro + "Unsubscribe\n\n" + warning})
    assert check(subject="Account notice", **case).suspicious


@pytest.mark.parametrize("case", [
    {"body": "StreamBox. Retry your payment.\nhttps://outside.example/pay"},
    {"body": "StreamBox. Pay now:\r\n  https://outside.example/pay"},
    {"body": "StreamBox", "html": '<a href="https://outside.example/pay"><img src="button"></a>'},
    {"body": "StreamBox", "html": '<a href="https://outside.example/pay"><img alt="Button"></a>'},
])
def test_payment_destinations_without_inline_labels(case):
    assert check(**case).suspicious


@pytest.mark.parametrize("path", ["unsubscribe", "social", "tracking", "privacy", "support"])
def test_unrelated_footer_images_are_not_payment_buttons(path):
    html = '<a href="https://outside.example/%s"><img src="icon"></a>' % path
    assert not check(body="StreamBox", html=html).suspicious


@pytest.mark.parametrize("sender", ["desk@example.org", "desk@bill.example.net"])
def test_authenticated_payment_sender_still_checks_destinations(sender):
    def payment(host):
        return check(sender=sender, subject="StreamBox payment failed", billing_domains=["bill.example.net"],
                     html='<a href="https://%s/pay">Retry</a>' % host)

    assert payment("outside.example").suspicious
    assert not payment("pay.example.org").suspicious
    assert not payment("bill.example.net").suspicious


@pytest.mark.parametrize("url", [
    r"https://evil.example.net\@example.org/p",
    "https://evil.example.net\\\t@\r\nexample.org/p",
    r"//example.org\@example.org/p",
    "https://example.org@evil.example.net/p",
])
def test_deceptive_payment_authority(url):
    verdict = check(sender="desk@example.org", html='<a href="%s">Pay now</a>' % url)
    assert "payment scam" in verdict.reasons[0]


def test_backslash_in_plain_payment_link():
    verdict = check(sender="desk@example.org", body=r"Pay now: https://evil.example.net\@example.org/p")
    assert "payment scam" in verdict.reasons[0]


@pytest.mark.parametrize("part", ["body", "html"])
@pytest.mark.parametrize("padding", [" \n" * 5000, "padding " * 1400])
def test_padded_payment_lure(part, padding):
    lure = "StreamBox payment failed. Pay now: https://outside.example.net/pay"
    verdict = check(subject="Account notice", **{part: padding + lure})
    assert "payment scam" in verdict.reasons[0]
