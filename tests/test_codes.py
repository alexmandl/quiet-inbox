import pytest

from quiet_inbox.classifier import build_system_prompt
from quiet_inbox.codes import is_verification_code
from quiet_inbox.config import DEFAULT_CATEGORIES


@pytest.mark.parametrize("subject", [
    "Your verification code", "Account login code: 123456", "Sign-in code", "Your access code",
    "Security Code", "One-time passcode", "123456 is your code", "Your code is 123-456",
    "Your two-factor authentication code", "Single-use code", "Your OTP", "Code to log in",
    "Your verification code: 123456. Never share this code", "Your one-time password",
])
def test_access_code(subject):
    assert is_verification_code(subject)


@pytest.mark.parametrize("subject", [
    "Coupon code", "Your promo code is 123456", "Your tracking code: 123456", "Invoice verification code",
    "Barcode", "Your QR code: 123456", "Referral code", "Booking confirmation code",
    "Order confirmation code: 123456", "Newsletter: how to protect your security code",
    "Weekly roundup: verification code scams", "Your new login alert", "New sign-in detected", "New login without a security code",
    "Two-step verification enabled", "One-time code for 20% off", "Security code review",
    "Beware of verification code scams", "Delivery confirmation code", "What is a login code?", "Security codes explained",
])
def test_other_subjects(subject):
    assert not is_verification_code(subject)


def test_prompt_hint():
    assert "verification and login codes" in build_system_prompt(DEFAULT_CATEGORIES, "nonce")


def test_purchase_code_and_subject_limit():
    assert is_verification_code("Verification code for your purchase")
    for kind in ("confirmation", "order", "receipt"):
        assert not is_verification_code("Purchase " + kind + " verification code")
    assert not is_verification_code("x" * 500 + " verification code")
    assert is_verification_code("Verification code " + "x" * 500 + " newsletter")


@pytest.mark.parametrize("subject", [
    "Your OTP is 123456", "Your verification code: 123456 for your order",
    "Your passcode is 123456", "Your login code for order 123456",
    "Order security code: AB12CD", "One-time code for your order: AB12CD",
])
def test_explicit_codes_override_transaction_context(subject):
    from quiet_inbox.digest import DigestItem, render_digest

    assert is_verification_code(subject)
    for title, snippet in [(subject, "Private details"), ("Order details", subject)]:
        markup = render_digest([DigestItem("m1", "Service", title, snippet, "review")])
        assert "Verification code (open in Gmail)" in markup
        assert "123456" not in markup and "AB12CD" not in markup and "Private details" not in markup


@pytest.mark.parametrize("subject,snippet", [
    ("Confirm your sign in", "Use this code: 482913"),
    ("Finish signing in", "Enter 482913 to verify your account"),
    ("Hello", "482913 is your code. Why did you get this?"),
    ("Order details: your code is 482913", ""),
    ("Why wait? Use this code: 123 456", ""),
    ("Tracking update", "Order number 12345. Your code is 482913"),
    ("Hello", "Tracking update. Enter 482913 to verify your account"),
    ("Login: 1234", ""),
    ("Hello", "Confirm with 12345678"),
])
def test_digest_only_code_redaction(subject, snippet):
    from quiet_inbox.codes import digest_preview

    assert not is_verification_code(subject)
    assert not is_verification_code(snippet)
    assert digest_preview(subject, snippet) == ("Verification code (open in Gmail)", "")


@pytest.mark.parametrize("snippet", [
    "Your promo code is 123456", "Coupon code: 482913", "Zip code 12345",
    "Discount code 123456", "Tracking code 123456", "Confirm order number 123456",
    "Confirm $1234", "Confirm 1234.50", "Code saves 1000%",
])
def test_digest_keeps_non_credentials(snippet):
    from quiet_inbox.codes import digest_preview

    assert digest_preview("Hello", snippet) == ("Hello", snippet)
