from quiet_inbox.digest import DigestItem, render_digest, write_digest
from quiet_inbox.files import file_mode
from quiet_inbox.viewer import page_csp, render_message_page


def csrf(action, mid):
    return "tok-%s-%s" % (action, mid)


def test_digest_escapes_and_groups(tmp_path):
    items = [
        DigestItem("m1", "Alice <alice@example.org>", "<script>alert(1)</script>", "snip", "personal"),
        DigestItem("m2", "Shop", "Sale", "50% off", "promotion", suspicious=True),
        DigestItem("bad id!", "x", "y", "z", "personal"),
    ]
    html = render_digest(items, title="Daily digest", category_order=["personal", "promotion"],
                         viewer_base="http://127.0.0.1:8765")
    assert "<script>" not in html and "&lt;script&gt;" in html
    assert html.index("Suspected phishing") < html.index("Personal")
    assert "https://mail.google.com/mail/u/0/#all/m1" in html
    assert "#all/bad id!" not in html
    assert "img-src &#x27;none&#x27;" in html and "<img" not in html
    out = write_digest(tmp_path / "digests" / "d.html", html)
    assert file_mode(out) == 0o600


def test_digest_rejects_unsafe_viewer_base():
    html = render_digest([DigestItem("m1", "a", "b", "c", "personal")], viewer_base="javascript:alert(1)")
    assert "javascript:" not in html


def test_message_page_sanitized_with_post_forms():
    record = {"id": "m1", "subject": "Hi", "from_name": "Alice", "from_addr": "alice@example.org",
              "category": "promotion", "body_html": '<p>x</p><img src="https://t.example.com/p.gif">'
              '<a href="javascript:alert(1)">bad</a>', "unsubscribe_url": "https://example.com/u",
              "suspicious": 1, "phishing_reasons": ["DMARC failed"]}
    page = render_message_page(record, csrf)
    assert "t.example.com" not in page and "javascript:" not in page
    assert page.count('method="post"') == 3 and 'method="get"' not in page.lower()
    assert "tok-not-suspicious-m1" in page
    assert "tok-unsubscribe-m1" not in page and "Possible phishing" in page
    record["suspicious"] = 0
    page = render_message_page(record, csrf)
    assert page.count('method="post"') == 3 and 'value="tok-unsubscribe-m1"' in page
    assert 'data-gmail-url="https://mail.google.com/mail/u/0/#all/m1"' in page
    assert "img-src 'none'" in page_csp(False) and "script-src 'self'" in page_csp(False)


def test_viewer_js_validates_schemes():
    from conftest import ROOT
    js = (ROOT / "src" / "quiet_inbox" / "static" / "viewer.js").read_text()
    assert "/^https?:$/i" in js and "mail.google.com" in js and "removeAttribute(\"href\")" in js
    assert "innerHTML" not in js and "eval(" not in js


def test_theme_is_local_and_uses_only_the_external_script():
    import re

    from quiet_inbox.viewer import render_index
    for page in (render_index([]), render_message_page({"id": "m1"}, csrf)):
        assert 'id="theme-toggle"' in page and "Dark mode" in page
        assert "prefers-color-scheme:dark" in page and ':root[data-theme="dark"]' in page
        assert "background:var(--bg)" in page and "color:var(--fg)" in page
        assert re.findall(r"<script.*?</script>", page, re.S) == ['<script src="/static/viewer.js"></script>']
        assert "onclick=" not in page and "script-src 'self';" in page_csp(False)
    digest = render_digest([])
    assert "data-theme" not in digest and "color-scheme" not in digest and "<script" not in digest


def test_theme_script_storage_and_system_preference():
    import shutil
    import subprocess

    from conftest import ROOT
    js = (ROOT / "src" / "quiet_inbox" / "static" / "viewer.js").read_text()
    assert 'themeKey = "quiet-inbox-theme"' in js
    assert 'saved === "light" || saved === "dark"' in js
    assert 'window.matchMedia("(prefers-color-scheme: dark)")' in js
    assert 'system.addEventListener("change", showTheme)' in js
    assert 'toggle.addEventListener("click"' in js and "localStorage.setItem(themeKey, theme)" in js
    # Keep the Python test suite usable without a JavaScript runtime.
    if shutil.which("node"):
        harness = (ROOT / "tests" / "viewer_theme.js").read_text()
        subprocess.run(["node"], input=harness.replace("/* viewer */", js), text=True, check=True)


def test_digest_redacts_verification_subject_and_snippet(tmp_path):
    items = [
        DigestItem("m1", "Service", "Your login code is 123456", "Use 654321 to sign in", "important"),
        DigestItem("m2", "Service", "Meeting", "Starts tomorrow", "review"),
    ]
    markup = render_digest(items)
    out = write_digest(tmp_path / "digests" / "codes.html", markup)
    assert out.read_text() == markup
    assert "123456" not in markup and "654321" not in markup and "Use " not in markup
    assert "Verification code (open in Gmail)" in markup and "#all/m1" in markup
    assert "Meeting" in markup and "Starts tomorrow" in markup
