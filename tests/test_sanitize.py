import pytest

from quiet_inbox.sanitize import safe_url, sanitize_html, strip_tracking


@pytest.mark.parametrize("url", [
    "javascript:alert(1)", "JaVaScRiPt:alert(1)", "java\tscript:alert(1)", " javascript:alert(1)",
    "\x01javascript:alert(1)", "data:text/html,<script>x</script>", "vbscript:msgbox", "file:///etc/passwd",
    "ftp://example.com/x", "//example.com/x", "/relative", "mailto:alice@example.org", "", None,
])
def test_unsafe_urls(url):
    assert safe_url(url) is None


def test_safe_urls():
    assert safe_url("https://example.com/a?b=1") == "https://example.com/a?b=1"
    assert safe_url("http://example.com") == "http://example.com"


def test_strip_tracking():
    out = strip_tracking("https://example.com/p?id=7&utm_source=x&UTM_campaign=y&fbclid=z&gclid=q")
    assert out == "https://example.com/p?id=7"


def test_scripts_handlers_and_styles_removed():
    html = ('<p onclick="x()">Hi<script>alert(1)</script><style>body{background:url(https://t.example.com)}</style>'
            '<iframe src="https://example.com"></iframe><svg><script>y()</script></svg>'
            '<a href="javascript:alert(1)">bad</a><a href="https://example.com/?utm_medium=e">ok</a>'
            '<form action="https://example.com"><input name=p></form><div style="color:red">t</div></p>')
    out = sanitize_html(html)
    low = out.lower()
    for bad in ("<script", "alert", "onclick", "<style", "background", "<iframe", "<svg", "javascript:", "<form",
                "<input", "style="):
        assert bad not in low
    assert '<a href="https://example.com/" rel="noopener noreferrer nofollow" target="_blank">ok</a>' in out
    assert "<a>bad</a>" in out


def test_entity_encoded_javascript_blocked():
    out = sanitize_html('<a href="&#106;avascript:alert(1)">x</a><a href="jav&#x09;ascript:alert(1)">y</a>')
    assert "href" not in out


def test_remote_images_off_by_default():
    out = sanitize_html('<img src="https://tracker.example.com/p.gif" alt="logo" width="1" height="1">')
    assert "<img" not in out and "tracker" not in out and "[image blocked: logo]" in out


def test_remote_images_opt_in():
    out = sanitize_html('<img src="https://example.com/a.png" onerror="x()">', allow_remote_images=True)
    assert 'src="https://example.com/a.png"' in out and "onerror" not in out and 'referrerpolicy="no-referrer"' in out
    out = sanitize_html('<img src="data:image/png;base64,AAAA">', allow_remote_images=True)
    assert "<img" not in out


def test_text_is_escaped_and_tags_balanced():
    out = sanitize_html("<b>bold <i>both</b> &lt;script&gt; <unknown>kept text</unknown>")
    assert "&lt;script&gt;" in out and "<unknown" not in out and "kept text" in out
    assert out.count("<b>") == out.count("</b>") and out.count("<i>") == out.count("</i>")


def test_unclosed_dangerous_tag_drops_rest():
    out = sanitize_html("<p>safe</p><script>alert(1)")
    assert "alert" not in out and "safe" in out


def test_attribute_quotes_escaped():
    out = sanitize_html('<a href="https://example.com/&quot;onmouseover=&quot;x" title="a&quot;b">t</a>')
    assert "onmouseover=\"" not in out and 'title="a&quot;b"' in out


def test_backslash_in_authority_disables_link():
    url = r"https://evil.example.net\@example.org/p"
    assert safe_url(url) is None
    assert "href=" not in sanitize_html('<a href="%s">Pay now</a>' % url)
    path = r"https://example.org/path\name"
    assert safe_url(path) == path
