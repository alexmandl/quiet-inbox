"""The digest lists each suspected phishing message with sender, date, reasons and a Gmail link."""
import pytest

from quiet_inbox.config import ConfigError, config_from_dict
from quiet_inbox.digest import DigestItem, format_when, item_from_record, render_digest

JAN_1_2026_UTC = 1767225600.0


def suspect(**kw):
    base = dict(message_id="m1", sender="Example Bank", subject="Verify your account", snippet="click now",
                category="suspicious", received_at=JAN_1_2026_UTC, suspicious=True,
                from_addr="alerts@example.net", reasons=["DMARC failed", "SPF failed"])
    base.update(kw)
    return DigestItem(**base)


def test_suspect_is_listed_with_details():
    html = render_digest([suspect()], timezone="UTC")
    assert "Example Bank &lt;alerts@example.net&gt;" in html
    assert "Verify your account" in html
    assert "2026-01-01 00:00 UTC" in html
    assert "Reason: DMARC failed; SPF failed" in html
    assert 'href="https://mail.google.com/mail/u/0/#all/m1" rel="noopener noreferrer">Open in Gmail</a>' in html
    assert '<h2 id="suspicious">Suspected phishing (1)</h2>' in html


def test_attention_line_counts_suspects_and_links_to_the_list():
    html = render_digest([suspect(), suspect(message_id="m2")])
    assert "Attention: 2 messages failed phishing checks and stayed in your inbox." in html
    assert 'href="#suspicious"' in html
    one = render_digest([suspect()])
    assert "Attention: 1 message failed phishing checks" in one


def test_no_suspects_means_no_attention_line():
    clean = DigestItem("m3", "Alice", "Lunch?", "noon", "personal", from_addr="alice@example.org")
    html = render_digest([clean])
    assert 'class="attention"' not in html and "Open in Gmail" not in html


def test_details_can_be_switched_off():
    html = render_digest([suspect()], suspicious_details=False, timezone="UTC")
    assert "Reason:" not in html and "Open in Gmail" not in html and "alerts@example.net" not in html
    assert "Possible phishing" in html
    # identical to the digest before suspect details existed: no attention line, anchor or extra style
    assert 'class="attention"' not in html and "attention" not in html and 'id="suspicious"' not in html
    assert "<h2>Suspected phishing (1)</h2>" in html


def test_attention_line_claims_the_inbox_only_when_suspects_were_not_archived():
    kept = render_digest([suspect()])
    assert "stayed in your inbox" in kept
    archived = render_digest([suspect(), suspect(message_id="m2", archived=True)])
    assert "Attention: 2 messages failed phishing checks." in archived
    assert "stayed in your inbox" not in archived


def test_header_time_uses_the_configured_zone():
    ts = JAN_1_2026_UTC + 30 * 60
    assert "generated 2026-01-01 09:30<" in render_digest([], generated_at=ts, timezone="Asia/Tokyo")
    assert "generated 2026-01-01 00:30<" in render_digest([], generated_at=ts, timezone="UTC")
    import time
    local = time.strftime("%Y-%m-%d %H:%M", time.localtime(ts))
    assert "generated %s<" % local in render_digest([], generated_at=ts)  # empty zone: unchanged behavior
    assert "generated %s<" % local in render_digest([], generated_at=ts, timezone="  ")


def test_suspect_fields_are_escaped():
    evil = suspect(sender="<b>Bank</b>", from_addr='x"><script>1</script>@example.net',
                   reasons=["<img src=x onerror=alert(1)>"], subject="<script>alert(1)</script>")
    html = render_digest([evil])
    assert "<script>" not in html and "<img" not in html and "<b>Bank" not in html
    assert "&lt;img src=x" in html


def test_sender_line_without_name_or_with_name_equal_to_address():
    only_addr = render_digest([suspect(sender="", from_addr="a@example.net")])
    assert '<div class="from">a@example.net</div>' in only_addr
    same = render_digest([suspect(sender="a@example.net", from_addr="a@example.net")])
    assert '<div class="from">a@example.net</div>' in same


def test_unusable_link_and_missing_date_do_not_break_the_item():
    html = render_digest([suspect(message_id="bad id!", received_at=0.0)])
    assert "date unknown" in html and "Open in Gmail" not in html


def test_messages_moved_to_spam_stay_out_of_the_digest():
    gone = suspect(message_id="m9", category="moved-to-spam", subject="Cheap pills")
    html = render_digest([gone, suspect()])
    assert "Cheap pills" not in html and "1 messages" in html


def test_format_when_uses_the_configured_zone():
    assert format_when(JAN_1_2026_UTC, "Asia/Tokyo") == "2026-01-01 09:00 JST"
    assert format_when(JAN_1_2026_UTC, "UTC") == "2026-01-01 00:00 UTC"
    assert format_when(JAN_1_2026_UTC, "Not/AZone") == "date unknown"
    assert format_when(0, "UTC") == "date unknown"
    assert len(format_when(JAN_1_2026_UTC)) >= len("2026-01-01 00:00")  # local time of this machine


def test_item_from_record_carries_address_and_reasons():
    item = item_from_record({"id": "m1", "from_name": "Example Bank", "from_addr": "alerts@example.net",
                             "subject": "s", "category": "suspicious", "suspicious": 1,
                             "phishing_reasons": ["DMARC failed"], "received_at": JAN_1_2026_UTC})
    assert item.from_addr == "alerts@example.net" and item.reasons == ["DMARC failed"]
    assert item_from_record({"id": "m2"}).reasons == []


def test_digest_config_keys():
    cfg = config_from_dict({})
    assert cfg.digest.suspicious_details is True and cfg.digest.timezone == ""
    cfg = config_from_dict({"digest": {"suspicious_details": False, "timezone": "Europe/Berlin"}})
    assert cfg.digest.suspicious_details is False and cfg.digest.timezone == "Europe/Berlin"
    with pytest.raises(ConfigError):
        config_from_dict({"digest": {"timezone": "Mars/Olympus"}})
    with pytest.raises(ConfigError):
        config_from_dict({"digest": {"suspicious_details": "yes"}})


def test_short_digest_matches_the_pre_port_output_except_the_heading(monkeypatch):
    """Snapshot from before the suspicious details and time zone options, updated for the Suspected phishing heading."""
    import time
    from pathlib import Path
    monkeypatch.setenv("TZ", "UTC")
    time.tzset()
    items = [
        DigestItem("m1", "Example Bank", "Verify your account", "click now", "suspicious", 1767225600.0, True, False),
        DigestItem("m2", "Team <Lead>", "Weekly update & notes", "all good", "important", 1767225700.0, False, False),
        DigestItem("m3", "news@example.org", "", "offers", "newsletter", 1767225800.0, False, True),
        DigestItem("bad id!", "x", "No link", "s", "suspicious", 0.0, True, True),
    ]
    try:
        out = render_digest(items, title="Daily digest", generated_at=1767225600.0, suspicious_details=False,
                            timezone="", category_order=["important", "newsletter"],
                            viewer_base="http://127.0.0.1:8787")
    finally:
        monkeypatch.undo()
        time.tzset()
    assert out == (Path(__file__).parent / "snapshots" / "digest_pre_port.html").read_text(encoding="utf-8")
