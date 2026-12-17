import pytest

from quiet_inbox.config import Config, ConfigError, config_from_dict, load_config
from quiet_inbox.files import file_mode
from quiet_inbox.store import Store


def test_database_is_private(tmp_path):
    s = Store(tmp_path / "data" / "q.sqlite3")
    assert file_mode(tmp_path / "data" / "q.sqlite3") == 0o600
    assert file_mode(tmp_path / "data") == 0o700
    s.close()


def test_queries_are_parameterized(tmp_path):
    s = Store(tmp_path / "q.sqlite3")
    evil = "x'); DROP TABLE messages; --"
    s.save_message({"id": "m1", "subject": evil, "phishing_reasons": ["a"]})
    assert s.get_message("m1")["subject"] == evil
    assert s.get_message("m1")["phishing_reasons"] == ["a"]
    s.update_message("m1", archived=1)
    assert s.get_message("m1")["archived"] == 1
    with pytest.raises(ValueError):
        s.update_message("m1", **{"subject = 'x' --": 1})
    with pytest.raises(ValueError):
        s.update_message("m1", id="other")
    s.set("history", "42")
    assert s.get("history") == "42"


def test_safe_defaults():
    c = Config()
    assert c.triage.auto_archive is False
    assert c.triage.require_gmail_category_corroboration is True
    assert c.triage.keep_suspicious_in_inbox is True
    assert c.digest.allow_remote_images is False
    assert c.send.enabled is False and c.send.allowed_recipients == []
    assert c.server.host == "127.0.0.1"
    assert c.llm.base_url.startswith("http://127.0.0.1")


def test_example_config_loads_and_keeps_safe_defaults():
    from conftest import ROOT
    c = load_config(ROOT / "config.example.yaml")
    assert c.triage.auto_archive is False and c.digest.allow_remote_images is False and c.send.enabled is False


@pytest.mark.parametrize("data", [
    {"triage": {"auto_archive": "yes"}},
    {"triage": {"unknown": 1}},
    {"nope": {}},
    {"llm": {"categories": ["a", "b"]}},
    {"triage": {"archive_min_confidence": 2}},
])
def test_invalid_config(data):
    with pytest.raises(ConfigError):
        config_from_dict(data)
