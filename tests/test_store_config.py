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
    assert c.triage.protect_verification_codes is True
    assert c.phishing.learn_dismissed_senders is False
    assert c.digest.allow_remote_images is False
    assert c.send.enabled is False and c.send.allowed_recipients == []
    assert c.server.host == "127.0.0.1"
    assert c.llm.base_url.startswith("http://127.0.0.1")


def test_example_config_loads_and_keeps_safe_defaults():
    from conftest import ROOT
    assert '# Example: ["news@example.com", "@updates.example.com"]' in (ROOT / "config.example.yaml").read_text()
    c = load_config(ROOT / "config.example.yaml")
    assert c.triage.auto_archive is False and c.digest.allow_remote_images is False and c.send.enabled is False


@pytest.mark.parametrize("data", [
    {"triage": {"auto_archive": "yes"}},
    {"triage": {"unknown": 1}},
    {"triage": {"protect_verification_codes": "true"}},
    {"phishing": {"learn_dismissed_senders": 1}},
    {"phishing": {"billing_domains": "example.org"}},
    {"phishing": {"payment_phrases": [1]}},
    {"nope": {}},
    {"llm": {"categories": ["a", "b"]}},
    {"triage": {"archive_min_confidence": 2}},
])
def test_invalid_config(data):
    with pytest.raises(ConfigError):
        config_from_dict(data)


def test_optional_local_model_and_sender_settings():
    cfg = config_from_dict({"llm": {"keep_alive": "5m", "chat_model": "alternate", "chat_timeout_seconds": 2.5},
                            "triage": {"always_highlight_senders": [" News@Example.com ", "@updates.example.com"]}})
    assert (cfg.llm.keep_alive, cfg.llm.chat_model, cfg.llm.chat_timeout_seconds) == ("5m", "alternate", 2.5)
    assert cfg.triage.always_highlight_senders == ["news@example.com", "@updates.example.com"]
    defaults = config_from_dict({})
    assert defaults.triage.always_highlight_senders == []
    assert defaults.llm.keep_alive is defaults.llm.chat_model is defaults.llm.chat_timeout_seconds is None
    assert not defaults.horizon.enabled


@pytest.mark.parametrize("section,options", [
    ("llm", {"chat_timeout_seconds": v}) for v in (False, 0, -1, float("nan"), float("inf"), "2")
] + [
    ("llm", {"keep_alive": 0}), ("llm", {"chat_model": " "}), ("llm", {"chat_model": []}),
    ("horizon", {"timeout_seconds": float("nan")}), ("horizon", {"queue_size": 0}),
    ("horizon", {"failure_limit": -1}), ("horizon", {"pause_seconds": 0}),
] + [
    ("triage", {"always_highlight_senders": [v]}) for v in ("", "example.org", "@", "@.example.com",
                                                           "*@example.com", "two@@example.com")
])
def test_invalid_stage_options(section, options):
    with pytest.raises(ConfigError):
        config_from_dict({section: options})
