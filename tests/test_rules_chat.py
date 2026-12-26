import json
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import pytest

from quiet_inbox import cli, rules_chat as chat, rules_chat_api as api, rules_chat_llm as llm
from quiet_inbox.config import ConfigError, config_from_dict
from quiet_inbox.store import Store

RULE = {"match": {"from": "news@example.com"}, "action": {"category": "newsletter"}}
REQUEST = "Classify news@example.com as newsletter"


@pytest.fixture
def setup_chat(tmp_path):
    cfg = config_from_dict({"rules_chat": {"enabled": True},
                            "phishing": {"trusted_authserv_ids": ["mx.example.com"]}})
    store = Store(tmp_path / "local.db")
    yield store, cfg
    store.close()


def activate(store, cfg, rule=RULE, now=100):
    token = chat.preview(store, cfg, rule, draft=True, clock=lambda: now)["token"]
    return chat.change(store, cfg, "activate", token, clock=lambda: now)["id"]


def test_config():
    defaults = config_from_dict({}).rules_chat
    assert not defaults.enabled and not defaults.protected_domains and not defaults.protected_senders
    assert defaults.draft_ttl_minutes == 30 and defaults.max_body_bytes == 16384
    for key, value in (("enabled", "yes"), ("max_active_rules", 0), ("max_body_bytes", 16385),
                       ("max_changes_per_hour", False), ("draft_ttl_minutes", 0), ("draft_ttl_minutes", 31),
                       ("protected_senders", ["example.com"]), ("protected_domains", ["*"])):
        with pytest.raises(ConfigError):
            config_from_dict({"rules_chat": {key: value}})


def test_preview_window_and_exceptions(setup_chat):
    store, cfg = setup_chat
    now = time.time()
    for mid, fields in enumerate([{}, {"from_name": "Skip"}, {"safe_auth": 0}, {"suspicious": 1},
                                  {"subject": "Login code"}, {"received_at": now - 31 * 86400},
                                  {"from_addr": "other@example.com", "subject": "Updates"}]):
        store.save_message(dict({"id": str(mid), "received_at": now, "from_addr": "news@example.com",
                                 "safe_auth": 1}, **fields))
    rule = dict(RULE, mode="any", match={"from": "news@example.com", "subject_contains": "Updates"},
                **{"except": {"name_contains": "skip"}})
    result = chat.preview(store, cfg, rule)
    assert result["preview"] == dict(total=6, matched=5, protected=3, overridden=0, changed=2)
    assert {x["id"] for x in result["examples"]} == {"0", "6"}
    assert not chat.listing(store, True)
    assert api.run(store, cfg, "senders", {"query": "news"})["items"] == ["news@example.com"]
    activate(store, cfg)
    broad = dict(RULE, match={"from_domain": "example.com"})
    assert chat.preview(store, cfg, broad)["preview"]["overridden"] == 2


def test_expiry_revision_replay_and_tampering(setup_chat):
    store, cfg = setup_chat

    def draft():
        return chat.preview(store, cfg, RULE, draft=True, clock=lambda: 100)["token"]

    expired, stale, valid, changed = draft(), draft(), draft(), draft()
    with store.conn:
        store.conn.execute("UPDATE chat_drafts SET rule_json=? WHERE token=?",
                           (json.dumps(dict(RULE, action={"category": "personal"})), changed))
    for token, now in ((expired, 1900), (changed, 101)):
        with pytest.raises(ValueError):
            chat.change(store, cfg, "activate", token, clock=lambda: now)
    assert chat.change(store, cfg, "activate", valid, clock=lambda: 101)["id"] == 1
    for token in (valid, stale):
        with pytest.raises(ValueError):
            chat.change(store, cfg, "activate", token, clock=lambda: 102)
    assert store.conn.execute("SELECT sum(consumed) FROM chat_drafts").fetchone()[0] == 1


def test_concurrent_activation(setup_chat):
    store, cfg = setup_chat
    token = chat.preview(store, cfg, RULE, draft=True)["token"]
    other = Store(store.path)

    def attempt(connection):
        try:
            return chat.change(connection, cfg, "activate", token)["id"]
        except ValueError:
            return 0

    try:
        with ThreadPoolExecutor(2) as pool:
            assert sorted(pool.map(attempt, [store, other])) == [0, 1]
    finally:
        other.close()


def test_limits_and_history(setup_chat):
    store, cfg = setup_chat
    cfg.rules_chat.max_active_rules = cfg.rules_chat.max_changes_per_hour = 1
    rid = activate(store, cfg)
    with pytest.raises(chat.LimitError, match="Pause"):
        activate(store, cfg)
    chat.change(store, cfg, "pause", rid, clock=lambda: 101)
    with pytest.raises(chat.LimitError, match="Hourly"):
        chat.change(store, cfg, "reactivate", rid, clock=lambda: 102)
    assert chat.change(store, cfg, "reactivate", rid, clock=lambda: 3701)["state"] == "active"
    assert chat.change(store, cfg, "undo", rid)["state"] == "undone"
    with pytest.raises(ValueError):
        chat.change(store, cfg, "reactivate", rid)
    assert not chat.listing(store)
    for sql in ("DELETE FROM chat_history", "UPDATE chat_history SET event='undo'",
                "INSERT OR REPLACE INTO chat_history SELECT * FROM chat_history"):
        with pytest.raises(sqlite3.IntegrityError), store.conn:
            store.conn.execute(sql)
    assert [r["event"] for r in chat.listing(store, True)] == [
        "undo", "reactivate", "pause", "draft", "activate", "draft"]


def test_model_only_receives_request(setup_chat, monkeypatch):
    store, cfg = setup_chat
    store.save_message({"id": "one", "subject": "Private subject", "body_text": "Private body",
                        "from_addr": "private@example.com", "received_at": time.time()})
    cfg.llm.chat_model, cfg.llm.chat_timeout_seconds, cfg.llm.keep_alive = "local", 12, "2m"
    cfg.llm.model, cfg.llm.timeout_seconds = "classifier", 45
    calls = []

    def respond(method, url, **kwargs):
        calls.append(kwargs)
        reply = json.dumps({"status": "proposal", "rule": RULE})
        return SimpleNamespace(body=json.dumps({"message": {"content": reply}}).encode())

    monkeypatch.setattr("quiet_inbox.classifier.net.request", respond)
    from factories import make_msg
    from quiet_inbox.classifier import Classifier, OllamaClient

    options = cfg.llm
    client = OllamaClient(options.base_url, options.model, options.timeout_seconds,
                          chat_model=options.chat_model, chat_timeout_seconds=options.chat_timeout_seconds)
    Classifier(client, options.categories).classify(make_msg(body="Private body"), ["Private example"])
    classification = calls.pop()
    assert classification["timeout"] == 45
    assert json.loads(classification["data"])["model"] == "classifier"
    assert b"Private body" in classification["data"] and b"Private example" in classification["data"]
    result = llm.converse(store, cfg, REQUEST)
    assert result["token"] and not chat.listing(store)
    payload = json.loads(calls[0]["data"])
    assert payload["model"] == "local" and calls[0]["timeout"] == 12 and payload["keep_alive"] == "2m"
    assert payload["format"] == llm.SCHEMA
    assert payload["messages"] == [{"role": "system", "content": llm.SYSTEM}, {"role": "user", "content": REQUEST}]
    assert "private" not in json.dumps(payload).lower()
    assert llm.converse(store, cfg, "yes")["status"] == "question" and len(calls) == 1
    assert REQUEST not in str(chat.listing(store, True))


def test_model_invalid_busy_and_clarification(setup_chat, monkeypatch):
    store, cfg = setup_chat
    with llm._GENERATING, pytest.raises(ValueError, match="running"):
        llm.converse(store, cfg, REQUEST)
    for answer in ('{"status":"question","message":"Which sender?"}', '{"status":"refusal","message":"Unsafe"}',
                   json.dumps(dict(status="proposal", rule=RULE))):
        monkeypatch.setattr(llm.OllamaClient, "chat", lambda *a, **kw: answer)
        assert llm.converse(store, cfg, "Sort updates")["status"] in ("question", "refusal")
    for answer in ("[]", "invalid", '{"status":"proposal","rule":{}}',
                   '{"status":"question","message":"one","message":"two"}',
                   json.dumps(dict(status="proposal", rule=dict(RULE, action={"archive": True}))),
                   json.dumps(dict(status="proposal", rule=RULE, activate=True))):
        monkeypatch.setattr(llm.OllamaClient, "chat", lambda *a, **kw: answer)
        with pytest.raises(ValueError):
            llm.converse(store, cfg, REQUEST)
    assert not chat.listing(store, True)


def test_cli(tmp_path, capsys):
    path = tmp_path / "settings.yaml"
    path.write_text("rules_chat: {enabled: true}")

    def run(*args):
        assert cli.main(["--config", str(path), "rules-chat", *args]) == 0
        return json.loads(capsys.readouterr().out)

    assert "token" not in run("preview", json.dumps(RULE))
    token = run("draft", json.dumps(RULE))["token"]
    rid = run("activate", token)["id"]
    assert run("list")["items"][0]["id"] == rid
    for command in ("pause", "reactivate", "undo"):
        assert run(command, str(rid))["id"] == rid
    assert run("history")["items"][0]["event"] == "undo"
