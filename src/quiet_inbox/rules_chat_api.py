"""Commands shared by the local viewer and CLI."""
from __future__ import annotations

import time

from . import rules_chat, rules_chat_llm

COMMANDS = {"chat": "request", "draft": "rule", "preview": "rule", "activate": "token",
            "pause": "id", "reactivate": "id", "undo": "id", "senders": "query", "affected": "id"}


def run(store, cfg, command, data):
    if not cfg.rules_chat.enabled:
        raise ValueError("Rules chat is disabled.")
    if command in ("list", "history") and data == {}:
        return {"items": rules_chat.listing(store, history=command == "history")}
    if command not in COMMANDS or not isinstance(data, dict) or set(data) != {COMMANDS[command]}:
        raise ValueError("Invalid request.")
    value = data[COMMANDS[command]]
    if command == "chat":
        return rules_chat_llm.converse(store, cfg, value)
    if command in ("draft", "preview"):
        return rules_chat.preview(store, cfg, value, draft=command == "draft")
    if command == "senders":
        if not isinstance(value, str) or not value.isprintable() or not 2 <= len(value.strip()) <= 100:
            raise ValueError("Enter at least two characters.")
        with store.chat_transaction() as db:
            rows = db.execute("""SELECT from_addr FROM messages WHERE received_at >= ? AND from_addr != ''
                                 AND instr(lower(from_addr || ' ' || from_name), ?) > 0
                                 GROUP BY from_addr ORDER BY max(received_at) DESC LIMIT 5""",
                              (time.time() - 90 * 86400, value.strip().lower()))
            return {"items": [r[0] for r in rows]}
    if command == "affected":
        if type(value) is not int or not 0 < value < 2**63:
            raise ValueError("Invalid rule number.")
        with store.chat_transaction() as db:
            rows = db.execute("SELECT id FROM messages WHERE chat_rule_id=? ORDER BY received_at DESC LIMIT 50",
                              (value,))
            return {"items": [r[0] for r in rows]}
    return rules_chat.change(store, cfg, command, value)
