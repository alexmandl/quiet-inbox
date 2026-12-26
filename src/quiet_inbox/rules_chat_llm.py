"""Turn one owner request into a proposal without giving the model mailbox access."""
from __future__ import annotations

import re
import threading
import time

from .classifier import OllamaClient
from .config import DEFAULT_CATEGORIES
from .rules_chat import FIELDS, parse_json, preview, validate_rule

SYSTEM = """Suggest one local email sorting rule. Return JSON only. Use proposal with a rule,
question for missing details, or refusal for unsafe requests. Never claim a rule is active.
Use only literal match values supplied by the owner. Never invent an address or expand a sender
to a domain. Never archive, delete, mark read, hide warnings or weaken security.
For example, 'Highlight news@example.com' becomes
{"status":"proposal","rule":{"match":{"from":"news@example.com"},"action":{"highlight":true}}}.
Use mode all or any. Any exception prevents a match. Optional until is a local date YYYY-MM-DD."""
_GENERATING = threading.Lock()


def _object(properties, *required):
    return {"type": "object", "properties": properties, "required": list(required), "additionalProperties": False}


_MATCH = _object({key: {"type": "string", "maxLength": 200} for key in FIELDS})
_ACTION = _object({"category": {"enum": DEFAULT_CATEGORIES}, "highlight": {"enum": [True]},
                   "keep_inbox": {"enum": [True]}})
_RULE = _object({"match": _MATCH, "except": _MATCH, "action": _ACTION, "mode": {"enum": ["all", "any"]},
                 "until": {"type": "string"}}, "match", "action")
SCHEMA = {"oneOf": [
    _object({"status": {"enum": ["proposal"]}, "rule": _RULE}, "status", "rule"),
    _object({"status": {"enum": ["question", "refusal"]}, "message": {"type": "string", "maxLength": 500}},
            "status", "message"),
]}


def converse(store, cfg, request):
    if not cfg.rules_chat.enabled or not cfg.llm.enabled:
        raise ValueError("Local rules chat is disabled.")
    if not isinstance(request, str) or not request.strip() or len(request) > 1000:
        raise ValueError("Describe the rule in 1 to 1000 characters.")
    if request.strip().lower().rstrip(".!") in ("yes", "ok", "activate", "confirm"):
        return {"status": "question", "message": "Use Activate on a reviewed draft."}
    options = cfg.llm
    client = OllamaClient(options.base_url, options.model, options.timeout_seconds, keep_alive=options.keep_alive,
                          chat_model=options.chat_model, chat_timeout_seconds=options.chat_timeout_seconds)
    if not _GENERATING.acquire(blocking=False):
        raise ValueError("Another request is running. Try again shortly.")
    try:
        reply = parse_json(client.chat(SYSTEM, request, format=SCHEMA))
    except Exception:
        raise ValueError("No valid response from the local model.") from None
    finally:
        _GENERATING.release()
    if not isinstance(reply, dict):
        raise ValueError("Invalid model reply.")
    status = reply.get("status")
    if status in ("question", "refusal") and set(reply) == {"status", "message"}:
        message = reply["message"]
        if isinstance(message, str) and message.strip() and len(message) <= 500 and message.isprintable():
            return reply
    if status != "proposal" or set(reply) != {"status", "rule"}:
        raise ValueError("Invalid model reply.")
    rule = validate_rule(cfg, reply["rule"], time.time())
    for block in (rule["match"], rule["except"]):
        for key, value in block.items():
            start = r"(?<![\w.+@%-])" if key in ("from", "from_domain") else ""
            if not re.search(start + re.escape(value) + r"(?![\w@-]|\.\w)", request.lower()):
                return {"status": "question", "message": "Include the exact sender or matching text in your request."}
    if not cfg.rules_chat.enabled:
        raise ValueError("Rules chat is disabled.")
    return dict(status=status, **preview(store, cfg, rule, draft=True))
