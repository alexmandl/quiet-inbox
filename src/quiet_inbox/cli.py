"""Command line interface: quiet-inbox <command>."""
from __future__ import annotations

import argparse
import json
import os

import yaml
import secrets
import sqlite3
import sys
import time
from pathlib import Path
from typing import List, Optional

from . import __version__, feedback, oauth, spam
from .classifier import Classifier, OllamaClient
from .config import Config, ConfigError, load_config
from .digest import item_from_record, render_digest, write_digest
from .files import tighten_permissions, write_private_text
from . import net
from .gmail import EndpointNotAllowed, GmailClient, SendBlocked, SendPolicy, SpamBlocked, SpamPolicy
from . import rules_chat, rules_chat_api
from .pipeline import triage
from .rules import RuleEngine, RuleError
from .store import Store
from .unsubscribe import one_click_unsubscribe


def _gmail(cfg: Config) -> GmailClient:
    client = oauth.load_client_config(cfg.resolve(cfg.paths.credentials))
    tokens = oauth.TokenManager(client, cfg.resolve(cfg.paths.token))
    policy = SendPolicy(enabled=cfg.send.enabled, allowed_recipients=list(cfg.send.allowed_recipients),
                        max_per_run=cfg.send.max_per_run)
    spam_policy = SpamPolicy(enabled=cfg.spam.enabled, label_prefix=cfg.gmail.label_prefix)
    return GmailClient(tokens.access_token, send_policy=policy, spam_policy=spam_policy)


def _viewer_url(cfg: Config) -> str:
    host = cfg.server.host
    return "http://%s:%d" % ("[%s]" % host if ":" in host else host, cfg.server.port)


def _store(cfg: Config) -> Store:
    return Store(cfg.resolve(cfg.paths.database))


def _server_token(cfg: Config) -> str:
    env = os.environ.get("QUIET_INBOX_SERVER_TOKEN", "")
    if env:
        return env
    path = cfg.resolve(cfg.server.token_file)
    if path.exists():
        tighten_permissions(path)
        token = path.read_text(encoding="utf-8").strip()
        if token:
            return token
    token = secrets.token_urlsafe(32)
    write_private_text(path, token + "\n")
    return token


class GmailActions:
    def __init__(self, gmail: GmailClient, store: Store, cfg: Optional[Config] = None):
        self.gmail = gmail
        self.store = store
        self.cfg = cfg

    def archive(self, message_id: str) -> str:
        self.gmail.archive(message_id)
        self.store.update_message(message_id, archived=1)
        return "archived"

    def mark_read(self, message_id: str) -> str:
        self.gmail.mark_read(message_id)
        return "marked read"

    def mark_spam(self, message_id: str) -> str:
        if self.cfg is None:
            raise spam.SpamRefused("the spam button needs the loaded config")
        return spam.mark_spam(self.gmail, self.store, self.cfg, message_id)

    def mark_not_suspicious(self, message_id: str) -> str:
        if self.cfg is None:
            raise spam.SpamRefused("missing configuration")
        return spam.mark_not_suspicious(self.gmail, self.store, self.cfg, message_id)

    def unsubscribe(self, message_id: str) -> str:
        record = self.store.get_message(message_id) or {}
        if record.get("suspicious"):
            raise ValueError("refusing to unsubscribe from suspected phishing")
        url = record.get("unsubscribe_url")
        if not url:
            raise ValueError("no one click unsubscribe link")
        one_click_unsubscribe(url)
        self.store.update_message(message_id, unsubscribe_url="")
        return "unsubscribed"


def cmd_check(cfg: Config, args) -> int:
    rules = RuleEngine.from_file(cfg.resolve(cfg.paths.rules))
    print("config ok: %d rules, auto_archive=%s, llm=%s (%s), send=%s, remote images=%s, spam button=%s"
          % (len(rules.rules), cfg.triage.auto_archive, cfg.llm.enabled, cfg.llm.model, cfg.send.enabled,
             cfg.digest.allow_remote_images, cfg.spam.enabled))
    return 0


def cmd_auth(cfg: Config, args) -> int:
    client = oauth.load_client_config(cfg.resolve(cfg.paths.credentials))
    scopes = [oauth.SCOPE_MODIFY] + ([oauth.SCOPE_SEND] if cfg.send.enabled else [])
    oauth.run_local_flow(client, scopes, cfg.resolve(cfg.paths.token), open_browser=not args.no_browser)
    print("authorization saved")
    return 0


def cmd_triage(cfg: Config, args) -> int:
    rules = RuleEngine.from_file(cfg.resolve(cfg.paths.rules))
    classifier = None
    if cfg.llm.enabled:
        llm = OllamaClient(cfg.llm.base_url, cfg.llm.model, cfg.llm.timeout_seconds,
                           keep_alive=cfg.llm.keep_alive)
        classifier = Classifier(llm, cfg.llm.categories, cfg.llm.max_body_chars)
    store = _store(cfg)
    try:
        s = triage(cfg, _gmail(cfg), store, rules, classifier, dry_run=args.dry_run)
    finally:
        store.close()
    print("fetched=%d processed=%d archived=%d suspicious=%d spam=%d deferred=%d skipped=%d pruned=%d %s"
          % (s.fetched, s.processed, s.archived, s.suspicious, s.spam, s.deferred, s.skipped, s.pruned,
             dict(sorted(s.by_category.items()))))
    return 0


def cmd_learn(cfg: Config, args) -> int:
    store = _store(cfg)
    try:
        since = time.time() - 14 * 86400
        n = feedback.sync_corrections(_gmail(cfg), store, cfg.gmail.label_prefix, since=since)
    finally:
        store.close()
    print("corrections learned: %d" % n)
    return 0


def cmd_digest(cfg: Config, args) -> int:
    store = _store(cfg)
    try:
        since = time.time() - cfg.digest.lookback_hours * 3600
        items = [item_from_record(r) for r in store.recent_messages(since=since)]
    finally:
        store.close()
    viewer = _viewer_url(cfg)
    items = [i for i in items if i.category != spam.SPAM_CATEGORY]
    markup = render_digest(items, title=cfg.digest.title, category_order=cfg.llm.categories, viewer_base=viewer,
                           suspicious_details=cfg.digest.suspicious_details, timezone=cfg.digest.timezone)
    out = cfg.resolve(cfg.digest.output_dir) / ("digest-%s.html" % time.strftime("%Y-%m-%d-%H%M"))
    write_digest(out, markup)
    print("digest written: %s (%d messages)" % (out.name, len(items)))
    if args.send:
        if not cfg.send.enabled or not cfg.send.allowed_recipients:
            print("sending is disabled; set send.enabled and send.allowed_recipients", file=sys.stderr)
            return 2
        _gmail(cfg).send_html(cfg.send.allowed_recipients[0], cfg.digest.title, markup)
        print("digest sent")
    return 0


def cmd_serve(cfg: Config, args) -> int:
    from .server import ServerOptions, make_server

    token = _server_token(cfg)
    store = _store(cfg)
    opts = ServerOptions(cfg.server.host, cfg.server.port, token, cfg.digest.allow_remote_images,
                         allow_spam=cfg.spam.enabled, spam_learning=cfg.spam.learn_senders,
                         dismissal_learning=cfg.phishing.learn_dismissed_senders,
                         digest_dir=cfg.resolve(cfg.digest.output_dir), config=cfg)
    server = make_server(opts, store, GmailActions(_gmail(cfg), store, cfg))
    print("viewer on %s (sign in with the token in %s)" % (_viewer_url(cfg), cfg.server.token_file))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        store.close()
    return 0


def cmd_spam_senders(cfg: Config, args) -> int:
    store = _store(cfg)
    try:
        if args.forget:
            print("forgotten" if store.remove_spam_sender(args.forget) else "not in the list")
        else:
            for row in store.spam_senders():
                print(row["from_addr"])
    finally:
        store.close()
    return 0


def cmd_dismissed_senders(cfg: Config, args) -> int:
    store = _store(cfg)
    try:
        if args.forget:
            print("forgotten" if store.remove_dismissed_sender(args.forget) else "not in the list")
        else:
            for sender in store.dismissed_senders():
                print(sender)
    finally:
        store.close()
    return 0


def cmd_rules_chat(cfg: Config, args) -> int:
    if not cfg.rules_chat.enabled:
        raise ValueError("Enable rules_chat.enabled in your configuration first.")
    key = rules_chat_api.COMMANDS.get(args.operation)
    data = {}
    if key:
        value = args.value
        if key == "rule":
            value = rules_chat.parse_json(value)
        data[key] = value
    store = _store(cfg)
    try:
        print(json.dumps(rules_chat_api.run(store, cfg, args.operation, data), indent=2))
    finally:
        store.close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="quiet-inbox", description="Local, privacy first Gmail triage.")
    p.add_argument("--config", default="config.yaml", help="path to config.yaml")
    p.add_argument("--version", action="version", version="quiet-inbox " + __version__)
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("check", help="validate config and rules")
    a = sub.add_parser("auth", help="authorize Gmail access (OAuth, loopback)")
    a.add_argument("--no-browser", action="store_true")
    t = sub.add_parser("triage", help="classify and label new mail")
    t.add_argument("--dry-run", action="store_true", help="classify only, change nothing in Gmail")
    sub.add_parser("learn", help="learn from labels you corrected in Gmail")
    d = sub.add_parser("digest", help="write the HTML digest")
    d.add_argument("--send", action="store_true", help="also email it (needs send.enabled)")
    sub.add_parser("serve", help="run the local viewer on 127.0.0.1")
    s = sub.add_parser("spam-senders", help="list senders confirmed as spam, or forget one")
    s.add_argument("--forget", metavar="ADDRESS", help="stop sending this sender straight to Spam")
    d = sub.add_parser("dismissed-senders", help="list remembered warning exemptions, or forget one")
    d.add_argument("--forget", metavar="ADDRESS", help="restore warnings for this sender")
    chat = sub.add_parser("rules-chat", help="preview and manage local rules")
    operations = chat.add_subparsers(dest="operation", required=True)
    for name in ("list", "history"):
        operations.add_parser(name)
    for name, key in rules_chat_api.COMMANDS.items():
        arg = operations.add_parser(name)
        arg.add_argument("value", metavar="RULE_JSON" if key == "rule" else key.upper(),
                         type=int if key == "id" else str)
    return p


COMMANDS = {"check": cmd_check, "auth": cmd_auth, "triage": cmd_triage, "learn": cmd_learn,
            "digest": cmd_digest, "serve": cmd_serve, "spam-senders": cmd_spam_senders,
            "dismissed-senders": cmd_dismissed_senders, "rules-chat": cmd_rules_chat}


def main(argv: Optional[List[str]] = None) -> int:
    os.umask(0o077)  # every file quiet-inbox creates is private to the user
    args = build_parser().parse_args(argv)
    try:
        cfg = load_config(args.config)
        return COMMANDS[args.command](cfg, args)
    except (ConfigError, RuleError, oauth.OAuthError, SendBlocked, SpamBlocked, EndpointNotAllowed,
            ValueError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2
    except sqlite3.Error as exc:
        print("error: local database problem: %s" % type(exc).__name__, file=sys.stderr)
        return 2
    except net.HttpError as exc:
        print("error: Gmail API answered HTTP %d" % exc.status, file=sys.stderr)
        return 2
    except net.RedirectBlockedError:
        print("error: a server answered with a redirect, which quiet-inbox refuses to follow", file=sys.stderr)
        return 2
    except yaml.YAMLError:
        print("error: a YAML file could not be parsed", file=sys.stderr)
        return 2
    except OSError as exc:  # network down, timeouts, TLS, file problems
        print("error: %s" % type(exc).__name__, file=sys.stderr)
        return 2
