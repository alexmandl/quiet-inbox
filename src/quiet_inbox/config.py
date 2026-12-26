"""Configuration with safe defaults, loaded from a YAML file."""
from __future__ import annotations

import math
import os
import re
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

DEFAULT_CATEGORIES = [
    "important",
    "personal",
    "finance",
    "newsletter",
    "promotion",
    "notification",
    "social",
    "review",
]


class ConfigError(ValueError):
    pass


@dataclass
class GmailSection:
    query: str = "in:inbox newer_than:2d"
    max_messages: int = 100
    label_prefix: str = "quiet-inbox"


@dataclass
class TriageSection:
    # Safe defaults: nothing leaves the inbox unless the user opts in.
    auto_archive: bool = False
    archive_min_confidence: float = 0.9
    archive_categories: List[str] = field(default_factory=lambda: ["newsletter", "promotion", "social", "notification"])
    # Model suggestions alone never archive: Gmail's own category must agree.
    require_gmail_category_corroboration: bool = True
    # Mail that fails SPF, DKIM or DMARC stays in the inbox, flagged.
    keep_suspicious_in_inbox: bool = True
    protect_verification_codes: bool = True
    always_highlight_senders: List[str] = field(default_factory=list)
    never_archive_senders: List[str] = field(default_factory=list)
    never_archive_domains: List[str] = field(default_factory=list)
    learned_min_corrections: int = 2
    # Rules, learned senders and the model only archive mail with a trusted DMARC pass.
    require_authentication_for_archive: bool = True
    # Message bodies are kept locally for the viewer and cleared after this many days.
    # Zero means bodies are never stored.
    body_retention_days: int = 14


@dataclass
class LlmSection:
    enabled: bool = True
    base_url: str = "http://127.0.0.1:11434"
    model: str = "llama3.2:3b"
    timeout_seconds: float = 60.0
    keep_alive: Optional[str] = None
    chat_model: Optional[str] = None
    chat_timeout_seconds: Optional[float] = None
    max_body_chars: int = 4000
    categories: List[str] = field(default_factory=lambda: list(DEFAULT_CATEGORIES))
    few_shot_examples: int = 8


@dataclass
class RulesChatSection:
    enabled: bool = False
    max_active_rules: int = 20
    max_changes_per_hour: int = 10
    draft_ttl_minutes: int = 30
    max_body_bytes: int = 16384
    protected_domains: List[str] = field(default_factory=list)
    protected_senders: List[str] = field(default_factory=list)


@dataclass
class HorizonSection:
    enabled: bool = False
    model_dir: str = ""
    log_file: str = "data/horizon.jsonl"
    timeout_seconds: float = 15.0
    queue_size: int = 16
    failure_limit: int = 3
    pause_seconds: float = 300.0


@dataclass
class PhishingSection:
    trusted_authserv_ids: List[str] = field(default_factory=lambda: ["mx.google.com"])
    protected_domains: List[str] = field(default_factory=list)
    threshold: int = 3
    payment_brands: Dict[str, List[str]] = field(default_factory=dict)
    billing_domains: List[str] = field(default_factory=list)
    payment_phrases: List[str] = field(default_factory=list)
    learn_dismissed_senders: bool = False


@dataclass
class DigestSection:
    output_dir: str = "data/digests"
    title: str = "Daily digest"
    lookback_hours: int = 24
    allow_remote_images: bool = False
    # List sender address, date, reasons and a Gmail link for each suspected phishing message.
    suspicious_details: bool = True
    # IANA name such as "Europe/Berlin" for dates in the digest. Empty means this machine's local time.
    timezone: str = ""


# Webmail providers and shared sending platforms: one address or domain there serves many unrelated
# senders, so a confirmed spam sender on one of them is never remembered.
DEFAULT_NEVER_LEARN_DOMAINS = [
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com", "icloud.com",
    "me.com", "aol.com", "proton.me", "protonmail.com", "gmx.com", "mail.com", "yandex.com",
    "google.com", "substack.com", "mailchimp.com", "mcsv.net", "sendgrid.net", "amazonses.com",
    "constantcontact.com", "hubspotemail.net", "mailgun.org", "docusign.net", "dropbox.com",
]


@dataclass
class SpamSection:
    # Off by default: quiet-inbox never moves mail to Spam unless you opt in.
    enabled: bool = False
    # After you confirm a sender as spam, later suspected phishing from it can go straight to Spam,
    # but only with a trusted DMARC pass and no strong phishing signal.
    learn_senders: bool = False
    never_learn_domains: List[str] = field(default_factory=lambda: list(DEFAULT_NEVER_LEARN_DOMAINS))


@dataclass
class ServerSection:
    host: str = "127.0.0.1"
    port: int = 8765
    token_file: str = "secrets/server-token"


@dataclass
class SendSection:
    enabled: bool = False
    allowed_recipients: List[str] = field(default_factory=list)
    max_per_run: int = 1


@dataclass
class PathsSection:
    credentials: str = "secrets/credentials.json"
    token: str = "secrets/token.json"
    database: str = "data/quiet-inbox.sqlite3"
    rules: str = "rules.yaml"


SECTIONS = {
    "gmail": GmailSection,
    "triage": TriageSection,
    "llm": LlmSection,
    "rules_chat": RulesChatSection,
    "horizon": HorizonSection,
    "phishing": PhishingSection,
    "digest": DigestSection,
    "spam": SpamSection,
    "server": ServerSection,
    "send": SendSection,
    "paths": PathsSection,
}


@dataclass
class Config:
    base_dir: Path = field(default_factory=Path.cwd)
    gmail: GmailSection = field(default_factory=GmailSection)
    triage: TriageSection = field(default_factory=TriageSection)
    horizon: HorizonSection = field(default_factory=HorizonSection)
    llm: LlmSection = field(default_factory=LlmSection)
    phishing: PhishingSection = field(default_factory=PhishingSection)
    digest: DigestSection = field(default_factory=DigestSection)
    spam: SpamSection = field(default_factory=SpamSection)
    server: ServerSection = field(default_factory=ServerSection)
    send: SendSection = field(default_factory=SendSection)
    paths: PathsSection = field(default_factory=PathsSection)
    rules_chat: RulesChatSection = field(default_factory=RulesChatSection)

    def resolve(self, value: str) -> Path:
        p = Path(os.path.expanduser(value))
        return p if p.is_absolute() else (self.base_dir / p)


def _check_type(section: str, name: str, default: Any, value: Any) -> Any:
    where = "%s.%s" % (section, name)
    if default is None and section == "llm":
        if value is None:
            return None
        default = 0.0 if name == "chat_timeout_seconds" else ""
    if isinstance(default, bool):
        if not isinstance(value, bool):
            raise ConfigError("%s must be true or false" % where)
        return value
    if isinstance(default, int):
        if isinstance(value, bool) or not isinstance(value, int):
            raise ConfigError("%s must be an integer" % where)
        return value
    if isinstance(default, float):
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ConfigError("%s must be a number" % where)
        return float(value)
    if isinstance(default, dict):
        if not isinstance(value, dict) or not all(
            isinstance(k, str) and k.strip() and isinstance(v, list) and v
            and all(isinstance(d, str) and d.strip(".") and "/" not in d
                    and not any(c.isspace() for c in d) for d in v) for k, v in value.items()
        ):
            raise ConfigError("%s must map brand names to lists of domains" % where)
        return {k: list(v) for k, v in value.items()}
    if isinstance(default, list):
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            raise ConfigError("%s must be a list of strings" % where)
        return list(value)
    if isinstance(default, str):
        if not isinstance(value, str):
            raise ConfigError("%s must be a string" % where)
        return value
    return value


def _build(name: str, cls, data: Any):
    if data is None:
        return cls()
    if not isinstance(data, dict):
        raise ConfigError("section %r must be a mapping" % name)
    instance = cls()
    known = {f.name for f in fields(cls)}
    unknown = set(data) - known
    if unknown:
        raise ConfigError("unknown keys in %r: %s" % (name, sorted(unknown)))
    for key, value in data.items():
        setattr(instance, key, _check_type(name, key, getattr(instance, key), value))
    return instance


def config_from_dict(data: Dict[str, Any], base_dir: Optional[Path] = None) -> Config:
    data = data or {}
    if not isinstance(data, dict):
        raise ConfigError("config must be a mapping")
    unknown = set(data) - set(SECTIONS)
    if unknown:
        raise ConfigError("unknown config sections: %s" % sorted(unknown))
    cfg = Config(base_dir=base_dir or Path.cwd())
    for name, cls in SECTIONS.items():
        setattr(cfg, name, _build(name, cls, data.get(name)))
    validate(cfg)
    return cfg


def validate(cfg: Config) -> None:
    for key, maximum in (("max_active_rules", 1000), ("max_changes_per_hour", 10000),
                         ("draft_ttl_minutes", 30), ("max_body_bytes", 16384)):
        if not 1 <= getattr(cfg.rules_chat, key) <= maximum:
            raise ConfigError("rules_chat.%s must be between 1 and %d" % (key, maximum))
    for key in ("chat_model", "keep_alive"):
        value = getattr(cfg.llm, key)
        if value is not None and not value.strip():
            raise ConfigError("llm.%s must not be blank" % key)
    timeout = cfg.llm.chat_timeout_seconds
    if timeout is not None and (not math.isfinite(timeout) or timeout <= 0):
        raise ConfigError("llm.chat_timeout_seconds must be finite and positive")
    for key, maximum in (("queue_size", 1024), ("failure_limit", 100), ("timeout_seconds", 300),
                         ("pause_seconds", 86400)):
        value = getattr(cfg.horizon, key)
        if not 0 < value <= maximum:
            raise ConfigError("horizon.%s must be positive and at most %d" % (key, maximum))
    patterns = [s.strip().lower() for s in cfg.triage.always_highlight_senders]
    domain_label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    chat = cfg.rules_chat
    chat.protected_domains = [d.strip().lower().rstrip(".") for d in chat.protected_domains]
    chat.protected_senders = [a.strip().lower() for a in chat.protected_senders]
    if any("@" in d for d in chat.protected_domains) or any(
            "@" not in a or a.startswith("@") for a in chat.protected_senders):
        raise ConfigError("rules_chat protections require exact domains and sender addresses")
    for pattern in patterns + chat.protected_senders + ["@" + d for d in chat.protected_domains]:
        local, _, domain = pattern.partition("@")
        if (not re.fullmatch(r"[a-z0-9.!#$%&'+/=?^_~-]*", local) or ".." in local
                or local.startswith(".") or local.endswith(".") or "." not in domain
                or not all(re.fullmatch(domain_label, part) for part in domain.split("."))):
            raise ConfigError("invalid protected sender or triage.always_highlight_senders pattern")
    cfg.triage.always_highlight_senders = patterns
    for label, value in (("triage.archive_min_confidence", cfg.triage.archive_min_confidence),
                         ("triage.body_retention_days", cfg.triage.body_retention_days),
                         ("llm.timeout_seconds", cfg.llm.timeout_seconds)):
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
            raise ConfigError("%s must be a finite number" % label)
    for label, value, low in (("llm.few_shot_examples", cfg.llm.few_shot_examples, 0),
                              ("triage.learned_min_corrections", cfg.triage.learned_min_corrections, 1),
                              ("send.max_per_run", cfg.send.max_per_run, 1)):
        if isinstance(value, bool) or not isinstance(value, int) or value < low:
            raise ConfigError("%s must be a whole number of at least %d" % (label, low))
    if cfg.triage.body_retention_days < 0:
        raise ConfigError("triage.body_retention_days must be zero or more")
    cfg.llm.categories = [str(c).strip().lower() for c in cfg.llm.categories]
    cfg.triage.archive_categories = [str(c).strip().lower() for c in cfg.triage.archive_categories]
    for label, value in (("gmail.max_messages", cfg.gmail.max_messages),
                         ("llm.timeout_seconds", cfg.llm.timeout_seconds),
                         ("llm.max_body_chars", cfg.llm.max_body_chars),
                         ("digest.lookback_hours", cfg.digest.lookback_hours),
                         ("phishing.threshold", cfg.phishing.threshold)):
        if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
            raise ConfigError("%s must be a positive number" % label)
    cfg.spam.never_learn_domains = [str(d).strip().lower().strip(".") for d in cfg.spam.never_learn_domains
                                    if str(d).strip().strip(".")]
    if cfg.digest.timezone.strip():
        try:
            from zoneinfo import ZoneInfo
            ZoneInfo(cfg.digest.timezone.strip())
        except Exception:
            raise ConfigError("digest.timezone must be an IANA time zone name such as Europe/Berlin") from None
    if not str(cfg.gmail.label_prefix or "").strip():
        raise ConfigError("gmail.label_prefix must not be empty")
    if not 0.0 <= cfg.triage.archive_min_confidence <= 1.0:
        raise ConfigError("triage.archive_min_confidence must be between 0 and 1")
    if "review" not in cfg.llm.categories:
        raise ConfigError("llm.categories must include 'review'")
    if not 1 <= cfg.server.port <= 65535:
        raise ConfigError("server.port is out of range")
    from .classifier import is_loopback_url
    from .server import is_loopback_host

    if not is_loopback_url(cfg.llm.base_url):
        raise ConfigError("llm.base_url must point to localhost so email never leaves this machine")
    if not is_loopback_host(cfg.server.host):
        raise ConfigError("server.host must be a loopback address such as 127.0.0.1")


def load_config(path) -> Config:
    p = Path(path)
    if not p.exists():
        raise ConfigError("config file not found: %s (copy config.example.yaml)" % p.name)
    try:
        data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        raise ConfigError("%s is not valid YAML: %s" % (p.name, str(exc).splitlines()[0])) from None
    return config_from_dict(data, base_dir=p.resolve().parent)
