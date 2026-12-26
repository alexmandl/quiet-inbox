"""Local SQLite store. The database file is created with 0600 permissions."""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from .files import ensure_private_dir

SPAM_CATEGORY = "moved-to-spam"

SCHEMA = """
CREATE TABLE IF NOT EXISTS messages (
    id TEXT PRIMARY KEY,
    thread_id TEXT NOT NULL DEFAULT '',
    received_at REAL NOT NULL DEFAULT 0,
    from_addr TEXT NOT NULL DEFAULT '',
    from_name TEXT NOT NULL DEFAULT '',
    subject TEXT NOT NULL DEFAULT '',
    snippet TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL DEFAULT 'review',
    label TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT '',
    confidence REAL NOT NULL DEFAULT 0,
    archived INTEGER NOT NULL DEFAULT 0,
    suspicious INTEGER NOT NULL DEFAULT 0,
    phishing_reasons TEXT NOT NULL DEFAULT '[]',
    body_text TEXT NOT NULL DEFAULT '',
    body_html TEXT NOT NULL DEFAULT '',
    unsubscribe_url TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL DEFAULT 0,
    always_highlighted INTEGER NOT NULL DEFAULT 0,
    auth_ok INTEGER NOT NULL DEFAULT 0,
    safe_auth INTEGER NOT NULL DEFAULT 0,
    payment_alert INTEGER NOT NULL DEFAULT 0,
    chat_rule_id INTEGER,
    reply_to_domains TEXT
);
CREATE INDEX IF NOT EXISTS idx_messages_received ON messages(received_at);
CREATE TABLE IF NOT EXISTS corrections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    message_id TEXT NOT NULL,
    sender TEXT NOT NULL,
    subject TEXT NOT NULL,
    predicted TEXT NOT NULL,
    corrected TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_corrections_sender ON corrections(sender);
CREATE TABLE IF NOT EXISTS spam_senders (
    from_addr TEXT PRIMARY KEY,
    message_id TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS pending_warnings (
    message_id TEXT PRIMARY KEY,
    claimed_at REAL NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS dismissals (
    message_id TEXT PRIMARY KEY,
    remembered_sender TEXT NOT NULL DEFAULT '',
    phishing_reasons TEXT NOT NULL DEFAULT '[]',
    reply_to_domains TEXT
);
CREATE INDEX IF NOT EXISTS idx_dismissals_sender ON dismissals(remembered_sender);
CREATE TABLE IF NOT EXISTS chat_rules (
    id INTEGER PRIMARY KEY,
    rule_json TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('active', 'paused', 'undone')),
    active_since REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS chat_drafts (
    token TEXT PRIMARY KEY,
    rule_json TEXT NOT NULL,
    revision INTEGER NOT NULL,
    expires_at REAL NOT NULL,
    consumed INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS chat_history (
    id INTEGER PRIMARY KEY,
    rule_id INTEGER,
    event TEXT NOT NULL,
    rule_json TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_chat_history_rule ON chat_history(rule_id, id);
CREATE INDEX IF NOT EXISTS idx_chat_history_time ON chat_history(created_at);
CREATE TRIGGER IF NOT EXISTS chat_no_update BEFORE UPDATE ON chat_history
BEGIN SELECT RAISE(ABORT, 'history is append only'); END;
CREATE TRIGGER IF NOT EXISTS chat_no_delete BEFORE DELETE ON chat_history
BEGIN SELECT RAISE(ABORT, 'history is append only'); END;
CREATE TRIGGER IF NOT EXISTS chat_no_replace BEFORE INSERT ON chat_history
WHEN EXISTS (SELECT 1 FROM chat_history WHERE id = NEW.id)
BEGIN SELECT RAISE(ABORT, 'history is append only'); END;
CREATE TABLE IF NOT EXISTS kv (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""

_READ_MESSAGES = (
    "SELECT messages.*, dismissals.message_id IS NOT NULL AS dismissed FROM messages "
    "LEFT JOIN dismissals ON dismissals.message_id = messages.id "
)

MESSAGE_COLUMNS = (
    "id", "thread_id", "received_at", "from_addr", "from_name", "subject", "snippet", "category",
    "label", "source", "confidence", "archived", "suspicious", "phishing_reasons", "body_text",
    "body_html", "unsubscribe_url", "created_at", "auth_ok", "safe_auth", "payment_alert",
    "always_highlighted", "chat_rule_id", "reply_to_domains",
)


def _string_list(raw: Optional[str]) -> Optional[List[str]]:
    if raw is None:
        return None
    try:
        values = json.loads(raw)
    except (TypeError, ValueError, RecursionError):
        return None
    if isinstance(values, list) and all(isinstance(v, str) and v.strip() for v in values):
        return values
    return None


class Store:
    def __init__(self, path, clock=time.time):
        self.path = Path(path)
        self._clock = clock
        ensure_private_dir(self.path.parent)
        try:
            fd = os.open(str(self.path), os.O_CREAT | os.O_RDWR | os.O_EXCL, 0o600)
            os.close(fd)
        except FileExistsError:
            pass
        os.chmod(self.path, 0o600)
        # One connection shared by the viewer threads, guarded by a lock.
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(str(self.path), check_same_thread=False, timeout=30)
        self.conn.row_factory = sqlite3.Row
        with self._lock:
            self.conn.execute("PRAGMA secure_delete = ON")  # cleared text is overwritten on disk
            self.conn.executescript(SCHEMA)
            self._migrate()
            self.conn.commit()

    def _migrate(self) -> None:
        """Additive migrations for databases created by older versions."""
        if "claimed_at" not in {r["name"] for r in self.conn.execute("PRAGMA table_info(pending_warnings)")}:
            self.conn.execute("ALTER TABLE pending_warnings ADD COLUMN claimed_at REAL NOT NULL DEFAULT 0")
        cols = {r["name"] for r in self.conn.execute("PRAGMA table_info(messages)")}
        # NULL means unknown. Only triage can establish a known empty list.
        if "reply_to_domains" not in cols:
            self.conn.execute("ALTER TABLE messages ADD COLUMN reply_to_domains TEXT")
        if "always_highlighted" not in cols:
            self.conn.execute("ALTER TABLE messages ADD COLUMN always_highlighted INTEGER NOT NULL DEFAULT 0")
        if "chat_rule_id" not in cols:
            self.conn.execute("ALTER TABLE messages ADD COLUMN chat_rule_id INTEGER")
        if "payment_alert" not in cols:
            self.conn.execute("ALTER TABLE messages ADD COLUMN payment_alert INTEGER NOT NULL DEFAULT 0")
        if "safe_auth" not in cols:
            self.conn.execute("ALTER TABLE messages ADD COLUMN safe_auth INTEGER NOT NULL DEFAULT 0")
        if "auth_ok" not in cols:
            # 1 = trusted DMARC pass and a single From header; old rows stay 0 (unconfirmed)
            self.conn.execute("ALTER TABLE messages ADD COLUMN auth_ok INTEGER NOT NULL DEFAULT 0")

        # Resolve conflicting sender preferences from older databases.
        self.conn.execute("UPDATE dismissals SET remembered_sender = '' "
                          "WHERE remembered_sender IN (SELECT from_addr FROM spam_senders)")

        dismissal_cols = {r["name"] for r in self.conn.execute("PRAGMA table_info(dismissals)")}
        if "reply_to_domains" not in dismissal_cols:
            self.conn.execute("ALTER TABLE dismissals ADD COLUMN reply_to_domains TEXT")
        if "phishing_reasons" not in dismissal_cols:
            self.conn.execute("ALTER TABLE dismissals ADD COLUMN phishing_reasons TEXT NOT NULL DEFAULT '[]'")
            self.conn.execute("UPDATE dismissals SET phishing_reasons = COALESCE("
                              "(SELECT phishing_reasons FROM messages WHERE id = dismissals.message_id), '[]')")

    def _exec(self, sql: str, params=(), *, commit: bool = False, many: bool = False):
        with self._lock:
            cur = self.conn.execute(sql, params)
            rows = cur.fetchall() if many else cur.fetchone()
            if commit:
                self.conn.commit()
            return rows

    @contextmanager
    def chat_transaction(self, *, write=False):
        """Keep preview, revision checks and changes consistent across viewer and CLI."""
        with self._lock, self.conn:
            self.conn.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield self.conn

    def close(self) -> None:
        with self._lock:
            self.conn.close()

    # messages
    def has_message(self, message_id: str) -> bool:
        row = self._exec("SELECT 1 FROM messages WHERE id = ?", (message_id,))
        return row is not None

    def save_message(self, record: Dict[str, Any]) -> None:
        data = {k: record[k] for k in MESSAGE_COLUMNS if k in record}
        if "id" not in data:
            raise ValueError("record needs an id")
        for key in ("phishing_reasons", "reply_to_domains"):
            if isinstance(data.get(key), list):
                data[key] = json.dumps(data[key])
        data.setdefault("created_at", self._clock())
        cols = list(data)
        sql = "INSERT OR REPLACE INTO messages (%s) VALUES (%s)" % (", ".join(cols), ", ".join("?" for _ in cols))
        self._exec(sql, [data[c] for c in cols], commit=True)

    def get_message(self, message_id: str) -> Optional[Dict[str, Any]]:
        row = self._exec(_READ_MESSAGES + "WHERE id = ?", (message_id,))
        return self._row(row) if row else None

    def recent_messages(self, since: float = 0.0, limit: int = 500) -> List[Dict[str, Any]]:
        rows = self._exec(
            _READ_MESSAGES + "WHERE received_at >= ? ORDER BY received_at DESC LIMIT ?",
            (since, limit), many=True
        )
        return [self._row(r) for r in rows]

    def prune_bodies(self, older_than: float) -> int:
        """Clear body text, body HTML and snippet of messages received before older_than."""
        with self._lock:
            cur = self.conn.execute(
                "UPDATE messages SET body_text = '', body_html = '', snippet = '' "
                "WHERE received_at < ? AND (body_text != '' OR body_html != '' OR snippet != '')",
                (older_than,))
            self.conn.commit()
            return max(cur.rowcount, 0)

    def update_message(self, message_id: str, **changes: Any) -> bool:
        bad = set(changes) - set(MESSAGE_COLUMNS) - {"id"}
        if bad or "id" in changes:
            raise ValueError("unknown or read only columns: %s" % sorted(bad | ({"id"} & set(changes))))
        if not changes:
            return False
        cols = list(changes)
        sql = "UPDATE messages SET %s WHERE id = ?" % ", ".join("%s = ?" % c for c in cols)
        with self._lock, self.conn:
            return self.conn.execute(sql, [changes[c] for c in cols] + [message_id]).rowcount == 1

    @contextmanager
    def reserve_warning(self, message_id: str):
        """Claim one message across connections without holding SQLite open during Gmail I/O."""
        with self._lock, self.conn:
            self.conn.execute("BEGIN IMMEDIATE")
            now = self._clock()
            claimed = self.conn.execute(
                "INSERT INTO pending_warnings(message_id, claimed_at) VALUES (?, ?) "
                "ON CONFLICT(message_id) DO UPDATE SET claimed_at = excluded.claimed_at "
                "WHERE pending_warnings.claimed_at < ?", (message_id, now, now - 600)
            ).rowcount == 1
        try:
            yield claimed
        finally:
            if claimed:
                # A slow caller must not release a newer reservation.
                self._exec("DELETE FROM pending_warnings WHERE message_id = ? AND claimed_at = ?",
                           (message_id, now), commit=True)

    def mark_spam(self, message_id: str, sender: str, remember: bool) -> bool:
        """Finalize a Gmail move only while the same warning is still active."""
        with self._lock, self.conn:
            cur = self.conn.execute(
                "UPDATE messages SET category = ?, label = '', source = 'user', archived = 1, "
                "body_text = '', body_html = '', snippet = '', reply_to_domains = NULL "
                "WHERE id = ? AND from_addr = ? AND (NOT ? OR auth_ok) "
                "AND category = 'suspicious' AND suspicious AND archived = 0 "
                "AND NOT EXISTS (SELECT 1 FROM dismissals WHERE message_id = messages.id)",
                (SPAM_CATEGORY, message_id, sender, remember))
            if cur.rowcount != 1:
                return False
            if remember:
                self._add_spam_sender(sender, message_id)
            return True

    def dismiss(self, message_id: str, sender: str, remember: bool) -> bool:
        # Recheck the row and snapshot the address, reasons and Reply-To domains in the same statement.
        with self._lock, self.conn:
            cur = self.conn.execute(
                "INSERT OR IGNORE INTO dismissals (message_id, remembered_sender, phishing_reasons, reply_to_domains) "
                "SELECT id, CASE WHEN ? AND auth_ok AND lower(from_addr) NOT IN "
                "(SELECT from_addr FROM spam_senders) THEN lower(from_addr) ELSE '' END, phishing_reasons, reply_to_domains "
                "FROM messages WHERE id = ? AND from_addr = ? AND suspicious "
                "AND category = 'suspicious' AND archived = 0",
                (remember, message_id, sender))
            return cur.rowcount == 1

    def is_dismissed_sender(self, sender: str) -> bool:
        address = sender.lower().strip()
        return bool(address and self._exec("SELECT 1 FROM dismissals WHERE remembered_sender = ?", (address,)))

    def dismissed_reasons(self, sender: str, *, reply_to_domains: Optional[Set[str]] = None) -> List[Set[str]]:
        """Return remembered reason sets, optionally requiring an exact Reply-To domain match."""
        address = sender.lower().strip()
        if not address:
            return []
        rows = self._exec("SELECT phishing_reasons, reply_to_domains FROM dismissals "
                          "WHERE remembered_sender = ?", (address,), many=True)
        result = []
        for row in rows:
            if reply_to_domains is not None:
                domains = _string_list(row["reply_to_domains"])
                if domains is None or set(domains) != reply_to_domains:
                    continue
            reasons = _string_list(row["phishing_reasons"])
            if reasons:
                result.append(set(reasons))
        return result

    def dismissed_senders(self) -> List[str]:
        rows = self._exec("SELECT DISTINCT remembered_sender FROM dismissals "
                          "WHERE remembered_sender != '' ORDER BY remembered_sender", many=True)
        return [row["remembered_sender"] for row in rows]

    def remove_dismissed_sender(self, sender: str) -> bool:
        with self._lock, self.conn:
            return self._clear_exemption(sender.lower().strip())

    def _clear_exemption(self, address: str) -> bool:
        cur = self.conn.execute("UPDATE dismissals SET remembered_sender = '', reply_to_domains = NULL "
                                "WHERE remembered_sender = ? AND remembered_sender != ''", (address,))
        return cur.rowcount > 0

    @staticmethod
    def _row(row: sqlite3.Row) -> Dict[str, Any]:
        data = dict(row)
        try:
            data["phishing_reasons"] = json.loads(data.get("phishing_reasons") or "[]")
        except ValueError:
            data["phishing_reasons"] = []
        data["reply_to_domains"] = _string_list(data.get("reply_to_domains"))
        return data

    # corrections
    def add_correction(self, message_id: str, sender: str, subject: str, predicted: str, corrected: str) -> None:
        self._exec(
            "INSERT INTO corrections (message_id, sender, subject, predicted, corrected, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (message_id, sender.lower(), subject, predicted, corrected, self._clock()),
            commit=True,
        )

    def corrections(self, limit: int = 50) -> List[Dict[str, Any]]:
        rows = self._exec("SELECT * FROM corrections ORDER BY id DESC LIMIT ?", (limit,), many=True)
        return [dict(r) for r in rows]

    def corrections_for_sender(self, sender: str) -> Dict[str, int]:
        rows = self._exec(
            "SELECT corrected, COUNT(*) AS n FROM corrections WHERE sender = ? GROUP BY corrected",
            (sender.lower(),),
            many=True,
        )
        return {r["corrected"]: r["n"] for r in rows}

    # senders confirmed as spam with the "Yes, it's spam" button
    def add_spam_sender(self, sender: str, message_id: str = "") -> None:
        with self._lock, self.conn:
            self._add_spam_sender(sender, message_id)

    def _add_spam_sender(self, sender: str, message_id: str) -> None:
        address = sender.lower().strip()
        self.conn.execute("INSERT OR REPLACE INTO spam_senders (from_addr, message_id, created_at) "
                          "VALUES (?, ?, ?)", (address, message_id, self._clock()))
        self._clear_exemption(address)

    def is_spam_sender(self, sender: str) -> bool:
        return self._exec("SELECT 1 FROM spam_senders WHERE from_addr = ?", (sender.lower().strip(),)) is not None

    def remove_spam_sender(self, sender: str) -> bool:
        with self._lock:
            cur = self.conn.execute("DELETE FROM spam_senders WHERE from_addr = ?", (sender.lower().strip(),))
            self.conn.commit()
            return cur.rowcount > 0

    def spam_senders(self) -> List[Dict[str, Any]]:
        rows = self._exec("SELECT * FROM spam_senders ORDER BY created_at DESC", (), many=True)
        return [dict(r) for r in rows]

    # key value
    def get(self, key: str, default: Optional[str] = None) -> Optional[str]:
        row = self._exec("SELECT value FROM kv WHERE key = ?", (key,))
        return row["value"] if row else default

    def set(self, key: str, value: str) -> None:
        self._exec("INSERT OR REPLACE INTO kv (key, value) VALUES (?, ?)", (key, value), commit=True)
