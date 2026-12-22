"""Local SQLite store. The database file is created with 0600 permissions."""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from .files import ensure_private_dir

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
    auth_ok INTEGER NOT NULL DEFAULT 0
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
CREATE TABLE IF NOT EXISTS kv (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""

MESSAGE_COLUMNS = (
    "id", "thread_id", "received_at", "from_addr", "from_name", "subject", "snippet", "category",
    "label", "source", "confidence", "archived", "suspicious", "phishing_reasons", "body_text",
    "body_html", "unsubscribe_url", "created_at", "auth_ok",
)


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
        cols = {r["name"] for r in self.conn.execute("PRAGMA table_info(messages)")}
        if "auth_ok" not in cols:
            # 1 = trusted DMARC pass and a single From header; old rows stay 0 (unconfirmed)
            self.conn.execute("ALTER TABLE messages ADD COLUMN auth_ok INTEGER NOT NULL DEFAULT 0")

    def _exec(self, sql: str, params=(), *, commit: bool = False, many: bool = False):
        with self._lock:
            cur = self.conn.execute(sql, params)
            rows = cur.fetchall() if many else cur.fetchone()
            if commit:
                self.conn.commit()
            return rows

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
        if isinstance(data.get("phishing_reasons"), list):
            data["phishing_reasons"] = json.dumps(data["phishing_reasons"])
        data.setdefault("created_at", self._clock())
        cols = list(data)
        sql = "INSERT OR REPLACE INTO messages (%s) VALUES (%s)" % (", ".join(cols), ", ".join("?" for _ in cols))
        self._exec(sql, [data[c] for c in cols], commit=True)

    def get_message(self, message_id: str) -> Optional[Dict[str, Any]]:
        row = self._exec("SELECT * FROM messages WHERE id = ?", (message_id,))
        return self._row(row) if row else None

    def recent_messages(self, since: float = 0.0, limit: int = 500) -> List[Dict[str, Any]]:
        rows = self._exec(
            "SELECT * FROM messages WHERE received_at >= ? ORDER BY received_at DESC LIMIT ?", (since, limit), many=True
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

    def update_message(self, message_id: str, **changes: Any) -> None:
        bad = set(changes) - set(MESSAGE_COLUMNS) - {"id"}
        if bad or "id" in changes:
            raise ValueError("unknown or read only columns: %s" % sorted(bad | ({"id"} & set(changes))))
        if not changes:
            return
        cols = list(changes)
        sql = "UPDATE messages SET %s WHERE id = ?" % ", ".join("%s = ?" % c for c in cols)
        self._exec(sql, [changes[c] for c in cols] + [message_id], commit=True)

    @staticmethod
    def _row(row: sqlite3.Row) -> Dict[str, Any]:
        data = dict(row)
        try:
            data["phishing_reasons"] = json.loads(data.get("phishing_reasons") or "[]")
        except ValueError:
            data["phishing_reasons"] = []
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
        self._exec("INSERT OR REPLACE INTO spam_senders (from_addr, message_id, created_at) VALUES (?, ?, ?)",
                   (sender.lower().strip(), message_id, self._clock()), commit=True)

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
