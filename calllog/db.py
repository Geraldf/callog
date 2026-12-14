"""SQLite-Speicher für Anrufe."""

from __future__ import annotations

import re
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

from .sip import CallerInfo, normalize_number

SCHEMA = """
CREATE TABLE IF NOT EXISTS calls (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    call_id           TEXT NOT NULL,
    started_at        TEXT NOT NULL,          -- ISO-8601 UTC
    ended_at          TEXT,
    account           TEXT,
    called_number     TEXT,
    caller_number     TEXT,                   -- NULL = unterdrückt
    caller_name       TEXT,
    caller_uri        TEXT,
    asserted_identity TEXT,
    status            TEXT NOT NULL DEFAULT 'ringing',
    end_reason        TEXT
);
CREATE INDEX IF NOT EXISTS idx_calls_started ON calls(started_at);
CREATE INDEX IF NOT EXISTS idx_calls_caller  ON calls(caller_number);
"""

STATUSES = {
    "ringing": "klingelt",
    "missed": "verpasst",
    "answered_elsewhere": "angenommen",
    "declined": "abgelehnt",
    "unknown": "unbekannt",
}


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class CallStore:
    def __init__(self, path: str | Path):
        path = Path(path)
        if str(path) != ":memory:":
            path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self.conn = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.executescript(SCHEMA)

    def close(self) -> None:
        self.conn.close()

    def mark_stale(self) -> int:
        """Beim Start: Anrufe, die beim letzten Beenden noch klingelten, auf 'unknown' setzen."""
        with self._lock:
            cur = self.conn.execute(
                "UPDATE calls SET status='unknown', ended_at=COALESCE(ended_at, started_at), "
                "end_reason='Dienst wurde neu gestartet' WHERE status='ringing'")
            return cur.rowcount

    # ---- Schreibzugriffe aus dem SIP-Teil
    def call_started(self, *, call_id: str, account: str, called_number: str | None,
                     caller: CallerInfo, started_at: str | None = None) -> int:
        with self._lock:
            cur = self.conn.execute(
                "INSERT INTO calls (call_id, started_at, account, called_number, caller_number, "
                "caller_name, caller_uri, asserted_identity) VALUES (?,?,?,?,?,?,?,?)",
                (call_id, started_at or utcnow(), account, called_number, caller.number,
                 caller.name, caller.uri, caller.asserted))
            return int(cur.lastrowid)

    def call_ended(self, row_id: int, status: str, detail: str | None, ended_at: str | None = None) -> None:
        with self._lock:
            self.conn.execute("UPDATE calls SET status=?, end_reason=?, ended_at=? WHERE id=?",
                              (status, detail, ended_at or utcnow(), row_id))

    # ---- Lesezugriffe für das Portal
    def query(self, *, start_utc: str | None = None, end_utc: str | None = None, q: str | None = None,
              status: str | None = None, line: str | None = None, limit: int = 5000) -> list[dict]:
        where, args = [], []
        if start_utc:
            where.append("started_at >= ?")
            args.append(start_utc)
        if end_utc:
            where.append("started_at < ?")
            args.append(end_utc)
        if status == "anonymous":
            where.append("caller_number IS NULL")
        elif status:
            where.append("status = ?")
            args.append(status)
        if line:
            where.append("called_number = ?")
            args.append(line)
        if q:
            q = q.strip()
            if re.fullmatch(r"[\d\s+\-/()]+", q):
                where.append("caller_number LIKE ?")
                args.append(f"%{normalize_number(q)}%")
            else:
                where.append("(caller_name LIKE ? OR caller_number LIKE ? OR caller_uri LIKE ?)")
                args += [f"%{q}%"] * 3
        sql = "SELECT * FROM calls"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY started_at DESC, id DESC LIMIT ?"
        args.append(limit)
        with self._lock:
            return [dict(r) for r in self.conn.execute(sql, args).fetchall()]

    def lines(self) -> list[str]:
        with self._lock:
            return [r[0] for r in self.conn.execute(
                "SELECT DISTINCT called_number FROM calls WHERE called_number IS NOT NULL ORDER BY 1")]

    def caller_counts(self, numbers: list[str]) -> dict[str, int]:
        if not numbers:
            return {}
        marks = ",".join("?" * len(numbers))
        with self._lock:
            rows = self.conn.execute(
                f"SELECT caller_number, COUNT(*) FROM calls WHERE caller_number IN ({marks}) "
                "GROUP BY caller_number", numbers).fetchall()
        return {r[0]: r[1] for r in rows}
