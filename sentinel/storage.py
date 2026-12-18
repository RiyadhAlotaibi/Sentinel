# Sentinel - AI-assisted threat detection
# Copyright (c) 2026 Riyadh Alotaibi (https://github.com/RiyadhAlotaibi)
# Licensed under the MIT License. See LICENSE in the project root.

"""SQLite storage for events and alerts."""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sentinel.models import Alert, Event

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    source TEXT NOT NULL,
    action TEXT NOT NULL,
    host TEXT,
    src_ip TEXT,
    user TEXT,
    status INTEGER,
    path TEXT,
    user_agent TEXT,
    raw TEXT,
    extra TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_ip ON events(src_ip);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint TEXT UNIQUE NOT NULL,
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    severity_rank INTEGER NOT NULL,
    description TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    src_ip TEXT,
    user TEXT,
    count INTEGER,
    mitre TEXT,
    evidence TEXT,
    detector TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity_rank);
"""


class Store:
    def __init__(self, path: str | Path = "sentinel.db") -> None:
        self.path = str(path)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(SCHEMA)

    def close(self) -> None:
        self._conn.close()

    def add_events(self, events: list[Event]) -> int:
        rows = [
            (e.timestamp.isoformat(), e.source, e.action, e.host, e.src_ip, e.user, e.status,
             e.path, e.user_agent, e.raw, json.dumps(e.extra, default=str))
            for e in events
        ]
        with self._lock, self._conn:
            self._conn.executemany(
                "INSERT INTO events (ts, source, action, host, src_ip, user, status, path, user_agent, raw, extra) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                rows,
            )
        return len(rows)

    def add_alerts(self, alerts: list[Alert]) -> list[Alert]:
        """Store alerts and return only the ones that were not already known."""
        created = datetime.now(timezone.utc).isoformat()
        new_alerts = []
        with self._lock, self._conn:
            for a in alerts:
                cursor = self._conn.execute(
                    "INSERT OR IGNORE INTO alerts (fingerprint, rule_id, title, severity, severity_rank, description, "
                    "first_seen, last_seen, src_ip, user, count, mitre, evidence, detector, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (a.fingerprint, a.rule_id, a.title, a.severity.value, a.severity.rank, a.description,
                     a.first_seen.isoformat(), a.last_seen.isoformat(), a.src_ip, a.user, a.count,
                     a.mitre, json.dumps(a.evidence), a.detector, created),
                )
                if cursor.rowcount:
                    new_alerts.append(a)
        return new_alerts

    def _query(self, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(row) for row in self._conn.execute(sql, params).fetchall()]

    def list_alerts(self, severity: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        sql = "SELECT * FROM alerts"
        params: tuple[Any, ...] = ()
        if severity:
            sql += " WHERE severity = ?"
            params = (severity,)
        sql += " ORDER BY severity_rank DESC, first_seen DESC LIMIT ?"
        rows = self._query(sql, (*params, limit))
        for row in rows:
            row["evidence"] = json.loads(row["evidence"] or "[]")
        return rows

    def get_alert(self, alert_id: int) -> dict[str, Any] | None:
        rows = self._query("SELECT * FROM alerts WHERE id = ?", (alert_id,))
        if not rows:
            return None
        rows[0]["evidence"] = json.loads(rows[0]["evidence"] or "[]")
        return rows[0]

    def list_events(self, source: str | None = None, src_ip: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        clauses, params = [], []
        if source:
            clauses.append("source = ?")
            params.append(source)
        if src_ip:
            clauses.append("src_ip = ?")
            params.append(src_ip)
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self._query(f"SELECT * FROM events{where} ORDER BY ts DESC LIMIT ?", (*params, limit))
        for row in rows:
            row["extra"] = json.loads(row["extra"] or "{}")
        return rows

    def stats(self) -> dict[str, Any]:
        severity = {row["severity"]: row["n"] for row in self._query("SELECT severity, COUNT(*) AS n FROM alerts GROUP BY severity")}
        return {
            "events": self._query("SELECT COUNT(*) AS n FROM events")[0]["n"],
            "alerts": sum(severity.values()),
            "by_severity": {level: severity.get(level, 0) for level in ("critical", "high", "medium", "low")},
            "by_rule": self._query("SELECT title, COUNT(*) AS n FROM alerts GROUP BY title ORDER BY n DESC LIMIT 10"),
            "by_source": self._query("SELECT source, COUNT(*) AS n FROM events GROUP BY source ORDER BY n DESC"),
            "top_ips": self._query(
                "SELECT src_ip, COUNT(*) AS alerts, MAX(severity_rank) AS worst FROM alerts "
                "WHERE src_ip IS NOT NULL GROUP BY src_ip ORDER BY worst DESC, alerts DESC LIMIT 10"
            ),
            "timeline": self._query(
                "SELECT substr(first_seen, 1, 13) AS hour, COUNT(*) AS n FROM alerts GROUP BY hour ORDER BY hour"
            ),
        }
