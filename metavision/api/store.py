"""Persistencia de escaneos en SQLite."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid
from typing import Any

from ..models import ScanResult

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id          TEXT PRIMARY KEY,
    target      TEXT NOT NULL,
    status      TEXT NOT NULL,
    profile     TEXT NOT NULL,
    created_at  REAL NOT NULL,
    started_at  REAL,
    finished_at REAL,
    options     TEXT NOT NULL,
    summary     TEXT,
    result      TEXT,
    error       TEXT
);
CREATE INDEX IF NOT EXISTS idx_scans_created ON scans(created_at DESC);

CREATE TABLE IF NOT EXISTS finding_states (
    scan_id     TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'open',
    note        TEXT,
    updated_at  REAL NOT NULL,
    PRIMARY KEY (scan_id, fingerprint)
);
"""

TRIAGE_STATUSES = ("open", "confirmed", "false_positive", "fixed", "accepted")


class ScanStore:
    def __init__(self, path: str = "metavision.db") -> None:
        self.path = str(path)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False, timeout=30)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(_SCHEMA)
            self._conn.commit()

    # ----------------------------------------------------------------- CRUD
    def create(
        self, target: str, profile: str, options: dict[str, Any]
    ) -> str:
        scan_id = uuid.uuid4().hex[:12]
        now = time.time()
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO scans (id, target, status, profile, created_at, options) "
                "VALUES (?, ?, 'queued', ?, ?, ?)",
                (scan_id, target, profile, now, json.dumps(options, ensure_ascii=False)),
            )
        return scan_id

    def set_running(self, scan_id: str) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE scans SET status='running', started_at=? WHERE id=?",
                (time.time(), scan_id),
            )

    def set_result(self, result: ScanResult) -> None:
        payload = result.to_dict()
        summary = payload["summary"]
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE scans SET status='finished', finished_at=?, summary=?, result=? "
                "WHERE id=?",
                (
                    result.finished_at or time.time(),
                    json.dumps(summary, ensure_ascii=False),
                    json.dumps(payload, ensure_ascii=False),
                    result.scan_id,
                ),
            )

    def set_error(self, scan_id: str, error: str) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE scans SET status='failed', finished_at=?, error=? WHERE id=?",
                (time.time(), error[:4000], scan_id),
            )

    def set_cancelled(self, scan_id: str) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE scans SET status='cancelled', finished_at=? WHERE id=?",
                (time.time(), scan_id),
            )

    def get(self, scan_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM scans WHERE id=?", (scan_id,)
            ).fetchone()
        return self._to_dict(row) if row else None

    def list(self, limit: int = 50, offset: int = 0) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, target, status, profile, created_at, started_at, "
                "finished_at, summary, error FROM scans "
                "ORDER BY created_at DESC LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
        return [self._to_dict(row, include_result=False) for row in rows]

    def delete(self, scan_id: str) -> bool:
        with self._lock, self._conn:
            cursor = self._conn.execute("DELETE FROM scans WHERE id=?", (scan_id,))
        return cursor.rowcount > 0

    def summary_counts(self) -> dict[str, int]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT status, COUNT(*) AS n FROM scans GROUP BY status"
            ).fetchall()
        return {row["status"]: row["n"] for row in rows}

    # ------------------------------------------------------------- triaje
    def set_finding_state(
        self, scan_id: str, fingerprint: str, status: str, note: str | None = None
    ) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO finding_states (scan_id, fingerprint, status, note, updated_at) "
                "VALUES (?, ?, ?, ?, ?) "
                "ON CONFLICT(scan_id, fingerprint) DO UPDATE SET "
                "status=excluded.status, note=excluded.note, updated_at=excluded.updated_at",
                (scan_id, fingerprint, status, note, time.time()),
            )

    def get_finding_states(self, scan_id: str) -> dict[str, dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT fingerprint, status, note, updated_at FROM finding_states "
                "WHERE scan_id=?",
                (scan_id,),
            ).fetchall()
        return {
            row["fingerprint"]: {
                "status": row["status"],
                "note": row["note"],
                "updated_at": row["updated_at"],
            }
            for row in rows
        }

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # -------------------------------------------------------------- helpers
    def _to_dict(self, row: sqlite3.Row, *, include_result: bool = True) -> dict[str, Any]:
        keys = set(row.keys())
        item: dict[str, Any] = {
            "id": row["id"],
            "target": row["target"],
            "status": row["status"],
            "profile": row["profile"],
            "created_at": row["created_at"],
            "started_at": row["started_at"],
            "finished_at": row["finished_at"],
            "options": json.loads(row["options"]) if "options" in keys and row["options"] else {},
            "summary": json.loads(row["summary"]) if "summary" in keys and row["summary"] else None,
            "error": row["error"],
        }
        if include_result:
            item["result"] = (
                json.loads(row["result"]) if "result" in keys and row["result"] else None
            )
        return item
