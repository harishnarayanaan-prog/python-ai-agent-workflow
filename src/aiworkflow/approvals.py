"""Human approval gates persisted in SQLite with timeout -> deny semantics."""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal

ApprovalStatus = Literal["pending", "approved", "denied", "timed_out"]


@dataclass(frozen=True, slots=True)
class ApprovalRecord:
    run_id: str
    node_id: str
    reason: str
    status: ApprovalStatus
    decided_by: str | None
    created_at: str
    expires_at: str
    decided_at: str | None


class ApprovalStore:
    """SQLite-backed approval gate state."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        if str(db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS approvals (
                run_id TEXT NOT NULL,
                node_id TEXT NOT NULL,
                reason TEXT NOT NULL,
                status TEXT NOT NULL,
                decided_by TEXT,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                decided_at TEXT,
                PRIMARY KEY (run_id, node_id)
            )
            """
        )
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    def request_approval(
        self,
        run_id: str,
        node_id: str,
        reason: str,
        timeout_s: float = 300.0,
        now: datetime | None = None,
    ) -> ApprovalRecord:
        ts = now or datetime.now(UTC)
        exp = ts + timedelta(seconds=timeout_s)
        self._conn.execute(
            """
            INSERT INTO approvals (run_id, node_id, reason, status, decided_by, created_at, expires_at, decided_at)
            VALUES (?, ?, ?, 'pending', NULL, ?, ?, NULL)
            ON CONFLICT(run_id, node_id) DO NOTHING
            """,
            (run_id, node_id, reason, ts.isoformat(), exp.isoformat()),
        )
        self._conn.commit()
        rec = self.get_approval(run_id, node_id, now=ts)
        assert rec is not None
        return rec

    def get_approval(
        self, run_id: str, node_id: str, now: datetime | None = None
    ) -> ApprovalRecord | None:
        row = self._conn.execute(
            "SELECT * FROM approvals WHERE run_id = ? AND node_id = ?", (run_id, node_id)
        ).fetchone()
        if row is None:
            return None
        status: ApprovalStatus = row["status"]
        ts = now or datetime.now(UTC)
        if status == "pending" and ts > datetime.fromisoformat(row["expires_at"]):
            status = "timed_out"
            self._conn.execute(
                "UPDATE approvals SET status = 'timed_out', decided_at = ? WHERE run_id = ? AND node_id = ?",
                (ts.isoformat(), run_id, node_id),
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT * FROM approvals WHERE run_id = ? AND node_id = ?", (run_id, node_id)
            ).fetchone()
        return ApprovalRecord(
            run_id=row["run_id"],
            node_id=row["node_id"],
            reason=row["reason"],
            status=row["status"],
            decided_by=row["decided_by"],
            created_at=row["created_at"],
            expires_at=row["expires_at"],
            decided_at=row["decided_at"],
        )

    def decide(
        self,
        run_id: str,
        node_id: str,
        approved: bool,
        decided_by: str = "operator",
        now: datetime | None = None,
    ) -> ApprovalRecord | None:
        existing = self.get_approval(run_id, node_id, now=now)
        if existing is None or existing.status != "pending":
            return existing
        ts = now or datetime.now(UTC)
        new_status: ApprovalStatus = "approved" if approved else "denied"
        self._conn.execute(
            "UPDATE approvals SET status = ?, decided_by = ?, decided_at = ? WHERE run_id = ? AND node_id = ?",
            (new_status, decided_by, ts.isoformat(), run_id, node_id),
        )
        self._conn.commit()
        return self.get_approval(run_id, node_id, now=ts)
