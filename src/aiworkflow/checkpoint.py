"""SQLite checkpointing, crash recovery, and idempotent side-effect keys."""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from aiworkflow.state import RunState


def _utcnow() -> str:
    return datetime.now(UTC).isoformat()


class CheckpointStore:
    """Persists RunState snapshots after every step and idempotency records for tool calls."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        if str(db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS runs (
                run_id TEXT PRIMARY KEY,
                workflow_name TEXT NOT NULL,
                workflow_yaml TEXT NOT NULL,
                status TEXT NOT NULL,
                current_node TEXT NOT NULL,
                step_index INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS snapshots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id TEXT NOT NULL,
                step_index INTEGER NOT NULL,
                state_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_snapshots_run_step
                ON snapshots(run_id, step_index DESC);
            CREATE TABLE IF NOT EXISTS idempotency (
                idempotency_key TEXT PRIMARY KEY,
                run_id TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                result_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            """
        )
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    def save_snapshot(self, state: RunState, workflow_yaml: str = "") -> None:
        now = _utcnow()
        state_json = state.model_dump_json()
        self._conn.execute(
            """
            INSERT INTO runs (
                run_id, workflow_name, workflow_yaml, status, current_node,
                step_index, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(run_id) DO UPDATE SET
                status = excluded.status,
                current_node = excluded.current_node,
                step_index = excluded.step_index,
                updated_at = excluded.updated_at
            """,
            (
                state.run_id,
                state.workflow_name,
                workflow_yaml,
                state.status,
                state.current_node,
                state.step_index,
                now,
                now,
            ),
        )
        self._conn.execute(
            "INSERT INTO snapshots (run_id, step_index, state_json, created_at) VALUES (?, ?, ?, ?)",
            (state.run_id, state.step_index, state_json, now),
        )
        self._conn.commit()

    def load_latest_snapshot(self, run_id: str) -> tuple[RunState, str] | None:
        run_row = self._conn.execute(
            "SELECT workflow_yaml FROM runs WHERE run_id = ?", (run_id,)
        ).fetchone()
        snap_row = self._conn.execute(
            "SELECT state_json FROM snapshots WHERE run_id = ? ORDER BY id DESC LIMIT 1",
            (run_id,),
        ).fetchone()
        if run_row is None or snap_row is None:
            return None
        return RunState.model_validate_json(snap_row["state_json"]), run_row["workflow_yaml"]

    def list_runs(self) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT run_id, workflow_name, status, current_node, step_index, created_at, updated_at "
            "FROM runs ORDER BY updated_at DESC"
        ).fetchall()
        return [dict(r) for r in rows]

    def get_idempotent_result(self, key: str) -> Any | None:
        row = self._conn.execute(
            "SELECT result_json FROM idempotency WHERE idempotency_key = ?", (key,)
        ).fetchone()
        if row is None:
            return None
        return json.loads(row["result_json"])

    def record_idempotent_result(self, key: str, run_id: str, tool_name: str, result: Any) -> None:
        self._conn.execute(
            """
            INSERT OR IGNORE INTO idempotency (idempotency_key, run_id, tool_name, result_json, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (key, run_id, tool_name, json.dumps(result, default=str), _utcnow()),
        )
        self._conn.commit()
