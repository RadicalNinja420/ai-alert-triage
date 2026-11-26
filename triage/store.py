"""SQLite persistence: enrichment cache, API usage counters, run log and approval audit log."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from triage.schemas import ApprovalDecision, RecommendedAction, TriageReport

SCHEMA = """
CREATE TABLE IF NOT EXISTS enrichment_cache (
    key         TEXT PRIMARY KEY,
    value_json  TEXT NOT NULL,
    created_at  REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS api_usage (
    provider    TEXT NOT NULL,
    day         TEXT NOT NULL,
    count       INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (provider, day)
);
CREATE TABLE IF NOT EXISTS runs (
    run_id         TEXT PRIMARY KEY,
    alert_id       TEXT NOT NULL,
    created_at     TEXT NOT NULL,
    model          TEXT NOT NULL,
    mock_mode      INTEGER NOT NULL,
    verdict        TEXT NOT NULL,
    severity       TEXT NOT NULL,
    needs_review   INTEGER NOT NULL,
    alert_json     TEXT NOT NULL,
    messages_json  TEXT NOT NULL,
    report_json    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_runs_alert ON runs (alert_id);
-- Append-only audit log of analyst decisions. Rows are never updated or deleted;
-- the latest row per (run_id, action_index) is the current decision.
CREATE TABLE IF NOT EXISTS approvals (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id         TEXT NOT NULL REFERENCES runs (run_id),
    alert_id       TEXT NOT NULL,
    action_index   INTEGER NOT NULL,
    action_json    TEXT NOT NULL,
    decision       TEXT NOT NULL CHECK (decision IN ('approved', 'rejected')),
    note           TEXT NOT NULL DEFAULT '',
    analyst        TEXT NOT NULL,
    decided_at     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_approvals_run ON approvals (run_id, action_index);
"""


def _today() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%d")


class Store:
    """Thin, thread-safe wrapper around one SQLite file (Streamlit uses threads)."""

    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.executescript(SCHEMA)
        self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ------------------------------------------------------------------- cache

    def cache_get(self, key: str, max_age_seconds: float, now: float | None = None) -> str | None:
        now = time.time() if now is None else now
        with self._lock:
            row = self._conn.execute(
                "SELECT value_json, created_at FROM enrichment_cache WHERE key = ?", (key,)
            ).fetchone()
        if row is None or now - row[1] > max_age_seconds:
            return None
        return row[0]

    def cache_set(self, key: str, value_json: str, now: float | None = None) -> None:
        now = time.time() if now is None else now
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO enrichment_cache (key, value_json, created_at) "
                "VALUES (?, ?, ?)",
                (key, value_json, now),
            )
            self._conn.commit()

    # ------------------------------------------------------------------- usage

    def usage_count(self, provider: str, day: str | None = None) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT count FROM api_usage WHERE provider = ? AND day = ?",
                (provider, day or _today()),
            ).fetchone()
        return int(row[0]) if row else 0

    def usage_increment(self, provider: str, day: str | None = None) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO api_usage (provider, day, count) VALUES (?, ?, 1) "
                "ON CONFLICT(provider, day) DO UPDATE SET count = count + 1",
                (provider, day or _today()),
            )
            self._conn.commit()

    # -------------------------------------------------------------------- runs

    def save_run(
        self, report: TriageReport, alert: dict[str, Any], messages: list[dict[str, Any]]
    ) -> None:
        """Log a full run (alert, conversation incl. tool calls, report) for replay."""
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO runs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    report.run_id,
                    report.alert_id,
                    report.created_at.isoformat(),
                    report.model,
                    int(report.mock_mode),
                    report.verdict,
                    report.severity,
                    int(report.needs_human_review),
                    json.dumps(alert, ensure_ascii=False),
                    json.dumps(messages, ensure_ascii=False, default=str),
                    report.model_dump_json(),
                ),
            )
            self._conn.commit()

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        """Load a logged run. ``run_id`` may be a unique prefix."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT alert_json, messages_json, report_json FROM runs WHERE run_id LIKE ?",
                (run_id.replace("%", "") + "%",),
            ).fetchmany(2)
        if len(rows) != 1:
            return None
        alert_json, messages_json, report_json = rows[0]
        return {
            "alert": json.loads(alert_json),
            "messages": json.loads(messages_json),
            "report": TriageReport.model_validate_json(report_json),
        }

    def list_runs(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT run_id, alert_id, created_at, model, mock_mode, verdict, severity, "
                "needs_review FROM runs ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        keys = (
            "run_id",
            "alert_id",
            "created_at",
            "model",
            "mock_mode",
            "verdict",
            "severity",
            "needs_review",
        )
        return [dict(zip(keys, row, strict=True)) for row in rows]

    # --------------------------------------------------------------- approvals

    def record_decision(self, decision: ApprovalDecision) -> None:
        """Append an analyst decision. Nothing is executed: this is a record only.

        The action must match the one the agent proposed in that logged run, so the
        audit log cannot hold decisions about actions that were never proposed.
        """
        run = self.get_run(decision.run_id)
        if run is None or run["report"].run_id != decision.run_id:
            raise ValueError(f"Unknown run {decision.run_id!r}.")
        actions = run["report"].recommended_actions
        if (
            decision.action_index >= len(actions)
            or actions[decision.action_index] != decision.action
        ):
            raise ValueError("That action was not proposed in this run.")
        with self._lock:
            self._conn.execute(
                "INSERT INTO approvals (run_id, alert_id, action_index, action_json, decision, "
                "note, analyst, decided_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    decision.run_id,
                    decision.alert_id,
                    decision.action_index,
                    decision.action.model_dump_json(),
                    decision.decision,
                    decision.note,
                    decision.analyst,
                    decision.decided_at.isoformat(),
                ),
            )
            self._conn.commit()

    def current_decisions(self, run_id: str) -> dict[int, ApprovalDecision]:
        """Latest decision per action index for one run."""
        return {d.action_index: d for d in self.audit_log(run_id=run_id, newest_first=False)}

    def audit_log(
        self, run_id: str | None = None, limit: int = 200, newest_first: bool = True
    ) -> list[ApprovalDecision]:
        query = (
            "SELECT run_id, alert_id, action_index, action_json, decision, note, analyst, "
            "decided_at FROM approvals"
        )
        params: tuple[Any, ...] = ()
        if run_id:
            query += " WHERE run_id = ?"
            params = (run_id,)
        query += f" ORDER BY id {'DESC' if newest_first else 'ASC'} LIMIT ?"
        with self._lock:
            rows = self._conn.execute(query, (*params, limit)).fetchall()
        return [
            ApprovalDecision(
                run_id=r[0],
                alert_id=r[1],
                action_index=r[2],
                action=RecommendedAction.model_validate_json(r[3]),
                decision=r[4],
                note=r[5],
                analyst=r[6],
                decided_at=datetime.fromisoformat(r[7]),
            )
            for r in rows
        ]
