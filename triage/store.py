"""SQLite persistence: enrichment cache, API usage counters, run log and approval audit log."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from triage.audit import AuditLog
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
-- Analyst sign-off that a run was reviewed: the only way an alert becomes "closed".
CREATE TABLE IF NOT EXISTS reviews (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id       TEXT NOT NULL REFERENCES runs (run_id),
    alert_id     TEXT NOT NULL,
    analyst      TEXT NOT NULL,
    note         TEXT NOT NULL DEFAULT '',
    reviewed_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_reviews_run ON reviews (run_id);
-- Alert inbox for the web app: bundled samples plus alerts an analyst pastes in.
CREATE TABLE IF NOT EXISTS alerts (
    alert_id     TEXT PRIMARY KEY,
    source       TEXT NOT NULL CHECK (source IN ('sample', 'pasted')),
    received_at  TEXT NOT NULL,
    alert_json   TEXT NOT NULL
);
"""


def _today() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%d")


class Store:
    """Thin, thread-safe wrapper around one SQLite file (Streamlit uses threads)."""

    def __init__(self, path: Path, audit_path: Path | None = None) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        # Hash-chained JSONL trail of runs, decisions and reviews (see triage/audit.py).
        self.audit = AuditLog(audit_path or path.parent / "audit.jsonl")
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
        self.audit.append(
            "run",
            {
                "run_id": report.run_id,
                "alert_id": report.alert_id,
                "alert_sha256": report.alert_sha256,
                "model": report.model,
                "model_digest": report.model_digest,
                "prompt_version": report.prompt_version,
                "enrichment_mode": report.enrichment_mode,
                "enrichment_status": report.enrichment_status,
                "seed": report.seed,
                "mock_mode": report.mock_mode,
                "verdict": report.verdict,
                "severity": report.severity,
                "confidence": report.confidence,
                "rationale": report.rationale,
                "escalation_reasons": report.escalation_reasons,
                "needs_human_review": report.needs_human_review,
                "lookups_by_code": sum(1 for r in report.trace if r.by == "pipeline"),
                "tool_calls_by_model": sum(1 for r in report.trace if r.by == "model"),
                "latency_seconds": report.duration_seconds,
            },
        )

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

    def list_runs(self, limit: int = 20, alert_id: str | None = None) -> list[dict[str, Any]]:
        query = (
            "SELECT run_id, alert_id, created_at, model, mock_mode, verdict, severity, "
            "needs_review FROM runs"
        )
        params: tuple[Any, ...] = ()
        if alert_id is not None:
            query += " WHERE alert_id = ?"
            params = (alert_id,)
        with self._lock:
            rows = self._conn.execute(
                query + " ORDER BY created_at DESC LIMIT ?", (*params, limit)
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
        self.audit.append(
            "decision",
            {
                "run_id": decision.run_id,
                "alert_id": decision.alert_id,
                "action_index": decision.action_index,
                "action": decision.action.action,
                "target": decision.action.target,
                "decision": decision.decision,
                "analyst": decision.analyst,
                "note": decision.note,
            },
        )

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

    # ----------------------------------------------------------------- reviews

    def record_review(self, run_id: str, alert_id: str, analyst: str, note: str = "") -> dict:
        """Append an analyst sign-off for a run (append-only, like the decision log)."""
        review = {
            "run_id": run_id,
            "alert_id": alert_id,
            "analyst": analyst,
            "note": note,
            "reviewed_at": datetime.now(UTC).isoformat(),
        }
        with self._lock:
            self._conn.execute(
                "INSERT INTO reviews (run_id, alert_id, analyst, note, reviewed_at) "
                "VALUES (:run_id, :alert_id, :analyst, :note, :reviewed_at)",
                review,
            )
            self._conn.commit()
        self.audit.append("review", {k: v for k, v in review.items() if k != "reviewed_at"})
        return review

    def get_review(self, run_id: str) -> dict | None:
        """The latest sign-off for a run, if any."""
        with self._lock:
            row = self._conn.execute(
                "SELECT run_id, alert_id, analyst, note, reviewed_at FROM reviews "
                "WHERE run_id = ? ORDER BY id DESC LIMIT 1",
                (run_id,),
            ).fetchone()
        if row is None:
            return None
        keys = ("run_id", "alert_id", "analyst", "note", "reviewed_at")
        return dict(zip(keys, row, strict=True))

    # ------------------------------------------------------------------ alerts

    def add_alert(self, alert: dict[str, Any], source: str, replace: bool = False) -> bool:
        """Add an alert to the inbox. Returns False if the ID exists and ``replace`` is off."""
        verb = "INSERT OR REPLACE" if replace else "INSERT OR IGNORE"
        with self._lock:
            cur = self._conn.execute(
                f"{verb} INTO alerts (alert_id, source, received_at, alert_json) "
                "VALUES (?, ?, ?, ?)",
                (
                    alert["alert_id"],
                    source,
                    datetime.now(UTC).isoformat(),
                    json.dumps(alert, ensure_ascii=False),
                ),
            )
            self._conn.commit()
        return cur.rowcount > 0

    def get_alert(self, alert_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT source, received_at, alert_json FROM alerts WHERE alert_id = ?",
                (alert_id,),
            ).fetchone()
        if row is None:
            return None
        return {"source": row[0], "received_at": row[1], "alert": json.loads(row[2])}

    def list_alerts(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT alert_id, source, received_at, alert_json FROM alerts"
            ).fetchall()
        return [
            {"alert_id": r[0], "source": r[1], "received_at": r[2], "alert": json.loads(r[3])}
            for r in rows
        ]
