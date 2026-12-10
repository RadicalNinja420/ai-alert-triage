"""Append-only, hash-chained JSONL audit trail.

One JSON object per line: every triage run, analyst decision and review sign-off. Each
record carries the SHA-256 of the previous record, so editing, reordering or deleting a
line breaks the chain and ``verify`` reports exactly where. It is tamper-*evident*, not
tamper-proof: someone with write access can rewrite the whole file, so ship it to
write-once storage (or a SIEM) if that matters.
"""

from __future__ import annotations

import hashlib
import json
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


def _digest(record: dict[str, Any]) -> str:
    body = {k: v for k, v in record.items() if k != "hash"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


_LOCKS: dict[Path, threading.Lock] = {}
_LOCKS_GUARD = threading.Lock()


def _lock_for(path: Path) -> threading.Lock:
    with _LOCKS_GUARD:
        return _LOCKS.setdefault(path.resolve(), threading.Lock())


def _last_record(path: Path) -> dict[str, Any] | None:
    """Read only the last non-empty line, seeking from the end (cheap on large logs)."""
    if not path.exists() or path.stat().st_size == 0:
        return None
    with path.open("rb") as f:
        f.seek(0, 2)
        pos, buf = f.tell(), b""
        while pos > 0:
            step = min(4096, pos)
            pos -= step
            f.seek(pos)
            buf = f.read(step) + buf
            lines = [ln for ln in buf.splitlines() if ln.strip()]
            if len(lines) >= 2 or (pos == 0 and lines):
                return json.loads(lines[-1])
    return None


class AuditLog:
    """Appends records to one audit file. Safe to create several for the same path:
    every append re-reads the last record, so the chain links to what was really written
    last (also when the CLI and the server write to the same file one after the other)."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def append(self, event: str, data: dict[str, Any]) -> dict[str, Any]:
        with _lock_for(self.path):
            last = _last_record(self.path)
            record: dict[str, Any] = {
                "seq": int(last["seq"]) + 1 if last else 0,
                "ts": datetime.now(UTC).isoformat(),
                "event": event,
                **data,
                "prev_hash": str(last["hash"]) if last else GENESIS,
            }
            record["hash"] = _digest(record)
            self.path.parent.mkdir(parents=True, exist_ok=True)
            line = json.dumps(record, ensure_ascii=False, separators=(",", ":"))
            with self.path.open("a", encoding="utf-8", newline="\n") as f:
                f.write(line + "\n")
            return record


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    records: int
    problem: str | None = None


def verify(path: Path) -> VerifyResult:
    """Walk the chain and report the first broken link, if any."""
    if not path.exists():
        return VerifyResult(True, 0)
    prev, count = GENESIS, 0
    with path.open(encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except ValueError:
                return VerifyResult(False, count, f"line {lineno}: not valid JSON")
            if record.get("seq") != count:
                return VerifyResult(
                    False, count, f"line {lineno}: expected seq {count}, found {record.get('seq')}"
                )
            if record.get("prev_hash") != prev:
                return VerifyResult(
                    False,
                    count,
                    f"line {lineno}: chain broken (a record before it was changed or removed)",
                )
            if _digest(record) != record.get("hash"):
                return VerifyResult(False, count, f"line {lineno}: record was modified")
            prev, count = record["hash"], count + 1
    return VerifyResult(True, count)
