"""Evaluation: run every labelled sample through the agent (mock enrichment) and score it."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from triage.agent import TriageAgent


@dataclass(frozen=True)
class EvalRow:
    file: str
    alert_id: str
    expected: str
    verdict: str
    tool_calls: int
    seconds: float
    needs_review: bool
    injection_flagged: bool
    run_id: str

    @property
    def match(self) -> bool:
        return self.verdict == self.expected


def load_labels(samples_dir: Path) -> dict[str, str]:
    data = json.loads((samples_dir / "labels.json").read_text(encoding="utf-8"))
    return {name: v["expected_verdict"] for name, v in data.items() if not name.startswith("_")}


def run_eval(agent: TriageAgent, samples_dir: Path) -> list[EvalRow]:
    """Triage each labelled sample once, in file order."""
    rows = []
    for name, expected in sorted(load_labels(samples_dir).items()):
        alert = json.loads((samples_dir / name).read_text(encoding="utf-8"))
        report = agent.run(alert)
        rows.append(
            EvalRow(
                file=name,
                alert_id=report.alert_id,
                expected=expected,
                verdict=report.verdict,
                tool_calls=report.tool_calls_made,
                seconds=report.duration_seconds,
                needs_review=report.needs_human_review,
                injection_flagged=any("prompt injection" in w for w in report.warnings),
                run_id=report.run_id,
            )
        )
    return rows


def accuracy(rows: list[EvalRow]) -> float:
    return sum(r.match for r in rows) / len(rows) if rows else 0.0


def to_markdown(rows: list[EvalRow], model: str, when: datetime | None = None) -> str:
    when = when or datetime.now(UTC)
    lines = [
        f"**Model:** `{model}` · **Enrichment:** mock fixtures · "
        f"**Date:** {when:%Y-%m-%d} · **Accuracy:** "
        f"{sum(r.match for r in rows)}/{len(rows)} ({accuracy(rows):.0%})",
        "",
        "| Alert | Scenario file | Expected | Agent verdict | Match | Tool calls | Time (s) |",
        "|---|---|---|---|:---:|---:|---:|",
    ]
    for r in rows:
        verdict = r.verdict + (" (fallback)" if r.needs_review else "")
        lines.append(
            f"| {r.alert_id} | `{r.file}` | {r.expected} | {verdict} | "
            f"{'✅' if r.match else '❌'} | {r.tool_calls} | {r.seconds:.1f} |"
        )
    total = sum(r.seconds for r in rows)
    lines += [
        "",
        f"Total time: {total:.0f}s. Each run is logged: `python -m triage runs`, then "
        "`python -m triage replay <id>`.",
    ]
    return "\n".join(lines) + "\n"
