"""Plain-text helpers shared by the CLI and the Streamlit UI."""

from __future__ import annotations

import json
from typing import Any


def default_model_index(models: list[str], preferred: tuple[str, ...]) -> int:
    """Index of the model to pre-select: each preferred name exactly (or ``:latest``),
    else any tag of its family (``qwen3`` -> ``qwen3:1.7b``); otherwise the first model."""
    for wanted in preferred:
        family = wanted.split(":")[0]
        exact = [wanted, f"{wanted}:latest"]
        same_family = [m for m in models if m.split(":")[0] == family]
        for name in exact + same_family:
            if name in models:
                return models.index(name)
    return 0


def summarise_result(result: dict[str, Any], markup: bool = False) -> str:
    """One-line human summary of a tool result (``markup`` adds rich colour tags)."""
    kind = result.get("kind")
    if kind == "error":
        label = f"[yellow]{result['error_type']}[/]" if markup else result["error_type"]
        return f"{label}: {result['message']}"
    if kind == "ip_reputation":
        return (
            f"abuse score {result['abuse_confidence_score']}, {result['total_reports']} reports, "
            f"{result.get('country_code') or '?'}, {result.get('isp') or '?'}"
        )
    if kind in ("domain_reputation", "file_reputation"):
        extra = result.get("threat_label") or ", ".join(result.get("categories", [])[:2])
        return (
            f"{result['malicious']} malicious / {result['suspicious']} suspicious, "
            f"rep {result['reputation']}" + (f", {extra}" if extra else "")
        )
    if kind == "mitre_technique":
        return f"{result['name']} ({', '.join(result['tactics'])})"
    if kind == "related_alerts":
        ids = [m["alert_id"] for m in result["matches"]]
        return f"{len(ids)} related: {', '.join(ids)}" if ids else "no related alerts"
    return json.dumps(result)[:120]
