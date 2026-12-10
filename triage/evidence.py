"""Evidence binding: every verdict must point at things that really exist in this alert.

The model cites evidence as ``ref`` strings: either an indicator exactly as extracted from
the alert, or the path of a field in the alert JSON (``events[1].command``). Code resolves
each ref; a ref that points at nothing is treated as invented and rejected.
"""

from __future__ import annotations

import re
from typing import Any

from triage.schemas import IOC, AgentDecision

_PATH_TOKEN = re.compile(r"([^.\[\]]+)|\[(\d+)\]")
# Small models often write "ip: 203.0.113.45" for an indicator: drop the type label.
_TYPE_LABEL = re.compile(
    r"^(?:ip|ipv4|domain|url|hash|sha256|sha1|md5|email|user(?:name)?|host(?:name)?|indicator)"
    r"\s*[:=]\s*",
    re.IGNORECASE,
)


def resolve_alert_path(alert: dict[str, Any], path: str) -> bool:
    """True if ``path`` (dots for keys, ``[n]`` for list items) names a field in the alert."""
    path = path.strip()
    if path.startswith("alert."):
        path = path[len("alert.") :]
    if not path or path.startswith(".") or ".." in path:
        return False
    node: Any = alert
    pos = 0
    for m in _PATH_TOKEN.finditer(path):
        if m.start() != pos and path[pos : m.start()] != ".":
            return False  # garbage between tokens
        key, index = m.group(1), m.group(2)
        if key is not None and m.start() > 0 and path[m.start() - 1] != ".":
            return False  # "events[1]command": a key after an index needs a dot
        if key is not None:
            # A key applied to a one-item list means that item ("network.dest_ip" when
            # network holds a single connection). Longer lists stay ambiguous: rejected.
            if isinstance(node, list) and len(node) == 1:
                node = node[0]
            if not isinstance(node, dict) or key not in node:
                return False
            node = node[key]
        else:
            if not isinstance(node, list) or int(index) >= len(node):
                return False
            node = node[int(index)]
        pos = m.end()
    return pos == len(path)


def check_evidence(decision: AgentDecision, iocs: list[IOC], alert: dict[str, Any]) -> list[str]:
    """Resolve every evidence ref in place (sets ``kind``) and return the problems found."""
    indicators = {ioc.value.lower() for ioc in iocs}
    problems: list[str] = []
    if not decision.evidence:
        problems.append("evidence is empty: cite at least one indicator or alert field")
    for i, item in enumerate(decision.evidence):
        ref = _TYPE_LABEL.sub("", item.ref.strip().strip("`'\""))
        if ref.lower() in indicators:
            item.kind = "indicator"
        elif resolve_alert_path(alert, ref):
            item.kind = "alert_field"
        else:
            item.kind = "unresolved"
            problems.append(
                f"evidence[{i}].ref '{item.ref[:80]}' is neither a listed indicator nor a "
                "field path in the alert"
            )
    return problems


def drop_unresolved(decision: AgentDecision) -> int:
    """Remove evidence that could not be resolved. Returns how many were dropped."""
    before = len(decision.evidence)
    decision.evidence = [e for e in decision.evidence if e.kind != "unresolved"]
    return before - len(decision.evidence)
