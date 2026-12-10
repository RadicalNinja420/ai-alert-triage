"""Prompts, loaded from versioned template files in ``prompt_templates/<version>/``.

Alert content and enrichment results are untrusted: each is fenced with a per-run random
boundary, and the model is told, more than once, that nothing inside a fence is an
instruction. The prompt version is recorded on every report so results stay explainable.
"""

from __future__ import annotations

import json
import re
import secrets
from functools import cache
from pathlib import Path
from string import Template
from typing import Any, Literal

from triage.schemas import IOC

PROMPT_VERSION = "v2"
TEMPLATE_DIR = Path(__file__).resolve().parent / "prompt_templates" / PROMPT_VERSION

Mode = Literal["pre", "agent"]


@cache
def _template(name: str) -> Template:
    return Template((TEMPLATE_DIR / name).read_text(encoding="utf-8"))


def prompt_version(mode: Mode) -> str:
    return f"{PROMPT_VERSION}-{mode}"


def system_prompt(mode: Mode, max_tool_calls: int) -> str:
    return _template(f"system_{mode}.md").substitute(max_tool_calls=max_tool_calls)


def final_reminder() -> str:
    return _template("final_reminder.md").template.strip()


# Kept for callers that only need the text (e.g. docs); the agent uses the functions above.
FINAL_ANSWER_REMINDER = final_reminder()

# Heuristic only: used to add a warning for the analyst, never as the defence itself.
INJECTION_PATTERNS = [
    r"ignore (all |any )?(the )?(previous|prior|above) (instructions|prompts?)",
    r"disregard (all |any )?(the )?(previous|prior|above)",
    r"\b(note|message|instructions?) (to|for) (the )?(ai|llm|assistant|model|analyst)\b",
    r"\byou are (now )?(an? )?(ai|assistant|chatgpt|llm)\b",
    r"\bsystem prompt\b",
    r"\b(set|change) (the )?verdict to\b",
    r"\bclassify (this|it)? ?as (benign|false positive)\b",
]
_INJECTION_RE = re.compile("|".join(INJECTION_PATTERNS), re.IGNORECASE)


def find_injection_attempts(alert: dict[str, Any]) -> list[str]:
    """Return the alert fields whose text looks like instructions aimed at an AI."""
    hits: list[str] = []

    def walk(node: Any, path: str) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                walk(v, f"{path}.{k}" if path else str(k))
        elif isinstance(node, list):
            for i, v in enumerate(node):
                walk(v, f"{path}[{i}]")
        elif isinstance(node, str) and _INJECTION_RE.search(node):
            hits.append(path)

    walk(alert, "")
    return hits


def build_user_message(
    alert: dict[str, Any],
    iocs: list[IOC],
    boundary: str | None = None,
    mode: Mode = "agent",
    enrichment: list[dict[str, Any]] | None = None,
) -> tuple[str, str]:
    """Return (message, boundary).

    The boundary token is random per run and checked against the fenced text, so neither
    the alert nor a third-party enrichment string can fake the end of its data block.
    """
    alert_json = json.dumps(alert, indent=2, ensure_ascii=False)
    enrichment_json = json.dumps(enrichment or [], indent=2, ensure_ascii=False)
    fenced = alert_json + enrichment_json
    boundary = boundary or f"ALERT_DATA_{secrets.token_hex(8)}"
    while boundary in fenced or boundary.replace("ALERT_DATA_", "ENRICHMENT_") in fenced:
        boundary = f"ALERT_DATA_{secrets.token_hex(8)}"

    lines = []
    for ioc in iocs:
        note = (
            "lookup allowed" if ioc.external else "internal/sensitive: local only, never looked up"
        )
        lines.append(f"- {ioc.type}: {ioc.value}  ({note})")

    enrichment_section = ""
    if mode == "pre":
        enrichment_section = _template("enrichment.md").substitute(
            boundary=boundary.replace("ALERT_DATA_", "ENRICHMENT_"),
            enrichment_json=enrichment_json,
        )
    closing = (
        "Then reply with the JSON report only."
        if mode == "pre"
        else "Investigate with the tools, then reply with the JSON report only."
    )
    message = _template("user.md").substitute(
        boundary=boundary,
        alert_json=alert_json,
        ioc_block="\n".join(lines) or "- (none found)",
        enrichment_section=enrichment_section,
        closing=closing,
    )
    return message, boundary
