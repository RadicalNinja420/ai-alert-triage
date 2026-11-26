"""Pydantic v2 schemas shared by the tools, the agent, the UI and the audit log.

Two report models on purpose:

* :class:`AgentDecision` is the part the LLM writes (verdict, reasoning, actions).
* :class:`TriageReport` adds the facts the code owns: the IOCs with their real
  enrichment results, the tool-call trace, the model and timing. The LLM never
  writes enrichment numbers, so it cannot invent a reputation score.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

Verdict = Literal["true_positive", "benign", "needs_investigation"]
Severity = Literal["low", "medium", "high", "critical"]
IOCType = Literal["ip", "domain", "url", "sha256", "sha1", "md5", "email", "username", "hostname"]
ActionType = Literal[
    "block_ip",
    "block_domain",
    "block_url",
    "quarantine_file",
    "isolate_host",
    "disable_account",
    "reset_password",
    "escalate",
    "monitor",
    "close_as_benign",
]
ToolErrorType = Literal[
    "skipped_internal",  # private IP / internal hostname: deliberately never sent out
    "invalid_input",
    "not_found",
    "rate_limited",
    "not_in_alert",  # value was not extracted from this alert as an external IOC: refused
    "http_error",
    "timeout",
    "unknown",
]


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _normalise_label(value: Any) -> Any:
    """Turn 'True Positive' / 'HIGH' / 'block-ip' into the canonical snake_case label."""
    if isinstance(value, str):
        return value.strip().lower().replace("-", "_").replace(" ", "_")
    return value


# --------------------------------------------------------------------------- alerts


class Alert(BaseModel):
    """A SIEM-style alert. Only a few fields are required; everything else is kept as-is."""

    model_config = ConfigDict(extra="allow")

    alert_id: str
    rule_name: str
    timestamp: str
    source: str

    def raw(self) -> dict[str, Any]:
        return self.model_dump(mode="json")


# --------------------------------------------------------------------- tool results


class ToolResultBase(BaseModel):
    source: str = Field(
        description="Where the data came from, e.g. 'abuseipdb', 'mock:virustotal'."
    )
    cached: bool = False


class IPReputation(ToolResultBase):
    kind: Literal["ip_reputation"] = "ip_reputation"
    ip: str
    abuse_confidence_score: int = Field(ge=0, le=100)
    country_code: str | None = None
    isp: str | None = None
    usage_type: str | None = None
    total_reports: int = 0
    last_reported_at: str | None = None
    is_tor: bool = False


class _VTStats(ToolResultBase):
    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0
    reputation: int = 0


class DomainReputation(_VTStats):
    kind: Literal["domain_reputation"] = "domain_reputation"
    domain: str
    categories: list[str] = Field(default_factory=list)


class FileReputation(_VTStats):
    kind: Literal["file_reputation"] = "file_reputation"
    sha256: str
    meaningful_name: str | None = None
    type_description: str | None = None
    threat_label: str | None = None


class MitreTechnique(ToolResultBase):
    kind: Literal["mitre_technique"] = "mitre_technique"
    technique_id: str
    name: str
    tactics: list[str] = Field(default_factory=list)
    description: str = ""
    url: str = ""


class RelatedAlert(BaseModel):
    alert_id: str
    rule_name: str
    timestamp: str


class RelatedAlerts(ToolResultBase):
    kind: Literal["related_alerts"] = "related_alerts"
    indicator: str
    matches: list[RelatedAlert] = Field(default_factory=list)


class ToolError(ToolResultBase):
    """Returned instead of raising, so one failed lookup never kills the agent loop."""

    kind: Literal["error"] = "error"
    tool: str
    indicator: str
    error_type: ToolErrorType
    message: str
    retry_after_seconds: int | None = None


ToolResult = Annotated[
    IPReputation | DomainReputation | FileReputation | MitreTechnique | RelatedAlerts | ToolError,
    Field(discriminator="kind"),
]


# ------------------------------------------------------------------------ report parts


class IOC(BaseModel):
    type: IOCType
    value: str
    external: bool = Field(
        description="True only for public IPs, external domains/URLs and hashes: "
        "the only values ever sent to enrichment APIs."
    )
    enrichment: list[ToolResult] = Field(default_factory=list)


class MitreMapping(BaseModel):
    id: str = Field(pattern=r"^T\d{4}(\.\d{3})?$")
    name: str
    why: str

    @field_validator("id", mode="before")
    @classmethod
    def _upper(cls, v: Any) -> Any:
        return v.strip().upper() if isinstance(v, str) else v


class RecommendedAction(BaseModel):
    action: ActionType
    target: str
    reason: str

    @field_validator("action", mode="before")
    @classmethod
    def _norm_action(cls, v: Any) -> Any:
        return _normalise_label(v)


class AgentDecision(BaseModel):
    """The JSON the LLM must return as its final answer."""

    verdict: Verdict
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    summary: str = Field(min_length=1)
    mitre: list[MitreMapping] = Field(default_factory=list)
    recommended_actions: list[RecommendedAction] = Field(default_factory=list)
    ticket_markdown: str = Field(min_length=1)

    @field_validator("verdict", "severity", mode="before")
    @classmethod
    def _norm_labels(cls, v: Any) -> Any:
        return _normalise_label(v)


class ToolCallRecord(BaseModel):
    """One step of the agent trace, shown in the UI and stored for replay."""

    step: int
    tool: str
    arguments: dict[str, Any]
    result: dict[str, Any]
    ok: bool
    cached: bool = False
    duration_ms: float = 0.0


class TriageReport(BaseModel):
    run_id: str
    alert_id: str
    verdict: Verdict
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    summary: str
    iocs: list[IOC] = Field(default_factory=list)
    mitre: list[MitreMapping] = Field(default_factory=list)
    recommended_actions: list[RecommendedAction] = Field(default_factory=list)
    ticket_markdown: str
    tool_calls_made: int = 0
    trace: list[ToolCallRecord] = Field(default_factory=list)
    model: str
    mock_mode: bool
    duration_seconds: float
    needs_human_review: bool = Field(
        default=False,
        description="True when the agent failed (timeout, bad JSON twice) and this is a fallback.",
    )
    warnings: list[str] = Field(
        default_factory=list,
        description="Things the analyst should know: suspected prompt injection, "
        "tool-call budget reached, retries, etc.",
    )
    created_at: datetime = Field(default_factory=_utcnow)


# --------------------------------------------------------------------- approval queue


class ApprovalDecision(BaseModel):
    """An analyst's decision on one proposed action. Nothing is ever executed."""

    run_id: str
    alert_id: str
    action_index: int = Field(ge=0)
    action: RecommendedAction
    decision: Literal["approved", "rejected"]
    note: str = ""
    analyst: str = "analyst"
    decided_at: datetime = Field(default_factory=_utcnow)
