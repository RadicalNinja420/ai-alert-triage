from __future__ import annotations

import json

import pytest
from pydantic import ValidationError

from tests.conftest import SAMPLES
from triage.schemas import (
    IOC,
    AgentDecision,
    Alert,
    ApprovalDecision,
    IPReputation,
    RecommendedAction,
    ToolError,
    TriageReport,
)

GOOD = {
    "verdict": "true_positive",
    "severity": "high",
    "confidence": 0.9,
    "rationale": "Brute force then a successful login from a known-bad IP.",
    "evidence": [{"ref": "203.0.113.45", "finding": "AbuseIPDB score 100"}],
    "summary": "Brute force then successful login.",
    "mitre": [{"id": "T1110.001", "name": "Password Guessing", "why": "412 failures"}],
    "recommended_actions": [{"action": "block_ip", "target": "203.0.113.45", "reason": "attacker"}],
    "ticket_markdown": "# ALR-1001",
}


def test_all_samples_are_valid_alerts_without_labels():
    files = [p for p in SAMPLES.glob("*.json") if p.name != "labels.json"]
    labels = json.loads((SAMPLES / "labels.json").read_text())
    assert len(files) == 8
    for f in files:
        text = f.read_text(encoding="utf-8")
        Alert.model_validate_json(text)
        assert "expected_verdict" not in text
        assert labels[f.name]["expected_verdict"] in {
            "true_positive",
            "benign",
            "needs_investigation",
        }


def test_agent_decision_accepts_valid_output():
    assert AgentDecision.model_validate(GOOD).verdict == "true_positive"


def test_agent_decision_normalises_sloppy_labels():
    d = AgentDecision.model_validate(
        {
            **GOOD,
            "verdict": "True Positive",
            "severity": "HIGH",
            "mitre": [{"id": "t1110", "name": "Brute Force", "why": "x"}],
            "recommended_actions": [{"action": "Block-IP", "target": "x", "reason": "y"}],
        }
    )
    assert (d.verdict, d.severity, d.mitre[0].id) == ("true_positive", "high", "T1110")
    assert d.recommended_actions[0].action == "block_ip"


@pytest.mark.parametrize(
    "patch",
    [
        {"verdict": "malicious"},
        {"severity": "urgent"},
        {"confidence": 1.5},
        {"confidence": -0.1},
        {"summary": ""},
        {"mitre": [{"id": "1110", "name": "x", "why": "y"}]},
        {"recommended_actions": [{"action": "delete_user", "target": "x", "reason": "y"}]},
    ],
)
def test_agent_decision_rejects_invalid_output(patch):
    with pytest.raises(ValidationError):
        AgentDecision.model_validate({**GOOD, **patch})


def test_agent_decision_requires_all_fields():
    with pytest.raises(ValidationError):
        AgentDecision.model_validate({"verdict": "benign"})


def test_report_roundtrip_keeps_typed_enrichment():
    report = TriageReport(
        run_id="r1",
        alert_id="ALR-1001",
        **AgentDecision.model_validate(GOOD).model_dump(),
        model="qwen3",
        mock_mode=True,
        duration_seconds=1.2,
        iocs=[
            IOC(
                type="ip",
                value="203.0.113.45",
                external=True,
                enrichment=[
                    IPReputation(
                        source="mock:abuseipdb", ip="203.0.113.45", abuse_confidence_score=100
                    ),
                    ToolError(
                        source="local", tool="t", indicator="i", error_type="not_found", message="m"
                    ),
                ],
            )
        ],
    )
    again = TriageReport.model_validate_json(report.model_dump_json())
    assert [type(e) for e in again.iocs[0].enrichment] == [IPReputation, ToolError]


def test_approval_decision_only_allows_approve_or_reject():
    action = RecommendedAction(action="isolate_host", target="FIN-WS-042", reason="r")
    ApprovalDecision(run_id="r", alert_id="a", action_index=0, action=action, decision="approved")
    with pytest.raises(ValidationError):
        ApprovalDecision(
            run_id="r", alert_id="a", action_index=0, action=action, decision="executed"
        )
