import type { AlertSummary, TriageReport } from "../api/types";

export function summary(overrides: Partial<AlertSummary> = {}): AlertSummary {
  return {
    alert_id: "ALR-1001",
    rule_name: "SSH brute force followed by successful login",
    timestamp: "2026-11-18T02:14:37Z",
    source: "linux-auth / sshd",
    severity_hint: "high",
    origin: "sample",
    status: "new",
    active_run_id: null,
    latest_run: null,
    pending_actions: 0,
    review: null,
    ...overrides,
  };
}

export function report(overrides: Partial<TriageReport> = {}): TriageReport {
  return {
    run_id: "abc123def4567890",
    alert_id: "ALR-1001",
    verdict: "true_positive",
    severity: "high",
    confidence: 0.9,
    rationale: "External IP brute-forced SSH and logged in.",
    evidence: [
      { ref: "203.0.113.45", finding: "AbuseIPDB score 100", kind: "indicator" },
      { ref: "events[2].command", finding: "Download and execute", kind: "alert_field" },
    ],
    summary: "Brute force then a successful login.",
    iocs: [
      {
        type: "ip",
        value: "203.0.113.45",
        external: true,
        enrichment: [
          {
            kind: "ip_reputation",
            source: "mock:abuseipdb",
            cached: false,
            ip: "203.0.113.45",
            abuse_confidence_score: 100,
            country_code: "NL",
            isp: "Example Hosting",
            usage_type: null,
            total_reports: 2381,
            last_reported_at: null,
            is_tor: false,
          },
        ],
      },
      { type: "username", value: "deploy", external: false, enrichment: [] },
    ],
    mitre: [
      { id: "T1110.001", name: "Brute Force: Password Guessing", why: "412 failures", verified: true },
    ],
    recommended_actions: [{ action: "block_ip", target: "203.0.113.45", reason: "Attacker" }],
    ticket_markdown: "## ALR-1001\n\n- **Verdict:** true positive",
    tool_calls_made: 1,
    trace: [],
    model: "qwen3:1.7b",
    mock_mode: true,
    duration_seconds: 12.3,
    needs_human_review: false,
    warnings: [],
    escalation_reasons: [],
    enrichment_status: "complete",
    enrichment_mode: "pre",
    prompt_version: "v2-pre",
    model_digest: "sha256:abc123",
    seed: 42,
    alert_sha256: "f".repeat(64),
    created_at: "2026-11-25T09:00:00Z",
    ...overrides,
  };
}
