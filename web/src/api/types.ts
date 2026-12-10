// TypeScript mirrors of the pydantic models in triage/schemas.py and triage/api.py.

export type Verdict = "true_positive" | "benign" | "needs_investigation";
export type Severity = "low" | "medium" | "high" | "critical";
export type AlertStatus = "new" | "queued" | "running" | "needs_review" | "closed";
export type RunState = "queued" | "running" | "done" | "error";

export interface Health {
  status: "ok";
  default_model: string;
  fallback_model: string;
  keys_configured: boolean;
  mock_forced: boolean;
  max_tool_calls: number;
  timeout_seconds: number;
}

export interface ModelList {
  models: string[];
  default: string | null;
}

export interface RunInfo {
  run_id: string;
  created_at: string;
  model: string;
  mock_mode: boolean;
  verdict: Verdict;
  severity: Severity;
  needs_review: boolean;
}

export interface ReviewInfo {
  run_id: string;
  analyst: string;
  note: string;
  reviewed_at: string;
}

export interface AlertSummary {
  alert_id: string;
  rule_name: string;
  timestamp: string;
  source: string;
  severity_hint: string | null;
  origin: "sample" | "pasted";
  status: AlertStatus;
  active_run_id: string | null;
  latest_run: RunInfo | null;
  pending_actions: number;
  review: ReviewInfo | null;
}

export interface AlertDetail {
  summary: AlertSummary;
  alert: Record<string, unknown>;
  runs: RunInfo[];
}

// ----------------------------------------------------------------- tool results

interface ToolResultBase {
  source: string;
  cached: boolean;
}

export interface IPReputation extends ToolResultBase {
  kind: "ip_reputation";
  ip: string;
  abuse_confidence_score: number;
  country_code: string | null;
  isp: string | null;
  usage_type: string | null;
  total_reports: number;
  last_reported_at: string | null;
  is_tor: boolean;
}

interface VTStats extends ToolResultBase {
  malicious: number;
  suspicious: number;
  harmless: number;
  undetected: number;
  reputation: number;
}

export interface DomainReputation extends VTStats {
  kind: "domain_reputation";
  domain: string;
  categories: string[];
}

export interface FileReputation extends VTStats {
  kind: "file_reputation";
  sha256: string;
  meaningful_name: string | null;
  type_description: string | null;
  threat_label: string | null;
}

export interface MitreTechnique extends ToolResultBase {
  kind: "mitre_technique";
  technique_id: string;
  name: string;
  tactics: string[];
  description: string;
  url: string;
}

export interface RelatedAlerts extends ToolResultBase {
  kind: "related_alerts";
  indicator: string;
  matches: { alert_id: string; rule_name: string; timestamp: string }[];
}

export interface ToolError extends ToolResultBase {
  kind: "error";
  tool: string;
  indicator: string;
  error_type: string;
  message: string;
  retry_after_seconds: number | null;
}

export type ToolResult =
  | IPReputation
  | DomainReputation
  | FileReputation
  | MitreTechnique
  | RelatedAlerts
  | ToolError;

// ----------------------------------------------------------------------- report

export type IOCType =
  | "ip"
  | "domain"
  | "url"
  | "sha256"
  | "sha1"
  | "md5"
  | "email"
  | "username"
  | "hostname";

export interface IOC {
  type: IOCType;
  value: string;
  external: boolean;
  enrichment: ToolResult[];
}

export interface MitreMapping {
  id: string;
  name: string;
  why: string;
  /** Set by code: the ID exists in the bundled ATT&CK table. */
  verified: boolean;
}

export interface Evidence {
  ref: string;
  finding: string;
  /** Set by code after checking the ref really exists in this alert. */
  kind: "indicator" | "alert_field" | "unresolved";
}

export interface RecommendedAction {
  action: string;
  target: string;
  reason: string;
}

export interface ToolCallRecord {
  step: number;
  tool: string;
  arguments: Record<string, unknown>;
  result: ToolResult;
  ok: boolean;
  cached: boolean;
  duration_ms: number;
  /** pipeline: deterministic lookup by code before the model ran. */
  by: "pipeline" | "model";
}

export interface TriageReport {
  run_id: string;
  alert_id: string;
  verdict: Verdict;
  severity: Severity;
  confidence: number;
  rationale: string;
  evidence: Evidence[];
  summary: string;
  iocs: IOC[];
  mitre: MitreMapping[];
  recommended_actions: RecommendedAction[];
  ticket_markdown: string;
  tool_calls_made: number;
  trace: ToolCallRecord[];
  model: string;
  mock_mode: boolean;
  duration_seconds: number;
  needs_human_review: boolean;
  warnings: string[];
  escalation_reasons: string[];
  enrichment_status: "complete" | "incomplete" | "not_applicable" | "not_attempted";
  enrichment_mode: "pre" | "agent";
  prompt_version: string;
  model_digest: string | null;
  seed: number | null;
  alert_sha256: string | null;
  created_at: string;
}

export interface RunStatus {
  run_id: string;
  alert_id: string;
  status: RunState;
  error: string | null;
  report: TriageReport | null;
}

export interface ApprovalDecision {
  run_id: string;
  alert_id: string;
  action_index: number;
  action: RecommendedAction;
  decision: "approved" | "rejected";
  note: string;
  analyst: string;
  decided_at: string;
}

export type Decisions = Record<string, ApprovalDecision>;

// ------------------------------------------------------------ live run events

/** Events streamed by GET /api/runs/{id}/events (Server-Sent Events). */
export type RunEvent =
  | { seq: number; type: "status"; status: "queued" | "running"; model?: string; mock?: boolean }
  | { seq: number; type: "model"; model: string }
  | { seq: number; type: "llm_call"; purpose: string; tools_offered: boolean }
  | { seq: number; type: "tool_call"; record: ToolCallRecord }
  | { seq: number; type: "retry"; reason: string }
  | { seq: number; type: "done"; report: TriageReport }
  | { seq: number; type: "error"; message: string };
