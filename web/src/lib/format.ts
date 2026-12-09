import type { AlertStatus, Severity, ToolResult, Verdict } from "../api/types";

export const VERDICT_LABEL: Record<Verdict, string> = {
  true_positive: "True positive",
  benign: "Benign",
  needs_investigation: "Needs investigation",
};

export const STATUS_LABEL: Record<AlertStatus, string> = {
  new: "New",
  queued: "Queued",
  running: "Triaging",
  needs_review: "Needs review",
  closed: "Closed",
};

export const ACTION_LABEL: Record<string, string> = {
  block_ip: "Block IP",
  block_domain: "Block domain",
  block_url: "Block URL",
  quarantine_file: "Quarantine file",
  isolate_host: "Isolate host",
  disable_account: "Disable account",
  reset_password: "Reset password",
  escalate: "Escalate",
  monitor: "Monitor",
  close_as_benign: "Close as benign",
};

const SEVERITY_RANK: Record<Severity, number> = { low: 0, medium: 1, high: 2, critical: 3 };

export function isSeverity(value: unknown): value is Severity {
  return typeof value === "string" && value in SEVERITY_RANK;
}

export function severityRank(value: string | null | undefined): number {
  return isSeverity(value) ? SEVERITY_RANK[value] : -1;
}

/** "3m ago", "2h ago", "Nov 18" – relative to `now` for recent times. */
export function relativeTime(iso: string, now: Date = new Date()): string {
  const t = new Date(iso);
  if (Number.isNaN(t.getTime())) return iso;
  const s = Math.round((now.getTime() - t.getTime()) / 1000);
  if (s < 0) return t.toLocaleDateString(undefined, { month: "short", day: "numeric" });
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  if (s < 7 * 86400) return `${Math.floor(s / 86400)}d ago`;
  return t.toLocaleDateString(undefined, { month: "short", day: "numeric" });
}

export function utcStamp(iso: string): string {
  const t = new Date(iso);
  if (Number.isNaN(t.getTime())) return iso;
  return `${t.toISOString().slice(0, 16).replace("T", " ")} UTC`;
}

/** One-line human summary of a tool result (mirrors triage/render.py). */
export function summariseResult(r: ToolResult): string {
  switch (r.kind) {
    case "error":
      return `${r.error_type}: ${r.message}`;
    case "ip_reputation":
      return `abuse score ${r.abuse_confidence_score}, ${r.total_reports} reports, ${
        r.country_code ?? "?"
      }, ${r.isp ?? "?"}`;
    case "domain_reputation":
    case "file_reputation": {
      const extra =
        r.kind === "file_reputation" ? r.threat_label : r.categories.slice(0, 2).join(", ");
      return `${r.malicious} malicious / ${r.suspicious} suspicious, rep ${r.reputation}${
        extra ? `, ${extra}` : ""
      }`;
    }
    case "mitre_technique":
      return `${r.name} (${r.tactics.join(", ")})`;
    case "related_alerts":
      return r.matches.length
        ? `${r.matches.length} related: ${r.matches.map((m) => m.alert_id).join(", ")}`
        : "no related alerts";
  }
}

/** How bad does this enrichment look? Drives the colour of the IOC risk pill. */
export function riskOf(r: ToolResult): "high" | "medium" | "low" | "none" {
  switch (r.kind) {
    case "ip_reputation":
      return r.abuse_confidence_score >= 75 ? "high" : r.abuse_confidence_score >= 25 ? "medium" : "low";
    case "domain_reputation":
    case "file_reputation":
      return r.malicious >= 5 ? "high" : r.malicious + r.suspicious > 0 ? "medium" : "low";
    case "related_alerts":
      return r.matches.length ? "medium" : "none";
    default:
      return "none";
  }
}
