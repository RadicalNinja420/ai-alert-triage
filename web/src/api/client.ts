import type {
  AlertDetail,
  AlertSummary,
  ApprovalDecision,
  Decisions,
  Health,
  ModelList,
  RunStatus,
} from "./types";

/** Sent on every state-changing request; the API rejects writes without it (CSRF guard). */
const CLIENT_HEADER = { "X-Triage-Client": "web" };

export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`/api${path}`, init);
  if (!res.ok) {
    let detail = res.statusText;
    try {
      const body = (await res.json()) as { detail?: unknown };
      if (typeof body.detail === "string") detail = body.detail;
    } catch {
      /* not JSON */
    }
    throw new ApiError(res.status, detail || `HTTP ${res.status}`);
  }
  return (await res.json()) as T;
}

function post<T>(path: string, body: unknown): Promise<T> {
  return request<T>(path, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...CLIENT_HEADER },
    body: JSON.stringify(body),
  });
}

export const api = {
  health: () => request<Health>("/health"),
  models: () => request<ModelList>("/models"),
  alerts: () => request<AlertSummary[]>("/alerts"),
  alert: (id: string) => request<AlertDetail>(`/alerts/${encodeURIComponent(id)}`),
  addAlert: (alert: Record<string, unknown>, replace = false) =>
    post<AlertSummary>("/alerts", { alert, replace }),
  run: (runId: string) => request<RunStatus>(`/runs/${encodeURIComponent(runId)}`),
  startRun: (alertId: string, model?: string) =>
    post<RunStatus>("/runs", { alert_id: alertId, model }),
  decisions: (runId: string) =>
    request<Decisions>(`/runs/${encodeURIComponent(runId)}/decisions`),
  decide: (
    runId: string,
    body: { action_index: number; decision: "approved" | "rejected"; note: string; analyst: string },
  ) => post<Decisions>(`/runs/${encodeURIComponent(runId)}/decisions`, body),
  review: (runId: string, analyst: string, note: string) =>
    post<AlertSummary>(`/runs/${encodeURIComponent(runId)}/review`, { analyst, note }),
  eventsUrl: (runId: string) => `/api/runs/${encodeURIComponent(runId)}/events`,
  audit: (runId?: string) =>
    request<ApprovalDecision[]>(`/audit${runId ? `?run_id=${encodeURIComponent(runId)}` : ""}`),
  ticketUrl: (runId: string) => `/api/runs/${encodeURIComponent(runId)}/ticket.md`,
  reportUrl: (runId: string) => `/api/runs/${encodeURIComponent(runId)}/report.json`,
};
