import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../api/client";
import type { AlertSummary } from "../api/types";

const isActive = (a: AlertSummary) => a.status === "queued" || a.status === "running";

/** The inbox. Polls faster while any alert is being triaged. */
export function useAlerts() {
  return useQuery({
    queryKey: ["alerts"],
    queryFn: api.alerts,
    refetchInterval: (q) => (q.state.data?.some(isActive) ? 2_000 : 15_000),
  });
}

export function useAlert(alertId: string | null) {
  return useQuery({
    queryKey: ["alert", alertId],
    queryFn: () => api.alert(alertId!),
    enabled: !!alertId,
    refetchInterval: (q) => (q.state.data && isActive(q.state.data.summary) ? 2_000 : false),
  });
}

/** A run's status/report. Finished runs never change, so they are cached for good. */
export function useRun(runId: string | null | undefined) {
  return useQuery({
    queryKey: ["run", runId],
    queryFn: () => api.run(runId!),
    enabled: !!runId,
    staleTime: (q) => (q.state.data?.status === "done" ? Infinity : 0),
    refetchInterval: (q) => {
      const s = q.state.data?.status;
      return s === "queued" || s === "running" ? 1_000 : false;
    },
  });
}

export function useDecisions(runId: string | null | undefined) {
  return useQuery({
    queryKey: ["decisions", runId],
    queryFn: () => api.decisions(runId!),
    enabled: !!runId,
  });
}

export function useStartRun() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ alertId, model }: { alertId: string; model?: string }) =>
      api.startRun(alertId, model),
    onSuccess: (_, { alertId }) => {
      void qc.invalidateQueries({ queryKey: ["alerts"] });
      void qc.invalidateQueries({ queryKey: ["alert", alertId] });
    },
  });
}

function refreshAlert(qc: ReturnType<typeof useQueryClient>, alertId: string) {
  void qc.invalidateQueries({ queryKey: ["alerts"] });
  void qc.invalidateQueries({ queryKey: ["alert", alertId] });
}

export function useDecide(runId: string, alertId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: {
      action_index: number;
      decision: "approved" | "rejected";
      note: string;
      analyst: string;
    }) => api.decide(runId, body),
    onSuccess: (decisions) => {
      qc.setQueryData(["decisions", runId], decisions);
      void qc.invalidateQueries({ queryKey: ["audit", runId] });
      refreshAlert(qc, alertId);
    },
  });
}

export function useReview(runId: string, alertId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ analyst, note }: { analyst: string; note: string }) =>
      api.review(runId, analyst, note),
    onSuccess: () => refreshAlert(qc, alertId),
  });
}

export function useAudit(runId: string | null | undefined) {
  return useQuery({
    queryKey: ["audit", runId],
    queryFn: () => api.audit(runId!),
    enabled: !!runId,
  });
}

export function useAddAlert() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ alert, replace }: { alert: Record<string, unknown>; replace: boolean }) =>
      api.addAlert(alert, replace),
    onSuccess: (summary) => refreshAlert(qc, summary.alert_id),
  });
}
