import { useQuery, useQueryClient } from "@tanstack/react-query";
import { FileSearch, Loader2, Play, RotateCw, ShieldAlert } from "lucide-react";
import { useCallback, type ReactNode } from "react";
import { api } from "../api/client";
import type { AlertDetail } from "../api/types";
import { utcStamp } from "../lib/format";
import { useRun, useStartRun } from "../lib/queries";
import { useRunEvents } from "../lib/useRunEvents";
import { LiveTrace } from "./LiveTrace";
import { RawJson, ReportView } from "./report/ReportView";
import { EmptyState, ErrorNote, SeverityDot, Spinner, StatusChip, Tag } from "./ui";

interface Props {
  detail: AlertDetail;
  runId: string | null;
  /** Shown under the report on screens too narrow for the side panel. */
  footer?: ReactNode;
}

export function AlertView({ detail, runId, footer }: Props) {
  const { summary, alert } = detail;
  const qc = useQueryClient();
  const start = useStartRun();
  const health = useQuery({ queryKey: ["health"], queryFn: api.health, staleTime: 60_000 });

  const activeRunId = summary.active_run_id;
  const shownRunId = runId ?? summary.latest_run?.run_id ?? null;
  const shown = useRun(activeRunId ? null : shownRunId);

  // Stream the active run; when it ends, refresh the inbox and this alert.
  const onFinish = useCallback(() => {
    void qc.invalidateQueries({ queryKey: ["alerts"] });
    void qc.invalidateQueries({ queryKey: ["alert", summary.alert_id] });
  }, [qc, summary.alert_id]);
  const live = useRunEvents(activeRunId, onFinish);

  const busy = !!activeRunId || start.isPending;

  return (
    <div className="flex min-h-0 flex-col">
      {/* Alert header */}
      <div className="border-b border-ink-700 bg-ink-900/60 px-6 py-4">
        <div className="flex items-start justify-between gap-4">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <SeverityDot severity={summary.severity_hint} />
              <span className="font-mono text-slate-400">{summary.alert_id}</span>
              <StatusChip status={summary.status} />
              {summary.origin === "pasted" && <Tag tone="accent">pasted</Tag>}
            </div>
            <h1 className="mt-1.5 text-lg font-semibold leading-snug text-slate-100">{summary.rule_name}</h1>
            <div className="mt-1 flex flex-wrap gap-x-3 text-xs text-slate-500">
              <span>{summary.source}</span>
              <span>{utcStamp(summary.timestamp)}</span>
              {summary.severity_hint && <span>source severity: {summary.severity_hint}</span>}
            </div>
          </div>
          <button
            className="btn-primary shrink-0"
            disabled={busy}
            onClick={() => start.mutate({ alertId: summary.alert_id })}
            title="Shortcut: R"
            data-run-button
          >
            {busy ? (
              <Loader2 className="h-4 w-4 animate-spin" />
            ) : summary.latest_run ? (
              <RotateCw className="h-4 w-4" />
            ) : (
              <Play className="h-4 w-4" />
            )}
            {busy ? "Triaging…" : summary.latest_run ? "Re-run triage" : "Run triage"}
          </button>
        </div>
        {start.isError && (
          <div className="mt-3">
            <ErrorNote error={start.error} />
          </div>
        )}
      </div>

      {/* Body */}
      <div className="min-h-0 flex-1 overflow-y-auto px-6 py-5">
        {activeRunId && live ? (
          <LiveTrace live={live} maxToolCalls={health.data?.max_tool_calls} />
        ) : shownRunId ? (
          shown.isLoading ? (
            <Spinner label="Loading report" />
          ) : shown.data?.status === "error" ? (
            <ErrorNote error={shown.data.error ?? "The run failed."} />
          ) : shown.data?.report ? (
            <ReportView report={shown.data.report} alert={alert} />
          ) : shown.isError ? (
            <ErrorNote error={shown.error} />
          ) : null
        ) : (
          <div className="space-y-4">
            <EmptyState icon={<ShieldAlert className="h-5 w-5" />} title="Not triaged yet">
              Run triage to let the local model investigate this alert with read-only tools. Nothing it
              proposes is executed without your approval.
            </EmptyState>
            <div>
              <h3 className="label mb-1.5 flex items-center gap-1.5">
                <FileSearch className="h-3.5 w-3.5" /> Raw alert
              </h3>
              <RawJson value={alert} />
            </div>
          </div>
        )}
        {footer && <div className="-mx-6 mt-6 border-t border-ink-700 xl:hidden">{footer}</div>}
      </div>
    </div>
  );
}
