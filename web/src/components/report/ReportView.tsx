import clsx from "clsx";
import { AlertTriangle, Clock, Cpu, FileCode2, FlaskConical, ShieldAlert, Wrench } from "lucide-react";
import { useState, type ReactNode } from "react";
import type { TriageReport } from "../../api/types";
import { utcStamp } from "../../lib/format";
import { SeverityLabel, VerdictBadge } from "../ui";
import { IocTable } from "./IocTable";
import { MitreList } from "./MitreList";
import { TicketView } from "./TicketView";
import { TraceList } from "./TraceList";

type Tab = "iocs" | "mitre" | "trace" | "ticket" | "alert";

interface Props {
  report: TriageReport;
  alert: Record<string, unknown>;
}

export function ReportView({ report, alert }: Props) {
  const [tab, setTab] = useState<Tab>("iocs");
  const tabs: { id: Tab; label: string; count?: number }[] = [
    { id: "iocs", label: "Indicators", count: report.iocs.length },
    { id: "mitre", label: "MITRE ATT&CK", count: report.mitre.length },
    { id: "trace", label: "Agent trace", count: report.trace.length },
    { id: "ticket", label: "Ticket" },
    { id: "alert", label: "Raw alert" },
  ];

  return (
    <div className="space-y-4">
      {report.needs_human_review && (
        <div className="flex items-start gap-2 rounded-lg border border-red-500/40 bg-red-500/10 p-3 text-sm text-red-200">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
          Automated triage did not complete. This is a fallback report: triage this alert manually.
        </div>
      )}

      {report.escalation_reasons.length > 0 && (
        <section
          aria-label="Escalated to a human"
          className="rounded-lg border border-orange-500/40 bg-orange-500/10 p-3 text-sm text-orange-100"
        >
          <div className="flex items-center gap-2 font-semibold text-orange-200">
            <ShieldAlert className="h-4 w-4 shrink-0" /> Escalated to a human: do not rely on this verdict alone
          </div>
          <ul className="mt-1.5 list-disc space-y-0.5 pl-6 text-orange-100/90">
            {report.escalation_reasons.map((r, i) => (
              <li key={i}>{r}</li>
            ))}
          </ul>
        </section>
      )}

      {/* Verdict strip */}
      <section className="panel grid grid-cols-2 gap-px overflow-hidden bg-ink-700 sm:grid-cols-4">
        <Stat label="Verdict">
          <VerdictBadge verdict={report.verdict} size="lg" />
        </Stat>
        <Stat label="Severity">
          <SeverityLabel severity={report.severity} />
        </Stat>
        <Stat label="Confidence">
          <div className="flex w-full items-center gap-2">
            <span className="font-semibold text-slate-100">{Math.round(report.confidence * 100)}%</span>
            <div className="h-1.5 flex-1 rounded-full bg-ink-700">
              <div
                className="h-1.5 rounded-full bg-accent"
                style={{ width: `${Math.round(report.confidence * 100)}%` }}
              />
            </div>
          </div>
        </Stat>
        <Stat label="Investigation">
          <span className="inline-flex items-center gap-1.5 text-slate-200">
            <Wrench className="h-3.5 w-3.5 text-slate-500" />
            {report.tool_calls_made} tool calls
          </span>
          <span className="ml-3 inline-flex items-center gap-1 text-slate-400">
            <Clock className="h-3.5 w-3.5" />
            {report.duration_seconds.toFixed(1)}s
          </span>
        </Stat>
      </section>

      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-500">
        <span className="inline-flex items-center gap-1">
          <Cpu className="h-3.5 w-3.5" />
          <span className="font-mono">{report.model}</span>
        </span>
        {report.mock_mode && (
          <span className="inline-flex items-center gap-1">
            <FlaskConical className="h-3.5 w-3.5" /> mock enrichment
          </span>
        )}
        <span>{utcStamp(report.created_at)}</span>
        <span className="font-mono">run {report.run_id.slice(0, 12)}</span>
        <span
          className="inline-flex items-center gap-1"
          title={`Prompt ${report.prompt_version}, seed ${report.seed ?? "-"}, model digest ${report.model_digest ?? "unknown"}`}
        >
          <FileCode2 className="h-3.5 w-3.5" />
          {report.prompt_version} · {report.enrichment_mode === "pre" ? "lookups by code" : "lookups by model"}
        </span>
      </div>

      {report.warnings.length > 0 && (
        <ul className="space-y-1.5">
          {report.warnings.map((w, i) => (
            <li
              key={i}
              className="flex items-start gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-sm text-amber-200"
            >
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
              {w}
            </li>
          ))}
        </ul>
      )}

      <section>
        <h3 className="label mb-1.5">Rationale</h3>
        <p className="text-[15px] font-medium leading-relaxed text-slate-100">
          {report.rationale || report.summary}
        </p>
        {report.evidence.length > 0 && (
          <ul aria-label="Evidence" className="mt-2 space-y-1">
            {report.evidence.map((e, i) => (
              <li key={i} className="flex flex-wrap items-baseline gap-x-2 text-sm">
                <span
                  className={clsx(
                    "rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase",
                    e.kind === "indicator" ? "bg-accent/15 text-sky-300" : "bg-ink-700 text-slate-400",
                  )}
                >
                  {e.kind === "indicator" ? "indicator" : "alert field"}
                </span>
                <span className="mono text-slate-200">{e.ref}</span>
                <span className="text-slate-400">{e.finding}</span>
              </li>
            ))}
          </ul>
        )}
        {report.rationale && <p className="mt-3 text-sm leading-relaxed text-slate-400">{report.summary}</p>}
      </section>

      <section>
        <div role="tablist" className="flex gap-1 overflow-x-auto border-b border-ink-700">
          {tabs.map((t) => (
            <button
              key={t.id}
              role="tab"
              aria-selected={tab === t.id}
              onClick={() => setTab(t.id)}
              className={clsx(
                "-mb-px whitespace-nowrap border-b-2 px-3 py-2 text-sm font-medium transition-colors",
                tab === t.id
                  ? "border-accent text-slate-100"
                  : "border-transparent text-slate-500 hover:text-slate-300",
              )}
            >
              {t.label}
              {t.count !== undefined && <span className="ml-1.5 text-xs text-slate-500">{t.count}</span>}
            </button>
          ))}
        </div>
        <div className="pt-4">
          {tab === "iocs" && <IocTable iocs={report.iocs} />}
          {tab === "mitre" && <MitreList mitre={report.mitre} />}
          {tab === "trace" && <TraceList trace={report.trace} />}
          {tab === "ticket" && <TicketView markdown={report.ticket_markdown} />}
          {tab === "alert" && <RawJson value={alert} />}
        </div>
      </section>
    </div>
  );
}

function Stat({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="bg-ink-850 px-4 py-3">
      <div className="label mb-1.5">{label}</div>
      <div className="flex items-center text-sm">{children}</div>
    </div>
  );
}

export function RawJson({ value }: { value: unknown }) {
  return (
    <pre className="mono panel max-h-[32rem] overflow-auto p-3 text-slate-300">
      {JSON.stringify(value, null, 2)}
    </pre>
  );
}
