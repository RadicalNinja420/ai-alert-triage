import clsx from "clsx";
import {
  Check,
  CheckCircle2,
  CircleDashed,
  Download,
  FileText,
  History,
  Lock,
  MessageSquarePlus,
  ShieldCheck,
  X,
  XCircle,
} from "lucide-react";
import { useState } from "react";
import { api } from "../api/client";
import type { AlertDetail, ApprovalDecision, RecommendedAction } from "../api/types";
import { useAnalyst } from "../lib/analyst";
import { ACTION_LABEL, relativeTime, utcStamp } from "../lib/format";
import { useAudit, useDecide, useDecisions, useReview, useRun } from "../lib/queries";
import { Breakable } from "./Breakable";
import { ErrorNote, VerdictBadge } from "./ui";

interface Props {
  detail: AlertDetail;
  runId: string | null;
  onSelectRun: (runId: string) => void;
  /** "column": its own scrolling column (wide screens). "inline": stacked under the report. */
  variant?: "column" | "inline";
}

export function SidePanel({ detail, runId, onSelectRun, variant = "column" }: Props) {
  const { summary } = detail;
  const latestRunId = summary.latest_run?.run_id ?? null;
  const shownRunId = runId ?? latestRunId;
  const isLatest = shownRunId === latestRunId;
  const running = !!summary.active_run_id;

  const run = useRun(running ? null : shownRunId);
  const report = run.data?.report ?? null;
  const decisions = useDecisions(report ? shownRunId : null);
  const actions = report?.recommended_actions ?? [];
  const decidedCount = actions.filter((_, i) => decisions.data?.[String(i)]).length;
  const [analyst] = useAnalyst();
  const reviewed = !!summary.review && summary.review.run_id === shownRunId;

  return (
    <aside
      className={clsx(
        "flex w-full flex-col bg-ink-900",
        variant === "column" && "min-h-0 overflow-y-auto border-l border-ink-700",
      )}
    >
      <section className="border-b border-ink-700 p-4">
        <div className="mb-1 flex items-center justify-between">
          <h2 className="label">Approval queue</h2>
          {actions.length > 0 && (
            <span className="text-xs text-slate-500">
              {decidedCount}/{actions.length} decided
            </span>
          )}
        </div>
        <p className="mb-3 text-xs text-slate-500">
          The agent can only propose. <span className="text-slate-400">Nothing is executed</span>: your
          decision is recorded in an append-only audit log.
        </p>

        {running ? (
          <p className="text-sm text-slate-500">Waiting for the new report…</p>
        ) : !report || !shownRunId ? (
          <p className="text-sm text-slate-500">No report yet.</p>
        ) : actions.length === 0 ? (
          <p className="text-sm text-slate-500">The agent proposed no actions.</p>
        ) : (
          <ul className="space-y-2">
            {actions.map((a, i) => (
              <ActionCard
                key={`${shownRunId}-${i}`}
                runId={shownRunId}
                alertId={summary.alert_id}
                index={i}
                action={a}
                decision={decisions.data?.[String(i)]}
                analyst={analyst}
                locked={!isLatest || reviewed}
              />
            ))}
          </ul>
        )}

        {reviewed && actions.length > 0 && (
          <p className="mt-3 flex items-center gap-1.5 text-xs text-slate-500">
            <Lock className="h-3.5 w-3.5" /> Reviewed and closed: these decisions are final.
          </p>
        )}
        {!isLatest && report && (
          <p className="mt-3 flex items-center gap-1.5 text-xs text-slate-500">
            <Lock className="h-3.5 w-3.5" /> Older run: decisions are read-only. Open the latest run to act.
          </p>
        )}
      </section>

      {report && shownRunId && isLatest && !running && (
        <ReviewBox
          runId={shownRunId}
          alertId={summary.alert_id}
          pending={actions.length - decidedCount}
          review={summary.review}
          analyst={analyst}
          hasWarnings={report.warnings.length > 0 || report.needs_human_review}
        />
      )}

      {report && shownRunId && (
        <section className="border-b border-ink-700 p-4">
          <h2 className="label mb-2">Export</h2>
          <div className="grid grid-cols-2 gap-2">
            <a className="btn-ghost text-xs" href={api.ticketUrl(shownRunId)} download>
              <FileText className="h-3.5 w-3.5" /> Ticket .md
            </a>
            <a className="btn-ghost text-xs" href={api.reportUrl(shownRunId)} download>
              <Download className="h-3.5 w-3.5" /> Report .json
            </a>
          </div>
        </section>
      )}

      {report && shownRunId && <AuditLog runId={shownRunId} />}

      <section className="p-4">
        <h2 className="label mb-2 flex items-center gap-1.5">
          <History className="h-3.5 w-3.5" /> Run history
        </h2>
        {detail.runs.length === 0 ? (
          <p className="text-sm text-slate-500">No runs yet.</p>
        ) : (
          <ul className="space-y-1">
            {detail.runs.map((r, i) => (
              <li key={r.run_id}>
                <button
                  onClick={() => onSelectRun(r.run_id)}
                  className={clsx(
                    "flex w-full items-center justify-between gap-2 rounded-md px-2 py-1.5 text-left transition-colors",
                    r.run_id === shownRunId ? "bg-ink-800" : "hover:bg-ink-850",
                  )}
                >
                  <div className="min-w-0">
                    <div className="text-xs text-slate-300">
                      {relativeTime(r.created_at)}
                      {i === 0 && <span className="ml-1.5 text-[10px] text-slate-500">latest</span>}
                    </div>
                    <div className="truncate font-mono text-[11px] text-slate-500">{r.model}</div>
                  </div>
                  <VerdictBadge verdict={r.verdict} size="sm" />
                </button>
              </li>
            ))}
          </ul>
        )}
      </section>
    </aside>
  );
}

// ------------------------------------------------------------------ action card

interface ActionCardProps {
  runId: string;
  alertId: string;
  index: number;
  action: RecommendedAction;
  decision: ApprovalDecision | undefined;
  analyst: string;
  locked: boolean;
}

function ActionCard({ runId, alertId, index, action, decision, analyst, locked }: ActionCardProps) {
  const decide = useDecide(runId, alertId);
  const [noteOpen, setNoteOpen] = useState(false);
  const [note, setNote] = useState("");
  const noAnalyst = !analyst.trim();

  function submit(choice: "approved" | "rejected") {
    decide.mutate(
      { action_index: index, decision: choice, note: note.trim(), analyst: analyst.trim() },
      {
        onSuccess: () => {
          setNote("");
          setNoteOpen(false);
        },
      },
    );
  }

  return (
    <li
      className={clsx(
        "panel p-3 transition-colors",
        decision?.decision === "approved" && "border-emerald-500/40",
        decision?.decision === "rejected" && "border-red-500/30",
      )}
      aria-label={`${ACTION_LABEL[action.action] ?? action.action} ${action.target}`}
    >
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <div className="text-sm font-semibold text-slate-100">{ACTION_LABEL[action.action] ?? action.action}</div>
          <div className="mono mt-0.5 text-sky-300">
            <Breakable text={action.target} />
          </div>
        </div>
        <DecisionState decision={decision?.decision} />
      </div>
      <p className="mt-1.5 text-xs leading-relaxed text-slate-400">{action.reason}</p>

      {decision && (
        <p className="mt-1.5 text-[11px] text-slate-500">
          {decision.decision} by <span className="text-slate-400">{decision.analyst}</span> ·{" "}
          {relativeTime(decision.decided_at)}
          {decision.note && <span className="mt-0.5 block italic text-slate-400">“{decision.note}”</span>}
        </p>
      )}

      {!locked && (
        <div className="mt-2.5 space-y-2">
          {noteOpen && (
            <textarea
              value={note}
              onChange={(e) => setNote(e.target.value)}
              maxLength={1000}
              rows={2}
              placeholder="Why? (optional, saved in the audit log)"
              aria-label="Decision note"
              className="w-full resize-none rounded-md border border-ink-600 bg-ink-900 px-2 py-1.5 text-xs placeholder:text-slate-600"
            />
          )}
          <div className="flex items-center gap-1.5">
            <button
              onClick={() => submit("approved")}
              disabled={noAnalyst || decide.isPending}
              className={clsx(
                "btn flex-1 py-1 text-xs",
                decision?.decision === "approved"
                  ? "bg-emerald-500/20 text-emerald-200 ring-1 ring-inset ring-emerald-500/50"
                  : "bg-emerald-600 text-white hover:bg-emerald-500",
              )}
            >
              <Check className="h-3.5 w-3.5" /> Approve
            </button>
            <button
              onClick={() => submit("rejected")}
              disabled={noAnalyst || decide.isPending}
              className={clsx(
                "btn flex-1 py-1 text-xs",
                decision?.decision === "rejected"
                  ? "bg-red-500/20 text-red-200 ring-1 ring-inset ring-red-500/50"
                  : "border border-ink-600 bg-ink-800 text-slate-200 hover:border-red-500/50 hover:text-red-300",
              )}
            >
              <X className="h-3.5 w-3.5" /> Reject
            </button>
            <button
              onClick={() => setNoteOpen((o) => !o)}
              className={clsx("btn-ghost px-2 py-1", noteOpen && "text-accent")}
              title="Add a note"
              aria-label="Add a note"
            >
              <MessageSquarePlus className="h-3.5 w-3.5" />
            </button>
          </div>
          {noAnalyst && <p className="text-[11px] text-amber-300/80">Enter your analyst name in the top bar first.</p>}
          {decide.isError && <ErrorNote error={decide.error} />}
        </div>
      )}
    </li>
  );
}

function DecisionState({ decision }: { decision?: "approved" | "rejected" }) {
  if (decision === "approved")
    return (
      <span className="inline-flex shrink-0 items-center gap-1 text-xs font-medium text-emerald-300">
        <CheckCircle2 className="h-4 w-4" /> Approved
      </span>
    );
  if (decision === "rejected")
    return (
      <span className="inline-flex shrink-0 items-center gap-1 text-xs font-medium text-red-300">
        <XCircle className="h-4 w-4" /> Rejected
      </span>
    );
  return (
    <span className="inline-flex shrink-0 items-center gap-1 text-xs text-slate-500">
      <CircleDashed className="h-4 w-4" /> Pending
    </span>
  );
}

// ---------------------------------------------------------------------- review

interface ReviewBoxProps {
  runId: string;
  alertId: string;
  pending: number;
  review: AlertDetail["summary"]["review"];
  analyst: string;
  hasWarnings: boolean;
}

function ReviewBox({ runId, alertId, pending, review, analyst, hasWarnings }: ReviewBoxProps) {
  const mark = useReview(runId, alertId);
  const [note, setNote] = useState("");

  if (review && review.run_id === runId) {
    return (
      <section className="border-b border-ink-700 bg-emerald-500/5 p-4">
        <div className="flex items-center gap-2 text-sm font-semibold text-emerald-300">
          <ShieldCheck className="h-4 w-4" /> Reviewed and closed
        </div>
        <p className="mt-1 text-xs text-slate-400">
          by {review.analyst} · {utcStamp(review.reviewed_at)}
        </p>
        {review.note && <p className="mt-1 text-xs italic text-slate-400">“{review.note}”</p>}
      </section>
    );
  }

  const blocked = pending > 0 || !analyst.trim();
  return (
    <section className="border-b border-ink-700 p-4">
      <h2 className="label mb-2">Close the alert</h2>
      {hasWarnings && (
        <p className="mb-2 text-xs text-amber-300/90">
          This report has warnings. Read them before signing off.
        </p>
      )}
      <textarea
        value={note}
        onChange={(e) => setNote(e.target.value)}
        maxLength={1000}
        rows={2}
        placeholder="Review note (optional)"
        aria-label="Review note"
        className="mb-2 w-full resize-none rounded-md border border-ink-600 bg-ink-900 px-2 py-1.5 text-xs placeholder:text-slate-600"
      />
      <button
        className="btn-primary w-full"
        disabled={blocked || mark.isPending}
        onClick={() => mark.mutate({ analyst: analyst.trim(), note: note.trim() })}
      >
        <ShieldCheck className="h-4 w-4" /> Mark reviewed &amp; close
      </button>
      <p className="mt-1.5 text-[11px] text-slate-500">
        {pending > 0
          ? `Decide the ${pending} pending action${pending > 1 ? "s" : ""} first.`
          : !analyst.trim()
            ? "Enter your analyst name in the top bar first."
            : "Signs off this run. A new run reopens the alert."}
      </p>
      {mark.isError && (
        <div className="mt-2">
          <ErrorNote error={mark.error} />
        </div>
      )}
    </section>
  );
}

// ------------------------------------------------------------------- audit log

function AuditLog({ runId }: { runId: string }) {
  const audit = useAudit(runId);
  if (!audit.data?.length) return null;
  return (
    <section className="border-b border-ink-700 p-4">
      <details>
        <summary className="label cursor-pointer select-none">Decision history ({audit.data.length})</summary>
        <ol className="mt-2 space-y-1.5">
          {audit.data.map((d, i) => (
            <li key={i} className="text-[11px] leading-snug text-slate-400">
              <span className={d.decision === "approved" ? "text-emerald-300" : "text-red-300"}>
                {d.decision}
              </span>{" "}
              {ACTION_LABEL[d.action.action] ?? d.action.action}{" "}
              <span className="font-mono text-slate-500">{d.action.target}</span>
              <span className="block text-slate-500">
                {d.analyst} · {utcStamp(d.decided_at)}
                {d.note && ` · “${d.note}”`}
              </span>
            </li>
          ))}
        </ol>
      </details>
    </section>
  );
}
