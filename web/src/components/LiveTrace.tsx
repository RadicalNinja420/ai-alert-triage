import clsx from "clsx";
import { AlertTriangle, BrainCircuit, CheckCircle2, Database, Loader2, XCircle } from "lucide-react";
import { useEffect, useState } from "react";
import { summariseResult } from "../lib/format";
import type { LiveRun } from "../lib/useRunEvents";

interface Props {
  live: LiveRun;
  maxToolCalls?: number;
}

/** The agent's investigation, step by step, while it happens. */
export function LiveTrace({ live, maxToolCalls = 8 }: Props) {
  const elapsed = useElapsedSeconds(live.phase !== "done" && live.phase !== "error");

  return (
    <section className="panel overflow-hidden" aria-live="polite" aria-label="Live agent trace">
      <header className="flex flex-wrap items-center gap-x-4 gap-y-1 border-b border-ink-700 bg-ink-800/60 px-4 py-3">
        <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
          {live.phase === "error" ? (
            <XCircle className="h-4 w-4 text-red-400" />
          ) : (
            <Loader2 className="h-4 w-4 animate-spin text-accent" />
          )}
          {PHASE_LABEL[live.phase]}
        </div>
        <span className="text-xs text-slate-500">{elapsed}s</span>
        {live.model && <span className="font-mono text-xs text-slate-500">{live.model}</span>}
        <span className="ml-auto text-xs text-slate-500">
          {live.steps.filter((s) => s.by === "pipeline").length} lookups by code ·{" "}
          {live.steps.filter((s) => s.by !== "pipeline").length} / {maxToolCalls} by model
        </span>
      </header>

      <ol className="space-y-1 p-3">
        {live.steps.map((s) => (
          <li
            key={s.step}
            className="flex animate-[fadein_.25s_ease-out] items-start gap-2.5 rounded-md px-2 py-1.5 hover:bg-ink-800/50"
          >
            {s.ok ? (
              <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
            ) : (
              <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
            )}
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-baseline gap-x-2">
                <span
                  className={clsx(
                    "rounded px-1 text-[10px] font-semibold uppercase",
                    s.by === "pipeline" ? "bg-emerald-500/15 text-emerald-300" : "bg-violet-500/15 text-violet-300",
                  )}
                >
                  {s.by === "pipeline" ? "code" : "model"}
                </span>
                <span className="mono text-sky-300">{s.tool}</span>
                <span className="mono truncate text-slate-500">
                  {Object.values(s.arguments).map(String).join(", ")}
                </span>
              </div>
              <div className={clsx("text-sm", s.ok ? "text-slate-300" : "text-amber-300")}>
                {summariseResult(s.result)}
              </div>
            </div>
            {s.cached && (
              <span className="inline-flex shrink-0 items-center gap-1 text-[11px] text-slate-500">
                <Database className="h-3 w-3" /> cache
              </span>
            )}
          </li>
        ))}

        {live.retry && (
          <li className="flex items-start gap-2.5 px-2 py-1.5 text-sm text-amber-300">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
            The answer was not valid JSON; the model is retrying once ({live.retry.slice(0, 120)}).
          </li>
        )}

        {live.thinking && (
          <li className="flex items-center gap-2.5 px-2 py-1.5 text-sm text-slate-400">
            <BrainCircuit className="h-4 w-4 shrink-0 animate-pulse text-violet-400" />
            {live.steps.length === 0 ? "Reading the alert and planning…" : "Thinking about the results…"}
          </li>
        )}

        {live.phase === "error" && (
          <li className="rounded-md border border-red-500/30 bg-red-500/10 px-3 py-2 text-sm text-red-300">
            {live.error}
          </li>
        )}

        {live.phase === "connecting" && <li className="px-2 py-1.5 text-sm text-slate-500">Connecting…</li>}
      </ol>
    </section>
  );
}

const PHASE_LABEL: Record<LiveRun["phase"], string> = {
  connecting: "Starting",
  queued: "Waiting for the model",
  running: "The agent is investigating",
  done: "Writing the report",
  error: "Triage failed",
};

function useElapsedSeconds(running: boolean): number {
  const [start] = useState(() => Date.now());
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!running) return;
    const id = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(id);
  }, [running]);
  return Math.max(0, Math.round((now - start) / 1000));
}
