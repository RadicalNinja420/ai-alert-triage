import clsx from "clsx";
import { CheckCircle2, ChevronRight, Database, XCircle } from "lucide-react";
import type { ToolCallRecord } from "../../api/types";
import { summariseResult } from "../../lib/format";

export function TraceList({ trace }: { trace: ToolCallRecord[] }) {
  if (!trace.length)
    return <p className="text-sm text-slate-500">The agent made no tool calls for this report.</p>;
  return (
    <ol className="relative space-y-2 border-l border-ink-700 pl-5">
      {trace.map((rec) => (
        <li key={rec.step} className="relative">
          <span
            className={clsx(
              "absolute -left-[27px] top-2.5 flex h-4 w-4 items-center justify-center rounded-full bg-ink-900",
              rec.ok ? "text-emerald-400" : "text-amber-400",
            )}
          >
            {rec.ok ? <CheckCircle2 className="h-4 w-4" /> : <XCircle className="h-4 w-4" />}
          </span>
          <details className="panel group">
            <summary className="flex cursor-pointer list-none items-start gap-2 px-3 py-2">
              <ChevronRight className="mt-0.5 h-4 w-4 shrink-0 text-slate-500 transition-transform group-open:rotate-90" />
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-x-2">
                  <span className="text-xs text-slate-500">#{rec.step}</span>
                  <span
                    className={clsx(
                      "rounded px-1 text-[10px] font-semibold uppercase",
                      rec.by === "pipeline" ? "bg-emerald-500/15 text-emerald-300" : "bg-violet-500/15 text-violet-300",
                    )}
                    title={rec.by === "pipeline" ? "Deterministic lookup done by code" : "Lookup chosen by the model"}
                  >
                    {rec.by === "pipeline" ? "code" : "model"}
                  </span>
                  <span className="mono text-sky-300">{rec.tool}</span>
                  <span className="mono truncate text-slate-400">
                    ({Object.values(rec.arguments).map(String).join(", ")})
                  </span>
                </div>
                <div className={clsx("mt-0.5 text-sm", rec.ok ? "text-slate-300" : "text-amber-300")}>
                  {summariseResult(rec.result)}
                </div>
              </div>
              <div className="flex shrink-0 items-center gap-2 text-[11px] text-slate-500">
                {rec.cached && (
                  <span className="inline-flex items-center gap-1">
                    <Database className="h-3 w-3" />
                    cache
                  </span>
                )}
                <span>{Math.round(rec.duration_ms)} ms</span>
              </div>
            </summary>
            <pre className="mono overflow-x-auto border-t border-ink-700 px-3 py-2 text-slate-400">
              {JSON.stringify(rec.result, null, 2)}
            </pre>
          </details>
        </li>
      ))}
    </ol>
  );
}
