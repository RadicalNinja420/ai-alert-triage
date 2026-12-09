import clsx from "clsx";
import { Inbox as InboxIcon, Plus, Search } from "lucide-react";
import { useMemo, useState } from "react";
import type { AlertStatus, AlertSummary } from "../api/types";
import { relativeTime } from "../lib/format";
import { EmptyState, SeverityDot, Spinner, StatusChip, VerdictBadge } from "./ui";

type Filter = "all" | "open" | "new" | "closed";

const FILTERS: { id: Filter; label: string; match: (s: AlertStatus) => boolean }[] = [
  { id: "all", label: "All", match: () => true },
  { id: "open", label: "Review", match: (s) => s === "needs_review" || s === "running" || s === "queued" },
  { id: "new", label: "New", match: (s) => s === "new" },
  { id: "closed", label: "Closed", match: (s) => s === "closed" },
];

interface Props {
  alerts: AlertSummary[] | undefined;
  loading: boolean;
  selectedId: string | null;
  onSelect: (alertId: string) => void;
  onAdd?: () => void;
}

export function Inbox({ alerts, loading, selectedId, onSelect, onAdd }: Props) {
  const [filter, setFilter] = useState<Filter>("all");
  const [query, setQuery] = useState("");

  const counts = useMemo(() => {
    const c: Record<Filter, number> = { all: 0, open: 0, new: 0, closed: 0 };
    for (const a of alerts ?? []) for (const f of FILTERS) if (f.match(a.status)) c[f.id] += 1;
    return c;
  }, [alerts]);

  const visible = useMemo(() => {
    const q = query.trim().toLowerCase();
    const match = FILTERS.find((f) => f.id === filter)!.match;
    return (alerts ?? []).filter(
      (a) =>
        match(a.status) &&
        (!q || `${a.alert_id} ${a.rule_name} ${a.source}`.toLowerCase().includes(q)),
    );
  }, [alerts, filter, query]);

  return (
    <aside className="flex min-h-0 flex-col border-r border-ink-700 bg-ink-900">
      <div className="space-y-2.5 border-b border-ink-700 p-3">
        <div className="flex items-center justify-between">
          <span className="label">Alert queue</span>
          <div className="flex items-center gap-2">
            <span className="text-xs text-slate-500">{alerts?.length ?? 0} alerts</span>
            {onAdd && (
              <button onClick={onAdd} className="btn-ghost px-1.5 py-0.5 text-xs" title="Paste a new alert">
                <Plus className="h-3.5 w-3.5" /> Add
              </button>
            )}
          </div>
        </div>
        <label className="relative block">
          <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search ID, rule, source"
            aria-label="Search alerts"
            className="w-full rounded-md border border-ink-700 bg-ink-850 py-1.5 pl-8 pr-2 text-sm placeholder:text-slate-600"
          />
        </label>
        <div role="tablist" aria-label="Filter alerts" className="grid grid-cols-4 gap-1 rounded-md bg-ink-850 p-0.5">
          {FILTERS.map((f) => (
            <button
              key={f.id}
              role="tab"
              aria-selected={filter === f.id}
              onClick={() => setFilter(f.id)}
              className={clsx(
                "rounded px-1 py-1 text-xs font-medium transition-colors",
                filter === f.id ? "bg-ink-700 text-slate-100" : "text-slate-500 hover:text-slate-300",
              )}
            >
              {f.label}
              <span className="ml-1 text-[10px] text-slate-500">{counts[f.id]}</span>
            </button>
          ))}
        </div>
      </div>

      <ul className="min-h-0 flex-1 overflow-y-auto" aria-label="Alerts">
        {loading && (
          <li className="p-4">
            <Spinner label="Loading alerts" />
          </li>
        )}
        {!loading && visible.length === 0 && (
          <li>
            <EmptyState icon={<InboxIcon className="h-5 w-5" />} title="Nothing here">
              No alerts match this filter.
            </EmptyState>
          </li>
        )}
        {visible.map((a) => (
          <li key={a.alert_id}>
            <button
              onClick={() => onSelect(a.alert_id)}
              aria-current={a.alert_id === selectedId ? "true" : undefined}
              className={clsx(
                "group block w-full border-b border-l-2 border-ink-800 px-3 py-2.5 text-left transition-colors",
                a.alert_id === selectedId
                  ? "border-l-accent bg-ink-800"
                  : "border-l-transparent hover:bg-ink-850",
              )}
            >
              <div className="flex items-center gap-2">
                <SeverityDot severity={a.latest_run?.severity ?? a.severity_hint} />
                <span className="font-mono text-xs text-slate-400">{a.alert_id}</span>
                <span className="ml-auto text-[11px] text-slate-500">{relativeTime(a.timestamp)}</span>
              </div>
              <div className="mt-1 line-clamp-2 text-sm leading-snug text-slate-200">{a.rule_name}</div>
              <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                <StatusChip status={a.status} />
                {a.latest_run && <VerdictBadge verdict={a.latest_run.verdict} size="sm" />}
                {a.pending_actions > 0 && (
                  <span className="text-[11px] text-amber-300/80">{a.pending_actions} pending</span>
                )}
              </div>
            </button>
          </li>
        ))}
      </ul>
    </aside>
  );
}
