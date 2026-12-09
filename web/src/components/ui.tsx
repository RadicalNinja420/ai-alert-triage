import clsx from "clsx";
import { Loader2 } from "lucide-react";
import type { ReactNode } from "react";
import type { AlertStatus, Severity, Verdict } from "../api/types";
import { STATUS_LABEL, VERDICT_LABEL, isSeverity } from "../lib/format";

const VERDICT_STYLE: Record<Verdict, string> = {
  true_positive: "bg-red-500/15 text-red-300 ring-red-500/40",
  benign: "bg-emerald-500/15 text-emerald-300 ring-emerald-500/40",
  needs_investigation: "bg-amber-500/15 text-amber-300 ring-amber-500/40",
};

const SEVERITY_DOT: Record<Severity, string> = {
  low: "bg-emerald-400",
  medium: "bg-amber-400",
  high: "bg-orange-500",
  critical: "bg-red-500",
};

const SEVERITY_TEXT: Record<Severity, string> = {
  low: "text-emerald-300",
  medium: "text-amber-300",
  high: "text-orange-300",
  critical: "text-red-300",
};

const STATUS_STYLE: Record<AlertStatus, string> = {
  new: "bg-sky-500/15 text-sky-300",
  queued: "bg-violet-500/15 text-violet-300",
  running: "bg-violet-500/15 text-violet-300",
  needs_review: "bg-amber-500/15 text-amber-300",
  closed: "bg-ink-700 text-slate-400",
};

export function VerdictBadge({ verdict, size = "md" }: { verdict: Verdict; size?: "sm" | "md" | "lg" }) {
  return (
    <span
      className={clsx(
        "inline-flex items-center rounded-md font-semibold ring-1 ring-inset",
        VERDICT_STYLE[verdict],
        size === "sm" && "px-1.5 py-0.5 text-[11px]",
        size === "md" && "px-2 py-0.5 text-xs",
        size === "lg" && "px-3 py-1 text-sm",
      )}
    >
      {VERDICT_LABEL[verdict]}
    </span>
  );
}

export function SeverityDot({ severity }: { severity: string | null | undefined }) {
  return (
    <span
      title={severity ?? "unknown severity"}
      className={clsx(
        "inline-block h-2 w-2 shrink-0 rounded-full",
        isSeverity(severity) ? SEVERITY_DOT[severity] : "bg-ink-500",
      )}
    />
  );
}

export function SeverityLabel({ severity }: { severity: Severity }) {
  return (
    <span className={clsx("inline-flex items-center gap-1.5 font-semibold capitalize", SEVERITY_TEXT[severity])}>
      <SeverityDot severity={severity} />
      {severity}
    </span>
  );
}

export function StatusChip({ status }: { status: AlertStatus }) {
  return (
    <span
      className={clsx(
        "inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] font-medium",
        STATUS_STYLE[status],
      )}
    >
      {(status === "running" || status === "queued") && <Loader2 className="h-3 w-3 animate-spin" />}
      {STATUS_LABEL[status]}
    </span>
  );
}

export function Tag({ children, tone = "neutral" }: { children: ReactNode; tone?: "neutral" | "accent" | "warn" }) {
  return (
    <span
      className={clsx(
        "inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] font-medium",
        tone === "neutral" && "bg-ink-700 text-slate-300",
        tone === "accent" && "bg-accent/15 text-sky-300",
        tone === "warn" && "bg-amber-500/15 text-amber-300",
      )}
    >
      {children}
    </span>
  );
}

export function Spinner({ label }: { label?: string }) {
  return (
    <div className="flex items-center gap-2 text-sm text-slate-400">
      <Loader2 className="h-4 w-4 animate-spin" />
      {label}
    </div>
  );
}

export function EmptyState({ icon, title, children }: { icon: ReactNode; title: string; children?: ReactNode }) {
  return (
    <div className="flex h-full flex-col items-center justify-center gap-3 p-8 text-center">
      <div className="rounded-full bg-ink-800 p-3 text-slate-500">{icon}</div>
      <div className="text-sm font-semibold text-slate-300">{title}</div>
      {children && <div className="max-w-sm text-sm text-slate-500">{children}</div>}
    </div>
  );
}

export function ErrorNote({ error }: { error: unknown }) {
  const message = error instanceof Error ? error.message : String(error);
  return (
    <div className="rounded-md border border-red-500/30 bg-red-500/10 px-3 py-2 text-sm text-red-300">
      {message}
    </div>
  );
}
