import { ClipboardPaste, X } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { ApiError } from "../api/client";
import { useAddAlert } from "../lib/queries";
import { ErrorNote } from "./ui";

const REQUIRED = ["alert_id", "rule_name", "timestamp", "source"] as const;

const EXAMPLE = `{
  "alert_id": "ALR-2001",
  "rule_name": "Suspicious outbound connection",
  "timestamp": "2026-12-09T10:15:00Z",
  "source": "edr / network telemetry",
  "severity_hint": "medium",
  "host": { "hostname": "FIN-WS-051", "ip": "10.10.8.51" },
  "dest_ip": "198.51.100.200"
}`;

/** Validate pasted text on the client first, so the analyst gets a precise message. */
export function checkAlertJson(text: string): { alert?: Record<string, unknown>; error?: string } {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (e) {
    return { error: `Not valid JSON: ${(e as Error).message}` };
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return { error: "The alert must be a JSON object." };
  }
  const missing = REQUIRED.filter((k) => typeof (parsed as Record<string, unknown>)[k] !== "string");
  if (missing.length) return { error: `Missing text field${missing.length > 1 ? "s" : ""}: ${missing.join(", ")}` };
  return { alert: parsed as Record<string, unknown> };
}

interface Props {
  onClose: () => void;
  onCreated: (alertId: string) => void;
}

export function PasteAlertDialog({ onClose, onCreated }: Props) {
  const [text, setText] = useState("");
  const [replace, setReplace] = useState(false);
  const [clientError, setClientError] = useState<string | null>(null);
  const add = useAddAlert();
  const area = useRef<HTMLTextAreaElement>(null);

  useEffect(() => {
    area.current?.focus();
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  function submit() {
    const { alert, error } = checkAlertJson(text);
    setClientError(error ?? null);
    if (!alert) return;
    add.mutate({ alert, replace }, { onSuccess: (s) => onCreated(s.alert_id) });
  }

  const conflict = add.error instanceof ApiError && add.error.status === 409;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4"
      onMouseDown={(e) => e.target === e.currentTarget && onClose()}
    >
      <div role="dialog" aria-modal="true" aria-labelledby="paste-title" className="panel w-full max-w-2xl shadow-2xl">
        <div className="flex items-center justify-between border-b border-ink-700 px-4 py-3">
          <h2 id="paste-title" className="flex items-center gap-2 text-sm font-semibold text-slate-100">
            <ClipboardPaste className="h-4 w-4 text-accent" /> Add an alert
          </h2>
          <button onClick={onClose} className="text-slate-500 hover:text-slate-200" aria-label="Close">
            <X className="h-4 w-4" />
          </button>
        </div>
        <div className="space-y-3 p-4">
          <p className="text-xs text-slate-400">
            Paste a SIEM alert as JSON. It is stored locally in the inbox; only its public indicators can
            ever be looked up. Required: <span className="mono">{REQUIRED.join(", ")}</span>.
          </p>
          <textarea
            ref={area}
            value={text}
            onChange={(e) => setText(e.target.value)}
            rows={14}
            spellCheck={false}
            placeholder={EXAMPLE}
            aria-label="Alert JSON"
            className="mono w-full resize-y rounded-md border border-ink-600 bg-ink-900 p-3 placeholder:text-slate-700"
          />
          {clientError && <ErrorNote error={clientError} />}
          {add.isError && <ErrorNote error={add.error} />}
          {conflict && (
            <label className="flex items-center gap-2 text-xs text-slate-300">
              <input type="checkbox" checked={replace} onChange={(e) => setReplace(e.target.checked)} />
              Replace the pasted alert that has this ID
            </label>
          )}
        </div>
        <div className="flex justify-end gap-2 border-t border-ink-700 px-4 py-3">
          <button className="btn-ghost" onClick={onClose}>
            Cancel
          </button>
          <button className="btn-primary" onClick={submit} disabled={!text.trim() || add.isPending}>
            Add to queue
          </button>
        </div>
      </div>
    </div>
  );
}
