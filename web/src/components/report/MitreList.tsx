import { ExternalLink } from "lucide-react";
import type { MitreMapping } from "../../api/types";

export function MitreList({ mitre }: { mitre: MitreMapping[] }) {
  if (!mitre.length) return <p className="text-sm text-slate-500">No techniques mapped.</p>;
  return (
    <ul className="grid gap-2 lg:grid-cols-2">
      {mitre.map((m) => (
        <li key={m.id} className="panel p-3">
          <div className="flex items-start justify-between gap-2">
            <div>
              <span className="mono rounded bg-ink-700 px-1.5 py-0.5 text-sky-300">{m.id}</span>
              <div className="mt-1.5 text-sm font-medium text-slate-200">{m.name}</div>
            </div>
            <a
              href={`https://attack.mitre.org/techniques/${m.id.replace(".", "/")}/`}
              target="_blank"
              rel="noreferrer noopener"
              className="shrink-0 text-slate-500 hover:text-accent"
              title="Open on attack.mitre.org"
            >
              <ExternalLink className="h-4 w-4" />
            </a>
          </div>
          <p className="mt-1.5 text-sm text-slate-400">{m.why}</p>
        </li>
      ))}
    </ul>
  );
}
