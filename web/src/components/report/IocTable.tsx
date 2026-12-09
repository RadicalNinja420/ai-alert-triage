import clsx from "clsx";
import { Globe, Lock } from "lucide-react";
import type { IOC } from "../../api/types";
import { riskOf, summariseResult } from "../../lib/format";
import { Breakable } from "../Breakable";

const RISK_STYLE = {
  high: "bg-red-500/15 text-red-300",
  medium: "bg-amber-500/15 text-amber-300",
  low: "bg-emerald-500/10 text-emerald-300",
  none: "bg-ink-700 text-slate-400",
} as const;

export function IocTable({ iocs }: { iocs: IOC[] }) {
  if (!iocs.length) return <p className="text-sm text-slate-500">No indicators were extracted.</p>;
  return (
    <div className="overflow-hidden rounded-lg border border-ink-700">
      <table className="w-full text-sm">
        <thead className="bg-ink-800 text-left">
          <tr>
            <th className="label px-3 py-2">Type</th>
            <th className="label px-3 py-2">Indicator</th>
            <th className="label px-3 py-2">Leaves machine?</th>
            <th className="label px-3 py-2">Enrichment</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-ink-800">
          {iocs.map((ioc) => (
            <tr key={`${ioc.type}:${ioc.value}`} className="align-top hover:bg-ink-800/40">
              <td className="px-3 py-2 text-xs uppercase text-slate-400">{ioc.type}</td>
              <td className="mono max-w-[22rem] px-3 py-2 text-slate-200">
                <Breakable text={ioc.value} />
              </td>
              <td className="whitespace-nowrap px-3 py-2">
                {ioc.external ? (
                  <span className="inline-flex items-center gap-1 text-xs text-sky-300">
                    <Globe className="h-3.5 w-3.5" /> may be looked up
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1 text-xs text-slate-500">
                    <Lock className="h-3.5 w-3.5" /> never
                  </span>
                )}
              </td>
              <td className="px-3 py-2">
                {ioc.enrichment.length === 0 ? (
                  <span className="text-xs text-slate-600">{ioc.external ? "not checked" : "-"}</span>
                ) : (
                  <ul className="space-y-1">
                    {ioc.enrichment.map((e, i) => (
                      <li key={i}>
                        <span className={clsx("rounded px-1.5 py-0.5 text-xs", RISK_STYLE[riskOf(e)])}>
                          {summariseResult(e)}
                        </span>
                        {e.cached && <span className="ml-1.5 text-[10px] text-slate-500">cached</span>}
                      </li>
                    ))}
                  </ul>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
