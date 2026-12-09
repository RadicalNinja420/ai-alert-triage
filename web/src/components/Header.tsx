import { useQuery } from "@tanstack/react-query";
import { Cpu, FlaskConical, Lock, ShieldCheck, UserRound } from "lucide-react";
import { api } from "../api/client";
import { useAnalyst } from "../lib/analyst";

export function Header() {
  const [analyst, setAnalyst] = useAnalyst();
  const health = useQuery({ queryKey: ["health"], queryFn: api.health, staleTime: 60_000 });
  // An empty list usually means Ollama is not running yet: keep checking until it is.
  const models = useQuery({
    queryKey: ["models"],
    queryFn: api.models,
    staleTime: 300_000,
    refetchInterval: (q) => (q.state.data?.models.length ? false : 10_000),
  });
  // Show the model that will really be used (after fallback), never the configured name
  // while the list of installed models is still loading.
  const model = models.isLoading
    ? "checking Ollama…"
    : (models.data?.default ?? "no model: is Ollama running?");

  return (
    <header className="flex h-12 shrink-0 items-center justify-between gap-3 border-b border-ink-700 bg-ink-900 px-4">
      <div className="flex items-center gap-2.5">
        <ShieldCheck className="h-5 w-5 text-accent" />
        <span className="font-semibold tracking-tight text-slate-100">AI Alert Triage</span>
        <span className="hidden text-xs text-slate-500 lg:inline">local SOC assistant</span>
      </div>
      <div className="flex items-center gap-2 text-xs">
        <span
          className="hidden items-center gap-1.5 rounded-md border border-ink-700 px-2 py-1 text-slate-400 lg:inline-flex"
          title="The LLM runs on your machine. Only public indicators are sent for enrichment."
        >
          <Lock className="h-3.5 w-3.5 text-emerald-400" />
          Runs locally
        </span>
        {health.data?.mock_forced && (
          <span
            className="hidden items-center gap-1.5 rounded-md border border-ink-700 px-2 py-1 text-slate-400 md:inline-flex"
            title="No API keys configured: enrichment uses canned fixtures."
          >
            <FlaskConical className="h-3.5 w-3.5 text-violet-400" />
            Mock enrichment
          </span>
        )}
        <span
          className="inline-flex items-center gap-1.5 rounded-md border border-ink-700 px-2 py-1 font-mono text-slate-300"
          title="Ollama model used for new runs"
        >
          <Cpu className="h-3.5 w-3.5 text-accent" />
          {models.isError ? "Ollama offline" : model}
        </span>
        <label
          className="inline-flex items-center gap-1.5 rounded-md border border-ink-700 bg-ink-850 py-0.5 pl-2 pr-1 focus-within:border-accent/60"
          title="Recorded on every decision in the audit log. Stored in this browser only."
        >
          <UserRound className="h-3.5 w-3.5 text-slate-400" />
          <input
            value={analyst}
            onChange={(e) => setAnalyst(e.target.value)}
            placeholder="Your name"
            aria-label="Analyst name"
            maxLength={64}
            className="w-28 bg-transparent py-0.5 text-slate-200 placeholder:text-amber-300/70 focus:outline-none"
          />
        </label>
      </div>
    </header>
  );
}
