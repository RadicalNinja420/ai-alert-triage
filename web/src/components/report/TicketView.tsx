import { Check, Copy } from "lucide-react";
import { useState } from "react";
import Markdown from "react-markdown";
import remarkGfm from "remark-gfm";

/** The ticket is model-written text: rendered as Markdown, never as raw HTML. */
export function TicketView({ markdown }: { markdown: string }) {
  const [copied, setCopied] = useState(false);

  async function copy() {
    try {
      await navigator.clipboard.writeText(markdown);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      /* clipboard unavailable: user can still select the text */
    }
  }

  return (
    <div className="panel relative">
      <button onClick={copy} className="btn-ghost absolute right-2 top-2 py-1 text-xs">
        {copied ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
        {copied ? "Copied" : "Copy Markdown"}
      </button>
      <article className="ticket max-w-none p-4 pr-36 text-sm leading-relaxed text-slate-300">
        <Markdown
          remarkPlugins={[remarkGfm]}
          skipHtml
          components={{
            h1: (p) => <h3 className="mb-2 mt-1 text-base font-semibold text-slate-100" {...p} />,
            h2: (p) => <h3 className="mb-2 mt-4 text-base font-semibold text-slate-100" {...p} />,
            h3: (p) => <h4 className="mb-1.5 mt-3 font-semibold text-slate-200" {...p} />,
            ul: (p) => <ul className="mb-2 list-disc space-y-0.5 pl-5" {...p} />,
            ol: (p) => <ol className="mb-2 list-decimal space-y-0.5 pl-5" {...p} />,
            p: (p) => <p className="mb-2" {...p} />,
            code: (p) => <code className="mono rounded bg-ink-700 px-1 py-0.5 text-sky-200" {...p} />,
            strong: (p) => <strong className="font-semibold text-slate-100" {...p} />,
            a: ({ href, children }) => (
              <a href={href} target="_blank" rel="noreferrer noopener" className="text-accent underline">
                {children}
              </a>
            ),
            table: (p) => <table className="mb-2 w-full text-left text-xs" {...p} />,
            th: (p) => <th className="border-b border-ink-600 px-2 py-1" {...p} />,
            td: (p) => <td className="border-b border-ink-800 px-2 py-1" {...p} />,
          }}
        >
          {markdown}
        </Markdown>
      </article>
    </div>
  );
}
