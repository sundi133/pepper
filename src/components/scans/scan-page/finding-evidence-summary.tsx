"use client";

import { ArrowRight, Route } from "lucide-react";
import { Reasoning } from "@/@ui/chatcn/reasoning";
import { findingEvidence, type EvidenceFinding } from "@/lib/finding-evidence";
import { cn } from "@/lib/utils";

const CLAIM_TONE = {
  positive: "border-chatcn-green-border bg-chatcn-green-bg text-chatcn-green",
  warning: "border-chatcn-amber-border bg-chatcn-amber-bg text-chatcn-amber",
  neutral: "border-border bg-muted text-muted-foreground",
} as const;

/**
 * The AI's evidence for a finding, shown above its report in the inbox: why the
 * model flagged it, the source-to-sink path, and short checkable claims. Only
 * what the finding's metadata actually carries is shown; nothing when it has none.
 */
export function FindingEvidenceSummary({ finding }: { finding: EvidenceFinding }) {
  const evidence = findingEvidence(finding);
  if (!evidence) return null;
  const { path, attackPath, reasoning, claims } = evidence;

  return (
    <section aria-label="AI evidence" className="space-y-3 rounded-xl border border-border bg-chatcn-bg-subtle p-3">
      {reasoning && (
        <Reasoning text={reasoning} state="done" label="Why the AI flagged this" defaultOpen />
      )}

      {path.length > 0 && (
        <div className="space-y-1.5">
          <p className="flex items-center gap-1.5 text-xs font-medium text-muted-foreground">
            <Route className="h-3.5 w-3.5" aria-hidden />
            Exploit path
          </p>
          <ol className="flex flex-wrap items-center gap-1.5">
            {path.map((step, i) => (
              <li key={`${i}-${step}`} className="flex min-w-0 items-center gap-1.5">
                {i > 0 && <ArrowRight className="h-3.5 w-3.5 shrink-0 text-muted-foreground" aria-hidden />}
                <code
                  className={cn(
                    "max-w-full break-all rounded-md border px-2 py-0.5 font-mono text-xs",
                    i === path.length - 1
                      ? "border-red-200 bg-red-50 text-red-700 dark:border-red-900/40 dark:bg-red-950/20 dark:text-red-400"
                      : "border-border bg-card text-foreground",
                  )}
                >
                  {step}
                </code>
              </li>
            ))}
          </ol>
        </div>
      )}

      {attackPath && <p className="text-xs leading-relaxed text-muted-foreground">{attackPath}</p>}

      {claims.length > 0 && (
        <ul className="flex flex-wrap gap-1.5" aria-label="Claims">
          {claims.map((c) => (
            <li
              key={c.label}
              className={cn("rounded-full border px-2 py-0.5 text-[11px] font-medium", CLAIM_TONE[c.tone])}
            >
              {c.label}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
