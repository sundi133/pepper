"use client";

import { useMemo, useRef, useState, type KeyboardEvent } from "react";
import { FindingDetailInline } from "@/components/scans/finding-detail-panel";
import { groupFindingsForInbox } from "@/lib/finding-evidence";
import type { FixPrScanSourceContext } from "@/lib/open-fix-pr-client";
import { cn } from "@/lib/utils";
import { FindingEvidenceSummary } from "./finding-evidence-summary";
import type { Finding } from "./types";

const SEVERITY_DOT: Record<string, string> = {
  CRITICAL: "bg-red-600",
  HIGH: "bg-orange-500",
  MEDIUM: "bg-yellow-500",
  LOW: "bg-chatcn-blue",
  INFO: "bg-chatcn-teal",
};

/**
 * Inbox view of a scan's findings: grouped by the decision they need, with the
 * selected finding's AI evidence and full report (all existing actions) beside it.
 * Uses the same findings, filters and refresh as the table view.
 */
export function FindingsInbox({
  findings,
  falsePositiveCount,
  sourceContext,
  onStatusChange,
}: {
  findings: Finding[];
  falsePositiveCount: number;
  sourceContext: FixPrScanSourceContext;
  onStatusChange: () => unknown;
}) {
  const groups = useMemo(() => groupFindingsForInbox(findings), [findings]);
  const ordered = useMemo(() => groups.flatMap((g) => g.findings), [groups]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const rowRefs = useRef(new Map<string, HTMLButtonElement>());

  // Keep the selection when it is still listed (e.g. after a status change moves
  // it to another group); otherwise fall back to the first finding.
  const selected = ordered.find((f) => f.id === selectedId) ?? ordered[0] ?? null;

  const select = (id: string, focus = false) => {
    setSelectedId(id);
    if (focus) rowRefs.current.get(id)?.focus();
  };

  const onKeyDown = (e: KeyboardEvent<HTMLElement>) => {
    if (!selected || (e.key !== "ArrowDown" && e.key !== "ArrowUp")) return;
    const i = ordered.findIndex((f) => f.id === selected.id);
    const next = ordered[e.key === "ArrowDown" ? i + 1 : i - 1];
    if (next) {
      e.preventDefault();
      select(next.id, true);
    }
  };

  if (ordered.length === 0) {
    return (
      <div className="px-5 py-10 text-center text-sm text-muted-foreground">
        No findings match these filters.
        {falsePositiveCount > 0 && (
          <> {falsePositiveCount} ruled out as false positives {falsePositiveCount === 1 ? "is" : "are"} hidden.</>
        )}
      </div>
    );
  }

  return (
    <div className="grid min-w-0 lg:grid-cols-[minmax(260px,340px)_minmax(0,1fr)]">
      <nav
        aria-label="Findings"
        onKeyDown={onKeyDown}
        className="min-w-0 border-b border-border lg:max-h-[75vh] lg:overflow-y-auto lg:border-r lg:border-b-0"
      >
        {groups.map((group) => (
          <div key={group.key} className="py-2">
            <p className="px-4 pb-1 pt-2 text-xs font-medium text-muted-foreground">
              {group.title} · {group.findings.length}
            </p>
            <ul>
              {group.findings.map((f) => {
                const isSelected = f.id === selected?.id;
                return (
                  <li key={f.id} className="px-2">
                    <button
                      type="button"
                      ref={(el) => {
                        if (el) rowRefs.current.set(f.id, el);
                        else rowRefs.current.delete(f.id);
                      }}
                      aria-current={isSelected ? "true" : undefined}
                      onClick={() => select(f.id)}
                      className={cn(
                        "w-full min-w-0 rounded-lg px-2.5 py-2 text-left transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                        isSelected ? "bg-muted" : "hover:bg-muted/60",
                      )}
                    >
                      <span className="flex items-center gap-1.5 text-[11px] text-muted-foreground">
                        <span
                          className={cn("h-1.5 w-1.5 shrink-0 rounded-full", SEVERITY_DOT[f.severity] ?? "bg-muted-foreground")}
                          aria-hidden
                        />
                        <span className="capitalize">{f.severity.toLowerCase()}</span>
                        {f.isNew === true && (
                          <span className="rounded border border-border px-1 text-[10px] text-foreground">New</span>
                        )}
                        {typeof f.confidence === "number" && f.confidence > 0 && (
                          <span className="ml-auto tabular-nums">{Math.round(Math.min(1, f.confidence) * 100)}%</span>
                        )}
                      </span>
                      <span className="mt-0.5 line-clamp-2 block text-sm font-medium text-foreground">{f.title}</span>
                      {f.filePath && (
                        <span className="mt-0.5 block truncate font-mono text-[11px] text-muted-foreground">
                          {f.filePath}
                          {f.startLine ? `:${f.startLine}` : ""}
                        </span>
                      )}
                    </button>
                  </li>
                );
              })}
            </ul>
          </div>
        ))}
        <div className="space-y-1 border-t border-border px-4 py-3 text-[11px] text-muted-foreground">
          {falsePositiveCount > 0 && (
            <p>
              {falsePositiveCount} ruled out as false positive{falsePositiveCount === 1 ? "" : "s"} (hidden)
            </p>
          )}
          <p>Switch to Table to change several findings at once.</p>
        </div>
      </nav>

      <div className="min-w-0 p-3 sm:p-4">
        {selected && (
          <FindingDetailInline
            key={selected.id}
            finding={selected}
            sourceContext={sourceContext}
            onStatusChange={() => onStatusChange()}
            summary={<FindingEvidenceSummary finding={selected} />}
          />
        )}
      </div>
    </div>
  );
}
