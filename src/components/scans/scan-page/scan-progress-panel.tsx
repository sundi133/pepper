"use client";

import { Check, Clock, Sparkles, Timer } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Progress } from "@/components/ui/progress";
import { Reasoning } from "@/@ui/chatcn/reasoning";
import {
  computeScanProgress,
  isScannerProgressKey,
  reasoningTails,
} from "@/lib/scan-progress";
import { cn } from "@/lib/utils";
import type { computeEta } from "./scan-page-format";
import type { ScanData } from "./types";

/** Progress, ETA, per-scanner status and the live model-thinking feed for an active scan. */
export function ScanProgressPanel({
  scan,
  isActive,
  isPaused,
  etaInfo,
}: {
  scan: ScanData;
  isActive: boolean;
  isPaused: boolean;
  etaInfo: ReturnType<typeof computeEta> | null;
}) {
  return (
    <div className="overflow-hidden rounded-xl border border-border bg-card shadow-sm dark:border-border/50">
      <div className="px-5 py-5 sm:px-6">
        <div className="space-y-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <div className="flex h-6 w-6 items-center justify-center rounded-md bg-accent dark:bg-muted/40">
                <div className="h-3 w-3 animate-spin rounded-full border-2 border-muted-foreground border-t-transparent" />
              </div>
              <span className="text-sm font-semibold text-foreground">
                {isPaused ? "Scan paused" : "Scanning..."}
              </span>
            </div>
            <span className="text-xs font-medium text-foreground">
              {etaInfo?.etaText}
            </span>
          </div>
          <Progress
            value={computeScanProgress(scan.scannerProgress, scan.status)}
            className="h-2 [&>div]:bg-primary"
          />
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted-foreground">
            {etaInfo?.elapsedText && (
              <span className="inline-flex items-center gap-1">
                <Clock className="h-3 w-3" aria-hidden />
                {etaInfo.elapsedText}
              </span>
            )}
            {etaInfo?.fileProgressText && (
              <span className="inline-flex items-center gap-1">
                <Timer className="h-3 w-3" aria-hidden />
                {etaInfo.fileProgressText}
              </span>
            )}
          </div>
          {scan.scannerProgress &&
            Object.keys(scan.scannerProgress).length > 0 && (
              <div className="flex flex-wrap gap-1.5">
                {Object.entries(
                  scan.scannerProgress as Record<
                    string,
                    {
                      status: string;
                      findingsCount: number;
                      filesCompleted?: number;
                      filesTotal?: number;
                    }
                  >,
                )
                  // __reasoning__ and __stats__ are reserved stores, not scanners.
                  .filter(([name]) => isScannerProgressKey(name))
                  .map(([name, info]) => (
                  <Badge
                    key={name}
                    variant={info.status === "DONE" ? "default" : "secondary"}
                    className={cn(
                      "gap-1.5 text-xs font-medium",
                      info.status === "DONE"
                        ? "bg-chatcn-green-bg text-chatcn-green hover:bg-chatcn-green-bg"
                        : "bg-accent text-foreground dark:bg-muted/30",
                    )}
                  >
                    {info.status === "DONE" ? (
                      <>
                        <Check className="h-3 w-3 shrink-0" aria-hidden />
                        <span>{name}</span>
                      </>
                    ) : (
                      <span>
                        {name}{info.filesTotal ? ` (${info.filesCompleted ?? 0}/${info.filesTotal})` : ""}
                      </span>
                    )}
                  </Badge>
                ))}
              </div>
            )}
          {/* Live model reasoning: what each AI scanner is thinking, as it
              streams. Only shown when a reasoning model actually emitted
              tokens, so non-reasoning scans are unaffected. */}
          {(() => {
            const tails = reasoningTails(
              scan.scannerProgress as Record<string, unknown> | null,
            );
            if (!tails) return null;
            return (
              <div className="mt-1 space-y-2 rounded-xl border border-border bg-card p-3 shadow-xs">
                <div className="flex items-center gap-1.5 text-xs font-medium text-foreground">
                  <Sparkles className="h-3.5 w-3.5 text-muted-foreground" aria-hidden />
                  Model thinking
                </div>
                <p className="text-[11px] leading-snug text-muted-foreground">
                  The latest thought is at the bottom (it streams like a log).
                  Each AI scanner reviews files in parallel, so the text can
                  jump between files; the clean, per-finding reasoning is in
                  the scan&apos;s AI report.
                </p>
                {Object.entries(tails).map(([name, text]) => (
                  // Open by default (the feed was always visible) and kept
                  // scrolled to the newest line, as before. The scanner name
                  // replaces the elapsed-time label, which would be wrong
                  // for a page opened mid-scan or after it finished.
                  <Reasoning
                    key={name}
                    text={text}
                    state={isActive ? "streaming" : "done"}
                    label={name}
                    defaultOpen
                    stickToBottom
                    className="break-words"
                  />
                ))}
              </div>
            );
          })()}
        </div>
      </div>
    </div>
  );
}
