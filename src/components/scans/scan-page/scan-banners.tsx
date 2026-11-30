"use client";

import { AlertTriangle, Check } from "lucide-react";
import type { ScanData } from "./types";

/** Findings from the previous scan that this scan no longer detects. */
export function AutoResolvedBanner({ scan }: { scan: ScanData }) {
  return (
    <>
      {scan.status === "COMPLETED" && (scan as { autoResolvedCount?: number }).autoResolvedCount ? (
        <div className="flex items-center gap-3 rounded-xl border border-chatcn-green-border bg-chatcn-green-bg px-5 py-3 text-sm text-chatcn-green">
          <div className="flex h-7 w-7 items-center justify-center rounded-lg bg-chatcn-green-bg">
            <Check className="h-3.5 w-3.5 text-chatcn-green" />
          </div>
          <span className="font-medium">
            <span className="font-bold">{(scan as { autoResolvedCount?: number }).autoResolvedCount}</span>
            {" "}previously-open{" "}
            {(scan as { autoResolvedCount?: number }).autoResolvedCount === 1 ? "finding was" : "findings were"}{" "}
            auto-resolved — no longer detected in this scan.
          </span>
        </div>
      ) : null}
    </>
  );
}

/** Failed/cancelled details, or the "incomplete scan" note when AI analysis could not run. */
export function ScanErrorBanners({ scan }: { scan: ScanData }) {
  return (
    <>
      {/* Error / stop details */}
      {scan.errorMessage &&
        (scan.status === "FAILED" || scan.status === "CANCELLED") && (
        <div className="overflow-hidden rounded-xl border border-red-200 bg-red-50 dark:border-red-900/40 dark:bg-red-950/20">
          <div className="flex items-start gap-3 px-5 py-5 sm:px-6">
            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-red-100 dark:bg-red-900/40">
              <AlertTriangle className="h-4 w-4 text-red-600 dark:text-red-400" />
            </div>
            <div className="space-y-2 min-w-0">
              <span className="text-sm font-semibold text-red-700 dark:text-red-400">
                {scan.status === "FAILED" ? "Scan failed" : "Scan cancelled"}
              </span>
              <p className="text-sm leading-relaxed text-foreground whitespace-pre-wrap break-words">
                {scan.errorMessage}
              </p>
            </div>
          </div>
        </div>
      )}

      {/* A completed scan whose AI analysis could not run (provider refused) */}
      {scan.errorMessage && scan.status === "COMPLETED" && (
        <div className="overflow-hidden rounded-xl border border-amber-300 bg-amber-50 dark:border-amber-900/50 dark:bg-amber-950/20">
          <div className="flex items-start gap-3 px-5 py-5 sm:px-6">
            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-amber-100 dark:bg-amber-900/40">
              <AlertTriangle className="h-4 w-4 text-amber-600 dark:text-amber-400" />
            </div>
            <div className="space-y-2 min-w-0">
              <span className="text-sm font-semibold text-amber-800 dark:text-amber-300">Incomplete scan</span>
              <p className="text-sm leading-relaxed text-foreground whitespace-pre-wrap break-words">
                {scan.errorMessage}
              </p>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
