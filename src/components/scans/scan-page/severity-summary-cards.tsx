"use client";

import { AlertTriangle, CheckCircle2, Info, Shield, Siren } from "lucide-react";
import { cn } from "@/lib/utils";
import type { ScanData } from "./types";

const SEVERITY_CARDS = [
  {
    key: "CRITICAL",
    label: "Critical",
    countKey: "criticalCount",
    action: "Fix immediately",
    icon: Siren,
    tone: "border-red-200 dark:border-red-900/40",
    iconBg: "bg-red-100 dark:bg-red-900/40",
    text: "text-red-700 dark:text-red-400",
    ring: "ring-red-400",
  },
  {
    key: "HIGH",
    label: "High",
    countKey: "highCount",
    action: "Fix this sprint",
    icon: AlertTriangle,
    tone: "border-orange-200 dark:border-orange-900/40",
    iconBg: "bg-orange-100 dark:bg-orange-900/40",
    text: "text-orange-700 dark:text-orange-400",
    ring: "ring-orange-400",
  },
  {
    key: "MEDIUM",
    label: "Medium",
    countKey: "mediumCount",
    action: "Plan a fix",
    icon: Shield,
    tone: "border-yellow-200 dark:border-yellow-900/40",
    iconBg: "bg-yellow-100 dark:bg-yellow-900/40",
    text: "text-yellow-700 dark:text-yellow-400",
    ring: "ring-yellow-400",
  },
  {
    key: "LOW",
    label: "Low",
    countKey: "lowCount",
    action: "Fix when convenient",
    icon: CheckCircle2,
    tone: "border-chatcn-blue-border",
    iconBg: "bg-chatcn-blue-bg",
    text: "text-chatcn-blue",
    ring: "ring-chatcn-blue-border",
  },
  {
    key: "INFO",
    label: "Info",
    countKey: "infoCount",
    action: "For awareness",
    icon: Info,
    tone: "border-chatcn-teal-border",
    iconBg: "bg-chatcn-teal-bg",
    text: "text-chatcn-teal",
    ring: "ring-chatcn-teal-border",
  },
] as const;

/** Severity totals; each card filters the findings below. */
export function SeveritySummaryCards({
  scan,
  severityFilter,
  setSeverityFilter,
}: {
  scan: ScanData;
  severityFilter: string;
  setSeverityFilter: (value: string) => void;
}) {
  return (
    <div
      className={cn(
        "grid grid-cols-2 gap-3 lg:gap-4",
        scan.infoCount > 0 ? "sm:grid-cols-3 lg:grid-cols-5" : "sm:grid-cols-4",
      )}
    >
      {SEVERITY_CARDS.filter((c) => c.key !== "INFO" || scan.infoCount > 0).map((c) => {
        const count = scan[c.countKey];
        const active = severityFilter === c.key;
        const Icon = c.icon;
        return (
          <button
            key={c.key}
            type="button"
            aria-pressed={active}
            title={active ? "Show all severities" : `Show only ${c.label.toLowerCase()} findings`}
            onClick={() => {
              setSeverityFilter(active ? "all" : c.key);
              document.getElementById("scan-findings")?.scrollIntoView({ behavior: "smooth", block: "start" });
            }}
            className={cn(
              "rounded-xl border bg-card p-4 text-left shadow-xs transition-shadow hover:shadow-chatcn-sm-hover focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
              c.tone,
              active && "ring-2 ring-offset-1 ring-offset-background",
              active && c.ring,
              severityFilter !== "all" && !active && "opacity-60 hover:opacity-100",
            )}
          >
            <div className="flex items-center gap-2">
              <div className={cn("flex h-7 w-7 items-center justify-center rounded-lg", c.iconBg)}>
                <Icon className={cn("h-3.5 w-3.5", c.text)} />
              </div>
              <span className={cn("text-xs font-semibold", c.text)}>{c.label}</span>
            </div>
            <p className={cn("mt-2 text-2xl font-bold tabular-nums", c.text)}>{count}</p>
            <p className="mt-0.5 text-[11px] text-muted-foreground">
              {count > 0 ? c.action : "None found"}
            </p>
          </button>
        );
      })}
    </div>
  );
}
