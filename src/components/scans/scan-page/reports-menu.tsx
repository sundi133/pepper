"use client";

import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import {
  ArrowUpRight,
  BarChart3,
  ChevronDown,
  ClipboardCheck,
  Code2,
  Download,
  FileSpreadsheet,
  FileText,
  Globe,
  Sparkles,
} from "lucide-react";
import { cn } from "@/lib/utils";

type ReportFormat = "pdf" | "html" | "csv";

const FORMAT_META: Record<ReportFormat, { label: string; icon: typeof FileText }> = {
  pdf: { label: "PDF", icon: FileText },
  html: { label: "HTML", icon: Globe },
  csv: { label: "CSV", icon: FileSpreadsheet },
};

type ReportOption = {
  key: string;
  title: string;
  audience: string;
  description: string;
  icon: typeof FileText;
  tone: string;
  formats: ReportFormat[];
  url: (fmt: ReportFormat) => string;
};

const AUDIENCE_TAG =
  "rounded-full bg-muted px-1.5 py-0.5 text-[10px] font-medium text-muted-foreground";

function FormatChip({ format, onSelect }: { format: ReportFormat; onSelect: () => void }) {
  const { label, icon: Icon } = FORMAT_META[format];
  return (
    <DropdownMenuItem
      onSelect={onSelect}
      className="h-7 gap-1.5 rounded-md border border-border bg-card px-2.5 py-0 text-xs font-medium text-foreground shadow-xs data-[highlighted]:border-border data-[highlighted]:bg-muted data-[highlighted]:text-foreground"
    >
      <Icon className="size-3.5" />
      {label}
    </DropdownMenuItem>
  );
}

function ReportCard({ option }: { option: ReportOption }) {
  const Icon = option.icon;
  return (
    <div className="flex gap-3 rounded-lg p-3 transition-colors hover:bg-muted">
      <div
        className={cn(
          "flex h-9 w-9 shrink-0 items-center justify-center rounded-lg ring-1 ring-inset",
          option.tone,
        )}
      >
        <Icon className="size-4" />
      </div>
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
          <span className="text-sm font-semibold text-foreground">
            {option.title}
          </span>
          <span className={AUDIENCE_TAG}>{option.audience}</span>
        </div>
        <p className="mt-0.5 text-xs leading-snug text-muted-foreground">
          {option.description}
        </p>
        <div className="mt-2.5 flex flex-wrap gap-1.5">
          {option.formats.map((fmt) => (
            <FormatChip
              key={fmt}
              format={fmt}
              onSelect={() => window.open(option.url(fmt), "_blank")}
            />
          ))}
        </div>
      </div>
    </div>
  );
}

export function ReportsMenu({
  scanId,
  canOpenCompliance,
  onOpenCompliance,
  canOpenCustom,
  onOpenCustom,
}: {
  scanId: string;
  canOpenCompliance: boolean;
  onOpenCompliance: () => void;
  canOpenCustom: boolean;
  onOpenCustom: () => void;
}) {
  const downloadable: ReportOption[] = [
    {
      key: "developer",
      title: "Developer report",
      audience: "For engineers",
      description: "Full technical findings with repro steps, impact and fixes.",
      icon: Code2,
      tone: "bg-muted text-foreground ring-border dark:bg-muted/50",
      formats: ["pdf", "html", "csv"],
      url: (fmt) => `/api/scans/${scanId}/findings/export?format=${fmt}`,
    },
    {
      key: "executive",
      title: "Executive report",
      audience: "For leadership",
      description: "Risk posture, top business risks and a remediation roadmap.",
      icon: BarChart3,
      tone: "bg-amber-50 text-amber-600 ring-amber-100 dark:bg-amber-950/40 dark:text-amber-400 dark:ring-amber-900",
      formats: ["pdf", "html"],
      url: (fmt) => `/api/scans/${scanId}/reports/executive?format=${fmt}`,
    },
  ];

  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button
          variant="outline"
          className="group h-8 gap-1.5 border-border px-2.5 text-xs text-muted-foreground data-[state=open]:border-border data-[state=open]:bg-muted data-[state=open]:text-foreground"
        >
          <Download className="h-3.5 w-3.5" />
          Reports
          <ChevronDown className="h-3 w-3 opacity-70 transition-transform duration-150 group-data-[state=open]:rotate-180" />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent
        align="end"
        sideOffset={6}
        className="w-[min(380px,calc(100vw-2rem))] rounded-xl p-0 shadow-lg"
      >
        <div className="border-b border-border px-4 py-3">
          <p className="text-sm font-semibold text-foreground">
            Download reports
          </p>
          <p className="text-xs text-muted-foreground">
            Pick the audience, then a format. Opens in a new tab.
          </p>
        </div>
        <div className="space-y-0.5 p-1.5">
          {downloadable.map((opt) => (
            <ReportCard key={opt.key} option={opt} />
          ))}
        </div>
        <DropdownMenuSeparator className="m-0" />
        <div className="p-1.5">
          <DropdownMenuItem
            disabled={!canOpenCompliance}
            onSelect={onOpenCompliance}
            className="group items-start gap-3 rounded-lg p-3 data-[highlighted]:bg-chatcn-green-bg"
          >
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-chatcn-green-bg text-chatcn-green ring-1 ring-inset ring-chatcn-green-border">
              <ClipboardCheck className="size-4" />
            </div>
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                <span className="text-sm font-semibold text-foreground">
                  Compliance report
                </span>
                <span className={AUDIENCE_TAG}>For auditors</span>
              </div>
              <p className="mt-0.5 text-xs leading-snug text-muted-foreground">
                {canOpenCompliance
                  ? "Map findings to ISO 27001, SOC 2, PCI DSS and more, then export PDF / HTML."
                  : "Available once the scan has completed."}
              </p>
            </div>
            <ArrowUpRight className="mt-0.5 size-4 text-muted-foreground transition-transform group-data-[highlighted]:-translate-y-0.5 group-data-[highlighted]:translate-x-0.5 group-data-[highlighted]:text-chatcn-green" />
          </DropdownMenuItem>
          <DropdownMenuItem
            disabled={!canOpenCustom}
            onSelect={onOpenCustom}
            className="group items-start gap-3 rounded-lg p-3 data-[highlighted]:bg-chatcn-purple-bg"
          >
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-chatcn-purple-bg text-chatcn-purple ring-1 ring-inset ring-chatcn-purple-border">
              <Sparkles className="size-4" />
            </div>
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                <span className="text-sm font-semibold text-foreground">
                  Custom report…
                </span>
                <span className={AUDIENCE_TAG}>Your template</span>
              </div>
              <p className="mt-0.5 text-xs leading-snug text-muted-foreground">
                {canOpenCustom
                  ? "AI fills one of your organization's report templates with this scan's data."
                  : "Available once the scan has finished."}
              </p>
            </div>
          </DropdownMenuItem>
        </div>
      </DropdownMenuContent>
    </DropdownMenu>
  );
}
