"use client";

import { useState, useEffect } from "react";
import type { ReactNode } from "react";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import { SeverityBadge } from "./scan-status-badge";
import { Badge } from "@/components/ui/badge";
import { ScrollArea } from "@/components/ui/scroll-area";
import { SCANNER_LABELS, isPatternBasedScanner } from "@/lib/constants";
import {
  buildStoredFindingReport,
  findingReportSummaryLead,
  renderReportPlainText,
  stripReportMarkdown,
} from "@/lib/finding-report";
import {
  githubBlobLineUrl,
  parseGithubRepo,
  resolveGithubRepoUrlForOpenPr,
} from "@/lib/github-source-link";
import {
  type FixPrScanSourceContext,
  fixPrUnavailableReason,
  resolveGithubRepoForFixPr,
} from "@/lib/open-fix-pr-client";
import { runOpenFixPrFlow } from "@/lib/open-fix-pr-flow";
import {
  ExternalLink,
  Sparkles,
  GitPullRequest,
  Copy,
  ShieldCheck,
  Bug,
  FileCode,
  ListChecks,
  AlertTriangle,
  Shield,
  Terminal,
  Code2,
  ScrollText,
  FileSearch,
  CheckCircle2,
  Siren,
  Braces,
  MousePointerClick,
  Binary,
  Loader2,
  KeyRound,
  ShieldAlert,
  Package,
  BarChart3,
  Trash2,
  Search,
  Link2,
  Wrench,
  Server,
  FileText,
  ListOrdered,
} from "lucide-react";
import { cn } from "@/lib/utils";
import { requestGeneratedDetails } from "@/lib/finding-details-client";
import {
  advisoryUrl,
  cweUrl,
  exploitPriority,
  fixGuidance,
  impactForWeakness,
  upgradeRisk,
  type ExploitPriority,
} from "@/lib/sca-insights";
import {
  decompiledOriginOf,
  decompilerLabel,
  isDecompiledFinding,
} from "@/lib/compiled-scan/finding-origin";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  DropdownMenu,
  DropdownMenuTrigger,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
} from "@/components/ui/dropdown-menu";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { toast } from "sonner";
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from "@/components/ui/tooltip";
import { CodeBlock } from "@/@ui/chatcn/code-block";


/**
 * Urgency panel content for a malicious-package finding.
 *
 * Previously hardcoded to "CRITICAL / Remove immediately / Remove dependency
 * now" for every finding, which contradicted the severity badge and gave
 * impossible advice for transitive dependencies. A confirmed malware advisory
 * genuinely does warrant removal; a heuristic MEDIUM does not.
 */
function maliciousUrgency(
  severity: string,
  metadata: Record<string, unknown> | undefined,
) {
  const confirmedMalware =
    metadata?.source === "osv-malware-db" ||
    typeof metadata?.osvId === "string";

  if (confirmedMalware || severity === "CRITICAL") {
    return {
      dot: "bg-red-500",
      headline: confirmedMalware
        ? "Known malicious package — remove immediately"
        : "Remove immediately",
      action: confirmedMalware
        ? "Remove the dependency and rotate any credentials available on machines where it was installed."
        : "Remove or replace this dependency.",
      boxClass: "border-red-500/30 bg-red-950/20 dark:bg-red-950/40",
      titleClass: "text-red-500 dark:text-red-400",
      bodyClass: "text-red-600 dark:text-red-300",
    };
  }

  if (severity === "HIGH") {
    return {
      dot: "bg-orange-500",
      headline: "Review before shipping",
      action:
        "Verify the package and its install scripts, then remove or pin it if you cannot account for the behaviour.",
      boxClass: "border-orange-500/30 bg-orange-950/20 dark:bg-orange-950/40",
      titleClass: "text-orange-500 dark:text-orange-400",
      bodyClass: "text-orange-600 dark:text-orange-300",
    };
  }

  return {
    dot: "bg-yellow-500",
    headline: "Worth a look, not urgent",
    action:
      "Confirm the package is the one you intended and that its install behaviour is expected. No action needed if it checks out.",
    boxClass: "border-yellow-500/30 bg-yellow-950/10 dark:bg-yellow-950/30",
    titleClass: "text-yellow-600 dark:text-yellow-400",
    bodyClass: "text-yellow-700 dark:text-yellow-300",
  };
}

const FINDING_STATUSES = [
  { value: "OPEN", label: "Open", color: "bg-yellow-100 text-yellow-800" },
  {
    value: "IN_PROGRESS",
    label: "In Progress",
    color: "bg-chatcn-blue-bg text-chatcn-blue",
  },
  {
    value: "FALSE_POSITIVE",
    label: "False Positive",
    color: "bg-muted text-muted-foreground",
  },
  {
    value: "ACCEPTED_RISK",
    label: "Accepted Risk",
    color: "bg-chatcn-purple-bg text-chatcn-purple",
  },
  {
    value: "RESOLVED",
    label: "Resolved",
    color: "bg-chatcn-green-bg text-chatcn-green",
  },
] as const;

interface Finding {
  id: string;
  scanner: string;
  severity: string;
  title: string;
  description: string;
  status?: string;
  filePath?: string;
  startLine?: number;
  endLine?: number;
  snippet?: string;
  ruleId?: string;
  cweId?: string;
  cveId?: string;
  confidence?: number;
  metadata?: Record<string, unknown>;
}

/** Scan/repo context for GitHub line links, AI fix, and opening a fix PR. */
export type FindingScanSourceContext = FixPrScanSourceContext;

interface FindingDetailPanelProps {
  finding: Finding | null;
  open: boolean;
  onClose: () => void;
  onStatusChange?: (findingId: string, status: string) => void;
  sourceContext?: FindingScanSourceContext;
}

type FindingDetailInlineProps = {
  finding: Finding | null;
  onStatusChange?: (findingId: string, status: string) => void;
  sourceContext?: FindingScanSourceContext;
  /** Optional content above the report (the inbox's AI evidence). Omitted = unchanged output. */
  summary?: ReactNode;
};

interface FindingReport {
  vulnerabilityName: string;
  summary: string;
  stepsToReproduce: string[];
  impact: string;
  remediation: string[];
}

// ─── CWE/CVE Link Helpers ────────────────────────────────────────────

function getCweUrl(cweId: string): string {
  const num = cweId.replace("CWE-", "");
  return `https://cwe.mitre.org/data/definitions/${num}.html`;
}

function getCveUrl(cveId: string): string {
  return `https://nvd.nist.gov/vuln/detail/${cveId}`;
}

function formatFindingLocation(finding: Finding): string {
  if (!finding.filePath) return "";
  const line = finding.startLine;
  const end = finding.endLine;
  const linePart =
    line != null
      ? end != null && end !== line
        ? `:${line}-${end}`
        : `:${line}`
      : "";
  return `${finding.filePath}${linePart}`;
}

function githubCodeUrl(
  source: FindingScanSourceContext | undefined,
  finding: Finding,
): string | null {
  if (!source || !finding.filePath) return null;
  // Decompiled code from a compiled artifact has no file in the repository.
  if (isDecompiledFinding(finding)) return null;
  const repoUrl = resolveGithubRepoUrlForOpenPr({
    projectRepoUrl: source.repoUrl,
    scanSourceType: source.sourceType,
    scanSourceRef: source.scanSourceRef,
  });
  if (!repoUrl) return null;
  return githubBlobLineUrl({
    repoUrl,
    commitSha: source.commitSha,
    branch: source.branch,
    defaultBranch: source.defaultBranch ?? "main",
    filePath: finding.filePath,
    startLine: finding.startLine,
  });
}

function SecretFindingReport({ finding, sourceContext }: { finding: Finding; sourceContext?: FindingScanSourceContext }) {
  const [generatedDetails, setGeneratedDetails] = useState<{
    summary: string;
    vulnerabilityDetails: string;
    stepsToReproduce: string[];
    impact: string;
    remediation: string[];
  } | null>(null);
  const [loadingDetails, setLoadingDetails] = useState(false);

  useEffect(() => {
    const metadata = finding.metadata as Record<string, unknown> | undefined;
    const cachedDetails = (metadata?.generatedDetails as typeof generatedDetails | undefined);
    if (cachedDetails) {
      setGeneratedDetails(cachedDetails);
    } else {
      loadGeneratedDetailsForSecret();
    }
  }, [finding.id]);

  const loadGeneratedDetailsForSecret = async () => {
    setLoadingDetails(true);
    try {
      const result = await requestGeneratedDetails<NonNullable<typeof generatedDetails>>(finding.id);
      if (result.ok) setGeneratedDetails(result.details);
    } catch (error) {
      console.error("Failed to load generated details:", error);
    } finally {
      setLoadingDetails(false);
    }
  };

  const metadata = finding.metadata as Record<string, unknown> | undefined;
  const secretType = typeof metadata?.secretType === "string"
    ? metadata.secretType
    : (finding.title.split(":")[0] || "Secret");
  const report = buildStoredFindingReport(finding);
  const githubUrl = githubCodeUrl(sourceContext, finding);

  // Generated details come from /api/findings/:id/generate-details (or cached
  // metadata) where remediation/impact may be either a markdown string or an
  // array depending on the LLM output. Normalize before rendering so we never
  // pass a string to the list renderer (which calls items.map).
  const asText = (value: unknown, fallback: string): string =>
    typeof value === "string" && value.trim() ? value : fallback;
  const asList = (value: unknown): string[] => {
    if (Array.isArray(value)) {
      return value.filter((item): item is string => typeof item === "string");
    }
    if (typeof value === "string" && value.trim()) {
      return value
        .split("\n")
        .map((line) => line.replace(/^\s*(?:[-*+]|\d+[.)])\s+/, "").trim())
        .filter(Boolean);
    }
    return [];
  };
  const generatedRemediation = asList(generatedDetails?.remediation);

  return (
    <section className="finding-detail-report surface-card min-w-0 max-w-full space-y-5 overflow-hidden p-4">
      {/* Secrets Identified Card */}
      <ReportBlock title="Secrets Identified" icon={<KeyRound className="h-3.5 w-3.5" />}>
        <div className="space-y-3">
          <p className="text-sm leading-relaxed text-muted-foreground">
            The following secret value was found exposed in the source code.
          </p>
          <div className="rounded-lg border border-border/60 bg-muted/30 p-3 space-y-2">
            <div className="grid grid-cols-3 gap-3">
              <div>
                <p className="text-xs font-medium text-muted-foreground">Secret Type</p>
                <p className="text-sm font-semibold text-foreground">{secretType}</p>
              </div>
              <div>
                <p className="text-xs font-medium text-muted-foreground">Secret Value</p>
                <p className="text-sm font-mono text-foreground">****</p>
              </div>
              <div>
                <p className="text-xs font-medium text-muted-foreground">Location</p>
                {githubUrl ? (
                  <a
                    href={githubUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="text-sm text-chatcn-blue hover:underline flex items-center gap-1"
                  >
                    {finding.filePath}
                    {finding.startLine ? `:${finding.startLine}` : ""}
                    <ExternalLink className="h-3 w-3" />
                  </a>
                ) : (
                  <p className="text-sm text-foreground">
                    {finding.filePath}
                    {finding.startLine ? `:${finding.startLine}` : ""}
                  </p>
                )}
              </div>
            </div>
          </div>
          {finding.snippet && (
            <div className="rounded-lg border border-orange-200 bg-orange-50 p-3">
              <p className="mb-1 flex items-center gap-1 text-xs font-medium text-orange-900"><AlertTriangle className="h-3.5 w-3.5" aria-hidden /> Warning</p>
              <p className="text-xs text-orange-800">
                This secret was found in source code and may have been committed to version control.
              </p>
            </div>
          )}
        </div>
      </ReportBlock>

      {/* Risk Section */}
      <ReportBlock title="Risk" icon={<ShieldAlert className="h-3.5 w-3.5" />}>
        {loadingDetails ? (
          <span className="text-muted-foreground italic text-sm">Generating risk analysis...</span>
        ) : (
          <ReportRichText text={asText(generatedDetails?.impact, report.impact)} />
        )}
      </ReportBlock>

      {/* Recommendations Section */}
      <ReportBlock title="Recommendations" icon={<CheckCircle2 className="h-3.5 w-3.5" />}>
        <ReportPlainList
          items={generatedRemediation.length > 0 ? generatedRemediation : report.remediation}
        />
      </ReportBlock>
    </section>
  );
}

function SastFindingReport({ finding, sourceContext }: { finding: Finding; sourceContext?: FindingScanSourceContext }) {
  const [generatedDetails, setGeneratedDetails] = useState<Record<string, unknown> | null>(null);
  const [loadingDetails, setLoadingDetails] = useState(false);
  const [detailsError, setDetailsError] = useState<string | null>(null);

  const report = buildStoredFindingReport(finding);
  const metadata = finding.metadata as Record<string, unknown> | undefined;

  useEffect(() => {
    const cached = (metadata?.generatedDetails as Record<string, unknown> | undefined);
    if (cached) {
      setGeneratedDetails(cached);
    } else {
      loadGeneratedDetails();
    }
  }, [finding.id]);

  const loadGeneratedDetails = async () => {
    setLoadingDetails(true);
    setDetailsError(null);
    try {
      const result = await requestGeneratedDetails(finding.id);
      if (result.ok) setGeneratedDetails(result.details);
      else setDetailsError(result.error);
    } catch { /* silent */ } finally {
      setLoadingDetails(false);
    }
  };

  const g = (key: string) => generatedDetails?.[key];
  const gStr = (key: string) => { const v = g(key); return typeof v === "string" ? v : ""; };
  const gArr = (key: string) => { const v = g(key); return Array.isArray(v) ? v as string[] : []; };

  const title = finding.title || report.vulnerabilityName;
  const conf = (metadata?.confidence as number | undefined) ?? (finding.confidence as number | undefined) ?? 0;

  const stepsAsStr = gStr("stepsToReproduce");
  const stepsAsArr = gArr("stepsToReproduce").length > 0 ? gArr("stepsToReproduce") : report.stepsToReproduce;
  const hasSteps = !!stepsAsStr || stepsAsArr.length > 0;

  const remAsStr = gStr("remediation");
  const remAsArr = gArr("remediation").length > 0 ? gArr("remediation") : report.remediation;
  const hasRem = !!remAsStr || remAsArr.length > 0;

  const hasRefs = gStr("references") || finding.cweId || finding.cveId;

  return (
    <section className="finding-detail-report min-w-0 w-full overflow-hidden">
      <div className="space-y-6">

        <div className="space-y-2">
          <h2 className="text-xl font-bold text-foreground tracking-tight">{title}</h2>
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-sm">
            <span className="flex items-center gap-1.5">
              <span className="font-semibold text-foreground">Severity:</span>
              <SeverityBadge severity={finding.severity} />
            </span>
            {finding.cweId && (
              <span className="flex items-center gap-1.5">
                <span className="font-semibold text-foreground">CWE:</span>
                <a
                  href={getCweUrl(finding.cweId)}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="text-chatcn-blue hover:underline inline-flex items-center gap-1"
                >
                  {finding.cweId} – {finding.title}
                  <ExternalLink className="h-3 w-3" />
                </a>
              </span>
            )}
            {conf > 0 && (
              <span className="flex items-center gap-1.5">
                <span className="font-semibold text-foreground">Confidence:</span>
                <span>{Math.round(conf * 100)}%</span>
              </span>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-sm text-muted-foreground">
            {finding.filePath && (
              <span className="inline-flex items-center gap-1 font-mono text-xs">
                <Code2 className="h-3.5 w-3.5" />
                {finding.filePath}{finding.startLine ? `:${finding.startLine}` : ""}
              </span>
            )}
          </div>
        </div>

        {(loadingDetails || detailsError) && (
          <p
            className={cn(
              "flex items-center gap-1.5 text-xs",
              detailsError ? "text-amber-700 dark:text-amber-400" : "text-muted-foreground",
            )}
          >
            {loadingDetails ? (
              <>
                <Loader2 className="h-3 w-3 animate-spin" /> Writing a detailed AI report; showing the scan&apos;s
                report until it&apos;s ready…
              </>
            ) : (
              <>
                {detailsError}
                <button type="button" className="underline" onClick={() => void loadGeneratedDetails()}>
                  Retry
                </button>
              </>
            )}
          </p>
        )}

        {(gStr("summary") || report.summary) && (
          <div>
            <h3 className="text-base font-bold mb-1.5">Summary</h3>
            <ReportSummaryText text={gStr("summary") || report.summary} />
          </div>
        )}

        {hasSteps && (
          <div>
            <h3 className="text-base font-bold mb-1.5">Steps to Reproduce</h3>
            {stepsAsStr ? (
              <ReportRichText text={stepsAsStr} />
            ) : (
              <ReportPlainList items={stepsAsArr} />
            )}
          </div>
        )}

        {(gStr("impact") || report.impact) && (
          <div>
            <h3 className="text-base font-bold mb-1.5">Impact</h3>
            <ReportRichText text={gStr("impact") || report.impact} />
          </div>
        )}

        {hasRem && (
          <div>
            <h3 className="text-base font-bold mb-1.5">Remediation</h3>
            {remAsStr ? (
              <ReportRichText text={remAsStr} />
            ) : (
              <ReportPlainList items={remAsArr} />
            )}
          </div>
        )}

        {hasRefs && (
          <div>
            <h3 className="text-base font-bold mb-1.5">References</h3>
            {gStr("references") ? (
              <ReportRichText text={gStr("references")} />
            ) : (
              <ul className="list-disc list-inside space-y-1 text-sm text-muted-foreground">
                {finding.cweId && (
                  <li>
                    <a href={getCweUrl(finding.cweId)} target="_blank" rel="noopener noreferrer" className="text-chatcn-blue hover:underline">
                      {finding.cweId} – {finding.title}
                    </a>
                  </li>
                )}
                {finding.cveId && (
                  <li>
                    <a href={getCveUrl(finding.cveId)} target="_blank" rel="noopener noreferrer" className="text-chatcn-blue hover:underline">
                      {finding.cveId}
                    </a>
                  </li>
                )}
              </ul>
            )}
          </div>
        )}

      </div>
    </section>
  );
}

function MaliciousPkgFindingReport({ finding, sourceContext }: { finding: Finding; sourceContext?: FindingScanSourceContext }) {
  const [generatedDetails, setGeneratedDetails] = useState<{
    summary: string;
    vulnerabilityDetails: string;
    stepsToReproduce: string[];
    impact: string;
    remediation: string[];
  } | null>(null);
  const [loadingDetails, setLoadingDetails] = useState(false);

  useEffect(() => {
    const metadata = finding.metadata as Record<string, unknown> | undefined;
    const cachedDetails = (metadata?.generatedDetails as typeof generatedDetails | undefined);
    if (cachedDetails) {
      setGeneratedDetails(cachedDetails);
    } else {
      loadGeneratedDetailsForMalicious();
    }
  }, [finding.id]);

  const loadGeneratedDetailsForMalicious = async () => {
    setLoadingDetails(true);
    try {
      const result = await requestGeneratedDetails<NonNullable<typeof generatedDetails>>(finding.id);
      if (result.ok) setGeneratedDetails(result.details);
    } catch (error) {
      console.error("Failed to load generated details:", error);
    } finally {
      setLoadingDetails(false);
    }
  };

  const report = buildStoredFindingReport(finding);
  const metadata = finding.metadata as Record<string, unknown> | undefined;
  const vulnData = metadata?.aiAnalysis as { description?: string; impact?: string; remediation?: string[] } | undefined;
  // Prefer the real package name over the rule id, which is what this panel
  // used to show (e.g. "MAL-LLM-VALIDATED" instead of "fsevents").
  const packageName =
    (metadata?.packageName as string | undefined) ||
    (metadata?.package as string | undefined);
  const malUrgency = maliciousUrgency(finding.severity, metadata);

  return (
    <section className="finding-detail-report min-w-0 max-w-full overflow-hidden">
      <div className="grid grid-cols-4 gap-3 p-4">
        {/* LEFT COLUMN - Package Info */}
        <div className="space-y-3">
          <div className="surface-card rounded-lg p-3 space-y-2">
            <h3 className="font-semibold text-xs flex items-center gap-2">
              <Package className="h-3.5 w-3.5 text-muted-foreground" aria-hidden /> Package Details
            </h3>
            <div className="space-y-2 text-xs">
              <div>
                <p className="text-xs font-medium text-muted-foreground">Package Name</p>
                <code className="text-xs font-mono text-foreground mt-1 block break-all">{packageName || finding.ruleId || "Unknown"}</code>
              </div>
              {finding.filePath && (
                <div>
                  <p className="text-xs font-medium text-muted-foreground">Found In</p>
                  {sourceContext && githubCodeUrl(sourceContext, finding) ? (
                    <a
                      href={githubCodeUrl(sourceContext, finding) || "#"}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="text-chatcn-blue hover:underline text-xs flex items-center gap-1 mt-1 break-all"
                    >
                      {finding.filePath}
                      {finding.startLine && <span className="font-semibold">:{finding.startLine}</span>}
                      <ExternalLink className="h-3 w-3 shrink-0" />
                    </a>
                  ) : (
                    <code className="text-xs font-mono text-foreground mt-1 block break-all">
                      {finding.filePath}
                      {finding.startLine && <span className="font-semibold">:{finding.startLine}</span>}
                    </code>
                  )}
                </div>
              )}
              {finding.severity && (
                <div>
                  <p className="text-xs font-medium text-muted-foreground">Severity</p>
                  <Badge className="mt-1 bg-red-950 text-red-400 dark:bg-red-900 dark:text-red-300 text-xs border border-red-500/30">{finding.severity}</Badge>
                </div>
              )}
            </div>
          </div>
        </div>

        {/* MIDDLE COLUMN - Threat Details */}
        <div className="space-y-3 col-span-2">
          <div className="surface-card rounded-lg p-3">
            <h3 className="font-semibold text-xs flex items-center gap-2 mb-2">
              <Siren className="h-3.5 w-3.5 text-muted-foreground" aria-hidden /> What's the Threat?
            </h3>
            <div className="space-y-2 text-xs">
              {vulnData?.description ? (
                <p className="text-foreground leading-relaxed">
                  <ReportRichText text={vulnData.description} />
                </p>
              ) : (
                <div className="space-y-2">
                  <div>
                    <p className="text-xs font-semibold text-muted-foreground mb-1">Threat</p>
                    <p className="text-foreground leading-relaxed">
                      {stripReportMarkdown(report.vulnerabilityName || "")}
                    </p>
                  </div>
                  <div>
                    <p className="text-xs font-semibold text-muted-foreground mb-1">Details</p>
                    <p className="text-foreground leading-relaxed whitespace-pre-wrap break-words">
                      {stripReportMarkdown(stripGeneratedSections(finding.description) || report.summary)}
                    </p>
                  </div>
                </div>
              )}
            </div>
          </div>

          {finding.snippet && (
            <div className="surface-card rounded-lg p-3">
              <h3 className="font-semibold text-xs flex items-center gap-2 mb-2">
                <FileSearch className="h-3.5 w-3.5 text-muted-foreground" aria-hidden /> Detection Evidence
              </h3>
              <FindingCode code={finding.snippet} filePath={finding.filePath} />
            </div>
          )}
        </div>

        {/* RIGHT COLUMN - Risk & Action */}
        <div className="space-y-3">
          <div className="surface-card rounded-lg p-3">
            <h3 className="font-semibold text-xs flex items-center gap-2 mb-2">
              <BarChart3 className="h-3.5 w-3.5 text-muted-foreground" aria-hidden /> Impact
            </h3>
            <div className="space-y-2 text-xs text-foreground leading-relaxed">
              {vulnData?.impact ? (
                <p>{vulnData.impact}</p>
              ) : (
                <ReportRichText text={report.impact || "This malicious package poses a critical security risk."} />
              )}
            </div>
          </div>

          <div className="space-y-2">
            {/* Urgency must follow the finding's severity. These panels were
                hardcoded to CRITICAL / "Remove dependency now", which
                contradicted a MEDIUM badge and told developers to remove
                dependencies (often transitive) that they cannot remove. */}
            <div className={`rounded-lg border p-2 ${malUrgency.boxClass}`}>
              <h3 className={`font-semibold text-xs mb-1 ${malUrgency.titleClass}`}>
                <span className={`mr-1.5 inline-block h-2 w-2 rounded-full align-middle ${malUrgency.dot}`} aria-hidden />{finding.severity}
              </h3>
              <p className={`text-xs leading-tight ${malUrgency.bodyClass}`}>
                {malUrgency.headline}
              </p>
            </div>

            <div className="rounded-lg border border-border/40 p-2">
              <h3 className="font-semibold text-xs text-muted-foreground mb-1">Action</h3>
              <p className="text-xs text-foreground leading-tight">
                {malUrgency.action}
              </p>
            </div>
          </div>
        </div>
      </div>

      {/* Remediation - Full Width */}
      <div className="border-t border-border/40 p-4">
        <h3 className="font-semibold text-sm flex items-center gap-2 mb-3">
          <Trash2 className="h-3.5 w-3.5 text-muted-foreground" aria-hidden /> How to Remove
        </h3>

        <div className="rounded-lg border border-red-500/30 bg-red-950/20 dark:bg-red-950/40 p-3 mb-3">
          <p className="text-xs font-semibold text-red-500 dark:text-red-400 mb-2">Removal Command</p>
          <FindingCode code={`npm uninstall ${finding.ruleId ?? ""}`} language="bash" />
        </div>

        <div className="space-y-2">
          <p className="text-xs font-semibold text-muted-foreground">Steps</p>
          {vulnData?.remediation && vulnData.remediation.length > 0 ? (
            <ol className="space-y-1 list-decimal pl-5 text-xs text-muted-foreground">
              {vulnData.remediation.map((step, i) => (
                <li key={i} className="leading-tight">
                  {step}
                </li>
              ))}
            </ol>
          ) : (
            <ol className="space-y-1 list-decimal pl-5 text-xs text-muted-foreground">
              {report.remediation.slice(0, 4).map((step, i) => (
                <li key={i} className="leading-tight">
                  {stripReportMarkdown(step).substring(0, 70)}...
                </li>
              ))}
            </ol>
          )}
        </div>

        <div className="rounded-lg border border-chatcn-blue/30 bg-chatcn-blue/20 p-3 mt-3">
          <p className="text-xs font-semibold text-chatcn-blue mb-1">After Removal</p>
          <ul className="space-y-1 text-xs text-chatcn-blue">
            <li>• Audit your project: <code className="bg-chatcn-blue-bg px-1 rounded">npm audit</code></li>
            <li>• Run tests to ensure stability</li>
            <li>• Check commit history for compromises</li>
            <li>• Update credentials if exposed</li>
          </ul>
        </div>
      </div>
    </section>
  );
}

type ScaGeneratedDetails = {
  summary?: string;
  vulnerabilityDetails?: string;
  stepsToReproduce?: string[];
  impact?: string;
  remediation?: string[];
};

const PRIORITY_STYLE: Record<ExploitPriority, string> = {
  "act-now": "border-red-500/40 bg-red-500/10 text-red-700 dark:text-red-300",
  prioritize: "border-orange-500/40 bg-orange-500/10 text-orange-700 dark:text-orange-300",
  schedule: "border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300",
  track: "border-border bg-muted/40 text-muted-foreground",
};

function ScaCard({ title, icon, children }: { title: string; icon: ReactNode; children: ReactNode }) {
  return (
    <div className="surface-card min-w-0 rounded-lg p-3">
      <h3 className="mb-2 flex items-center gap-2 text-xs font-semibold">
        <span aria-hidden className="text-muted-foreground [&_svg]:h-3.5 [&_svg]:w-3.5">{icon}</span> {title}
      </h3>
      <div className="space-y-2 text-xs">{children}</div>
    </div>
  );
}

function ScaField({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="min-w-0">
      <p className="text-xs font-medium text-muted-foreground">{label}</p>
      <div className="mt-0.5 break-words text-foreground">{children}</div>
    </div>
  );
}

/**
 * Highlighting language from a finding's file path ("src/a.ts" -> "ts", "Dockerfile" ->
 * "dockerfile", "app.apk!/com/A.java" -> "java"). Undefined when unknown; the code block then
 * shows plain text, so an unrecognized extension never hides the code.
 */
function languageFromPath(filePath?: string | null): string | undefined {
  if (!filePath) return undefined;
  const base = (filePath.split(/[\\/!]/).pop() || "").toLowerCase();
  if (base === "dockerfile" || base.startsWith("dockerfile.")) return "dockerfile";
  const dot = base.lastIndexOf(".");
  return dot > 0 ? base.slice(dot + 1) : undefined;
}

/**
 * A finding's code (snippet, config, AI fix code) in the chatcn code block: same text as
 * before, plus a copy button, syntax colors and a wrap toggle. Long blocks collapse behind
 * "Show N more lines" rather than being cut off.
 */
function FindingCode({
  code,
  filePath,
  language,
  wrap = false,
}: {
  code: string;
  filePath?: string | null;
  language?: string;
  wrap?: boolean;
}) {
  return (
    <CodeBlock
      code={code}
      language={language ?? languageFromPath(filePath)}
      defaultWrap={wrap}
      className="max-w-full text-xs"
    />
  );
}

function CopyableCode({ code }: { code: string }) {
  return (
    <div className="relative">
      <pre className="overflow-x-auto whitespace-pre rounded border border-chatcn-green/20 bg-card p-2 pr-9 font-mono text-xs text-chatcn-green">
        {code}
      </pre>
      <button
        type="button"
        aria-label="Copy"
        className="absolute right-1.5 top-1.5 rounded p-1 text-muted-foreground hover:bg-muted hover:text-foreground"
        onClick={() => {
          void navigator.clipboard.writeText(code);
          toast.success("Copied");
        }}
      >
        <Copy className="h-3.5 w-3.5" />
      </button>
    </div>
  );
}

function ScaFindingReport({ finding, sourceContext }: { finding: Finding; sourceContext?: FindingScanSourceContext }) {
  const metadata = (finding.metadata ?? {}) as Record<string, unknown>;
  const cachedDetails = (metadata.generatedDetails as ScaGeneratedDetails | undefined) ?? null;
  // AI details fetched on demand, keyed by finding so a stale response from
  // the previously opened finding is never shown.
  const [fetched, setFetched] = useState<{ id: string; details: ScaGeneratedDetails | null } | null>(null);
  const hasCached = cachedDetails !== null;

  useEffect(() => {
    if (hasCached) return;
    let cancelled = false;
    const controller = new AbortController();
    requestGeneratedDetails<ScaGeneratedDetails>(finding.id, { signal: controller.signal })
      .then((result) => {
        if (!cancelled) setFetched({ id: finding.id, details: result.ok ? result.details : null });
      })
      .catch((error) => {
        if ((error as Error).name === "AbortError") return;
        console.error("Failed to load generated details:", error);
        if (!cancelled) setFetched({ id: finding.id, details: null });
      });
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [finding.id, hasCached]);

  const generatedDetails = cachedDetails ?? (fetched?.id === finding.id ? fetched.details : null);
  const loadingDetails = !hasCached && fetched?.id !== finding.id;

  const report = buildStoredFindingReport(finding);
  const str = (v: unknown) => (typeof v === "string" && v.trim() ? v : undefined);
  const num = (v: unknown) => (typeof v === "number" && Number.isFinite(v) ? v : undefined);

  const packageName = str(metadata.packageName) || str(metadata.package) || finding.ruleId || "Unknown";
  const installedVersion = str(metadata.packageVersion) || str(metadata.currentVersion);
  const fixVersion = str(metadata.fixVersion);
  const ecosystem = str(metadata.ecosystem) || "";
  const cveId = finding.cveId || (Array.isArray(metadata.cves) ? (metadata.cves[0] as string) : undefined);
  const advisoryId = str(metadata.osvId) || finding.ruleId || undefined;
  const aliases = (Array.isArray(metadata.aliases) ? (metadata.aliases as string[]) : []).filter(
    (a) => a !== advisoryId && a !== cveId,
  );
  const references = (Array.isArray(metadata.references) ? (metadata.references as string[]) : []).slice(0, 5);
  const usage = Array.isArray(metadata.usageLocations)
    ? (metadata.usageLocations as Array<{ filePath: string; line: number; usage: string }>)
    : [];
  const supplyChain = metadata.supplyChainRisk as { directDependency?: boolean } | undefined;
  const directDependency =
    typeof supplyChain?.directDependency === "boolean"
      ? supplyChain.directDependency
      : typeof metadata.directDependency === "boolean"
        ? (metadata.directDependency as boolean)
        : null;
  const introducedBy = str(metadata.introducedBy);
  const dependencyPath = str(metadata.dependencyPathText);
  const cvssScore = num(metadata.cvssScore);
  const cvssVector = str(metadata.cvssVector);
  const epssScore = num(metadata.epssScore);
  const epssPercentile = num(metadata.epssPercentile);
  const kev = metadata.cisaKevListed === true;
  const kevRansomware = str(metadata.cisaKevRansomwareUse);
  const exploitPreconditions = str(metadata.exploitPreconditions);
  const aiAnalysis = metadata.aiAnalysis as { description?: string; impact?: string; remediation?: string[] } | undefined;

  const verdict = exploitPriority({
    severity: finding.severity,
    cvssScore,
    epssScore,
    cisaKevListed: kev,
    imported: usage.length > 0 ? true : metadata.usageLocations === undefined ? null : false,
    directDependency,
  });
  const upgrade = upgradeRisk(installedVersion, fixVersion);
  const weakness = impactForWeakness(finding.cweId, finding.title);
  const fix = fixGuidance({ ecosystem, packageName, fixVersion, directDependency, introducedBy });
  const cweLink = finding.cweId ? cweUrl(finding.cweId) : null;
  const foundInUrl = sourceContext ? githubCodeUrl(sourceContext, finding) : null;

  // Prefer the AI write-up, then scan-time AI analysis, then the stored report.
  const issueText =
    str(generatedDetails?.vulnerabilityDetails) ||
    str(generatedDetails?.summary) ||
    str(aiAnalysis?.description) ||
    stripReportMarkdown(stripGeneratedSections(finding.description) || report.summary);
  const whyExploitable =
    exploitPreconditions ||
    (report.summary.includes("Why it is exploitable")
      ? stripReportMarkdown(report.summary.split("Why it is exploitable:")[1]?.split("\n\n")[0]?.trim() || "")
      : undefined);
  const impactText = str(generatedDetails?.impact) || str(aiAnalysis?.impact) || weakness?.outcome || report.impact;
  const consequences =
    (Array.isArray(metadata.impactConsequences) ? (metadata.impactConsequences as string[]) : null) ??
    weakness?.consequences ??
    [];
  // Stored details come from several generations of the AI prompt: steps may
  // be an array, a single (multi-line) string, or missing.
  const toSteps = (v: unknown): string[] =>
    Array.isArray(v)
      ? v.filter((s): s is string => typeof s === "string" && s.trim() !== "")
      : typeof v === "string"
        ? v.split(/\n+/).map((s) => s.replace(/^\s*(?:\d+[.)]|[-*•])\s*/, "").trim()).filter(Boolean)
        : [];
  const generatedSteps = toSteps(generatedDetails?.remediation);
  const aiSteps = toSteps(aiAnalysis?.remediation);
  const steps = (
    generatedSteps.length ? generatedSteps : aiSteps.length ? aiSteps : toSteps(report.remediation)
  ).map((s) => stripReportMarkdown(s));

  return (
    <section className="finding-detail-report min-w-0 max-w-full space-y-3 overflow-hidden p-4">
      {/* Decision first: how urgent, and why. */}
      <div className={cn("rounded-lg border p-3", PRIORITY_STYLE[verdict.priority])}>
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-sm font-semibold">{verdict.label}</span>
          {kev && (
            <Badge className="bg-red-600 text-white hover:bg-red-600">
              Known exploited{kevRansomware === "Known" ? " · ransomware" : ""}
            </Badge>
          )}
          {epssScore !== undefined && (
            <Badge variant="outline" title="Probability of exploitation in the next 30 days (FIRST EPSS)">
              EPSS {(epssScore * 100).toFixed(1)}%
              {epssPercentile !== undefined ? ` · top ${Math.max(1, Math.round((1 - epssPercentile) * 100))}%` : ""}
            </Badge>
          )}
          {cvssScore !== undefined && (
            <Badge variant="outline" title={cvssVector}>
              CVSS {cvssScore.toFixed(1)}
            </Badge>
          )}
          {directDependency !== null && (
            <Badge variant="outline">{directDependency ? "Direct dependency" : "Transitive dependency"}</Badge>
          )}
        </div>
        {verdict.reasons.length > 0 && (
          <p className="mt-1.5 text-xs opacity-90">{verdict.reasons.join(" · ")}</p>
        )}
      </div>

      <div className="grid gap-3 lg:grid-cols-4">
        {/* Dependency */}
        <div className="space-y-3">
          <ScaCard title="Dependency" icon={<Package className="h-3.5 w-3.5" />}>
            <ScaField label="Package">
              <code className="font-mono text-sm">{packageName}</code>
              {ecosystem && <span className="ml-1 text-muted-foreground">({ecosystem})</span>}
            </ScaField>
            <ScaField label="Version">
              <span className="font-semibold">{installedVersion || "unknown"}</span>
              {fixVersion ? (
                <>
                  {" → "}
                  <span className="font-semibold text-chatcn-green">{fixVersion}</span>
                </>
              ) : (
                <span className="ml-1 text-red-600">· no fix yet</span>
              )}
            </ScaField>
            {fixVersion && upgrade !== "unknown" && (
              <ScaField label="Upgrade">
                {upgrade === "major" ? (
                  <span className="text-amber-700 dark:text-amber-400">Major version: may include breaking changes</span>
                ) : (
                  <span className="text-chatcn-green">
                    {upgrade === "patch" ? "Patch" : "Minor"} version: low risk
                  </span>
                )}
              </ScaField>
            )}
            {(introducedBy || dependencyPath) && (
              <ScaField label="Pulled in by">
                {introducedBy && <code className="font-mono">{introducedBy}</code>}
                {dependencyPath && (
                  <p className="mt-0.5 break-all font-mono text-[11px] text-muted-foreground">{dependencyPath}</p>
                )}
              </ScaField>
            )}
            {finding.filePath && (
              <ScaField label="Found in">
                {foundInUrl ? (
                  <a
                    href={foundInUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 break-all text-chatcn-blue hover:underline"
                  >
                    {finding.filePath}
                    <ExternalLink className="h-3 w-3 shrink-0" />
                  </a>
                ) : (
                  <code className="break-all font-mono">{finding.filePath}</code>
                )}
              </ScaField>
            )}
            <ScaField label="Severity">
              <SeverityBadge severity={finding.severity} />
            </ScaField>
          </ScaCard>
        </div>

        {/* Issue + usage */}
        <div className="min-w-0 space-y-3 lg:col-span-2">
          <ScaCard title="What's the issue?" icon={<AlertTriangle className="h-3.5 w-3.5" />}>
            {loadingDetails && !generatedDetails && (
              <p className="flex items-center gap-1.5 text-muted-foreground">
                <Loader2 className="h-3 w-3 animate-spin" /> Writing an AI explanation…
              </p>
            )}
            <div className="leading-relaxed text-foreground">
              <ReportRichText text={issueText} />
            </div>
            {whyExploitable && (
              <ScaField label="When it's exploitable">
                <p className="whitespace-pre-wrap leading-relaxed">{whyExploitable}</p>
              </ScaField>
            )}
            <div className="flex flex-wrap gap-2 pt-1">
              {advisoryId && (
                <a
                  href={advisoryUrl(advisoryId)}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 rounded border border-border/60 bg-muted/30 px-2 py-1 font-mono text-chatcn-blue hover:underline"
                >
                  {advisoryId} <ExternalLink className="h-3 w-3" />
                </a>
              )}
              {cveId && cveId !== advisoryId && (
                <a
                  href={getCveUrl(cveId)}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 rounded border border-border/60 bg-muted/30 px-2 py-1 font-mono text-chatcn-blue hover:underline"
                >
                  {cveId} <ExternalLink className="h-3 w-3" />
                </a>
              )}
              {finding.cweId &&
                (cweLink ? (
                  <a
                    href={cweLink}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 rounded border border-border/60 bg-muted/30 px-2 py-1 font-mono text-chatcn-blue hover:underline"
                  >
                    {finding.cweId} <ExternalLink className="h-3 w-3" />
                  </a>
                ) : (
                  <code className="rounded border border-border/60 bg-muted/30 px-2 py-1">{finding.cweId}</code>
                ))}
              {aliases.slice(0, 3).map((a) => (
                <code key={a} className="rounded border border-border/60 bg-muted/30 px-2 py-1 text-muted-foreground">
                  {a}
                </code>
              ))}
            </div>
            {cvssVector && (
              <ScaField label="CVSS vector">
                <code className="break-all font-mono text-[11px]">{cvssVector}</code>
              </ScaField>
            )}
          </ScaCard>

          <ScaCard title="Where it's used" icon={<Search className="h-3.5 w-3.5" />}>
            {usage.length > 0 ? (
              <ul className="space-y-1.5">
                {usage.slice(0, 6).map((u, i) => (
                  <li key={`${u.filePath}:${u.line}:${i}`} className="rounded border border-border/60 bg-muted/30 p-1.5">
                    <p className="break-all font-mono text-[11px] text-muted-foreground">
                      {u.filePath}:{u.line}
                    </p>
                    <code className="block overflow-x-auto whitespace-pre font-mono text-[11px] text-foreground">
                      {u.usage}
                    </code>
                  </li>
                ))}
                {usage.length > 6 && (
                  <li className="text-muted-foreground">…and {usage.length - 6} more places</li>
                )}
              </ul>
            ) : metadata.usageLocations === undefined ? (
              <p className="text-muted-foreground">
                No imports of {packageName} were found in the scanned files. It may still be loaded by another
                package or at runtime.
              </p>
            ) : null}
          </ScaCard>
        </div>

        {/* Impact */}
        <div className="space-y-3">
          <ScaCard title="Impact" icon={<BarChart3 className="h-3.5 w-3.5" />}>
            {impactText && (
              <div className="leading-relaxed">
                <ReportRichText text={impactText} />
              </div>
            )}
            {consequences.length > 0 && (
              <ul className="list-disc space-y-1 pl-4 text-muted-foreground">
                {consequences.map((c) => (
                  <li key={c}>{c}</li>
                ))}
              </ul>
            )}
          </ScaCard>
          {references.length > 0 && (
            <ScaCard title="References" icon={<Link2 className="h-3.5 w-3.5" />}>
              <ul className="space-y-1">
                {references.map((url) => (
                  <li key={url} className="min-w-0">
                    <a
                      href={url}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="block truncate text-chatcn-blue hover:underline"
                      title={url}
                    >
                      {url.replace(/^https?:\/\//, "")}
                    </a>
                  </li>
                ))}
              </ul>
            </ScaCard>
          )}
        </div>
      </div>

      {/* How to fix */}
      <div className="rounded-lg border border-border/60 p-3">
        <h3 className="mb-2 flex items-center gap-2 text-sm font-semibold">
          <Wrench className="h-3.5 w-3.5 text-muted-foreground" aria-hidden /> How to fix
        </h3>
        <div className="grid gap-3 lg:grid-cols-2">
          <div className="space-y-2">
            {fix.command && (
              <div>
                <p className="mb-1 text-xs font-semibold text-chatcn-green">
                  {directDependency === false ? "Update the parent package" : "Upgrade command"}
                </p>
                <CopyableCode code={fix.command} />
              </div>
            )}
            {fix.override && (
              <div>
                <p className="mb-1 text-xs font-semibold text-chatcn-green">
                  Or force the patched version in {fix.override.file}
                </p>
                <CopyableCode code={fix.override.snippet} />
              </div>
            )}
            {fix.note && <p className="text-xs text-muted-foreground">{fix.note}</p>}
            {upgrade === "major" && (
              <p className="text-xs text-amber-700 dark:text-amber-400">
                This crosses a major version. Read the package&apos;s changelog and run your tests before merging.
              </p>
            )}
          </div>
          {steps.length > 0 && (
            <div>
              <p className="mb-1 text-xs font-semibold text-muted-foreground">Steps</p>
              <ol className="list-decimal space-y-1 pl-5 text-xs leading-relaxed text-muted-foreground">
                {steps.map((step, i) => (
                  <li key={i}>{step}</li>
                ))}
              </ol>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}

function IacFindingReport({
  finding,
  scanId,
  sourceContext,
}: {
  finding: Finding;
  scanId: string;
  sourceContext?: FindingScanSourceContext;
}) {
  const [generatedDetails, setGeneratedDetails] = useState<{
    summary: string;
    vulnerabilityDetails: string;
    stepsToReproduce: string[];
    impact: string;
    remediation: string[];
  } | null>(null);
  const [loadingDetails, setLoadingDetails] = useState(false);

  useEffect(() => {
    const metadata = finding.metadata as Record<string, unknown> | undefined;
    const cachedDetails = (metadata?.generatedDetails as typeof generatedDetails | undefined);
    if (cachedDetails) {
      setGeneratedDetails(cachedDetails);
    } else {
      loadGeneratedDetailsForIac();
    }
  }, [finding.id]);

  const loadGeneratedDetailsForIac = async () => {
    setLoadingDetails(true);
    try {
      const result = await requestGeneratedDetails<NonNullable<typeof generatedDetails>>(finding.id);
      if (result.ok) setGeneratedDetails(result.details);
    } catch (error) {
      console.error("Failed to load generated details:", error);
    } finally {
      setLoadingDetails(false);
    }
  };

  const report = buildStoredFindingReport(finding);
  const metadata = finding.metadata as Record<string, unknown> | undefined;

  // Get AI-analyzed data from finding metadata (analyzed during scan)
  const data = metadata?.aiAnalysis as {
    summary?: string;
    developerFix?: string;
    verificationSteps?: string[];
    optionalUnifiedDiff?: string | null;
  } | null;

  return (
    <section className="finding-detail-report min-w-0 max-w-full overflow-hidden">
      <div className="grid grid-cols-4 gap-3 p-4">
        {/* LEFT COLUMN - Resource Info */}
        <div className="space-y-3">
          <div className="surface-card rounded-lg p-3 space-y-2">
            <h3 className="font-semibold text-xs flex items-center gap-2">
              <Server className="h-3.5 w-3.5 text-muted-foreground" aria-hidden /> Resource
            </h3>
            <div className="space-y-2 text-xs">
              {finding.filePath && (
                <div>
                  <p className="text-xs font-medium text-muted-foreground">File</p>
                  {sourceContext && githubCodeUrl(sourceContext, finding) ? (
                    <a
                      href={githubCodeUrl(sourceContext, finding) || "#"}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="text-chatcn-blue hover:underline text-xs flex items-center gap-1 mt-1 break-all"
                    >
                      {finding.filePath}
                      {finding.startLine && <span className="font-semibold">:{finding.startLine}</span>}
                      <ExternalLink className="h-3 w-3 shrink-0" />
                    </a>
                  ) : (
                    <code className="text-xs font-mono text-foreground mt-1 block break-all">
                      {finding.filePath}
                      {finding.startLine && <span className="font-semibold">:{finding.startLine}</span>}
                    </code>
                  )}
                </div>
              )}
              {finding.ruleId && (
                <div>
                  <p className="text-xs font-medium text-muted-foreground">Rule/Check</p>
                  <code className="text-xs font-mono text-foreground mt-1 block">{finding.ruleId}</code>
                </div>
              )}
              {finding.severity && (
                <div>
                  <p className="text-xs font-medium text-muted-foreground">Severity</p>
                  <Badge className="mt-1 bg-red-950 text-red-400 dark:bg-red-900 dark:text-red-300 text-xs border border-red-500/30">{finding.severity}</Badge>
                </div>
              )}
            </div>
          </div>
        </div>

        {/* MIDDLE COLUMN - Problem Details */}
        <div className="space-y-3 col-span-2">
          <div className="surface-card rounded-lg p-3">
            <h3 className="font-semibold text-xs flex items-center gap-2 mb-2">
              <AlertTriangle className="h-3.5 w-3.5 text-muted-foreground" aria-hidden /> What's the Problem?
            </h3>
            <div className="space-y-2 text-xs">
              {data?.summary ? (
                <p className="text-foreground leading-relaxed">
                  <ReportRichText text={data.summary} />
                </p>
              ) : (
                <div className="space-y-2">
                  <p className="text-foreground leading-relaxed">
                    {stripReportMarkdown(report.summary.split("\n\n")[0] || "Infrastructure misconfiguration detected")}
                  </p>
                </div>
              )}
            </div>
          </div>

          {finding.snippet && (
            <div className="surface-card rounded-lg p-3">
              <h3 className="font-semibold text-xs flex items-center gap-2 mb-2">
                <FileCode className="h-3.5 w-3.5 text-muted-foreground" aria-hidden /> Configuration
              </h3>
              <FindingCode code={finding.snippet} filePath={finding.filePath} />
            </div>
          )}
        </div>

        {/* RIGHT COLUMN - Impact & Fix */}
        <div className="space-y-3">
          <div className="surface-card rounded-lg p-3">
            <h3 className="font-semibold text-xs flex items-center gap-2 mb-2">
              <BarChart3 className="h-3.5 w-3.5 text-muted-foreground" aria-hidden /> Impact
            </h3>
            <div className="space-y-2 text-xs text-foreground leading-relaxed">
              {data ? (
                <ReportRichText text={report.impact} />
              ) : (
                <p className="text-muted-foreground">{report.impact || "This misconfig poses security and operational risks."}</p>
              )}
            </div>
          </div>

          <div className="space-y-2">
            <div className="rounded-lg border border-red-500/30 bg-red-950/20 dark:bg-red-950/40 p-2">
              <h3 className="font-semibold text-xs text-red-500 dark:text-red-400 mb-1">{finding.severity || "HIGH"}</h3>
              <p className="text-xs text-red-600 dark:text-red-300 leading-tight">
                Fix required
              </p>
            </div>

            <div className="rounded-lg border border-chatcn-blue/30 bg-chatcn-blue/20 p-2">
              <h3 className="font-semibold text-xs text-chatcn-blue mb-1">✓ AI Fix Ready</h3>
              <p className="text-xs text-chatcn-blue leading-tight">
                See below
              </p>
            </div>
          </div>
        </div>
      </div>

      {/* Solution - Full Width */}
      <div className="border-t border-border/40 p-4 space-y-3">
        <h3 className="font-semibold text-sm flex items-center gap-2">
          <Wrench className="h-3.5 w-3.5 text-muted-foreground" aria-hidden /> How to Fix
        </h3>

        {/* What to change */}
        {data?.developerFix ? (
          <div className="surface-card rounded-lg p-3">
            <p className="text-xs font-semibold text-muted-foreground mb-2">Changes Required</p>
            <div className="text-xs text-foreground leading-relaxed">
              <ReportRichText text={data.developerFix} />
            </div>
          </div>
        ) : (
          <div className="surface-card rounded-lg p-3">
            <p className="text-xs font-semibold text-muted-foreground mb-2">Remediation</p>
            <ol className="space-y-1 list-decimal pl-5 text-xs text-muted-foreground">
              {report.remediation.slice(0, 3).map((step, i) => (
                <li key={i} className="leading-tight">
                  {stripReportMarkdown(step).substring(0, 70)}...
                </li>
              ))}
            </ol>
          </div>
        )}

        {/* Verification steps */}
        {data?.verificationSteps && data.verificationSteps.length > 0 && (
          <div className="space-y-2">
            <p className="text-xs font-semibold text-muted-foreground">Validation</p>
            <ol className="space-y-1 list-decimal pl-5 text-xs text-muted-foreground">
              {data.verificationSteps.slice(0, 4).map((step, i) => (
                <li key={i} className="leading-tight">
                  {stripReportMarkdown(step).substring(0, 80)}...
                </li>
              ))}
            </ol>
          </div>
        )}

        {/* Suggested patch */}
        {data?.optionalUnifiedDiff && (
          <div className="rounded-lg border border-chatcn-green/30 bg-chatcn-green/20 p-3">
            <p className="text-xs font-semibold text-chatcn-green mb-2">Suggested Patch</p>
            <pre className="max-h-48 overflow-auto whitespace-pre-wrap break-all rounded border border-border/60 bg-background p-2 text-xs font-mono text-foreground">
              {data.optionalUnifiedDiff}
            </pre>
          </div>
        )}
      </div>
    </section>
  );
}

function PatternMatchReport({ finding }: { finding: Finding }) {
  const body = stripGeneratedSections(finding.description);
  return (
    <section className="finding-detail-report surface-card min-w-0 max-w-full space-y-4 overflow-hidden border-border/60 bg-muted/30 p-4">
      <p className="text-sm leading-relaxed text-muted-foreground">
        This match comes from a <strong className="text-foreground">pattern-based</strong>{" "}
        rule. Treat it as a quick signal: confirm in code, then use an{" "}
        <strong className="text-foreground">AI-assisted scan</strong> on the same repository for
        a full narrative, curl-style repro hints where possible, and{" "}
        <strong className="text-foreground">Suggest AI fix</strong>.
      </p>
      {body ? (
        <ReportBlock title="Scanner message">
          <ReportRichText text={body} />
        </ReportBlock>
      ) : null}
      {finding.snippet ? (
        <ReportBlock title="Code evidence">
          <FindingCode code={finding.snippet} filePath={finding.filePath} wrap />
        </ReportBlock>
      ) : null}
    </section>
  );
}

function stripReportLabels(text: string): string {
  return text.replace(
    /^(?:What is wrong|Where|Why it is exploitable|How to validate the fix|Attack path|Fix|Impact|Steps to reproduce safely|Recommendation|Severity):\s*/i,
    "",
  );
}

/** Renders summary paragraphs with inline markdown support, labels stripped. */
function ReportSummaryText({ text }: { text: string }) {
  const blocks = splitMarkdownBlocks(text);
  return (
    <div className="space-y-3">
      {blocks.map((block, i) => {
        if (block.type === "paragraph") {
          return (
            <p key={i} className="whitespace-pre-wrap break-words text-sm leading-6 text-muted-foreground">
              <InlineMarkdown text={stripReportLabels(block.content)} />
            </p>
          );
        }
        if (block.type === "list") {
          return (
            <ul key={i} className="space-y-1 list-none">
              {block.items.map((item, j) => (
                <li key={j} className="text-sm leading-6 text-muted-foreground flex gap-2">
                  <span className="text-foreground/40 mt-0.5 shrink-0">•</span>
                  <span className="min-w-0"><InlineMarkdown text={stripReportLabels(item)} /></span>
                </li>
              ))}
            </ul>
          );
        }
        return null;
      })}
    </div>
  );
}

/** Renders markdown-like report text with proper formatting, labels stripped. */
function ReportRichText({ text }: { text: string }) {
  const blocks = splitMarkdownBlocks(text);
  return (
    <div className="space-y-3">
      {blocks.map((block, i) => {
        if (block.type === "code") {
          return <FindingCode key={i} code={block.content} />;
        }
        if (block.type === "orderedList") {
          return (
            <ul key={i} className="space-y-2 list-none">
              {block.items.map((item, j) => {
                const codeMatch = item.match(/```[\w-]*\n?([\s\S]*?)```/);
                const textPart = codeMatch ? item.replace(/```[\w-]*\n?[\s\S]*?```/, "").trim() : item;
                return (
                  <li key={j} className="flex gap-2">
                    <span className="text-foreground/40 mt-0.5 shrink-0">•</span>
                    <div className="min-w-0 space-y-2">
                      {textPart && <span className="text-sm leading-6 text-muted-foreground"><InlineMarkdown text={stripReportLabels(textPart)} /></span>}
                      {codeMatch && <FindingCode code={codeMatch[1].trim()} />}
                    </div>
                  </li>
                );
              })}
            </ul>
          );
        }
        if (block.type === "list") {
          return (
            <ul key={i} className="space-y-1.5 list-none">
              {block.items.map((item, j) => (
                <li key={j} className="text-sm leading-6 text-muted-foreground flex gap-2">
                  <span className="text-foreground/40 mt-0.5 shrink-0">•</span>
                  <span className="min-w-0"><InlineMarkdown text={stripReportLabels(item)} /></span>
                </li>
              ))}
            </ul>
          );
        }
        if (block.type === "heading") {
          return <h4 key={i} className="text-sm font-semibold text-foreground">{stripReportLabels(block.content)}</h4>;
        }
        return (
          <p key={i} className="whitespace-pre-wrap break-words text-sm leading-6 text-muted-foreground">
            <InlineMarkdown text={stripReportLabels(block.content)} />
          </p>
        );
      })}
    </div>
  );
}

function InlineMarkdown({ text }: { text: string }) {
  const parts = text.split(/(\*\*[^*]+\*\*|`[^`]+`)/g);
  return (
    <>
      {parts.map((part, i) => {
        if (part.startsWith("**") && part.endsWith("**")) {
          return <strong key={i} className="font-semibold text-foreground">{part.slice(2, -2)}</strong>;
        }
        if (part.startsWith("`") && part.endsWith("`")) {
          return (
            <code key={i} className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs text-foreground">
              {part.slice(1, -1)}
            </code>
          );
        }
        return <span key={i}>{part}</span>;
      })}
    </>
  );
}

type MarkdownBlock =
  | { type: "paragraph"; content: string }
  | { type: "code"; content: string }
  | { type: "list"; items: string[] }
  | { type: "orderedList"; items: string[] }
  | { type: "heading"; content: string };

function splitMarkdownBlocks(text: string): MarkdownBlock[] {
  const blocks: MarkdownBlock[] = [];
  const rawBlocks = text.split(/\n\n+/);

  for (const raw of rawBlocks) {
    const trimmed = raw.trim();
    if (!trimmed) continue;

    // Code block
    const codeMatch = trimmed.match(/^```[\w-]*\n?([\s\S]*?)```\s*$/);
    if (codeMatch) {
      blocks.push({ type: "code", content: codeMatch[1].trim() });
      continue;
    }

    // Heading
    const headingMatch = trimmed.match(/^#{1,4}\s+(.+)$/m);
    if (headingMatch) {
      blocks.push({ type: "heading", content: headingMatch[1].trim() });
      continue;
    }

    // Ordered list (supports multi-line items with embedded code blocks)
    const lines = trimmed.split("\n");
    if (lines.some(l => /^\s*\d+\.\s+/.test(l))) {
      const items: string[] = [];
      let current: string[] = [];
      for (const line of lines) {
        const match = line.match(/^\s*\d+\.\s+(.*)$/);
        if (match) {
          if (current.length > 0) items.push(current.join("\n").trim());
          current = [match[1]];
        } else if (current.length > 0) {
          current.push(line);
        }
      }
      if (current.length > 0) items.push(current.join("\n").trim());
      blocks.push({ type: "orderedList", items });
      continue;
    }

    // Bullet list
    if (lines.some(l => /^\s*[-*+]\s+/.test(l))) {
      const items = lines
        .filter(l => /^\s*[-*+]\s+/.test(l))
        .map(l => l.replace(/^\s*[-*+]\s+/, "").trim());
      blocks.push({ type: "list", items });
      continue;
    }

    blocks.push({ type: "paragraph", content: trimmed });
  }

  // Merge orphaned blocks into preceding ordered list items,
  // then merge any following orderedList as a continuation.
  for (let i = blocks.length - 1; i > 0; i--) {
    const prev = blocks[i - 1];
    const curr = blocks[i];
    if (prev.type === "orderedList" && (curr.type === "paragraph")) {
      prev.items[prev.items.length - 1] += "\n\n" + curr.content;
      blocks.splice(i, 1);
    }
    if (prev.type === "orderedList" && curr.type === "code") {
      prev.items[prev.items.length - 1] += "\n\n```\n" + curr.content + "\n```";
      blocks.splice(i, 1);
    }
  }
  for (let i = blocks.length - 1; i > 0; i--) {
    const prev = blocks[i - 1];
    const curr = blocks[i];
    if (prev.type === "orderedList" && curr.type === "orderedList") {
      prev.items.push(...curr.items);
      blocks.splice(i, 1);
    }
  }

  return blocks;
}

function ReportPlainList({ items }: { items: string[] }) {
  return (
    <ol className="space-y-3 list-none">
      {items.map((rawStep, index) => {
        // Strip leading numbering e.g. "1. ", "1) ", "1: ", "1 " so badges don't display duplicate numbers
        const cleanStep = rawStep
          .replace(/^\s*\d+[\.):]\s*/, "")
          .replace(/^\s*\d+\s+(?=[A-Za-z])/, "");

        // Check for fenced code block e.g. ```graphql or ``bash or ```
        const codeMatch = cleanStep.match(/`{2,3}[\w-]*\n?([\s\S]*?)`{2,3}/);
        const isPlainCommand =
          !codeMatch &&
          (cleanStep.startsWith("curl ") ||
            cleanStep.startsWith("http://") ||
            cleanStep.startsWith("https://") ||
            cleanStep.startsWith("graphql "));

        const textPart = codeMatch
          ? cleanStep.replace(/`{2,3}[\w-]*\n?[\s\S]*?`{2,3}/, "").trim()
          : isPlainCommand
            ? ""
            : cleanStep;

        const codePart = codeMatch
          ? codeMatch[1].trim()
          : isPlainCommand
            ? cleanStep.trim()
            : null;

        return (
          <li key={index} className="flex gap-3">
            <span className="flex h-6 w-6 items-center justify-center rounded-full bg-primary/10 text-xs font-bold text-primary shrink-0">
              {index + 1}
            </span>
            <div className="pt-0.5 min-w-0 space-y-2 flex-1">
              {textPart && (
                <div className="text-sm leading-6 text-muted-foreground">
                  <InlineMarkdown text={textPart} />
                </div>
              )}
              {codePart && <FindingCode code={codePart} />}
            </div>
          </li>
        );
      })}
    </ol>
  );
}

function FindingMetadataGrid({ finding }: { finding: Finding }) {
  const metadata = finding.metadata as Record<string, unknown> | undefined;
  const details: Array<{ label: string; value: string | React.ReactNode }> = [];

  if (finding.filePath) {
    details.push({ label: "File", value: finding.filePath });
  }

  if (finding.scanner === "K8S") {
    const resourceType = metadata?.resourceType ? String(metadata.resourceType) : undefined;
    const resourceName = metadata?.resourceName ? String(metadata.resourceName) : undefined;
    const namespace = metadata?.namespace ? String(metadata.namespace) : undefined;

    if (resourceType) {
      details.push({ label: "Resource Type", value: resourceType });
    }

    if (resourceName) {
      details.push({ label: "Resource Name", value: resourceName });
    }

    if (namespace) {
      details.push({ label: "Namespace", value: namespace });
    }
  }

  if (metadata?.endpoint) {
    details.push({ label: "Endpoint", value: String(metadata.endpoint) });
  }

  if (finding.severity) {
    details.push({ label: "Severity", value: finding.severity });
  }

  if (metadata?.category || metadata?.vulnerabilityClass) {
    details.push({
      label: "Category",
      value: String(metadata.category || metadata.vulnerabilityClass),
    });
  }

  if (finding.ruleId) {
    details.push({ label: "Rule ID", value: finding.ruleId });
  }

  if (metadata?.cweCategory || metadata?.weaknessClass) {
    details.push({
      label: "Weakness Class",
      value: String(metadata.cweCategory || metadata.weaknessClass),
    });
  }

  // Add usage locations for SCA findings
  const usageLocations = metadata?.usageLocations as Array<{ filePath: string; line: number; usage: string }> | undefined;

  if (details.length === 0 && !usageLocations?.length) return null;

  return (
    <div className="space-y-4">
      {details.length > 0 && (
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-4">
          {details.map((detail, idx) => (
            <div
              key={idx}
              className="rounded-lg border border-border/60 bg-muted/30 p-3"
            >
              <p className="text-xs font-medium text-muted-foreground">{detail.label}</p>
              <p className="mt-1 break-words text-sm font-semibold text-foreground">
                {detail.value}
              </p>
            </div>
          ))}
        </div>
      )}

      {usageLocations && usageLocations.length > 0 && (
        <div className="rounded-lg border border-border/60 bg-muted/30 p-4">
          <p className="text-xs font-medium text-muted-foreground mb-3">WHERE USED IN SOURCE CODE</p>
          <div className="space-y-2">
            {usageLocations.map((loc, idx) => (
              <div key={idx} className="text-xs space-y-1 p-2 bg-background rounded border border-border">
                <div className="text-foreground font-semibold">{loc.filePath}</div>
                <div className="text-muted-foreground">Line {loc.line}</div>
                <div className="text-muted-foreground font-mono text-xs mt-1 break-all">
                  {loc.usage}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

interface AiSuggestFixResponse {
  summary: string;
  developerFix: string;
  verificationSteps: string[];
  optionalUnifiedDiff: string | null;
}

function K8sFindingReport({ finding }: { finding: Finding; sourceContext?: FindingScanSourceContext }) {
  const report = buildStoredFindingReport(finding);

  return (
    <section className="finding-detail-report interactive-card min-w-0 max-w-full space-y-6 overflow-hidden p-4">
      <FindingMetadataGrid finding={finding} />

      <div className="border-t border-border/40 pt-6">
        <h2 className="text-lg font-bold text-foreground mb-4">
          {stripReportMarkdown(report.vulnerabilityName)}
        </h2>

        <div className="space-y-6">
          <ReportBlock title="What is wrong" icon={<FileText className="h-3.5 w-3.5" />}>
            <ReportSummaryText text={report.summary} />
          </ReportBlock>

          {finding.snippet && (
            <ReportBlock title="Evidence" icon={<Code2 className="h-3.5 w-3.5" />}>
              <FindingCode code={finding.snippet} filePath={finding.filePath} wrap />
            </ReportBlock>
          )}

          <ReportBlock title="Impact" icon={<AlertTriangle className="h-3.5 w-3.5" />}>
            <ReportRichText text={report.impact} />
          </ReportBlock>

          <ReportBlock title="Recommended remediation" icon={<ShieldCheck className="h-3.5 w-3.5" />}>
            <ReportPlainList items={report.remediation} />
          </ReportBlock>
        </div>
      </div>
    </section>
  );
}

function FindingReportSections({ finding, sourceContext }: { finding: Finding; sourceContext?: FindingScanSourceContext }) {
  if (isPatternBasedScanner(finding.scanner)) {
    return <PatternMatchReport finding={finding} />;
  }

  const isK8s = finding.scanner === "K8S";
  if (isK8s) {
    return <K8sFindingReport finding={finding} sourceContext={sourceContext} />;
  }

  const isSecret = finding.scanner?.startsWith("SECRETS");
  if (isSecret) {
    return <SecretFindingReport finding={finding} sourceContext={sourceContext} />;
  }

  // Zero-day findings come from the same AI code review as SAST and carry the
  // same report shape, so they get the same AI-detailed report.
  const isSast = finding.scanner === "SAST_LLM" || finding.scanner === "ZERO_DAY";
  if (isSast) {
    return <SastFindingReport finding={finding} sourceContext={sourceContext} />;
  }

  const isSca = finding.scanner === "SCA";
  if (isSca) {
    return <ScaFindingReport finding={finding} sourceContext={sourceContext} />;
  }

  const isMaliciousPkg = finding.scanner === "MALICIOUS_PKG";
  if (isMaliciousPkg) {
    return <MaliciousPkgFindingReport finding={finding} sourceContext={sourceContext} />;
  }

  const isIac = finding.scanner === "IAC";
  if (isIac && sourceContext?.scanId) {
    return <IacFindingReport finding={finding} scanId={sourceContext.scanId} sourceContext={sourceContext} />;
  }

  const report = buildStoredFindingReport(finding);

  return (
    <section className="finding-detail-report interactive-card min-w-0 max-w-full space-y-6 overflow-hidden p-4">
      <FindingMetadataGrid finding={finding} />

      <div className="border-t border-border/40 pt-6">
        <h2 className="text-lg font-bold text-foreground mb-4">
          {stripReportMarkdown(report.vulnerabilityName)}
        </h2>

        <div className="space-y-6">
          <ReportBlock title="Summary" icon={<FileText className="h-3.5 w-3.5" />}>
            <ReportSummaryText text={report.summary} />
          </ReportBlock>

          {finding.scanner !== "K8S" && report.stepsToReproduce.length > 0 && (
            <ReportBlock title="Steps to Reproduce" icon={<ListOrdered className="h-3.5 w-3.5" />}>
              <ReportPlainList items={report.stepsToReproduce} />
            </ReportBlock>
          )}

          <ReportBlock title="Impact" icon={<AlertTriangle className="h-3.5 w-3.5" />}>
            <ReportRichText text={report.impact} />
          </ReportBlock>

          <ReportBlock title="Remediation" icon={<ShieldCheck className="h-3.5 w-3.5" />}>
            <ReportPlainList items={report.remediation} />
          </ReportBlock>
        </div>
      </div>
    </section>
  );
}

function ReportBlock({
  title,
  children,
  icon,
}: {
  title: string;
  children: ReactNode;
  icon?: React.ReactNode;
}) {
  return (
    <div className="finding-section space-y-3">
      <div className="flex items-center gap-2">
        {icon && (
          <div className="flex h-6 w-6 items-center justify-center rounded-md bg-muted text-muted-foreground">
            {typeof icon === "string" ? (
              <span className="text-sm">{icon}</span>
            ) : (
              <div className="[&_svg]:h-3.5 [&_svg]:w-3.5">{icon}</div>
            )}
          </div>
        )}
        <h3 className="text-sm font-semibold text-foreground">{title}</h3>
      </div>
      <div className="min-w-0">{children}</div>
    </div>
  );
}

function buildFindingReport(finding: Finding): FindingReport {
  if (!isPatternBasedScanner(finding.scanner)) {
    const stored = readStoredReport(finding.metadata?.reportSections);
    if (stored) return stored;
  }

  const recommendation = extractRecommendation(finding.description);
  return {
    vulnerabilityName:
      readString(finding.metadata?.vulnerabilityName, finding.metadata?.title) ||
      formatTitle(finding),
    summary: buildSummary(finding),
    stepsToReproduce: readStringArray(finding.metadata?.stepsToReproduce),
    impact:
      readString(finding.metadata?.impact) ||
      "Based on the available scanner evidence, this finding may affect application confidentiality, integrity, or availability.",
    remediation: readStringArray(finding.metadata?.remediation).length
      ? readStringArray(finding.metadata?.remediation)
      : [
          recommendation ||
            "Fix the affected code path so user-controlled input cannot reach the vulnerable operation without the required security control.",
        ],
  };
}

function readStoredReport(value: unknown): FindingReport | undefined {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return undefined;
  }

  const report = value as Partial<{
    vulnerabilityName: unknown;
    summary: unknown;
    stepsToReproduce: unknown;
    impact: unknown;
    remediation: unknown;
  }>;

  if (
    typeof report.vulnerabilityName === "string" &&
    typeof report.summary === "string" &&
    typeof report.impact === "string" &&
    Array.isArray(report.remediation)
  ) {
    return {
      vulnerabilityName: report.vulnerabilityName,
      summary: report.summary,
      stepsToReproduce: Array.isArray(report.stepsToReproduce)
        ? report.stepsToReproduce.filter(
            (step): step is string => typeof step === "string",
          )
        : [],
      impact: report.impact,
      remediation: report.remediation.filter(
        (step): step is string => typeof step === "string",
      ),
    };
  }

  return undefined;
}

function buildSummary(finding: Finding): string {
  const description = stripGeneratedSections(finding.description);
  const lead = findingReportSummaryLead(finding);
  return [lead, description].filter(Boolean).join("\n\n");
}

function formatTitle(finding: Finding): string {
  return finding.cweId && !finding.title.includes(finding.cweId)
    ? `${finding.title} — ${finding.cweId}`
    : finding.title;
}

function stripGeneratedSections(description: string): string {
  return description
    .split(/\nCode evidence:\s*/i)[0]
    .split(/\nRecommendation:\s*/i)[0]
    .split(/\nAttack Vector:\s*/i)[0]
    .split(/\nExample Request:\s*/i)[0]
    .split(/\nCategory:\s*/i)[0]
    .trim();
}

function extractRecommendation(description: string): string | undefined {
  return description.match(/\nRecommendation:\s*([\s\S]+)/i)?.[1]?.trim();
}

function readString(...values: unknown[]): string | undefined {
  for (const value of values) {
    if (typeof value === "string" && value.trim().length > 0) {
      return value.trim();
    }
  }
  return undefined;
}

function readStringArray(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter((item): item is string => typeof item === "string");
}

function buildAiAssistPrompt(
  tool: "claude" | "cursor",
  finding: Finding,
  sourceContext?: FindingScanSourceContext,
): string {
  const report = buildFindingReport(finding);
  const repoUrl = sourceContext
    ? resolveGithubRepoUrlForOpenPr({
        projectRepoUrl: sourceContext.repoUrl,
        scanSourceType: sourceContext.sourceType,
        scanSourceRef: sourceContext.scanSourceRef,
      })
    : null;
  const lineUrl = githubCodeUrl(sourceContext, finding);
  const location = formatFindingLocation(finding);
  const assistantName = tool === "claude" ? "Claude Code" : "Cursor";
  const toolHints =
    tool === "claude"
      ? [
          "You are working in Claude Code inside a local repository.",
          "Edit files directly and keep the patch as small as possible.",
          "If you need more context, inspect the repo first, then make the fix.",
        ]
      : [
          "You are working in Cursor inside a local repository.",
          "Edit files directly and keep the patch as small as possible.",
          "If you need more context, inspect the repo first, then make the fix.",
        ];

  return [
    `You are ${assistantName}. Fix the security finding below directly in code.`,
    ...toolHints,
    "After editing, summarize the files changed and how to validate the fix.",
    "Do not give general advice unless it is needed to complete the patch.",
    "",
    "Repository context:",
    repoUrl ? `- Repository: ${repoUrl}` : "- Repository: not available",
    sourceContext?.branch ? `- Branch: ${sourceContext.branch}` : null,
    sourceContext?.commitSha ? `- Commit: ${sourceContext.commitSha}` : null,
    location ? `- Location: ${location}` : null,
    lineUrl ? `- GitHub line: ${lineUrl}` : null,
    finding.ruleId ? `- Rule ID: ${finding.ruleId}` : null,
    finding.cweId ? `- CWE: ${finding.cweId}` : null,
    `- Severity: ${finding.severity}`,
    `- Scanner: ${finding.scanner}`,
    "",
    "Finding report:",
    renderReportPlainText(report),
    "",
    "Output format:",
    "1. Brief diagnosis",
    "2. Files changed",
    "3. Validation",
  ]
    .filter((line): line is string => line !== null)
    .join("\n");
}

function CopyReportButton({ finding }: { finding: Finding }) {
  const [busy, setBusy] = useState(false);

  if (isPatternBasedScanner(finding.scanner)) return null;

  async function copyReport() {
    setBusy(true);
    try {
      const report = buildStoredFindingReport(finding);
      await navigator.clipboard.writeText(renderReportPlainText(report));
      toast.success("Report copied");
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Failed to copy report");
    } finally {
      setBusy(false);
    }
  }

  return (
    <Button
      type="button"
      variant="outline"
      size="sm"
      className="h-8 gap-1.5 text-xs font-medium"
      disabled={busy}
      onClick={() => void copyReport()}
    >
      <Copy className="h-3.5 w-3.5 shrink-0" aria-hidden />
      {busy ? "Copying…" : "Copy report"}
    </Button>
  );
}

function CopyAiPromptButton({
  finding,
  sourceContext,
  tool,
}: {
  finding: Finding;
  sourceContext?: FindingScanSourceContext;
  tool: "claude" | "cursor";
}) {
  const [busy, setBusy] = useState(false);
  const label = tool === "claude" ? "Copy for Claude" : "Copy for Cursor";

  async function copyPrompt() {
    setBusy(true);
    try {
      const prompt = buildAiAssistPrompt(tool, finding, sourceContext);
      await navigator.clipboard.writeText(prompt);
      toast.success(`${label} copied`);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : `Failed to copy ${label.toLowerCase()}`);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Button
      type="button"
      variant="outline"
      size="sm"
      className="h-8 gap-1.5 text-xs font-medium"
      disabled={busy}
      onClick={() => void copyPrompt()}
    >
      <Copy className="h-3.5 w-3.5 shrink-0" aria-hidden />
      {busy ? "Copying…" : label}
    </Button>
  );
}

function FindingActionButtons({
  finding,
  sourceContext,
}: {
  finding: Finding;
  sourceContext?: FindingScanSourceContext;
}) {
  return (
    <div className="flex min-w-0 flex-wrap items-center gap-2">
      <CopyReportButton finding={finding} />
      <CopyAiPromptButton finding={finding} sourceContext={sourceContext} tool="claude" />
      <CopyAiPromptButton finding={finding} sourceContext={sourceContext} tool="cursor" />
      <RaiseTicketButton finding={finding} />
      {sourceContext?.scanId ? (
        <>
          <SuggestAiFixButton finding={finding} scanId={sourceContext.scanId} />
          <VerifyFpButton finding={finding} onStatusChange={undefined} />
          <OpenFixPrButton finding={finding} sourceContext={sourceContext} />
        </>
      ) : null}
    </div>
  );
}

type RaiseTicketChannel = "all" | "slack" | "jira" | "azure-boards";

type RaiseTicketResponse = {
  ok: boolean;
  error?: string;
  results?: {
    slack?: { destinationCount: number; results: Array<{ name?: string; ok: boolean; error?: string }> };
    jira?: {
      destinationCount: number;
      results: Array<{ name?: string; ok: boolean; key?: string; url?: string; existing?: boolean; error?: string }>;
    };
    azureBoards?: {
      destinationCount: number;
      results: Array<{ name?: string; ok: boolean; workItemId?: string; url?: string; existing?: boolean; error?: string }>;
    };
  };
};

type LinkedTicket = { system: string; externalId: string; url: string; fixed: boolean };

function RaiseTicketButton({ finding }: { finding: Finding }) {
  const [busy, setBusy] = useState<null | RaiseTicketChannel>(null);
  const [tickets, setTickets] = useState<LinkedTicket[]>([]);

  useEffect(() => {
    let cancelled = false;
    fetch(`/api/findings/${finding.id}/integrations`)
      .then((r) => (r.ok ? (r.json() as Promise<{ tickets?: LinkedTicket[] }>) : null))
      .then((j) => {
        if (!cancelled) setTickets(j?.tickets ?? []);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [finding.id]);

  async function raise(channel: RaiseTicketChannel) {
    setBusy(channel);
    try {
      const res = await fetch(`/api/findings/${finding.id}/integrations`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ channel }),
      });
      const j = (await res.json()) as RaiseTicketResponse;
      if (!res.ok) throw new Error(j.error || "Failed to raise ticket");

      // Name each destination: several boards can be configured.
      const named = (name: string | undefined, text: string) => (name ? `${name}: ${text}` : text);
      const parts: string[] = [];
      j.results?.slack?.results
        .filter((r) => r.ok)
        .forEach((r) => parts.push(named(r.name, "Slack sent")));
      j.results?.jira?.results
        .filter((r) => r.ok)
        .forEach((r) =>
          parts.push(named(r.name, r.existing ? `already tracked as ${r.key}` : r.url ? `Jira ${r.key} created` : "Jira created")),
        );
      j.results?.azureBoards?.results
        .filter((r) => r.ok)
        .forEach((r) =>
          parts.push(
            named(r.name, r.existing ? `already tracked as work item ${r.workItemId}` : `work item ${r.workItemId} created`),
          ),
        );
      const failed = [
        ...(j.results?.slack?.results ?? []),
        ...(j.results?.jira?.results ?? []),
        ...(j.results?.azureBoards?.results ?? []),
      ].filter((r) => !r.ok && r.error);
      if (parts.length === 0 && failed.length === 0) {
        throw new Error("No integration delivered the finding");
      }
      if (parts.length > 0) toast.success(parts.join(" · "));
      for (const r of failed) toast.error(named(r.name, r.error ?? "failed"));
      const jiras = j.results?.jira?.results.filter((r) => r.ok && r.url) ?? [];
      jiras
        .filter((r) => !r.existing)
        .forEach((r) => {
          if (r.url) window.open(r.url, "_blank");
        });
      if (jiras.length > 0) {
        setTickets((prev) => {
          const next = [...prev];
          for (const r of jiras) {
            if (!next.some((t) => t.url === r.url)) {
              next.push({ system: "JIRA", externalId: r.key ?? "", url: r.url!, fixed: false });
            }
          }
          return next;
        });
      }
      const boards = j.results?.azureBoards?.results.filter((r) => r.ok && r.url) ?? [];
      boards
        .filter((r) => !r.existing)
        .forEach((r) => {
          if (r.url) window.open(r.url, "_blank");
        });
      if (boards.length > 0) {
        setTickets((prev) => {
          const next = [...prev];
          for (const r of boards) {
            if (!next.some((t) => t.url === r.url)) {
              next.push({ system: "AZURE_BOARDS", externalId: r.workItemId ?? "", url: r.url!, fixed: false });
            }
          }
          return next;
        });
      }
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Failed to raise ticket");
    } finally {
      setBusy(null);
    }
  }

  return (
    <>
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button
            type="button"
            variant="outline"
            size="sm"
            className="h-8 gap-1.5 text-xs font-medium"
            disabled={busy !== null}
          >
            <Siren className="h-3.5 w-3.5 shrink-0" aria-hidden />
            {busy === "slack"
              ? "Sending to Slack…"
              : busy === "jira"
                ? "Creating Jira…"
                : busy === "azure-boards"
                  ? "Creating work item…"
                  : busy === "all"
                    ? "Raising…"
                    : "Raise ticket"}
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end" className="w-56">
          <DropdownMenuItem onSelect={() => void raise("slack")}>
            Send to Slack
          </DropdownMenuItem>
          <DropdownMenuItem onSelect={() => void raise("jira")}>
            Create Jira ticket
          </DropdownMenuItem>
          <DropdownMenuItem onSelect={() => void raise("azure-boards")}>
            Create Azure Boards work item
          </DropdownMenuItem>
          <DropdownMenuSeparator />
          <DropdownMenuItem onSelect={() => void raise("all")}>
            Send to all
          </DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
      {tickets.map((t) => (
        <a
          key={t.url}
          href={t.url}
          target="_blank"
          rel="noopener noreferrer"
          title={t.fixed ? "Pepper reported this issue fixed on the work item" : "Linked work item"}
          className="inline-flex h-8 items-center gap-1.5 rounded-md border px-2.5 text-xs font-medium text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
        >
          <ExternalLink className="h-3.5 w-3.5 shrink-0" aria-hidden />
          {t.system === "AZURE_BOARDS" ? `AB#${t.externalId}` : t.externalId}
          {t.fixed && <span className="text-chatcn-green">fixed</span>}
        </a>
      ))}
    </>
  );
}

type VerifyFpResponse = {
  isFalsePositive: boolean;
  confidence: number;
  reasoning: string;
  recommendation: "MARK_FP" | "KEEP_OPEN" | "NEEDS_REVIEW";
  applied: boolean;
};

function VerifyFpButton({
  finding,
  onStatusChange,
}: {
  finding: Finding;
  onStatusChange: (() => void) | undefined;
}) {
  const [open, setOpen] = useState(false);
  const [loading, setLoading] = useState(false);
  const [marking, setMarking] = useState(false);
  const [data, setData] = useState<VerifyFpResponse | null>(null);

  const alreadyFp = finding.status === "FALSE_POSITIVE";

  async function run() {
    setOpen(true);
    setLoading(true);
    setData(null);
    try {
      const res = await fetch(`/api/findings/${finding.id}/verify`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ autoApply: false }),
      });
      const j = (await res.json()) as VerifyFpResponse & { error?: string };
      if (!res.ok) throw new Error(j.error || "Failed to verify finding");
      setData(j);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Verification failed");
      setOpen(false);
    } finally {
      setLoading(false);
    }
  }

  async function markAsFp() {
    setMarking(true);
    try {
      const res = await fetch(`/api/findings/${finding.id}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          status: "FALSE_POSITIVE",
          statusNote: `AI verification (${Math.round((data?.confidence ?? 0) * 100)}% confidence): ${data?.reasoning ?? ""}`,
        }),
      });
      if (!res.ok) {
        const j = await res.json().catch(() => ({}));
        throw new Error(j.error || "Failed to update status");
      }
      toast.success("Marked as false positive");
      setOpen(false);
      onStatusChange?.();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Failed to mark as FP");
    } finally {
      setMarking(false);
    }
  }

  const verdictColor = data
    ? data.isFalsePositive
      ? "bg-chatcn-green-bg text-chatcn-green"
      : "bg-red-100 text-red-800 dark:bg-red-900/30 dark:text-red-400"
    : "";

  return (
    <>
      <Button
        type="button"
        variant="secondary"
        size="sm"
        className="h-8 gap-1.5 text-xs font-medium"
        disabled={loading || alreadyFp}
        onClick={() => void run()}
      >
        <ShieldCheck className="h-3.5 w-3.5 shrink-0" aria-hidden />
        {loading ? "Verifying..." : alreadyFp ? "Already FP" : "Verify FP"}
      </Button>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent className="max-h-[85vh] max-w-lg gap-0 overflow-hidden p-0 sm:max-w-lg">
          <DialogHeader className="border-b border-border/60 px-6 py-4">
            <DialogTitle className="text-left text-base">
              False Positive Verification
            </DialogTitle>
            <p className="text-left text-xs text-muted-foreground">
              AI-powered analysis of whether this finding is a true or false
              positive.
            </p>
          </DialogHeader>
          <div className="max-h-[calc(85vh-8rem)] overflow-y-auto px-6 py-4 space-y-4">
            {loading ? (
              <p className="text-sm text-muted-foreground">
                Analyzing finding with AI...
              </p>
            ) : data ? (
              <>
                <div className="flex items-center gap-3">
                  <Badge className={verdictColor}>
                    {data.isFalsePositive ? "Likely False Positive" : "Likely True Positive"}
                  </Badge>
                  <span className="text-sm text-muted-foreground">
                    {Math.round(data.confidence * 100)}% confidence
                  </span>
                </div>

                <div className="rounded-lg border border-border/60 bg-muted/30 p-3">
                  <p className="text-xs sm:text-sm leading-relaxed text-foreground">
                    {data.reasoning}
                  </p>
                </div>

                <div className="flex items-center gap-2 text-xs text-muted-foreground">
                  <span>Recommendation:</span>
                  <Badge variant="outline" className="text-xs">
                    {data.recommendation === "MARK_FP"
                      ? "Mark as False Positive"
                      : data.recommendation === "KEEP_OPEN"
                        ? "Keep Open"
                        : "Needs Manual Review"}
                  </Badge>
                </div>

                {data.isFalsePositive && data.confidence >= 0.8 && (
                  <Button
                    size="sm"
                    variant="default"
                    className="w-full"
                    disabled={marking}
                    onClick={() => void markAsFp()}
                  >
                    {marking
                      ? "Marking..."
                      : "Mark as False Positive"}
                  </Button>
                )}
              </>
            ) : null}
          </div>
        </DialogContent>
      </Dialog>
    </>
  );
}

type SuggestFixResponse = {
  summary: string;
  developerFix: string;
  verificationSteps: string[];
  optionalUnifiedDiff: string | null;
};

function FindingLocationRow({
  finding,
  sourceContext,
}: {
  finding: Finding;
  sourceContext?: FindingScanSourceContext;
}) {
  const loc = formatFindingLocation(finding);
  const gh = githubCodeUrl(sourceContext, finding);
  const compiled = decompiledOriginOf(finding.metadata);
  if (!loc && !gh) return null;
  return (
    <div className="flex flex-wrap items-center gap-2 pt-1">
      {loc ? (
        <code className="max-w-full break-all rounded-md bg-muted px-2 py-1 font-mono text-xs text-foreground">
          {loc}
        </code>
      ) : null}
      {compiled ? (
        <TooltipProvider>
          <Tooltip>
            <TooltipTrigger asChild>
              <Badge
                variant="outline"
                className="gap-1 border-chatcn-purple-border bg-chatcn-purple-bg text-xs text-chatcn-purple"
              >
                <Binary className="h-3 w-3 shrink-0" aria-hidden />
                Found in compiled code
              </Badge>
            </TooltipTrigger>
            <TooltipContent className="max-w-xs text-xs">
              Decompiled from {compiled.artifact}
              {compiled.decompiler ? ` with ${decompilerLabel(compiled.decompiler)}` : ""}. Line
              numbers refer to the decompiled source, not the original.
            </TooltipContent>
          </Tooltip>
        </TooltipProvider>
      ) : null}
      {gh ? (
        <Button variant="outline" size="sm" className="h-7 gap-1.5 px-2 text-xs" asChild>
          <a href={gh} target="_blank" rel="noopener noreferrer">
            View on GitHub
            <ExternalLink className="h-3 w-3 shrink-0" />
          </a>
        </Button>
      ) : null}
    </div>
  );
}

function SuggestAiFixButton({
  finding,
  scanId,
}: {
  finding: Finding;
  scanId: string;
}) {
  const [open, setOpen] = useState(false);
  const [loading, setLoading] = useState(false);
  const [data, setData] = useState<SuggestFixResponse | null>(null);

  async function run() {
    setOpen(true);
    setLoading(true);
    setData(null);
    try {
      const res = await fetch(
        `/api/scans/${scanId}/findings/${finding.id}/suggest-fix`,
        { method: "POST" },
      );
      const j = (await res.json()) as SuggestFixResponse & { error?: string };
      if (!res.ok) {
        throw new Error(j.error || "Failed to generate suggestion");
      }
      setData({
        summary: j.summary,
        developerFix: j.developerFix,
        verificationSteps: j.verificationSteps,
        optionalUnifiedDiff: j.optionalUnifiedDiff,
      });
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Failed to generate suggestion");
      setOpen(false);
    } finally {
      setLoading(false);
    }
  }

  return (
    <>
      <Button
        type="button"
        variant="secondary"
        size="sm"
        className="h-8 gap-1.5 text-xs font-medium"
        disabled={loading}
        onClick={() => void run()}
      >
        <Sparkles className="h-3.5 w-3.5 shrink-0" aria-hidden />
        {loading ? "Generating…" : "Suggest AI fix"}
      </Button>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent className="max-h-[85vh] max-w-2xl gap-0 overflow-hidden p-0 sm:max-w-2xl">
          <DialogHeader className="border-b border-border/60 px-6 py-4">
            <DialogTitle className="text-left text-base">AI fix suggestion</DialogTitle>
            <p className="text-left text-xs text-muted-foreground">
              Generated with your organization LLM settings or server{" "}
              <code className="rounded bg-muted px-1">LLM_API_KEY</code> /{" "}
              <code className="rounded bg-muted px-1">OPENAI_API_KEY</code>. Review before
              applying; this does not open a pull request automatically.
            </p>
          </DialogHeader>
          <div className="max-h-[calc(85vh-8rem)] overflow-y-auto px-6 py-4 space-y-5">
            {loading ? (
              <p className="text-sm text-muted-foreground">Calling the model…</p>
            ) : data ? (
              <>
                <ReportBlock title="Summary">
                  <ReportRichText text={data.summary} />
                </ReportBlock>
                <ReportBlock title="What to change">
                  <ReportRichText text={data.developerFix || "_No detailed fix text returned._"} />
                </ReportBlock>
                {data.verificationSteps.length > 0 ? (
                  <ReportBlock title="Verify the fix">
                    <ol className="list-decimal space-y-2 pl-4 text-sm text-muted-foreground">
                      {data.verificationSteps.map((s, i) => (
                        <li key={i} className="leading-relaxed">
                          <ReportRichText text={s} />
                        </li>
                      ))}
                    </ol>
                  </ReportBlock>
                ) : null}
                {data.optionalUnifiedDiff ? (
                  <ReportBlock title="Suggested patch (diff)">
                    <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-all rounded-lg border border-border/60 bg-muted/80 p-3 text-xs font-mono">
                      {data.optionalUnifiedDiff}
                    </pre>
                  </ReportBlock>
                ) : null}
              </>
            ) : null}
          </div>
        </DialogContent>
      </Dialog>
    </>
  );
}

function OpenFixPrButton({
  finding,
  sourceContext,
}: {
  finding: Finding;
  sourceContext?: FindingScanSourceContext;
}) {
  const [busy, setBusy] = useState(false);
  const [mode, setMode] = useState<"quick" | "agentic">("quick");
  const scanId = sourceContext?.scanId?.trim();
  if (!scanId) return null;

  const blockReason = fixPrUnavailableReason(sourceContext, finding.filePath);
  const hasGithubRepo = Boolean(resolveGithubRepoForFixPr(sourceContext));
  const canOpen = !blockReason;

  async function openPr(fixMode: "quick" | "agentic") {
    let manualRepoUrl: string | undefined;
    if (!hasGithubRepo) {
      const input = window.prompt(
        "Enter the GitHub repository for this fix PR (owner/repo or https://github.com/owner/repo):",
      );
      if (!input?.trim()) return;
      manualRepoUrl = input.trim();
    }

    setMode(fixMode);
    setBusy(true);
    try {
      const outcome = await runOpenFixPrFlow(scanId!, finding.id, {
        repoUrl: manualRepoUrl,
        mode: fixMode,
      });
      if ("redirected" in outcome) return;
      if (!outcome.ok) {
        if (outcome.code !== "CANCELLED") {
          toast.error(outcome.error);
        }
        return;
      }
      toast.success("Pull request opened");
      window.open(outcome.pullRequestUrl, "_blank", "noopener,noreferrer");
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Failed to open pull request");
    } finally {
      setBusy(false);
    }
  }

  const busyLabel = mode === "agentic" ? "Analyzing..." : "Opening...";

  const buttons = (
    <>
      <Button
        type="button"
        variant="default"
        size="sm"
        className="h-8 gap-1.5 text-xs font-semibold"
        disabled={busy || !canOpen}
        onClick={() => void openPr("quick")}
      >
        <GitPullRequest className="h-3.5 w-3.5 shrink-0" aria-hidden />
        {busy && mode === "quick" ? busyLabel : "Fix PR"}
      </Button>
      <Button
        type="button"
        variant="secondary"
        size="sm"
        className="h-8 gap-1.5 text-xs font-semibold"
        disabled={busy || !canOpen}
        onClick={() => void openPr("agentic")}
      >
        <Sparkles className="h-3.5 w-3.5 shrink-0" aria-hidden />
        {busy && mode === "agentic" ? busyLabel : "Deep Fix PR"}
      </Button>
    </>
  );

  if (canOpen) {
    return buttons;
  }

  const hint = `${blockReason} Connect GitHub via OAuth when prompted. You can also enter owner/repo when opening the PR.`;

  return (
    <TooltipProvider delayDuration={200}>
      <Tooltip>
        <TooltipTrigger asChild>
          <span className="inline-flex cursor-default gap-2">
            {buttons}
          </span>
        </TooltipTrigger>
        <TooltipContent side="bottom" className="max-w-xs text-balance">
          {hint}
        </TooltipContent>
      </Tooltip>
    </TooltipProvider>
  );
}

// ─── Component ───────────────────────────────────────────────────────

export function FindingDetailPanel({
  finding,
  open,
  onClose,
  onStatusChange,
  sourceContext,
}: FindingDetailPanelProps) {
  if (!finding) return null;

  const handleStatusChange = async (newStatus: string) => {
    try {
      const res = await fetch(`/api/findings/${finding.id}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status: newStatus }),
      });
      if (!res.ok) {
        const j = await res.json().catch(() => ({}));
        throw new Error(j.error || "Failed to update status");
      }
      toast.success(
        `Status updated to ${newStatus.replace("_", " ").toLowerCase()}`,
      );
      onStatusChange?.(finding.id, newStatus);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Failed to update finding status");
    }
  };

  return (
    <Sheet open={open} onOpenChange={(o) => !o && onClose()}>
      <SheetContent className="w-full max-w-[100vw] overflow-x-hidden flex flex-col p-0 sm:max-w-2xl">
        {/* Header */}
        <div className="sticky top-0 z-10 bg-background border-b px-4 py-4 sm:px-6">
          <SheetHeader className="space-y-3">
            <div className="flex items-center gap-2 flex-wrap">
              <SeverityBadge severity={finding.severity} />
              <Badge variant="outline" className="text-xs">
                {SCANNER_LABELS[
                  finding.scanner as keyof typeof SCANNER_LABELS
                ] || finding.scanner}
              </Badge>
            </div>
            <SheetTitle className="text-left text-lg leading-tight break-words">
              {finding.title}
            </SheetTitle>
            <FindingLocationRow finding={finding} sourceContext={sourceContext} />
            {/* Status Control */}
            <div className="flex flex-col gap-3 pt-1 sm:flex-row sm:items-center sm:flex-wrap">
              <div className="flex min-w-0 flex-wrap items-center gap-2">
                <FindingActionButtons finding={finding} sourceContext={sourceContext} />
              </div>
              <div className="flex items-center gap-2 flex-wrap">
                <span className="text-xs text-muted-foreground shrink-0">Status:</span>
                <Select
                  value={finding.status || "OPEN"}
                  onValueChange={handleStatusChange}
                >
                  <SelectTrigger className="h-7 w-full sm:w-[140px] text-xs">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {FINDING_STATUSES.map((s) => (
                      <SelectItem key={s.value} value={s.value}>
                        <span
                          className={`inline-block rounded px-1.5 py-0.5 text-xs font-medium ${s.color}`}
                        >
                          {s.label}
                        </span>
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
            </div>
            <SheetDescription className="text-left flex items-center gap-2 flex-wrap text-xs">
              {finding.ruleId && (
                <code className="bg-muted px-1.5 py-0.5 rounded break-all">
                  {finding.ruleId}
                </code>
              )}
              {finding.cweId && (
                <a
                  href={getCweUrl(finding.cweId)}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="text-chatcn-blue hover:underline flex items-center gap-1 shrink-0"
                >
                  {finding.cweId}
                  <ExternalLink className="h-3 w-3 shrink-0" />
                </a>
              )}
              {finding.cveId && (
                <a
                  href={getCveUrl(finding.cveId)}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="text-chatcn-blue hover:underline flex items-center gap-1 shrink-0"
                >
                  {finding.cveId}
                  <ExternalLink className="h-3 w-3 shrink-0" />
                </a>
              )}
            </SheetDescription>
          </SheetHeader>
        </div>

        <ScrollArea className="flex-1 w-full min-h-0">
          <div className="min-w-0 space-y-5 overflow-hidden px-4 py-5 sm:px-6">
            <FindingReportSections finding={finding} sourceContext={sourceContext} />
          </div>
        </ScrollArea>
      </SheetContent>
    </Sheet>
  );
}

export function FindingDetailInline({
  finding,
  onStatusChange,
  sourceContext,
  summary,
}: FindingDetailInlineProps) {
  if (!finding) return null;

  const handleStatusChange = async (newStatus: string) => {
    try {
      const res = await fetch(`/api/findings/${finding.id}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status: newStatus }),
      });
      if (!res.ok) {
        const j = await res.json().catch(() => ({}));
        throw new Error(j.error || "Failed to update status");
      }
      toast.success(
        `Status updated to ${newStatus.replace("_", " ").toLowerCase()}`,
      );
      onStatusChange?.(finding.id, newStatus);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Failed to update finding status");
    }
  };

  return (
    <div className="finding-detail-inline min-w-0 w-full max-w-full overflow-hidden rounded-xl border bg-card shadow-sm flex flex-col">
      <div className="min-w-0 border-b px-4 py-4 sm:px-5 space-y-3">
        <div className="min-w-0 space-y-2">
          <div className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={finding.severity} />
            <Badge variant="outline" className="text-xs">
              {SCANNER_LABELS[
                finding.scanner as keyof typeof SCANNER_LABELS
              ] || finding.scanner}
            </Badge>
            {finding.ruleId && (
              <code className="max-w-full break-all rounded bg-muted px-1.5 py-0.5 text-xs">
                {finding.ruleId}
              </code>
            )}
            {finding.cweId && (
              <a
                href={getCweUrl(finding.cweId)}
                target="_blank"
                rel="noopener noreferrer"
                className="flex items-center gap-1 text-xs text-chatcn-blue hover:underline"
              >
                {finding.cweId}
                <ExternalLink className="h-3 w-3 shrink-0" />
              </a>
            )}
            {finding.cveId && (
              <a
                href={getCveUrl(finding.cveId)}
                target="_blank"
                rel="noopener noreferrer"
                className="flex items-center gap-1 text-xs text-chatcn-blue hover:underline"
              >
                {finding.cveId}
                <ExternalLink className="h-3 w-3 shrink-0" />
              </a>
            )}
          </div>
          <h3 className="break-words text-lg font-semibold leading-tight text-foreground">
            {finding.title}
          </h3>
          <FindingLocationRow finding={finding} sourceContext={sourceContext} />
        </div>

        <div className="flex min-w-0 flex-wrap items-center justify-between gap-3 pt-3 border-t border-border/50">
          <div className="flex min-w-0 flex-wrap items-center gap-2">
            <FindingActionButtons finding={finding} sourceContext={sourceContext} />
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <span className="text-xs font-medium text-muted-foreground shrink-0">Status:</span>
            <Select
              value={finding.status || "OPEN"}
              onValueChange={handleStatusChange}
            >
              <SelectTrigger className="h-8 w-[140px] text-xs">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {FINDING_STATUSES.map((s) => (
                  <SelectItem key={s.value} value={s.value}>
                    <span
                      className={`inline-block rounded px-1.5 py-0.5 text-xs font-medium ${s.color}`}
                    >
                      {s.label}
                    </span>
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
        </div>
      </div>

      <div className="min-w-0 flex-1 overflow-y-auto space-y-5 p-4 sm:p-5">
        {summary}
        <FindingReportSections finding={finding} sourceContext={sourceContext} />
      </div>
    </div>
  );
}
