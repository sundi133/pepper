"use client";

import { scanModulesFromProgress } from "@/lib/scan-progress";
import { scanModeLabel } from "@/lib/scan-types";
import { useState, useEffect, useMemo } from "react";
import { useSession } from "next-auth/react";
import { useParams } from "next/navigation";
import { useScanPolling, useFindings } from "@/hooks/use-scan-polling";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import {
  FINDING_SECTIONS,
  groupFindingsBySection,
} from "@/lib/finding-sections";
import { PageBreadcrumb } from "@/components/layout/page-breadcrumb";
import {
  ScanStatusBadge,
  GateResultBadge,
} from "@/components/scans/scan-status-badge";
import {
  Ban,
  AlertTriangle,
  RotateCcw,
  Trash2,
  Pause,
  Play,
  FileText,
} from "lucide-react";
import { toast } from "sonner";
import { mutate } from "swr";
import { useRouter } from "next/navigation";
import { runOpenFixPrFlow } from "@/lib/open-fix-pr-flow";
import { ScanTriageChat } from "@/components/scans/scan-triage-chat";
import { CustomReportDialog } from "@/components/scans/custom-report-dialog";
import { AiReasoningDialog } from "@/components/scans/scan-page/ai-reasoning-dialog";
import { FindingsSection } from "@/components/scans/scan-page/findings-section";
import { ReportsMenu } from "@/components/scans/scan-page/reports-menu";
import { ScanAiModels } from "@/components/scans/scan-page/scan-ai-models";
import { AutoResolvedBanner, ScanErrorBanners } from "@/components/scans/scan-page/scan-banners";
import { ScanExportMenu } from "@/components/scans/scan-page/scan-export-menu";
import { computeEta, formatScanMetadataLine } from "@/components/scans/scan-page/scan-page-format";
import { ScanProgressPanel } from "@/components/scans/scan-page/scan-progress-panel";
import { SeveritySummaryCards } from "@/components/scans/scan-page/severity-summary-cards";
import type { Finding } from "@/components/scans/scan-page/types";
import { CompiledCodeSummary } from "@/components/scans/compiled-code-summary";
import { AgentScanSummary } from "@/components/scans/agent-scan-summary";

export default function ScanDetailPage() {
  const { data: session } = useSession();
  const params = useParams();
  const scanId = params.scanId as string;
  const router = useRouter();
  const { scan, isLoading } = useScanPolling(scanId);
  const [severityFilter, setSeverityFilter] = useState<string>("all");
  const [newOnlyFilter, setNewOnlyFilter] = useState(false);
  const [sortBy, setSortBy] = useState<string>("severity");
  const [rescanning, setRescanning] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [pausing, setPausing] = useState(false);
  const [resuming, setResuming] = useState(false);
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);
  const [now, setNow] = useState(Date.now());
  // Inline AI reasoning viewer (shown in a dialog instead of only downloading).
  const [reasoningOpen, setReasoningOpen] = useState(false);
  const [reasoningText, setReasoningText] = useState<string>("");
  const [reasoningLoading, setReasoningLoading] = useState(false);
  const [reasoningError, setReasoningError] = useState<string>("");

  const openReasoning = async () => {
    setReasoningOpen(true);
    if (reasoningText || reasoningLoading) return; // already loaded / loading
    setReasoningLoading(true);
    setReasoningError("");
    try {
      const res = await fetch(`/api/scans/${scanId}/artifacts/ai-reasoning`);
      if (!res.ok) throw new Error(`Could not load the reasoning trace (${res.status})`);
      setReasoningText(await res.text());
    } catch (e) {
      setReasoningError(e instanceof Error ? e.message : "Could not load the reasoning trace");
    } finally {
      setReasoningLoading(false);
    }
  };
  // Stored artifact types (SBOMs, VEX, SIGNATURE), so the Export menu only
  // offers files this scan actually has.
  const [artifactTypes, setArtifactTypes] = useState<string[]>([]);
  const [verifying, setVerifying] = useState(false);
  const scanCompleted = scan?.status === "COMPLETED";
  useEffect(() => {
    if (!scanCompleted) return;
    let cancelled = false;
    fetch(`/api/scans/${scanId}/artifacts`)
      .then((res) => (res.ok ? res.json() : { artifacts: [] }))
      .then((j: { artifacts?: Array<{ type: string }> }) => {
        if (!cancelled) setArtifactTypes((j.artifacts ?? []).map((a) => a.type));
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [scanId, scanCompleted]);

  const verifySignatures = async () => {
    setVerifying(true);
    try {
      const res = await fetch(`/api/scans/${scanId}/signature/verify`);
      const j = (await res.json().catch(() => null)) as {
        verified?: boolean;
        error?: string;
        results?: Array<{
          label: string;
          algorithm: string;
          digestMatches: boolean;
          signatureValid: boolean | null;
          signedByCurrentKey: boolean | null;
        }>;
      } | null;
      if (!res.ok || !j?.results) {
        toast.error(j?.error || "Couldn't verify signatures");
        return;
      }
      const bad = j.results.filter((r) => !r.digestMatches || r.signatureValid === false);
      if (bad.length > 0) {
        toast.error(`Verification failed for ${bad.map((r) => r.label).join(", ")}`, {
          description: "The file was changed after signing, or wasn't signed by your current key.",
        });
      } else if (j.results.some((r) => r.algorithm === "cosign")) {
        toast.success(`${j.results.length} files unchanged since signing`, {
          description: "Keyless signatures: confirm the certificate with cosign verify-blob.",
        });
      } else {
        toast.success(`All ${j.results.length} signatures valid`, {
          description: "Signed by your organization's current key; files unchanged.",
        });
      }
    } finally {
      setVerifying(false);
    }
  };

  const [activeSection, setActiveSection] = useState<string>("");
  // Section ids (SAST, SECRETS, …) the user wants in the PDF export. An empty
  // array means "all sections" (the existing behavior).
  const [exportSections, setExportSections] = useState<string[]>([]);
  const [customReportOpen, setCustomReportOpen] = useState(false);

  const orgRole = session?.user?.memberships?.[0]?.role;
  const canRescan = orgRole && ["ADMIN", "SECURITY", "DEVELOPER"].includes(orgRole);
  const canDelete = orgRole && ["ADMIN", "SECURITY"].includes(orgRole);
  const canManageScan = orgRole && ["ADMIN", "SECURITY"].includes(orgRole);

  const filters: Record<string, string> = {};
  if (severityFilter !== "all") filters.severity = severityFilter;
  if (newOnlyFilter) filters.isNew = "true";
  if (sortBy !== "severity") filters.sort = sortBy;

  // The selected tab is a server-side filter, not a slice of an already-fetched
  // page. Without this a category whose findings sort below the page limit shows
  // "0 of 38" and an empty table: the findings exist, they were simply never
  // fetched. Selecting the tab now asks for exactly that scanner's findings.
  const sectionScanners = FINDING_SECTIONS.find(
    (section) => section.id === activeSection,
  )?.scanners;

  const findingFilters = useMemo(
    () =>
      sectionScanners?.length
        ? { ...filters, scanner: sectionScanners.join(",") }
        : filters,
    [filters, sectionScanners],
  );

  const {
    findings,
    scannerCounts,
    pagination,
    falsePositiveCount,
    refresh: refreshFindings,
  } = useFindings(
    scanId,
    findingFilters,
    scan?.status,
  );

  useEffect(() => {
    if (
      typeof window === "undefined" ||
      window.location.hash !== "#scan-findings"
    ) {
      return;
    }
    const el = document.getElementById("scan-findings");
    if (!el) return;
    const t = window.setTimeout(() => {
      el.scrollIntoView({ behavior: "smooth", block: "start" });
    }, 150);
    return () => window.clearTimeout(t);
  }, [scanId, scan?.status, findings]);

  // Choose an initial tab from the scan-wide totals. Only when none is selected
  // yet: re-running on every refresh would override whatever the user picked.
  useEffect(() => {
    if (activeSection) return;
    const sections = groupFindingsBySection([], scannerCounts);
    if (sections.length > 0) setActiveSection(sections[0].id);
  }, [activeSection, scannerCounts]);

  useEffect(() => {
    if (typeof window === "undefined" || isLoading || !scan) return;
    const params = new URLSearchParams(window.location.search);
    if (params.get("github") !== "connected") return;
    const openPrFindingId = params.get("openPr");
    if (!openPrFindingId) return;

    const resumeKey = `openPr:${scanId}:${openPrFindingId}`;
    if (sessionStorage.getItem(resumeKey)) return;
    sessionStorage.setItem(resumeKey, "1");

    router.replace(`/scans/${scanId}`, { scroll: false });

    void (async () => {
      toast.message("GitHub connected — opening fix pull request…");
      const outcome = await runOpenFixPrFlow(scanId, openPrFindingId, {
        skipConfirm: true,
      });
      if ("redirected" in outcome) return;
      if (!outcome.ok) {
        toast.error(outcome.error);
        return;
      }
      toast.success("Pull request opened");
      window.open(outcome.pullRequestUrl, "_blank", "noopener,noreferrer");
    })();
  }, [scanId, isLoading, scan, router]);

  const isRunning = scan?.status === "RUNNING";
  const isPaused = scan?.status === "PAUSED";
  const isStopped = scan?.status === "STOPPED";
  const isActive =
    scan?.status === "QUEUED" || scan?.status === "RUNNING" || isPaused;

  // Live elapsed time + ETA ticker (updates every second while active)
  useEffect(() => {
    if (!isActive) return;
    const id = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(id);
  }, [isActive]);

  const etaInfo = useMemo(
    () =>
      scan
        ? computeEta(scan.startedAt, scan.scannerProgress, scan.status, now)
        : null,
    [scan, now],
  );

  if (isLoading) {
    return (
      <div className="space-y-6">
        <PageBreadcrumb
          items={[
            { label: "Dashboard", href: "/dashboard" },
            { label: "Repositories", href: "/projects" },
            { label: "Scan" },
          ]}
        />
        <div className="flex items-center justify-center gap-2 py-20 text-muted-foreground">
          <div className="h-5 w-5 animate-spin rounded-full border-2 border-muted-foreground border-t-transparent" />
          <span className="text-sm">Loading scan...</span>
        </div>
      </div>
    );
  }
  if (!scan) {
    return (
      <div className="space-y-6">
        <PageBreadcrumb
          items={[
            { label: "Dashboard", href: "/dashboard" },
            { label: "Repositories", href: "/projects" },
            { label: "Scan not found" },
          ]}
        />
        <div className="flex flex-col items-center justify-center gap-3 py-20 text-muted-foreground">
          <AlertTriangle className="h-8 w-8 text-red-400" />
          <p className="text-sm font-medium text-red-600">Scan not found</p>
        </div>
      </div>
    );
  }

  const hasReportableFindings =
    scan.status === "COMPLETED" || scan.status === "STOPPED";
  const totalFindings = pagination?.total ??
    scan.criticalCount +
    scan.highCount +
    scan.mediumCount +
    scan.lowCount +
    scan.infoCount;
  const visibleFindings = findings as Finding[];
  // Grand total across every category, from the scan-wide per-scanner counts.
  // The table below is filtered to the selected tab, so a "500 of N" here would
  // describe the page rather than the scan; show the plain total instead.
  const scannerCountTotal = Object.values(scannerCounts).reduce(
    (sum, n) => sum + n,
    0,
  );
  const visibleFindingCount = String(scannerCountTotal || totalFindings);
  const findingSections = groupFindingsBySection(visibleFindings, scannerCounts);

  // Sections the PDF export offers. `findingSections` only lists sections with
  // findings (with totals); fall back to the full static list for empty scans so
  // the menu is never empty. "OTHER" is excluded — it has no scanners to match.
  const exportableSections = (findingSections.length > 0
    ? findingSections
    : FINDING_SECTIONS.map((section) => ({
        ...section,
        findings: [] as Finding[],
        total: 0,
      }))
  ).filter((section) => section.scanners.length > 0);

  const toggleExportSection = (id: string, checked: boolean) => {
    setExportSections((current) =>
      checked ? [...current, id] : current.filter((s) => s !== id),
    );
  };

  const openPdfExport = (sections: string[]) => {
    const params = new URLSearchParams({ format: "pdf" });
    if (sections.length > 0) params.set("sections", sections.join(","));
    window.open(`/api/scans/${scanId}/findings/export?${params.toString()}`, "_blank");
  };

  const fixPrSource = {
    scanId: scan.id,
    sourceType: scan.sourceType,
    repoUrl: scan.project?.repoUrl ?? null,
    scanSourceRef: scan.sourceRef ?? null,
    defaultBranch: scan.project?.defaultBranch ?? "main",
    branch: scan.branch ?? null,
    commitSha: scan.commitSha ?? null,
  };

  const project = scan.project as
    | { id?: string; name?: string }
    | null
    | undefined;
  const projectIdForCrumb = project?.id ?? (scan as { projectId?: string }).projectId;
  const breadcrumbItems = [
    { label: "Dashboard", href: "/dashboard" },
    { label: "Repositories", href: "/projects" },
    ...(project?.name && projectIdForCrumb
      ? [{ label: project.name, href: `/projects/${projectIdForCrumb}` }]
      : []),
    {
      label: scanModeLabel(scan.scanType, scanModulesFromProgress(scan.scannerProgress)),
    },
  ];

  async function handleCancel() {
    try {
      const res = await fetch(`/api/scans/${scanId}/cancel`, {
        method: "POST",
      });
      if (!res.ok) throw new Error("Failed to cancel");
      toast.success("Scan cancelled");
    } catch {
      toast.error("Failed to cancel scan");
    }
  }

  async function handlePause() {
    setPausing(true);
    try {
      const res = await fetch(`/api/scans/${scanId}/pause`, {
        method: "POST",
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || "Failed to pause scan");
      toast.success("Scan paused");
    } catch (error) {
      toast.error(
        error instanceof Error ? error.message : "Failed to pause scan",
      );
    } finally {
      setPausing(false);
    }
  }

  async function handleResume() {
    setResuming(true);
    try {
      const res = await fetch(`/api/scans/${scanId}/resume`, {
        method: "POST",
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || "Failed to resume scan");
      toast.success(isStopped ? "Scan restarted" : "Scan resumed");
    } catch (error) {
      toast.error(
        error instanceof Error ? error.message : "Failed to resume scan",
      );
    } finally {
      setResuming(false);
    }
  }

  async function handleRescan() {
    setRescanning(true);
    try {
      const res = await fetch(`/api/scans/${scanId}/rescan`, {
        method: "POST",
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || "Failed to start rescan");
      toast.success("Rescan queued");
      await Promise.all([
        mutate("/api/notifications?summary=unread"),
        mutate("/api/notifications"),
      ]);
      router.push(`/scans/${data.scanId}`);
    } catch (error) {
      toast.error(
        error instanceof Error ? error.message : "Failed to start rescan",
      );
      setRescanning(false);
    }
  }

  async function handleDelete() {
    if (!confirm("Delete this scan and all of its findings?")) return;

    setDeleting(true);
    try {
      const res = await fetch(`/api/scans/${scanId}`, { method: "DELETE" });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || "Failed to delete scan");
      toast.success("Scan deleted");
      router.push("/scans");
    } catch (error) {
      toast.error(
        error instanceof Error ? error.message : "Failed to delete scan",
      );
      setDeleting(false);
    }
  }

  return (
    <div className="min-w-0 max-w-full space-y-6 overflow-hidden">
      <PageBreadcrumb items={breadcrumbItems} />

      {/* Header */}
      <div className="overflow-hidden rounded-xl border border-border bg-card shadow-sm">
        <div className="flex flex-col gap-4 p-5 sm:p-6 lg:flex-row lg:items-center lg:justify-between">
          <div className="space-y-1 min-w-0">
            <div className="flex min-w-0 flex-wrap items-center gap-2 sm:gap-3">
              <h1 className="truncate text-lg font-bold text-foreground sm:text-xl">
                {scan.project?.name || "Scan"}
              </h1>
              <Badge variant="secondary" className="rounded-md border-border bg-muted text-xs font-semibold text-muted-foreground">
                {scanModeLabel(scan.scanType, scanModulesFromProgress(scan.scannerProgress))}
              </Badge>
              <ScanStatusBadge status={scan.status} />
              {scan.status === "COMPLETED" && (
                <GateResultBadge result={scan.gateResult} />
              )}
            </div>
            <p className="text-xs text-muted-foreground">
              {formatScanMetadataLine(scan)}
            </p>
            {/* AI models used for this scan, recorded per scanner at scan time. */}
            <ScanAiModels scan={scan} />
          </div>
          <div className="flex flex-wrap gap-1.5 shrink-0">
            {canRescan && (
              <Button
                variant="outline"
                className="h-8 gap-1 border-border px-2.5 text-xs text-muted-foreground"
                disabled={rescanning}
                onClick={handleRescan}
              >
                <RotateCcw className="h-3.5 w-3.5" />
                {rescanning ? "Rescanning..." : "Rescan"}
              </Button>
            )}
            {canManageScan && isRunning && (
              <Button
                variant="outline"
                className="h-8 gap-1 border-border px-2.5 text-xs text-muted-foreground"
                disabled={pausing}
                onClick={handlePause}
              >
                <Pause className="h-3.5 w-3.5" />
                Pause
              </Button>
            )}
            {canManageScan && (isPaused || isStopped) && (
              <Button
                variant="outline"
                className="h-8 gap-1 border-border px-2.5 text-xs text-muted-foreground"
                disabled={resuming}
                onClick={handleResume}
              >
                <Play className="h-3.5 w-3.5" />
                {resuming ? "Resuming..." : isStopped ? "Restart" : "Resume"}
              </Button>
            )}
            {isPaused && (
              <Button
                variant="ghost"
                className="h-8 gap-1 px-2 text-xs text-muted-foreground hover:text-foreground"
                onClick={() =>
                  window.open(`/api/scans/${scanId}/findings/export?format=pdf&pause=true`, "_blank")
                }
                title="Export findings at pause point"
              ><FileText className="h-3.5 w-3.5" aria-hidden />Export Paused Report</Button>
            )}
            {canManageScan && isActive && (
              <Button
                variant="outline"
                className="h-8 gap-1 border-border px-2.5 text-xs text-muted-foreground"
                onClick={handleCancel}
              >
                <Ban className="h-3.5 w-3.5" />
                Cancel
              </Button>
            )}
            {hasReportableFindings && (
              <div className="ml-1 flex items-center gap-0.5 border-l border-border pl-2">
                <ReportsMenu
                  scanId={scanId}
                  canOpenCompliance={scan.status === "COMPLETED"}
                  onOpenCompliance={() => router.push(`/scans/${scanId}/compliance`)}
                  canOpenCustom={scan.status === "COMPLETED" || scan.status === "STOPPED"}
                  onOpenCustom={() => setCustomReportOpen(true)}
                />
                <ScanExportMenu
                  scan={scan}
                  scanId={scanId}
                  exportSections={exportSections}
                  exportableSections={exportableSections}
                  toggleExportSection={toggleExportSection}
                  openPdfExport={openPdfExport}
                  artifactTypes={artifactTypes}
                  verifying={verifying}
                  verifySignatures={verifySignatures}
                  openReasoning={openReasoning}
                />
              </div>
            )}
            {canDelete && (
              <div className="ml-1 border-l border-border pl-2">
                <Button
                  variant="outline"
                  className="h-8 gap-1 border-border px-2.5 text-xs text-muted-foreground hover:border-red-300 hover:bg-red-50 hover:text-red-700"
                  disabled={deleting || isRunning || isPaused}
                  onClick={handleDelete}
                  title="Delete this scan and all findings"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  Delete
                </Button>
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Progress bar for active scans */}
      {isActive && (
        <ScanProgressPanel
          scan={scan}
          isActive={isActive}
          isPaused={isPaused}
          etaInfo={etaInfo}
        />
      )}

      {/* Summary Cards: each one filters the findings below */}
      {(hasReportableFindings || isActive) && (
        <SeveritySummaryCards
          scan={scan}
          severityFilter={severityFilter}
          setSeverityFilter={setSeverityFilter}
        />
      )}

      {/* Auto-resolved banner */}
      <AutoResolvedBanner scan={scan} />

      {/* Findings */}
      {(hasReportableFindings || isActive) && (
        <FindingsSection
          scan={scan}
          scanId={scanId}
          visibleFindingCount={visibleFindingCount}
          newOnlyFilter={newOnlyFilter}
          setNewOnlyFilter={setNewOnlyFilter}
          severityFilter={severityFilter}
          setSeverityFilter={setSeverityFilter}
          sortBy={sortBy}
          setSortBy={setSortBy}
          findingSections={findingSections}
          activeSection={activeSection}
          setActiveSection={setActiveSection}
          visibleFindings={visibleFindings}
          fixPrSource={fixPrSource}
          selectedFinding={selectedFinding}
          setSelectedFinding={setSelectedFinding}
          refreshFindings={refreshFindings}
          falsePositiveCount={falsePositiveCount}
        />
      )}

      {/* What the compiled-code scan decompiled and skipped */}
      {!isActive && <CompiledCodeSummary scannerProgress={scan.scannerProgress} />}
      {!isActive && <AgentScanSummary scannerProgress={scan.scannerProgress} />}

      <ScanErrorBanners scan={scan} />

      {/* AI Triage Chat — shown when scan is complete */}
      {scan.status === "COMPLETED" && <ScanTriageChat scanId={scanId} />}

      <CustomReportDialog
        open={customReportOpen}
        onOpenChange={setCustomReportOpen}
        scanId={scanId}
        canGenerate={!!canRescan}
        canDeleteAny={!!canManageScan}
        userId={session?.user?.id}
      />

      {/* AI reasoning shown inline instead of a raw download. */}
      <AiReasoningDialog
        scanId={scanId}
        reasoningOpen={reasoningOpen}
        setReasoningOpen={setReasoningOpen}
        reasoningLoading={reasoningLoading}
        reasoningError={reasoningError}
        reasoningText={reasoningText}
      />
    </div>
  );
}
