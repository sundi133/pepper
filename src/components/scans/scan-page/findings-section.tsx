"use client";

import type { Dispatch, SetStateAction } from "react";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { FindingsTable } from "@/components/scans/findings-table";
import { FindingDetailInline } from "@/components/scans/finding-detail-panel";
import { RemediationRunsStrip } from "@/components/remediation/remediation-runs-strip";
import { nextFindingSelection } from "@/lib/create-scan-validation";
import type { groupFindingsBySection } from "@/lib/finding-sections";
import type { FixPrScanSourceContext } from "@/lib/open-fix-pr-client";
import { cn } from "@/lib/utils";
import type { Finding, ScanData } from "./types";

/** The findings card: counts, filters, category tabs and the findings table. */
export function FindingsSection({
  scan,
  scanId,
  visibleFindingCount,
  newOnlyFilter,
  setNewOnlyFilter,
  severityFilter,
  setSeverityFilter,
  sortBy,
  setSortBy,
  findingSections,
  activeSection,
  setActiveSection,
  visibleFindings,
  fixPrSource,
  selectedFinding,
  setSelectedFinding,
  refreshFindings,
}: {
  scan: ScanData;
  scanId: string;
  visibleFindingCount: string;
  newOnlyFilter: boolean;
  setNewOnlyFilter: Dispatch<SetStateAction<boolean>>;
  severityFilter: string;
  setSeverityFilter: (value: string) => void;
  sortBy: string;
  setSortBy: (value: string) => void;
  findingSections: ReturnType<typeof groupFindingsBySection<Finding>>;
  activeSection: string;
  setActiveSection: (value: string) => void;
  visibleFindings: Finding[];
  fixPrSource: FixPrScanSourceContext;
  selectedFinding: Finding | null;
  setSelectedFinding: Dispatch<SetStateAction<Finding | null>>;
  refreshFindings: () => unknown;
}) {
  return (
    <div
      id="scan-findings"
      tabIndex={-1}
      className="scroll-mt-24 outline-none ring-offset-background focus-visible:ring-2 focus-visible:ring-ring min-w-0 w-full"
    >
      <div className="overflow-hidden rounded-xl border border-border bg-card shadow-sm">
        <div className="border-b border-border px-5 py-4 sm:px-6">
          <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-center gap-3">
              <h2 className="text-lg font-bold text-foreground">
                Findings
              </h2>
              <span className="inline-flex items-center rounded-md bg-muted px-2.5 py-0.5 text-sm font-semibold text-foreground dark:bg-muted/40">
                {visibleFindingCount}
              </span>
              {scan.status === "COMPLETED" && (scan as { newFindingCount?: number }).newFindingCount ? (
                <button
                  type="button"
                  onClick={() => setNewOnlyFilter((v) => !v)}
                  className={cn(
                    "inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-xs font-semibold transition-colors",
                    newOnlyFilter
                      ? "bg-primary text-primary-foreground"
                      : "border border-border bg-muted text-foreground hover:bg-accent dark:bg-muted/30",
                  )}
                >
                  {(scan as { newFindingCount?: number }).newFindingCount} new
                </button>
              ) : null}
              {/* False-positive findings are hidden from the scan UI to
                  keep it clean for customers; they remain in the DB and
                  reports for audit. */}
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {(severityFilter !== "all" || newOnlyFilter) && (
                <button
                  type="button"
                  onClick={() => {
                    setSeverityFilter("all");
                    setNewOnlyFilter(false);
                  }}
                  className="text-xs font-medium text-foreground hover:underline"
                >
                  Clear filters
                </button>
              )}
              <Select value={severityFilter} onValueChange={setSeverityFilter}>
                <SelectTrigger className="h-8 w-full border-border bg-card text-xs sm:w-[130px]">
                  <SelectValue placeholder="Severity" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All Severities</SelectItem>
                  <SelectItem value="CRITICAL">Critical</SelectItem>
                  <SelectItem value="HIGH">High</SelectItem>
                  <SelectItem value="MEDIUM">Medium</SelectItem>
                  <SelectItem value="LOW">Low</SelectItem>
                  <SelectItem value="INFO">Info</SelectItem>
                </SelectContent>
              </Select>
              <Select value={sortBy} onValueChange={setSortBy}>
                <SelectTrigger className="h-8 w-full border-border bg-card text-xs sm:w-[130px]">
                  <SelectValue placeholder="Sort" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="severity">By Severity</SelectItem>
                  <SelectItem value="risk">By Risk Score</SelectItem>
                  <SelectItem value="file">By File</SelectItem>
                  <SelectItem value="recent">Most Recent</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>
          {findingSections.length > 0 && (
            <div className="mt-4">
              <Tabs value={activeSection} onValueChange={setActiveSection}>
                <TabsList className="w-full justify-start gap-1 rounded-none border-0 bg-transparent p-0">
                  {findingSections.map(
                    ({ id, title, total }) => (
                      <TabsTrigger
                        key={id}
                        value={id}
                        className="rounded-lg border border-transparent px-3 py-1.5 text-xs font-medium data-[state=active]:border-border data-[state=active]:bg-muted data-[state=active]:text-foreground dark:data-[state=active]:border-border dark:data-[state=active]:bg-muted/30 dark:data-[state=active]:text-foreground"
                      >
                        {title}
                        {/* Always the scan-wide total for this category.
                            Selecting the tab fetches that scanner's findings
                            from the server, so the table shows all of them
                            regardless of the page limit or severity sort. */}
                        <span className="ml-1.5 rounded-md bg-muted px-1.5 py-0.5 text-[11px] font-semibold tabular-nums text-muted-foreground">
                          {total}
                        </span>
                      </TabsTrigger>
                    ),
                  )}
                </TabsList>
              </Tabs>
            </div>
          )}
        <div className="px-0 sm:px-0">
          <RemediationRunsStrip scanId={scanId} />
          {findingSections.length === 0 ? (
            <FindingsTable
              findings={visibleFindings}
              fixPrSource={fixPrSource}
              scanId={scanId}
              onSelect={(f) =>
                setSelectedFinding((prev) => nextFindingSelection(prev, f))
              }
              selectedId={selectedFinding?.id as string}
              onBulkStatusChange={() => refreshFindings()}
              renderExpanded={(finding) => (
                <FindingDetailInline
                  finding={finding}
                  sourceContext={
                    scan
                      ? {
                          scanId: scan.id,
                          sourceType: scan.sourceType,
                          repoUrl: scan.project?.repoUrl ?? null,
                          scanSourceRef: scan.sourceRef ?? null,
                          defaultBranch: scan.project?.defaultBranch ?? "main",
                          branch: scan.branch ?? null,
                          commitSha: scan.commitSha ?? null,
                        }
                      : undefined
                  }
                  onStatusChange={() => refreshFindings()}
                />
              )}
            />
          ) : (
            <Tabs value={activeSection} onValueChange={setActiveSection}>
              {findingSections.map((section) => (
                <TabsContent key={section.id} value={section.id}>
                  <FindingsTable
                    findings={section.findings}
                    fixPrSource={fixPrSource}
              scanId={scanId}
                    onSelect={(f) =>
                      setSelectedFinding((prev) =>
                        nextFindingSelection(prev, f),
                      )
                    }
                    selectedId={selectedFinding?.id as string}
                    onBulkStatusChange={() => refreshFindings()}
                    renderExpanded={(finding) => (
                      <FindingDetailInline
                        finding={finding}
                        sourceContext={
                          scan
                            ? {
                                scanId: scan.id,
                                sourceType: scan.sourceType,
                                repoUrl: scan.project?.repoUrl ?? null,
                                scanSourceRef: scan.sourceRef ?? null,
                                defaultBranch:
                                  scan.project?.defaultBranch ?? "main",
                                branch: scan.branch ?? null,
                                commitSha: scan.commitSha ?? null,
                              }
                            : undefined
                        }
                        onStatusChange={() => refreshFindings()}
                      />
                    )}
                  />
                </TabsContent>
              ))}
            </Tabs>
          )}
        </div>
      </div>
    </div>
    </div>
  );
}
