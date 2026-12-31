"use client";

import { scanModeLabel } from "@/lib/scan-types";
import { useState } from "react";
import Link from "next/link";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import {
  ExternalLink,
  GitBranch,
  Loader2,
  MoreHorizontal,
  RefreshCw,
  RotateCcw,
  Search,
  FolderGit2,
} from "lucide-react";
import { toast } from "sonner";
import { cn } from "@/lib/utils";
import {
  formatLastScan,
  PROVIDER_LABEL,
  SCAN_STATUS_LABEL,
  SEVERITY_STYLES,
  severityFromFindings,
} from "./constants";
import type { ScanJobData } from "@/lib/queue";
import type { ScanProject } from "@/components/scans/types";
import type { RepoProvider, UnifiedConnectedRepo } from "./types";

type RepositoryInventoryProps = {
  repos: UnifiedConnectedRepo[];
  projects: ScanProject[];
  scanType: ScanJobData["scanType"];
  scanModules?: string[];
  loading: boolean;
  providerFilter: "all" | RepoProvider;
  onProviderFilterChange: (f: "all" | RepoProvider) => void;
  searchQuery: string;
  onSearchChange: (q: string) => void;
  onRefresh: () => void;
  stats: { total: number; scanning: number; withIssues: number };
};

export function RepositoryInventory({
  repos,
  projects,
  scanType,
  scanModules = [],
  loading,
  providerFilter,
  onProviderFilterChange,
  searchQuery,
  onSearchChange,
  onRefresh,
  stats,
}: RepositoryInventoryProps) {
  const [rescanningId, setRescanningId] = useState<string | null>(null);

  async function handleRescan(repo: UnifiedConnectedRepo) {
    const key = repo.scanId ?? repo.projectId;
    setRescanningId(key);
    try {
      const project = projects.find((p) => p.id === repo.projectId);
      const repoUrl = project?.repoUrl?.trim();

      if (repoUrl) {
        const res = await fetch("/api/scans", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            projectId: repo.projectId,
            scanType,
            ...(scanModules.length > 0 && { scanModules }),
            repoUrl,
            branch: repo.branch || project?.defaultBranch || undefined,
          }),
        });
        const data = (await res.json()) as { scanId?: string; error?: string };
        if (!res.ok) throw new Error(data.error || "Failed to start scan");
        toast.success("Scan queued");
        onRefresh();
        return;
      }

      if (!repo.scanId) {
        toast.error("No scan history for this repository.");
        return;
      }

      // Honour the Scan mode selector. Without this the rescan reused the
      // previous scan's type, so choosing "All" on a repository last scanned
      // with a narrower mode silently gave you that narrower mode again — and
      // no SBOM, VEX or dependency findings.
      const res = await fetch(`/api/scans/${repo.scanId}/rescan`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          scanType,
          ...(scanModules.length > 0 && { scanModules }),
        }),
      });
      const data = (await res.json().catch(() => ({}))) as { error?: string };
      if (!res.ok) throw new Error(data.error || "Failed to start rescan");
      toast.success(`Rescan queued (${scanModeLabel(scanType, scanModules)})`);
      onRefresh();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Failed to start rescan");
    } finally {
      setRescanningId(null);
    }
  }

  const filterPill = (value: "all" | RepoProvider, label: string) => (
    <button
      type="button"
      onClick={() => onProviderFilterChange(value)}
      className={cn(
        "rounded-lg border px-3 py-1.5 text-xs font-medium transition-all",
        providerFilter === value
          ? "border-border bg-muted text-foreground dark:border-border/60 dark:bg-muted/30"
          : "border-border bg-card text-muted-foreground hover:border-chatcn-border-hover hover:bg-muted/50",
      )}
    >
      {label}
    </button>
  );

  const withFindingsCount = stats.withIssues;

  return (
    <section className="overflow-hidden rounded-xl border border-border bg-card shadow-sm">
      <div className="border-b border-border px-6 py-4">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-muted text-muted-foreground">
              <FolderGit2 className="h-4 w-4" />
            </div>
            <div>
              <h2 className="text-base font-semibold text-foreground">
                Repositories
              </h2>
              <p className="text-sm text-muted-foreground">
                Connected repositories and scan status
              </p>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center rounded-md border border-border bg-chatcn-bg-subtle px-2.5 py-1 text-xs font-medium text-foreground">
              {stats.total} connected
            </span>
            {withFindingsCount > 0 && (
              <span className="inline-flex items-center rounded-md border border-red-200 bg-red-50 px-2.5 py-1 text-xs font-medium text-red-700 dark:border-red-900/50 dark:bg-red-950/30 dark:text-red-300">
                {withFindingsCount} with findings
              </span>
            )}
          </div>
        </div>

        <div className="mt-4 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex flex-wrap gap-1.5">
            {filterPill("all", "All")}
            {filterPill("github", "GitHub")}
            {filterPill("bitbucket", "Bitbucket")}
            {filterPill("azure", "Azure DevOps")}
          </div>
          <div className="flex items-center gap-2">
            <div className="relative w-full sm:w-64">
              <Search className="absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
              <Input
                placeholder="Search repositories"
                value={searchQuery}
                onChange={(e) => onSearchChange(e.target.value)}
                className="h-9 border-border bg-card pl-9"
              />
            </div>
            <Button
              variant="outline"
              size="sm"
              className="h-9 shrink-0 gap-1.5 border-border"
              onClick={() => void onRefresh()}
              disabled={loading}
            >
              <RefreshCw
                className={cn("h-3.5 w-3.5", loading && "animate-spin")}
              />
              Refresh
            </Button>
          </div>
        </div>
      </div>

      <div>
        {loading && repos.length === 0 ? (
          <div className="flex items-center justify-center gap-2 py-20 text-muted-foreground">
            <Loader2 className="h-5 w-5 animate-spin" />
            Loading inventory…
          </div>
        ) : repos.length === 0 ? (
          <div className="flex flex-col items-center justify-center gap-2 py-20 text-center">
            <FolderGit2 className="h-10 w-10 text-muted-foreground" />
            <p className="text-sm font-medium text-foreground">
              No repositories connected
            </p>
            <p className="max-w-sm text-xs text-muted-foreground">
              Add a source above to connect repositories and populate this list.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow className="border-border hover:bg-transparent">
                  <TableHead className="text-xs font-semibold tracking-wide text-muted-foreground">Repository</TableHead>
                  <TableHead className="text-xs font-semibold tracking-wide text-muted-foreground">Provider</TableHead>
                  <TableHead className="text-xs font-semibold tracking-wide text-muted-foreground">Branch</TableHead>
                  <TableHead className="text-xs font-semibold tracking-wide text-muted-foreground">Status</TableHead>
                  <TableHead className="text-right text-xs font-semibold tracking-wide text-muted-foreground">Findings</TableHead>
                  <TableHead className="text-xs font-semibold tracking-wide text-muted-foreground">Severity</TableHead>
                  <TableHead className="text-xs font-semibold tracking-wide text-muted-foreground">Last scan</TableHead>
                  <TableHead className="w-[120px] text-xs font-semibold tracking-wide text-muted-foreground">Actions</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {repos.map((repo) => {
                  const st =
                    SCAN_STATUS_LABEL[repo.scanStatus] ??
                    SCAN_STATUS_LABEL.PENDING;
                  const severity = severityFromFindings(repo.findingsCount);
                  const href = repo.scanId
                    ? `/scans/${repo.scanId}`
                    : `/projects/${repo.projectId}`;
                  // A repository whose first scan never started (refused, or
                  // failed to queue) has no scan to rescan but can still be
                  // scanned from its URL; handleRescan does that.
                  const canScan =
                    Boolean(repo.scanId) ||
                    Boolean(
                      projects
                        .find((p) => p.id === repo.projectId)
                        ?.repoUrl?.trim(),
                    );
                  const scanLabel = repo.scanId ? "Rescan" : "Scan";

                  return (
                    <TableRow
                      key={repo.projectId}
                      className="border-border"
                    >
                      <TableCell className="py-3">
                        <Link
                          href={href}
                          className="font-medium text-foreground hover:text-foreground"
                        >
                          {repo.name}
                        </Link>
                        <div className="font-mono text-[11px] text-muted-foreground truncate max-w-[200px]">
                          {repo.fullName}
                        </div>
                      </TableCell>
                      <TableCell>
                        <Badge
                          variant="outline"
                          className="border-border font-normal text-[11px] text-muted-foreground"
                        >
                          {PROVIDER_LABEL[repo.provider]}
                        </Badge>
                      </TableCell>
                      <TableCell>
                        <span className="inline-flex items-center gap-1 font-mono text-xs text-muted-foreground truncate max-w-[120px]" title={repo.branch}>
                          <GitBranch className="h-3 w-3 text-muted-foreground shrink-0" />
                          <span className="truncate">{repo.branch}</span>
                        </span>
                      </TableCell>
                      <TableCell>
                        <Badge variant={st.variant} className="font-normal text-xs">
                          {st.label}
                        </Badge>
                      </TableCell>
                      <TableCell className="text-right font-semibold tabular-nums text-foreground">
                        {repo.findingsCount}
                      </TableCell>
                      <TableCell>
                        <span
                          className={cn(
                            "inline-flex rounded-md border px-2 py-0.5 text-[11px] font-medium",
                            SEVERITY_STYLES[severity],
                          )}
                        >
                          {severity}
                        </span>
                      </TableCell>
                      <TableCell className="whitespace-nowrap text-xs text-muted-foreground">
                        {formatLastScan(repo.lastScanAt)}
                      </TableCell>
                      <TableCell>
                        <div className="flex items-center gap-1 shrink-0">
                          {canScan && (
                            <Button
                              variant="outline"
                              size="sm"
                              className="h-8 gap-1 border-border text-xs whitespace-nowrap"
                              disabled={
                                rescanningId === (repo.scanId ?? repo.projectId)
                              }
                              onClick={() => void handleRescan(repo)}
                            >
                              <RotateCcw
                                className={cn(
                                  "h-3 w-3 shrink-0",
                                  rescanningId ===
                                    (repo.scanId ?? repo.projectId) &&
                                    "animate-spin",
                                )}
                              />
                              <span className="hidden sm:inline">{scanLabel}</span>
                            </Button>
                          )}
                          <DropdownMenu>
                            <DropdownMenuTrigger asChild>
                              <Button
                                variant="ghost"
                                size="icon"
                                className="h-8 w-8 text-muted-foreground shrink-0"
                              >
                                <MoreHorizontal className="h-4 w-4" />
                                <span className="sr-only">Actions</span>
                              </Button>
                            </DropdownMenuTrigger>
                            <DropdownMenuContent align="end" className="w-44">
                              <DropdownMenuItem asChild>
                                <Link href={href}>View latest scan</Link>
                              </DropdownMenuItem>
                              <DropdownMenuItem asChild>
                                <Link href={`/projects/${repo.projectId}`}>
                                  Open repository
                                </Link>
                              </DropdownMenuItem>
                              {canScan && (
                                <>
                                  <DropdownMenuSeparator />
                                  <DropdownMenuItem
                                    onClick={() => void handleRescan(repo)}
                                  >
                                    <RotateCcw className="mr-2 h-3.5 w-3.5" />
                                    {scanLabel}
                                  </DropdownMenuItem>
                                </>
                              )}
                              <DropdownMenuSeparator />
                              <DropdownMenuItem asChild>
                                <Link
                                  href="/settings/integrations"
                                  className="gap-2"
                                >
                                  <ExternalLink className="mr-2 h-3.5 w-3.5" />
                                  Integrations
                                </Link>
                              </DropdownMenuItem>
                            </DropdownMenuContent>
                          </DropdownMenu>
                        </div>
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          </div>
        )}
      </div>
    </section>
  );
}
