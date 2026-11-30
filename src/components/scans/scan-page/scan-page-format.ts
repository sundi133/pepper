import { computeScanProgress, scanLinesScanned } from "@/lib/scan-progress";

export function formatDuration(seconds: number): string {
  if (seconds < 60) return `${seconds}s`;
  const m = Math.floor(seconds / 60);
  const s = seconds % 60;
  if (m < 60) return s > 0 ? `${m}m ${s}s` : `${m}m`;
  const h = Math.floor(m / 60);
  const rm = m % 60;
  return rm > 0 ? `${h}h ${rm}m` : `${h}h`;
}

export function computeEta(
  startedAt: string | null | undefined,
  scannerProgress:
    | Record<
        string,
        {
          status: string;
          filesCompleted?: number;
          filesTotal?: number;
        }
      >
    | null
    | undefined,
  status: string,
  nowMs: number,
): {
  elapsedText: string | null;
  etaText: string;
  fileProgressText: string | null;
} {
  // Elapsed time
  const started = startedAt ? new Date(startedAt).getTime() : 0;
  const elapsedSec = started > 0 ? Math.max(0, Math.floor((nowMs - started) / 1000)) : 0;
  const elapsedText = elapsedSec > 0 ? `Elapsed: ${formatDuration(elapsedSec)}` : null;

  // Aggregate file progress across all scanners
  let totalFiles = 0;
  let completedFiles = 0;
  if (scannerProgress) {
    for (const s of Object.values(scannerProgress)) {
      if (s.filesTotal && s.filesTotal > 0) {
        totalFiles += s.filesTotal;
        completedFiles += s.status === "DONE" ? s.filesTotal : (s.filesCompleted ?? 0);
      }
    }
  }
  const fileProgressText =
    totalFiles > 0 ? `${completedFiles} / ${totalFiles} files scanned` : null;

  // ETA calculation
  if (status === "QUEUED") {
    return { elapsedText, etaText: "Waiting in queue...", fileProgressText };
  }
  if (status === "PAUSED") {
    return { elapsedText, etaText: "PAUSED", fileProgressText };
  }

  const progress = computeScanProgress(scannerProgress, status);

  // Don't show ETA until we have enough data (>10% progress and >15s elapsed)
  if (progress <= 10 || elapsedSec < 15) {
    return { elapsedText, etaText: "Estimating...", fileProgressText };
  }

  // Prevent division by zero and near-completion edge cases
  if (progress >= 99) {
    return { elapsedText, etaText: "Almost done...", fileProgressText };
  }

  const progressFraction = progress / 100;
  // Formula: if we're at P% done in E seconds,
  // remaining time = E * (1 - P) / P
  const remainingSec = Math.round((elapsedSec * (1 - progressFraction)) / progressFraction);

  // Clamp to reasonable values
  if (remainingSec < 0) {
    return { elapsedText, etaText: "Almost done...", fileProgressText };
  }

  if (remainingSec < 60) {
    return { elapsedText, etaText: "< 1 min remaining", fileProgressText };
  }

  return {
    elapsedText,
    etaText: `~${formatDuration(remainingSec)} remaining`,
    fileProgressText,
  };
}

export function formatScanMetadataLine(scan: {
  sourceType: string;
  sourceRef?: string | null;
  branch?: string | null;
  commitSha?: string | null;
  prNumber?: number | null;
  createdAt: string;
  filesScanned?: number | null;
  depsScanned?: number | null;
  scannerProgress?: unknown;
}): string {
  const parts: string[] = [];
  if (scan.sourceType === "SVN_CHECKOUT") {
    if (scan.sourceRef) parts.push(`SVN: ${scan.sourceRef}`);
    if (scan.commitSha) parts.push(`Rev: ${scan.commitSha}`);
  } else {
    if (scan.prNumber) parts.push(`PR #${scan.prNumber}`);
    if (scan.branch) parts.push(`Branch: ${scan.branch}`);
    if (scan.commitSha)
      parts.push(`Commit: ${scan.commitSha.substring(0, 8)}`);
  }
  parts.push(`Created: ${new Date(scan.createdAt).toLocaleString()}`);
  if (scan.filesScanned)
    parts.push(
      `${scan.filesScanned.toLocaleString()} file${scan.filesScanned === 1 ? "" : "s"} scanned`,
    );
  const linesScanned = scanLinesScanned(
    scan.scannerProgress as Record<string, unknown> | null | undefined,
  );
  if (linesScanned)
    parts.push(
      `${linesScanned.toLocaleString()} line${linesScanned === 1 ? "" : "s"} scanned`,
    );
  if (scan.depsScanned)
    parts.push(`${scan.depsScanned.toLocaleString()} deps`);
  return parts.join(" · ");
}
