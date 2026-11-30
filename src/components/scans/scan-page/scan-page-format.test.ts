import { describe, expect, it } from "vitest";
import { computeEta, formatDuration, formatScanMetadataLine } from "./scan-page-format";

describe("formatDuration", () => {
  it("formats seconds, minutes and hours", () => {
    expect(formatDuration(42)).toBe("42s");
    expect(formatDuration(60)).toBe("1m");
    expect(formatDuration(125)).toBe("2m 5s");
    expect(formatDuration(3600)).toBe("1h");
    expect(formatDuration(3720)).toBe("1h 2m");
  });
});

describe("computeEta", () => {
  const now = Date.parse("2026-01-01T00:10:00Z");
  const startedAt = "2026-01-01T00:00:00Z"; // 10 minutes before `now`

  it("reports queue and pause states without an estimate", () => {
    expect(computeEta(startedAt, {}, "QUEUED", now).etaText).toBe("Waiting in queue...");
    expect(computeEta(startedAt, {}, "PAUSED", now).etaText).toBe("PAUSED");
  });

  it("shows elapsed time and aggregate file progress", () => {
    const eta = computeEta(
      startedAt,
      {
        SAST: { status: "DONE", filesTotal: 10 },
        SECRETS: { status: "RUNNING", filesCompleted: 5, filesTotal: 20 },
      },
      "RUNNING",
      now,
    );
    expect(eta.elapsedText).toBe("Elapsed: 10m");
    expect(eta.fileProgressText).toBe("15 / 30 files scanned");
  });

  it("waits for enough progress before estimating", () => {
    const eta = computeEta(startedAt, { SAST: { status: "RUNNING" } }, "RUNNING", now);
    expect(eta.etaText).toBe("Estimating...");
  });

  it("has no elapsed text before the scan starts", () => {
    expect(computeEta(null, null, "QUEUED", now).elapsedText).toBeNull();
  });
});

describe("formatScanMetadataLine", () => {
  const createdAt = "2026-01-01T00:00:00Z";

  it("lists git source details, counts and dependencies", () => {
    const line = formatScanMetadataLine({
      sourceType: "GIT",
      prNumber: 12,
      branch: "main",
      commitSha: "abcdef1234567890",
      createdAt,
      filesScanned: 1284,
      depsScanned: 40,
      scannerProgress: { __stats__: { linesScanned: 52000 } },
    });
    expect(line).toContain("PR #12");
    expect(line).toContain("Branch: main");
    expect(line).toContain("Commit: abcdef12");
    expect(line).toContain(`${(1284).toLocaleString()} files scanned`);
    expect(line).toContain(`${(52000).toLocaleString()} lines scanned`);
    expect(line).toContain("40 deps");
  });

  it("uses SVN wording for SVN checkouts and singular counts", () => {
    const line = formatScanMetadataLine({
      sourceType: "SVN_CHECKOUT",
      sourceRef: "https://svn.example.com/repo",
      commitSha: "r42",
      createdAt,
      filesScanned: 1,
    });
    expect(line).toContain("SVN: https://svn.example.com/repo");
    expect(line).toContain("Rev: r42");
    expect(line).toContain("1 file scanned");
    expect(line).not.toContain("Branch:");
  });
});
