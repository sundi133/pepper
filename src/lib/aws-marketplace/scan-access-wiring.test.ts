/**
 * Guard: every place that creates a scan asks `scanAccess` first, before it
 * cancels a running scan or creates a row (specs/001-aws-marketplace-saas,
 * requirement 11). A new creation path added without the check fails here.
 */
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const SRC = join(process.cwd(), "src");

function sourceFiles(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) return name === "generated" ? [] : sourceFiles(p);
    return /\.tsx?$/.test(name) && !/\.test\.tsx?$/.test(name) ? [p] : [];
  });
}

const CREATES = /\.scan\.create\(/;
const creators = sourceFiles(SRC)
  .map((file) => ({ file: relative(SRC, file), src: readFileSync(file, "utf8") }))
  .filter(({ src }) => CREATES.test(src));

describe("every scan-creation path asks scanAccess first", () => {
  it("finds the eight paths", () => {
    expect(creators.map((c) => c.file).sort()).toEqual([
      "app/api/webhooks/gitlab/route.ts",
      "lib/azure-devops-webhook-scan.ts",
      "lib/bitbucket-webhook-scan.ts",
      "lib/github-webhook-scan.ts",
      "lib/queue-project-scan.ts",
      "lib/scan-create.ts",
      "lib/scan-rescan.ts",
      "worker/scheduler.ts",
    ]);
  });

  it.each(creators)("$file checks before creating or cancelling", ({ src }) => {
    const check = src.search(/await scanAccess\(/);
    expect(check, "no scanAccess call").toBeGreaterThan(-1);
    expect(check).toBeLessThan(src.search(CREATES));
    for (const earlier of [/await cancelActiveScansForProject\(/, /await ensureWebhookScanSlot\(/]) {
      const at = src.search(earlier);
      if (at > -1) expect(check).toBeLessThan(at);
    }
  });
});

// One path end to end, with stand-ins for the database and the queue.
const scanCreate = vi.fn();
const projectFindFirst = vi.fn();
vi.mock("@/lib/prisma", () => ({
  prisma: {
    scan: { create: (...a: unknown[]) => scanCreate(...a) },
    project: { findFirst: (...a: unknown[]) => projectFindFirst(...a) },
    awsSubscription: { findMany: vi.fn().mockResolvedValue([{ status: "ended" }]) },
  },
}));
vi.mock("@/lib/queue", () => ({ scanQueue: { add: vi.fn() } }));
vi.mock("@/lib/active-project-scans", () => ({ cancelActiveScansForProject: vi.fn() }));
vi.mock("@/lib/scan-notifications", () => ({ createScanQueuedNotification: vi.fn() }));

describe("an organization whose AWS subscription has ended", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.stubEnv("AWS_MARKETPLACE_ENABLED", "true");
  });
  afterEach(() => vi.unstubAllEnvs());

  it("cannot queue a repository scan, and nothing is looked up or created", async () => {
    const { queueProjectScan } = await import("@/lib/queue-project-scan");
    await expect(
      queueProjectScan({ projectId: "p1", organizationId: "org-1", userId: "u1" }),
    ).rejects.toThrow("AWS Marketplace subscription has ended");
    expect(projectFindFirst).not.toHaveBeenCalled();
    expect(scanCreate).not.toHaveBeenCalled();
  });

  it("gets REFUSED from a webhook, and no scan is created", async () => {
    const { queueGithubWebhookScan } = await import("@/lib/github-webhook-scan");
    const result = await queueGithubWebhookScan({
      project: { id: "p1", organizationId: "org-1" } as never,
      scanType: "INCREMENTAL",
      repoUrl: "https://github.com/acme/app.git",
      branch: "main",
    });
    expect(result).toEqual({ scanId: "", status: "REFUSED" });
    expect(scanCreate).not.toHaveBeenCalled();
  });
});
