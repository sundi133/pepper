import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { NextRequest, NextResponse } from "next/server";

const requireAuth = vi.fn();
const requireRole = vi.fn();
const getActiveOrgId = vi.fn();
vi.mock("@/lib/auth-guard", () => ({
  requireAuth: (...a: unknown[]) => requireAuth(...a),
  requireRole: (...a: unknown[]) => requireRole(...a),
  getActiveOrgId: (...a: unknown[]) => getActiveOrgId(...a),
}));

const findFirst = vi.fn();
const findMany = vi.fn();
const aggregate = vi.fn();
const settingsFindUnique = vi.fn();
vi.mock("@/lib/prisma", () => ({
  prisma: {
    awsSubscription: {
      findFirst: (...a: unknown[]) => findFirst(...a),
      findMany: (...a: unknown[]) => findMany(...a),
    },
    awsUsageRecord: { aggregate: (...a: unknown[]) => aggregate(...a) },
    orgSettings: { findUnique: (...a: unknown[]) => settingsFindUnique(...a) },
  },
}));

import { signPendingSubscription } from "@/lib/aws-marketplace/pending-cookie";
import { GET } from "./route";

const get = (cookie?: string) =>
  GET(
    new NextRequest("https://sast.votal.ai/api/aws-marketplace/subscription", {
      headers: cookie ? { cookie } : {},
    }),
  );

beforeEach(() => {
  vi.clearAllMocks();
  vi.stubEnv("AWS_MARKETPLACE_ENABLED", "true");
  vi.stubEnv("NEXTAUTH_SECRET", "test-secret");
  vi.stubEnv("LLM_API_KEY", "instance-key");
  requireAuth.mockResolvedValue({ session: { user: { id: "u1" } } });
  getActiveOrgId.mockResolvedValue("org-1");
  requireRole.mockResolvedValue({ session: {}, membership: { role: "ADMIN" } });
  findFirst.mockResolvedValue(null);
  findMany.mockResolvedValue([]);
  aggregate.mockResolvedValue({ _sum: { quantity: 12_345 } });
  settingsFindUnique.mockResolvedValue({ requireOwnLlmKey: true, llmApiKey: null, llmProvider: "openai" });
});
afterEach(() => vi.unstubAllEnvs());

describe("GET /api/aws-marketplace/subscription", () => {
  it("answers 404 when the switch is off, without reading anything", async () => {
    vi.stubEnv("AWS_MARKETPLACE_ENABLED", "");
    expect((await get()).status).toBe(404);
    expect(requireAuth).not.toHaveBeenCalled();
    expect(findMany).not.toHaveBeenCalled();
  });

  it("refuses a visitor who is not signed in", async () => {
    requireAuth.mockResolvedValue({ error: NextResponse.json({ error: "Unauthorized" }, { status: 401 }) });
    expect((await get()).status).toBe(401);
    expect(findMany).not.toHaveBeenCalled();
  });

  it("shows a direct customer nothing", async () => {
    const res = await get();
    expect(await res.json()).toEqual({ pending: false, canLink: true, subscription: null });
    expect(aggregate).not.toHaveBeenCalled();
  });

  it("reports a subscription waiting in this browser, only while nobody has linked it", async () => {
    findFirst.mockResolvedValue({ id: "sub-1" });
    const res = await get(`pepper_aws_pending=${signPendingSubscription("sub-1")}`);
    expect((await res.json()).pending).toBe(true);
    expect(findFirst.mock.calls[0][0].where).toEqual({
      id: "sub-1",
      status: "pending",
      organizationId: null,
    });
  });

  it("ignores a cookie that was altered", async () => {
    const res = await get("pepper_aws_pending=sub-1.forged");
    expect((await res.json()).pending).toBe(false);
    expect(findFirst).not.toHaveBeenCalled();
  });

  it("gives an administrator the month's lines, read for their organization only", async () => {
    findMany.mockResolvedValue([{ status: "active" }]);
    const body = await (await get()).json();
    expect(body.subscription).toEqual({ status: "active", linesThisMonth: 12_345, needsAiKey: true });
    expect(findMany.mock.calls[0][0].where).toEqual({ organizationId: "org-1" });
    expect(aggregate.mock.calls[0][0].where.subscription).toEqual({ organizationId: "org-1" });
  });

  it("does not give billing figures to someone who is not an administrator", async () => {
    requireRole.mockResolvedValue({ error: NextResponse.json({ error: "Forbidden" }, { status: 403 }) });
    findMany.mockResolvedValue([{ status: "active" }]);
    const body = await (await get()).json();
    expect(body.canLink).toBe(false);
    expect(body.subscription.linesThisMonth).toBeUndefined();
    expect(aggregate).not.toHaveBeenCalled();
  });

  it("says an ended subscription has ended, with what to do", async () => {
    findMany.mockResolvedValue([{ status: "ended" }]);
    const body = await (await get()).json();
    expect(body.subscription.status).toBe("ended");
    expect(body.subscription.message).toContain("subscription has ended");
    expect(body.subscription.needsAiKey).toBe(false);
  });
});
