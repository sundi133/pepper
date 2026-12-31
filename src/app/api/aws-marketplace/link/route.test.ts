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

const linkFromCookie = vi.fn();
vi.mock("@/lib/aws-marketplace/link", () => ({
  linkFromCookie: (...a: unknown[]) => linkFromCookie(...a),
}));

const writeAuditLog = vi.fn();
vi.mock("@/lib/audit-log", () => ({
  writeAuditLog: (...a: unknown[]) => writeAuditLog(...a),
  ipFromHeaders: () => "203.0.113.5",
}));

import { POST } from "./route";

const post = (cookie = "pepper_aws_pending=signed-value") =>
  POST(
    new NextRequest("https://sast.votal.ai/api/aws-marketplace/link", {
      method: "POST",
      headers: { cookie },
    }),
  );

const session = { user: { id: "u1", email: "admin@example.com", memberships: [] } };

describe("POST /api/aws-marketplace/link", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.stubEnv("AWS_MARKETPLACE_ENABLED", "true");
    requireAuth.mockResolvedValue({ session });
    getActiveOrgId.mockResolvedValue("org-1");
    requireRole.mockResolvedValue({ session, membership: { role: "ADMIN" } });
  });
  afterEach(() => vi.unstubAllEnvs());

  it("does not exist while the switch is off", async () => {
    vi.stubEnv("AWS_MARKETPLACE_ENABLED", "");
    expect((await post()).status).toBe(404);
    expect(linkFromCookie).not.toHaveBeenCalled();
  });

  it("refuses a caller who is not signed in", async () => {
    requireAuth.mockResolvedValue({
      error: NextResponse.json({ error: "Unauthorized" }, { status: 401 }),
    });
    expect((await post()).status).toBe(401);
    expect(linkFromCookie).not.toHaveBeenCalled();
  });

  it("refuses a member who is not an administrator", async () => {
    requireRole.mockResolvedValue({
      error: NextResponse.json({ error: "Forbidden" }, { status: 403 }),
    });
    expect((await post()).status).toBe(403);
    expect(requireRole).toHaveBeenCalledWith("org-1", "ADMIN");
    expect(linkFromCookie).not.toHaveBeenCalled();
  });

  it("links the cookie's subscription to the active organization and clears the cookie", async () => {
    linkFromCookie.mockResolvedValue({ ok: true });
    const res = await post();

    expect(res.status).toBe(200);
    expect(linkFromCookie).toHaveBeenCalledWith("signed-value", "org-1", "admin@example.com");
    expect(res.headers.get("set-cookie")).toContain("pepper_aws_pending=;");
    expect(writeAuditLog).toHaveBeenCalledTimes(1);
  });

  it("says so when the browser carries no subscription", async () => {
    linkFromCookie.mockResolvedValue(null);
    const res = await post("");
    expect(res.status).toBe(400);
    expect(res.headers.get("set-cookie")).toBeNull();
  });

  it("passes on the reason when the subscription cannot be linked", async () => {
    linkFromCookie.mockResolvedValue({ ok: false, status: 409, reason: "Already linked." });
    const res = await post();
    expect(res.status).toBe(409);
    expect(await res.json()).toEqual({ error: "Already linked." });
    expect(writeAuditLog).not.toHaveBeenCalled();
  });
});
