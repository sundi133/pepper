import { beforeEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";

const registerNewUser = vi.fn();
vi.mock("@/lib/register-user", () => ({
  registerNewUser: (...a: unknown[]) => registerNewUser(...a),
  isPublicRegistrationEnabled: () => true,
  RegisterUserError: class extends Error {},
}));
vi.mock("@/lib/audit-log", () => ({ writeAuditLog: vi.fn(), ipFromHeaders: () => null }));
vi.mock("@/lib/hcaptcha", () => ({ isHcaptchaEnabled: () => false, verifyHcaptchaToken: vi.fn() }));

const linkFromCookie = vi.fn();
vi.mock("@/lib/aws-marketplace/link", () => ({
  linkFromCookie: (...a: unknown[]) => linkFromCookie(...a),
}));

import { writeAuditLog } from "@/lib/audit-log";
import { POST } from "./route";

const register = (cookie?: string) =>
  POST(
    new NextRequest("https://sast.votal.ai/api/auth/register", {
      method: "POST",
      headers: { "content-type": "application/json", ...(cookie ? { cookie } : {}) },
      body: JSON.stringify({
        email: "buyer@example.com",
        password: "long-enough-password",
        organizationName: "Acme",
      }),
    }),
  );

describe("POST /api/auth/register and an AWS Marketplace subscription", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    registerNewUser.mockResolvedValue({
      user: { id: "u1", email: "buyer@example.com", name: null },
      organization: { id: "org-1", name: "Acme", slug: "acme" },
    });
  });

  it("answers exactly as before for someone who did not arrive from AWS", async () => {
    linkFromCookie.mockResolvedValue(null);
    const res = await register();

    expect(res.status).toBe(201);
    expect(await res.json()).toEqual({
      user: { id: "u1", email: "buyer@example.com", name: null },
      organization: { id: "org-1", name: "Acme", slug: "acme" },
    });
    expect(res.headers.get("set-cookie")).toBeNull();
  });

  it("links the buyer's subscription to the new organization and clears the cookie", async () => {
    linkFromCookie.mockResolvedValue({ ok: true });
    const res = await register("pepper_aws_pending=signed-value");

    expect(linkFromCookie).toHaveBeenCalledWith("signed-value", "org-1", "buyer@example.com");
    expect((await res.json()).awsSubscription).toEqual({ linked: true });
    expect(res.headers.get("set-cookie")).toContain("pepper_aws_pending=;");
    expect(writeAuditLog).toHaveBeenCalledWith(
      expect.objectContaining({ action: "settings.aws_subscription.linked", organizationId: "org-1" }),
    );
  });

  it("still signs the buyer up when the subscription cannot be linked, and says why", async () => {
    linkFromCookie.mockResolvedValue({ ok: false, status: 409, reason: "Already linked." });
    const res = await register("pepper_aws_pending=signed-value");

    expect(res.status).toBe(201);
    expect((await res.json()).awsSubscription).toEqual({ linked: false, reason: "Already linked." });
    expect(res.headers.get("set-cookie")).toBeNull();
  });

  it("still signs the buyer up when linking fails outright, and keeps the cookie", async () => {
    linkFromCookie.mockRejectedValue(new Error("database down"));
    const res = await register("pepper_aws_pending=signed-value");

    expect(res.status).toBe(201);
    expect(res.headers.get("set-cookie")).toBeNull();
  });
});
