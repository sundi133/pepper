import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const registerPendingSubscription = vi.fn();
vi.mock("@/lib/aws-marketplace/register", () => ({
  registerPendingSubscription: (...a: unknown[]) => registerPendingSubscription(...a),
}));

import { POST } from "./route";
import {
  PENDING_AWS_SUBSCRIPTION_COOKIE,
  verifyPendingSubscription,
} from "@/lib/aws-marketplace/pending-cookie";

function post(fields: Record<string, string>, cookie?: string) {
  return new Request("https://sast.votal.ai/api/aws-marketplace/register", {
    method: "POST",
    body: new URLSearchParams(fields),
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      ...(cookie ? { cookie } : {}),
    },
  });
}
const withToken = (cookie?: string) => post({ "x-amzn-marketplace-token": " tok " }, cookie);

describe("POST /api/aws-marketplace/register", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.stubEnv("AWS_MARKETPLACE_ENABLED", "true");
    vi.stubEnv("NEXTAUTH_SECRET", "test-secret");
  });
  afterEach(() => vi.unstubAllEnvs());

  it("does not exist while the switch is off", async () => {
    vi.stubEnv("AWS_MARKETPLACE_ENABLED", "");
    const res = await POST(withToken());
    expect(res.status).toBe(404);
    expect(registerPendingSubscription).not.toHaveBeenCalled();
  });

  it("refuses a post with no token", async () => {
    const res = await POST(post({ other: "x" }));
    expect(res.status).toBe(400);
    expect(registerPendingSubscription).not.toHaveBeenCalled();
  });

  it("shows the reason when the token is refused", async () => {
    registerPendingSubscription.mockResolvedValue({ ok: false, reason: "Not ours." });
    const res = await POST(withToken());
    expect(res.status).toBe(400);
    expect(await res.text()).toBe("Not ours.");
    expect(res.headers.get("set-cookie")).toBeNull();
  });

  it("sends a new buyer to create an account, carrying the subscription in the cookie", async () => {
    registerPendingSubscription.mockResolvedValue({
      ok: true,
      subscriptionId: "sub-1",
      status: "pending",
      linked: false,
    });
    const res = await POST(withToken());

    expect(registerPendingSubscription).toHaveBeenCalledWith("tok");
    expect(res.status).toBe(303);
    expect(res.headers.get("location")).toBe("/register?aws=1");
    const cookie = res.headers.get("set-cookie") ?? "";
    const value = cookie.split(";")[0].replace(`${PENDING_AWS_SUBSCRIPTION_COOKIE}=`, "");
    expect(verifyPendingSubscription(value)).toBe("sub-1");
  });

  it("sends a signed-in buyer to the dashboard to link it", async () => {
    registerPendingSubscription.mockResolvedValue({
      ok: true,
      subscriptionId: "sub-1",
      status: "pending",
      linked: false,
    });
    const res = await POST(withToken("__Secure-next-auth.session-token=abc"));
    expect(res.headers.get("location")).toBe("/dashboard?aws=1");
  });

  it("sends a buyer whose subscription is already set up to sign in, with no cookie", async () => {
    registerPendingSubscription.mockResolvedValue({
      ok: true,
      subscriptionId: "sub-1",
      status: "active",
      linked: true,
    });
    const res = await POST(withToken());
    expect(res.status).toBe(303);
    expect(res.headers.get("location")).toBe("/login");
    expect(res.headers.get("set-cookie")).toBeNull();
  });

  it("tells a buyer whose subscription has ended to subscribe again", async () => {
    registerPendingSubscription.mockResolvedValue({
      ok: true,
      subscriptionId: "sub-1",
      status: "ended",
      linked: true,
    });
    const res = await POST(withToken());
    expect(res.status).toBe(409);
    expect(res.headers.get("set-cookie")).toBeNull();
  });

  it("answers plainly when AWS or the database cannot be reached", async () => {
    registerPendingSubscription.mockRejectedValue(new Error("connection refused: tok"));
    const res = await POST(withToken());
    expect(res.status).toBe(500);
    expect(await res.text()).not.toContain("tok ");
  });
});
