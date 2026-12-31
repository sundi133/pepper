import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  PENDING_AWS_SUBSCRIPTION_MAX_AGE_S,
  pendingSubscriptionSetCookie,
  signPendingSubscription,
  verifyPendingSubscription,
} from "./pending-cookie";

describe("pending subscription cookie", () => {
  beforeEach(() => vi.stubEnv("NEXTAUTH_SECRET", "test-secret"));
  afterEach(() => vi.unstubAllEnvs());

  it("gives back the subscription id it was signed with", () => {
    expect(verifyPendingSubscription(signPendingSubscription("sub-1"))).toBe("sub-1");
  });

  it("refuses a value whose id was swapped", () => {
    const [, sig] = signPendingSubscription("sub-1").split(".");
    const forged = Buffer.from(
      JSON.stringify({ sid: "sub-2", exp: Date.now() + 60_000 }),
    ).toString("base64url");
    expect(verifyPendingSubscription(`${forged}.${sig}`)).toBeNull();
  });

  it("refuses a value signed with another secret", () => {
    const value = signPendingSubscription("sub-1");
    vi.stubEnv("NEXTAUTH_SECRET", "another-secret");
    expect(verifyPendingSubscription(value)).toBeNull();
  });

  it("refuses an expired value", () => {
    const signedAt = Date.now();
    const value = signPendingSubscription("sub-1", signedAt);
    const later = signedAt + PENDING_AWS_SUBSCRIPTION_MAX_AGE_S * 1000 + 1;
    expect(verifyPendingSubscription(value, later)).toBeNull();
  });

  it("refuses missing and malformed values", () => {
    expect(verifyPendingSubscription(undefined)).toBeNull();
    expect(verifyPendingSubscription("")).toBeNull();
    expect(verifyPendingSubscription("no-dot")).toBeNull();
  });

  it("fails loudly with no signing secret", () => {
    vi.stubEnv("NEXTAUTH_SECRET", "");
    expect(() => signPendingSubscription("sub-1")).toThrow("NEXTAUTH_SECRET");
  });

  it("is not readable by scripts and is sent on the redirect back from AWS", () => {
    const cookie = pendingSubscriptionSetCookie("sub-1");
    expect(cookie).toContain("HttpOnly");
    expect(cookie).toContain("SameSite=Lax");
    expect(cookie).toContain("Path=/");
  });
});
