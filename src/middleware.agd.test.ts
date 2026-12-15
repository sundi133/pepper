import { afterEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";

// The rate limiter talks to Redis; these tests only load pages (no POSTs).
vi.mock("./lib/rate-limit", () => ({ checkRateLimit: async () => ({ limited: false }) }));

const AGD = {
  SHIELD_AGD_SITE_KEY: "shs_pk_0123456789abcdef01234567",
  SHIELD_AGD_COLLECTOR_URL: "https://collect.example.com",
  SHIELD_AGD_TAG_URL: "https://tag.example.com/shs-1.2.0.js",
  SHIELD_AGD_TAG_INTEGRITY: `sha384-${"A".repeat(64)}`,
};

async function cspFor(env: Record<string, string>): Promise<string> {
  vi.resetModules();
  for (const [k, v] of Object.entries(env)) vi.stubEnv(k, v);
  const { middleware } = await import("./middleware");
  const res = await middleware(new NextRequest("https://sast.votal.ai/login"));
  const csp = res.headers.get("Content-Security-Policy") ?? "";
  return csp.replace(/'nonce-[0-9a-f]+'/, "'nonce-N'");
}

afterEach(() => vi.unstubAllEnvs());

describe("middleware CSP and the Shield agent detection tag", () => {
  it("is exactly the existing policy when the SHIELD_AGD_* variables are not set (on-prem)", async () => {
    const csp = await cspFor({ NODE_ENV: "production" });
    expect(csp).toContain(
      "script-src 'self' 'nonce-N' https://hcaptcha.com https://*.hcaptcha.com;",
    );
    expect(csp).toContain("connect-src 'self' https://hcaptcha.com https://*.hcaptcha.com;");
    expect(csp).not.toContain("example.com");
  });

  it("allows only the tag and collector origins when all four are set", async () => {
    const csp = await cspFor({ NODE_ENV: "production", ...AGD });
    expect(csp).toContain(
      "script-src 'self' 'nonce-N' https://hcaptcha.com https://*.hcaptcha.com https://tag.example.com https://collect.example.com;",
    );
    expect(csp).toContain(
      "connect-src 'self' https://hcaptcha.com https://*.hcaptcha.com https://tag.example.com https://collect.example.com;",
    );
    expect(csp).toContain("default-src 'self';");
    expect(csp).toContain("frame-ancestors 'none';");
  });
});
