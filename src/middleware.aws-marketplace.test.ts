import { describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";

vi.mock("./lib/rate-limit", () => ({ checkRateLimit: async () => ({ limited: false }) }));

import { middleware } from "./middleware";

// A signed-in browser posting a form from another site, as AWS Marketplace does.
function crossSitePost(path: string) {
  return new NextRequest(`https://sast.votal.ai${path}`, {
    method: "POST",
    headers: {
      origin: "https://aws.amazon.com",
      cookie: "__Secure-next-auth.session-token=abc",
    },
  });
}

describe("middleware and the AWS Marketplace sign-up address", () => {
  it("lets AWS post a signed-in buyer to the sign-up address", async () => {
    const res = await middleware(crossSitePost("/api/aws-marketplace/register"));
    expect(res.status).not.toBe(403);
  });

  it("still blocks the same post to every other address", async () => {
    for (const path of [
      "/api/scans",
      "/api/aws-marketplace/link",
      "/api/aws-marketplace/register/extra",
    ]) {
      const res = await middleware(crossSitePost(path));
      expect(res.status, path).toBe(403);
    }
  });
});
