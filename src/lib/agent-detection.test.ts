import { describe, expect, it } from "vitest";
import { agentDetectionCspSources, agentDetectionTag } from "./agent-detection";

const KEY = "shs_pk_0123456789abcdef01234567";
const SRI = `sha384-${"A".repeat(64)}`;
const FULL = {
  SHIELD_AGD_SITE_KEY: KEY,
  SHIELD_AGD_COLLECTOR_URL: "https://collect.example.com",
  SHIELD_AGD_TAG_URL: "https://collect.example.com/shs-1.2.0.js",
  SHIELD_AGD_TAG_INTEGRITY: SRI,
};

describe("agentDetectionTag", () => {
  it("is off with no variables (on-prem installs): no tag, CSP unchanged", () => {
    expect(agentDetectionTag({})).toBeNull();
    expect(agentDetectionCspSources({})).toBe("");
  });

  it("is off when any one of the four variables is missing", () => {
    for (const name of Object.keys(FULL)) {
      const env: Record<string, string | undefined> = { ...FULL, [name]: undefined };
      expect(agentDetectionTag(env)).toBeNull();
      expect(agentDetectionCspSources(env)).toBe("");
    }
  });

  it("is off with a malformed value rather than emitting a broken policy", () => {
    const bad = [
      { SHIELD_AGD_SITE_KEY: "shs_pk_short" },
      { SHIELD_AGD_SITE_KEY: "pk_live_0123456789abcdef01234567" },
      { SHIELD_AGD_TAG_INTEGRITY: "sha256-abc" },
      { SHIELD_AGD_TAG_INTEGRITY: "sha384-'unsafe-inline'" },
      { SHIELD_AGD_COLLECTOR_URL: "http://collect.example.com" },
      { SHIELD_AGD_COLLECTOR_URL: "not a url" },
      { SHIELD_AGD_COLLECTOR_URL: "https://user:pass@collect.example.com" },
      { SHIELD_AGD_TAG_URL: "javascript:alert(1)" },
      { SHIELD_AGD_TAG_URL: "http://collect.example.com/shs-1.2.0.js" },
    ];
    for (const override of bad) {
      expect(agentDetectionTag({ ...FULL, ...override })).toBeNull();
      expect(agentDetectionCspSources({ ...FULL, ...override })).toBe("");
    }
  });

  it("is on with all four, keeping the collector to its origin", () => {
    const tag = agentDetectionTag({ ...FULL, SHIELD_AGD_COLLECTOR_URL: " https://collect.example.com/ " });
    expect(tag).toEqual({
      src: "https://collect.example.com/shs-1.2.0.js",
      integrity: SRI,
      siteKey: KEY,
      collector: "https://collect.example.com",
      origins: ["https://collect.example.com"],
    });
    expect(agentDetectionCspSources(FULL)).toBe(" https://collect.example.com");
  });

  it("allows both origins when the tag is on a separate host", () => {
    const env = { ...FULL, SHIELD_AGD_TAG_URL: "https://tag.example.com/shs-1.2.0.js" };
    expect(agentDetectionCspSources(env)).toBe(" https://tag.example.com https://collect.example.com");
  });
});
