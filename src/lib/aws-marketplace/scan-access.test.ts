import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { encryptSecret } from "@/lib/token-encryption";
import { decideScanAccess, NO_AI_KEY_MESSAGE, scanAccess } from "./scan-access";

type Settings = { llmApiKey: string | null; llmProvider: string | null } | null;
const dbWith = (rows: Array<{ status: string }>, settings: Settings = null) => {
  const findMany = vi.fn().mockResolvedValue(rows);
  const findUnique = vi.fn().mockResolvedValue(settings);
  return {
    db: { awsSubscription: { findMany }, orgSettings: { findUnique } } as never,
    findMany,
    findUnique,
  };
};

describe("scan access for AWS Marketplace organizations", () => {
  beforeEach(() => vi.stubEnv("AWS_MARKETPLACE_ENABLED", "true"));
  afterEach(() => vi.unstubAllEnvs());

  it("allows a direct customer, who has no subscription rows", () => {
    expect(decideScanAccess([])).toEqual({ allowed: true });
  });

  it("allows an organization with an active subscription", () => {
    expect(decideScanAccess([{ status: "ended" }, { status: "active" }])).toEqual({ allowed: true });
  });

  it("refuses when every subscription has ended", () => {
    const access = decideScanAccess([{ status: "ended" }, { status: "ended" }]);
    expect(access.allowed).toBe(false);
  });

  it("refuses when the only subscription is still pending", () => {
    expect(decideScanAccess([{ status: "pending" }]).allowed).toBe(false);
  });

  it("names the listing in the refusal when its address is set", () => {
    vi.stubEnv("AWS_MARKETPLACE_LISTING_URL", "https://aws.example/listing");
    const access = decideScanAccess([{ status: "ended" }]);
    expect(access.allowed === false && access.reason).toContain("https://aws.example/listing");
  });

  it("reads only the organization's own rows", async () => {
    const { db, findMany } = dbWith([{ status: "ended" }]);
    expect((await scanAccess("org-1", db)).allowed).toBe(false);
    expect(findMany.mock.calls[0][0].where).toEqual({ organizationId: "org-1" });
  });

  it("allows everyone and reads nothing while the switch is off", async () => {
    vi.stubEnv("AWS_MARKETPLACE_ENABLED", "");
    const { db, findMany } = dbWith([{ status: "ended" }]);
    expect(await scanAccess("org-1", db)).toEqual({ allowed: true });
    expect(findMany).not.toHaveBeenCalled();
  });

  describe("the AI key of an organization with an active subscription", () => {
    const saved = (key: string) => "enc:" + encryptSecret(key);
    beforeEach(() => {
      vi.stubEnv("NEXTAUTH_SECRET", "test-secret");
      vi.stubEnv("LLM_API_KEY", "instance-key");
    });

    it("stops the scan and asks for a key when the organization has none", async () => {
      const { db } = dbWith([{ status: "active" }], { llmApiKey: null, llmProvider: "openai" });
      expect(await scanAccess("org-1", db)).toEqual({
        allowed: false,
        reason: NO_AI_KEY_MESSAGE,
        status: 409,
      });
    });

    it("stops the scan when the saved key is really the instance's", async () => {
      const { db } = dbWith([{ status: "active" }], {
        llmApiKey: saved("instance-key"),
        llmProvider: "openai",
      });
      expect((await scanAccess("org-1", db)).allowed).toBe(false);
    });

    it("allows the scan with the organization's own key", async () => {
      const { db } = dbWith([{ status: "active" }], {
        llmApiKey: saved("buyers-key"),
        llmProvider: "anthropic",
      });
      expect(await scanAccess("org-1", db)).toEqual({ allowed: true });
    });

    it("allows the scan on a local model, which needs no key", async () => {
      const { db } = dbWith([{ status: "active" }], { llmApiKey: null, llmProvider: "ollama" });
      expect(await scanAccess("org-1", db)).toEqual({ allowed: true });
    });

    it("is never asked of a direct customer", async () => {
      const { db, findUnique } = dbWith([]);
      expect(await scanAccess("org-1", db)).toEqual({ allowed: true });
      expect(findUnique).not.toHaveBeenCalled();
    });

    it("says the subscription ended, not the key, when both apply", async () => {
      const { db, findUnique } = dbWith([{ status: "ended" }]);
      const access = await scanAccess("org-1", db);
      expect(access.allowed === false && access.status).toBe(402);
      expect(findUnique).not.toHaveBeenCalled();
    });
  });
});
