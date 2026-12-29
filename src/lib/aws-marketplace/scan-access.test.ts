import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { decideScanAccess, scanAccess } from "./scan-access";

const dbWith = (rows: Array<{ status: string }>) => {
  const findMany = vi.fn().mockResolvedValue(rows);
  return { db: { awsSubscription: { findMany } } as never, findMany };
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
});
