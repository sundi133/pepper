import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  registerPendingSubscription,
  REGISTER_REJECTED_MESSAGE,
  REGISTER_WRONG_PRODUCT_MESSAGE,
} from "./register";

const customer = {
  awsAccountId: "123456789012",
  licenseArn: "arn:aws:license-manager::123456789012:license:l-abc",
  productCode: "ourcode",
};

// A stand-in for the database that records what was asked of it.
function fakeDb(row = { id: "sub-1", status: "pending", organizationId: null as string | null }) {
  const upsert = vi.fn().mockResolvedValue(row);
  return { db: { awsSubscription: { upsert } } as never, upsert };
}

describe("registerPendingSubscription", () => {
  beforeEach(() => vi.stubEnv("AWS_MARKETPLACE_PRODUCT_CODE", "ourcode"));
  afterEach(() => vi.unstubAllEnvs());

  it("saves one pending row for a token AWS resolves to our product", async () => {
    const { db, upsert } = fakeDb();
    const result = await registerPendingSubscription("tok", async () => customer, db);

    expect(result).toEqual({ ok: true, subscriptionId: "sub-1", status: "pending", linked: false });
    expect(upsert).toHaveBeenCalledTimes(1);
    const args = upsert.mock.calls[0][0];
    expect(args.where).toEqual({ licenseArn: customer.licenseArn });
    expect(args.create).toEqual(customer);
  });

  it("changes nothing on a second visit with the same subscription", async () => {
    const { db, upsert } = fakeDb({ id: "sub-1", status: "active", organizationId: "org-1" });
    const result = await registerPendingSubscription("tok", async () => customer, db);

    expect(result).toEqual({ ok: true, subscriptionId: "sub-1", status: "active", linked: true });
    expect(upsert.mock.calls[0][0].update).toEqual({});
  });

  it("refuses a token for another product and saves nothing", async () => {
    const { db, upsert } = fakeDb();
    const result = await registerPendingSubscription(
      "tok",
      async () => ({ ...customer, productCode: "someone-else" }),
      db,
    );

    expect(result).toEqual({ ok: false, reason: REGISTER_WRONG_PRODUCT_MESSAGE });
    expect(upsert).not.toHaveBeenCalled();
  });

  it("refuses when AWS rejects the token, without repeating AWS's message", async () => {
    const { db, upsert } = fakeDb();
    const result = await registerPendingSubscription(
      "secret-token",
      async () => {
        throw new Error("InvalidTokenException: secret-token");
      },
      db,
    );

    expect(result).toEqual({ ok: false, reason: REGISTER_REJECTED_MESSAGE });
    expect(JSON.stringify(result)).not.toContain("secret-token");
    expect(upsert).not.toHaveBeenCalled();
  });

  it("refuses an account id that is not 12 digits", async () => {
    const { db, upsert } = fakeDb();
    const result = await registerPendingSubscription(
      "tok",
      async () => ({ ...customer, awsAccountId: "not-an-account" }),
      db,
    );

    expect(result.ok).toBe(false);
    expect(upsert).not.toHaveBeenCalled();
  });

  it("fails loudly when our product code is not configured", async () => {
    vi.stubEnv("AWS_MARKETPLACE_PRODUCT_CODE", "");
    const { db } = fakeDb();
    await expect(registerPendingSubscription("tok", async () => customer, db)).rejects.toThrow(
      "AWS_MARKETPLACE_PRODUCT_CODE",
    );
  });
});
