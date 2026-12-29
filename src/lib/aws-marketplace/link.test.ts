import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { encryptSecret } from "@/lib/token-encryption";
import {
  linkSubscription,
  LINK_ENDED_MESSAGE,
  LINK_GONE_MESSAGE,
  LINK_TAKEN_MESSAGE,
} from "./link";

type Sub = { organizationId: string | null; status: string } | null;

// A stand-in for the database: one subscription row and one settings row.
function fakeDb(sub: Sub, settings: { llmApiKey: string | null } | null = null, updated = 1) {
  const tx = {
    awsSubscription: {
      findUnique: vi.fn().mockResolvedValue(sub),
      updateMany: vi.fn().mockResolvedValue({ count: updated }),
    },
    orgSettings: {
      findUnique: vi.fn().mockResolvedValue(settings),
      upsert: vi.fn().mockResolvedValue({}),
    },
  };
  return { db: { $transaction: (fn: (t: never) => unknown) => fn(tx as never) } as never, tx };
}

const args = { subscriptionId: "sub-1", organizationId: "org-1", email: "buyer@example.com" };
const pending = { organizationId: null, status: "pending" };

describe("linkSubscription", () => {
  beforeEach(() => {
    vi.stubEnv("NEXTAUTH_SECRET", "test-secret");
    vi.stubEnv("LLM_API_KEY", "instance-key");
  });
  afterEach(() => vi.unstubAllEnvs());

  it("makes a pending subscription active for the organization", async () => {
    const { db, tx } = fakeDb(pending);
    expect(await linkSubscription(args, db)).toEqual({ ok: true });

    const update = tx.awsSubscription.updateMany.mock.calls[0][0];
    expect(update.where).toEqual({ id: "sub-1", organizationId: null, status: "pending" });
    expect(update.data).toMatchObject({
      organizationId: "org-1",
      status: "active",
      contactEmail: "buyer@example.com",
    });
  });

  it("marks the organization as using only its own AI key", async () => {
    const { db, tx } = fakeDb(pending);
    await linkSubscription(args, db);

    const upsert = tx.orgSettings.upsert.mock.calls[0][0];
    expect(upsert.update.requireOwnLlmKey).toBe(true);
    expect(upsert.create).toEqual({ organizationId: "org-1", requireOwnLlmKey: true });
  });

  it("removes a saved AI key that is the instance's own", async () => {
    const { db, tx } = fakeDb(pending, { llmApiKey: "enc:" + encryptSecret("instance-key") });
    await linkSubscription(args, db);
    expect(tx.orgSettings.upsert.mock.calls[0][0].update).toEqual({
      requireOwnLlmKey: true,
      llmApiKey: null,
    });
  });

  it("keeps a saved AI key that is the buyer's own", async () => {
    const { db, tx } = fakeDb(pending, { llmApiKey: "enc:" + encryptSecret("buyers-key") });
    await linkSubscription(args, db);
    expect(tx.orgSettings.upsert.mock.calls[0][0].update).toEqual({ requireOwnLlmKey: true });
  });

  it("is a no-op when already linked to this organization", async () => {
    const { db, tx } = fakeDb({ organizationId: "org-1", status: "active" });
    expect(await linkSubscription(args, db)).toEqual({ ok: true });
    expect(tx.awsSubscription.updateMany).not.toHaveBeenCalled();
  });

  it("refuses a subscription linked to another organization", async () => {
    const { db, tx } = fakeDb({ organizationId: "org-2", status: "active" });
    expect(await linkSubscription(args, db)).toEqual({
      ok: false,
      status: 409,
      reason: LINK_TAKEN_MESSAGE,
    });
    expect(tx.awsSubscription.updateMany).not.toHaveBeenCalled();
    expect(tx.orgSettings.upsert).not.toHaveBeenCalled();
  });

  it("refuses a subscription that has ended", async () => {
    const { db, tx } = fakeDb({ organizationId: null, status: "ended" });
    expect(await linkSubscription(args, db)).toMatchObject({ ok: false, reason: LINK_ENDED_MESSAGE });
    expect(tx.awsSubscription.updateMany).not.toHaveBeenCalled();
  });

  it("refuses a subscription that no longer exists", async () => {
    const { db } = fakeDb(null);
    expect(await linkSubscription(args, db)).toMatchObject({ ok: false, reason: LINK_GONE_MESSAGE });
  });

  it("lets only one of two links at once win", async () => {
    // Both read the row as pending; the second update matches no row.
    const { db, tx } = fakeDb(pending, null, 0);
    expect(await linkSubscription(args, db)).toMatchObject({ ok: false, reason: LINK_TAKEN_MESSAGE });
    expect(tx.orgSettings.upsert).not.toHaveBeenCalled();
  });
});
