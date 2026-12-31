import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  applyMarketplaceEvent,
  drainSubscriptionEvents,
  type EventQueue,
  type MarketplaceEvent,
} from "./subscription-events";

const ARN = "arn:aws:license-manager::452975373095:license:l-abc";
type Row = { id: string; status: string; awsAccountId: string; licenseArn: string; endedAt?: Date };

function fakeDb(rows: Row[], failUpdate = false) {
  const updateMany = vi.fn(async ({ where, data }: { where: { id: string }; data: Partial<Row> }) => {
    if (failUpdate) throw new Error("database is down");
    for (const r of rows) if (r.id === where.id && r.status !== "ended") Object.assign(r, data);
  });
  const findMany = vi.fn(async ({ where }: { where: { licenseArn: { in: string[] } } }) =>
    rows.filter((r) => where.licenseArn.in.includes(r.licenseArn)),
  );
  return { db: { awsSubscription: { findMany, updateMany } } as never, updateMany, rows };
}

const row = (over: Partial<Row> = {}): Row => ({
  id: "s1",
  status: "active",
  awsAccountId: "110106167239",
  licenseArn: ARN,
  ...over,
});

const deprovisioned = (over: Partial<NonNullable<MarketplaceEvent["detail"]>> = {}): MarketplaceEvent => ({
  source: "aws.agreement-marketplace",
  "detail-type": "License Deprovisioned - Manufacturer",
  detail: {
    license: { arn: ARN },
    product: { code: "ourcode" },
    acceptor: { accountId: "110106167239" },
    ...over,
  },
});

beforeEach(() => {
  vi.stubEnv("AWS_MARKETPLACE_ENABLED", "true");
  vi.stubEnv("AWS_MARKETPLACE_PRODUCT_CODE", "ourcode");
});
afterEach(() => vi.unstubAllEnvs());

describe("applyMarketplaceEvent", () => {
  it("ends the subscription when its license is deprovisioned", async () => {
    const { db, rows } = fakeDb([row()]);
    expect(await applyMarketplaceEvent(deprovisioned(), db)).toBe("ended");
    expect(rows[0].status).toBe("ended");
    expect(rows[0].endedAt).toBeInstanceOf(Date);
  });

  it("changes nothing when the same event arrives twice", async () => {
    const { db, updateMany } = fakeDb([row()]);
    await applyMarketplaceEvent(deprovisioned(), db);
    expect(await applyMarketplaceEvent(deprovisioned(), db)).toBe("already-ended");
    expect(updateMany).toHaveBeenCalledTimes(1);
  });

  it("finds the license written without the leading arn:", async () => {
    const { db } = fakeDb([row({ licenseArn: ARN.replace(/^arn:/, "") })]);
    expect(await applyMarketplaceEvent(deprovisioned(), db)).toBe("ended");
  });

  it("ignores an event for another product", async () => {
    const { db, rows } = fakeDb([row()]);
    expect(await applyMarketplaceEvent(deprovisioned({ product: { code: "dast" } }), db)).toBe("ignored");
    expect(rows[0].status).toBe("active");
  });

  it("ignores other events, including License Updated", async () => {
    const { db, rows } = fakeDb([row()]);
    for (const ev of [
      { ...deprovisioned(), "detail-type": "License Updated - Manufacturer" },
      { ...deprovisioned(), "detail-type": "Purchase Agreement Ended - Manufacturer" },
      { ...deprovisioned(), source: "aws.ec2" },
    ]) {
      expect(await applyMarketplaceEvent(ev, db)).toBe("ignored");
    }
    expect(rows[0].status).toBe("active");
  });

  it("reports a license it does not know, and one whose buyer account does not match", async () => {
    expect(await applyMarketplaceEvent(deprovisioned(), fakeDb([]).db)).toBe("unknown-subscription");
    const { db, rows } = fakeDb([row({ awsAccountId: "999999999999" })]);
    expect(await applyMarketplaceEvent(deprovisioned(), db)).toBe("unknown-subscription");
    expect(rows[0].status).toBe("active");
  });
});

describe("drainSubscriptionEvents", () => {
  const queueOf = (...bodies: string[]) => {
    const waiting = bodies.map((body, i) => ({ body, receipt: `r${i}` }));
    const removed: string[] = [];
    let handed = false;
    const queue: EventQueue = {
      receive: async () => (handed ? [] : ((handed = true), waiting)),
      remove: async (receipt) => void removed.push(receipt),
    };
    return { queue, removed };
  };

  it("applies each event and removes it from the queue", async () => {
    const { db, rows } = fakeDb([row()]);
    const { queue, removed } = queueOf(JSON.stringify(deprovisioned()), "not json");
    expect(await drainSubscriptionEvents(queue, db)).toBe(2);
    expect(rows[0].status).toBe("ended");
    expect(removed).toEqual(["r0", "r1"]);
  });

  it("leaves an event that failed in the queue", async () => {
    const { db } = fakeDb([row()], true);
    const { queue, removed } = queueOf(JSON.stringify(deprovisioned()));
    expect(await drainSubscriptionEvents(queue, db)).toBe(0);
    expect(removed).toEqual([]);
  });

  it("does nothing when the switch is off or no queue is configured", async () => {
    const { db } = fakeDb([row()]);
    expect(await drainSubscriptionEvents(undefined, db)).toBe(0); // no queue address
    vi.stubEnv("AWS_MARKETPLACE_ENABLED", "");
    const { queue, removed } = queueOf(JSON.stringify(deprovisioned()));
    expect(await drainSubscriptionEvents(queue, db)).toBe(0);
    expect(removed).toEqual([]);
  });
});
