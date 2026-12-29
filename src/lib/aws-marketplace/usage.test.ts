import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  linesToUnits,
  recordScanUsage,
  reportDueUsage,
  type SendResult,
  type UsageBatch,
} from "./usage";

type Sub = {
  id: string;
  organizationId: string | null;
  status: string;
  licenseArn: string;
  awsAccountId: string;
  linkedAt: Date | null;
  endedAt?: Date;
};
type Rec = {
  id: string;
  subscriptionId: string;
  dimension: string;
  quantity: number;
  usedAt: Date;
  sourceRef: string | null;
  outcome: string | null;
};

const sub = (id: string, status: string, organizationId = "org-1"): Sub => ({
  id,
  organizationId,
  status,
  licenseArn: `arn:aws:license-manager::1:license:${id}`,
  awsAccountId: "110106167239",
  linkedAt: new Date("2026-12-01T00:00:00Z"),
});
const rec = (id: string, subscriptionId: string, quantity: number, usedAt: string): Rec => ({
  id,
  subscriptionId,
  dimension: "thousand_lines_scanned",
  quantity,
  usedAt: new Date(usedAt),
  sourceRef: id,
  outcome: null,
});

/** A stand-in for the database: two arrays and the few calls the module makes. */
function fakeDb(subs: Sub[], records: Rec[] = [], scanOrg: string | null = "org-1") {
  const db = {
    scan: {
      findUnique: vi.fn(async () =>
        scanOrg ? { project: { organizationId: scanOrg } } : null,
      ),
    },
    awsSubscription: {
      findMany: vi.fn(async ({ where }: { where: { organizationId: string; status: { in: string[] } } }) =>
        subs.filter(
          (s) => s.organizationId === where.organizationId && where.status.in.includes(s.status),
        ),
      ),
      updateMany: vi.fn(async ({ where, data }: { where: { id: string }; data: Partial<Sub> }) => {
        for (const s of subs) if (s.id === where.id && s.status !== "ended") Object.assign(s, data);
      }),
    },
    awsUsageRecord: {
      create: vi.fn(async ({ data }: { data: Omit<Rec, "id" | "usedAt" | "outcome"> }) => {
        if (records.some((r) => r.sourceRef === data.sourceRef)) {
          throw Object.assign(new Error("unique"), { code: "P2002" });
        }
        records.push({ id: `u${records.length + 1}`, usedAt: new Date(), outcome: null, ...data });
      }),
      findMany: vi.fn(async () =>
        records
          .filter((r) => r.outcome === null)
          .sort((a, b) => a.usedAt.getTime() - b.usedAt.getTime())
          .map((r) => ({ ...r, subscription: subs.find((s) => s.id === r.subscriptionId)! })),
      ),
      updateMany: vi.fn(
        async ({ where, data }: { where: { id: { in: string[] } }; data: Partial<Rec> }) => {
          for (const r of records) if (where.id.in.includes(r.id)) Object.assign(r, data);
        },
      ),
    },
  };
  return { db: db as never, raw: db, subs, records };
}

const sender = (...answers: SendResult[]) => {
  const sent: UsageBatch[][] = [];
  const send = vi.fn(async (batches: UsageBatch[]) => {
    sent.push(batches.map((b) => ({ ...b })));
    return batches.map((_, i) => answers[i] ?? "Success");
  });
  return { send, sent };
};

const NOW = new Date("2026-12-29T12:10:00Z");

beforeEach(() => vi.stubEnv("AWS_MARKETPLACE_ENABLED", "true"));
afterEach(() => vi.unstubAllEnvs());

describe("recordScanUsage", () => {
  it("records a completed scan's lines once for an active subscription", async () => {
    const { db, records } = fakeDb([sub("s1", "active")]);
    expect(await recordScanUsage("scan-1", 250_000, db)).toBe(true);
    expect(records).toHaveLength(1);
    expect(records[0]).toMatchObject({
      subscriptionId: "s1",
      quantity: 250_000,
      sourceRef: "scan-1",
      dimension: "thousand_lines_scanned",
    });
  });

  it("records the same scan only once", async () => {
    const { db, records } = fakeDb([sub("s1", "active")]);
    await recordScanUsage("scan-1", 1000, db);
    expect(await recordScanUsage("scan-1", 1000, db)).toBe(false);
    expect(records).toHaveLength(1);
  });

  it("records nothing for a direct customer", async () => {
    const { db, records } = fakeDb([sub("s1", "active", "another-org")]);
    expect(await recordScanUsage("scan-1", 1000, db)).toBe(false);
    expect(records).toHaveLength(0);
  });

  it("records nothing for a pending subscription", async () => {
    const { db, records } = fakeDb([sub("s1", "pending")]);
    expect(await recordScanUsage("scan-1", 1000, db)).toBe(false);
    expect(records).toHaveLength(0);
  });

  it("records nothing for zero lines", async () => {
    const { db, raw, records } = fakeDb([sub("s1", "active")]);
    expect(await recordScanUsage("scan-1", 0, db)).toBe(false);
    expect(records).toHaveLength(0);
    expect(raw.scan.findUnique).not.toHaveBeenCalled();
  });

  it("still records a scan that finished after the subscription ended", async () => {
    const { db, records } = fakeDb([sub("s1", "ended")]);
    expect(await recordScanUsage("scan-1", 5000, db)).toBe(true);
    expect(records[0].subscriptionId).toBe("s1");
  });

  it("prefers the active subscription over an ended one", async () => {
    const { db, records } = fakeDb([sub("old", "ended"), sub("new", "active")]);
    await recordScanUsage("scan-1", 5000, db);
    expect(records[0].subscriptionId).toBe("new");
  });

  it("reads nothing when the switch is off", async () => {
    vi.stubEnv("AWS_MARKETPLACE_ENABLED", "");
    const { db, raw } = fakeDb([sub("s1", "active")]);
    expect(await recordScanUsage("scan-1", 1000, db)).toBe(false);
    expect(raw.scan.findUnique).not.toHaveBeenCalled();
  });
});

describe("linesToUnits", () => {
  it("rounds down to whole units of 1,000 lines by default", () => {
    expect(linesToUnits(250_000)).toBe(250);
    expect(linesToUnits(1999)).toBe(1);
    expect(linesToUnits(999)).toBe(0);
  });

  it("follows the configured unit size", () => {
    vi.stubEnv("AWS_MARKETPLACE_LINES_PER_UNIT", "1000000");
    expect(linesToUnits(2_500_000)).toBe(2);
  });
});

describe("reportDueUsage", () => {
  it("sends one sum per subscription, unit and finished hour", async () => {
    const { db, records } = fakeDb(
      [sub("s1", "active"), sub("s2", "active", "org-2")],
      [
        rec("a", "s1", 2500, "2026-12-29T10:20:00Z"),
        rec("b", "s1", 1700, "2026-12-29T10:50:00Z"),
        rec("c", "s1", 3000, "2026-12-29T09:15:00Z"),
        rec("d", "s2", 8000, "2026-12-29T10:30:00Z"),
      ],
    );
    const { send, sent } = sender();
    expect(await reportDueUsage(send, NOW, db)).toBe(3);
    expect(sent[0]).toHaveLength(3);
    const tenOclock = sent[0].find((b) => b.subscriptionId === "s1" && b.ids.includes("a"))!;
    expect(tenOclock).toMatchObject({
      quantity: 4, // 4,200 lines, rounded down
      lines: 4200,
      ids: ["a", "b"],
      accountId: "110106167239",
      timestamp: new Date("2026-12-29T10:20:00Z"),
    });
    expect(records.every((r) => r.outcome === "reported")).toBe(true);
  });

  it("holds back an hour that is not finished, and the five minutes after it", async () => {
    const { db, records } = fakeDb(
      [sub("s1", "active")],
      [rec("a", "s1", 5000, "2026-12-29T12:05:00Z"), rec("b", "s1", 5000, "2026-12-29T11:58:00Z")],
    );
    const { send } = sender();
    expect(await reportDueUsage(send, new Date("2026-12-29T12:03:00Z"), db)).toBe(0);
    expect(send).not.toHaveBeenCalled();
    expect(records.every((r) => r.outcome === null)).toBe(true);
  });

  it("treats a duplicate as success", async () => {
    const { db, records } = fakeDb([sub("s1", "active")], [rec("a", "s1", 5000, "2026-12-29T10:20:00Z")]);
    expect(await reportDueUsage(sender("DuplicateRecord").send, NOW, db)).toBe(1);
    expect(records[0].outcome).toBe("reported");
  });

  it("marks usage older than 24 hours as expired and does not send it", async () => {
    const { db, records } = fakeDb([sub("s1", "active")], [rec("a", "s1", 5000, "2026-12-28T11:00:00Z")]);
    const { send } = sender();
    expect(await reportDueUsage(send, NOW, db)).toBe(0);
    expect(send).not.toHaveBeenCalled();
    expect(records[0].outcome).toBe("expired");
  });

  it("ends the subscription when AWS says the buyer is not subscribed", async () => {
    const { db, records, subs } = fakeDb([sub("s1", "active")], [rec("a", "s1", 5000, "2026-12-29T10:20:00Z")]);
    expect(await reportDueUsage(sender("CustomerNotSubscribed").send, NOW, db)).toBe(1);
    expect(subs[0].status).toBe("ended");
    expect(subs[0].endedAt).toBeInstanceOf(Date);
    expect(records[0].outcome).toBe("not-subscribed");
  });

  it("sends an ended subscription's open hour straight away", async () => {
    const { db, records } = fakeDb([sub("s1", "ended")], [rec("a", "s1", 5000, "2026-12-29T12:05:00Z")]);
    const { send, sent } = sender();
    expect(await reportDueUsage(send, NOW, db)).toBe(1);
    expect(sent[0][0].quantity).toBe(5);
    expect(records[0].outcome).toBe("reported");
  });

  it("leaves an hour unsettled when AWS does not answer for it, to try again", async () => {
    const { db, records } = fakeDb([sub("s1", "active")], [rec("a", "s1", 5000, "2026-12-29T10:20:00Z")]);
    expect(await reportDueUsage(sender("retry").send, NOW, db)).toBe(0);
    expect(records[0].outcome).toBeNull();
  });

  it("does not send an hour that comes to less than one unit", async () => {
    const { db, records } = fakeDb([sub("s1", "active")], [rec("a", "s1", 400, "2026-12-29T10:20:00Z")]);
    const { send } = sender();
    expect(await reportDueUsage(send, NOW, db)).toBe(1);
    expect(send).not.toHaveBeenCalled();
    expect(records[0].outcome).toBe("too-small");
  });

  it("sends at most 25 hours in one call", async () => {
    const subs = Array.from({ length: 30 }, (_, i) => sub(`s${i}`, "active", `org-${i}`));
    const recs = subs.map((s, i) => rec(`r${i}`, s.id, 2000, "2026-12-29T10:20:00Z"));
    const { db } = fakeDb(subs, recs);
    const { send, sent } = sender();
    expect(await reportDueUsage(send, NOW, db)).toBe(30);
    expect(sent.map((c) => c.length)).toEqual([25, 5]);
  });

  it("reads nothing when the switch is off", async () => {
    vi.stubEnv("AWS_MARKETPLACE_ENABLED", "");
    const { db, raw } = fakeDb([sub("s1", "active")], [rec("a", "s1", 5000, "2026-12-29T10:20:00Z")]);
    const { send } = sender();
    expect(await reportDueUsage(send, NOW, db)).toBe(0);
    expect(raw.awsUsageRecord.findMany).not.toHaveBeenCalled();
    expect(send).not.toHaveBeenCalled();
  });
});
