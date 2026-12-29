// Usage records and the hourly report to AWS for billing
// (specs/001-aws-marketplace-saas, requirements 15 to 19).
//
// One row per completed scan, in lines of code. AWS identifies a usage report
// by buyer, unit and hour, so only a finished hour is reported, as one sum. A
// retry sends the same hour with the same sum, which AWS answers with
// "DuplicateRecord": the buyer is billed once.
import type { PrismaClient } from "@/generated/prisma/client";
import { prisma } from "@/lib/prisma";
import { logger } from "@/lib/logger";
import {
  awsLinesPerUnit,
  awsMarketplaceEnabled,
  awsMarketplaceRegion,
  awsUsageDimension,
} from "./config";

const HOUR = 3_600_000;
// ponytail: a row written in the last moments of an hour may commit just after
// it. Five minutes of slack before an hour counts as finished; widen it if AWS
// ever reports a quantity conflict.
const GRACE = 5 * 60_000;
// AWS refuses usage older than 24 hours.
const TOO_OLD = 24 * HOUR;

type RecordDb = Pick<PrismaClient, "scan" | "awsSubscription" | "awsUsageRecord">;

/**
 * Notes the lines a completed scan went through, for an organization billed
 * through AWS Marketplace. The scan id makes it safe to call twice: the second
 * call adds nothing. Returns whether a row was added.
 */
export async function recordScanUsage(
  scanId: string,
  linesScanned: number,
  db: RecordDb = prisma,
): Promise<boolean> {
  if (!awsMarketplaceEnabled() || !(linesScanned >= 1)) return false;

  const scan = await db.scan.findUnique({
    where: { id: scanId },
    select: { project: { select: { organizationId: true } } },
  });
  const organizationId = scan?.project?.organizationId;
  if (!organizationId) return false;

  // A scan that was already running when the subscription ended is still
  // counted: the report sends an ended subscription's open hour straight away.
  const subs = await db.awsSubscription.findMany({
    where: { organizationId, status: { in: ["active", "ended"] } },
    orderBy: { linkedAt: "desc" },
    select: { id: true, status: true },
  });
  const sub = subs.find((s) => s.status === "active") ?? subs[0];
  if (!sub) return false; // a direct customer

  try {
    await db.awsUsageRecord.create({
      data: {
        subscriptionId: sub.id,
        dimension: awsUsageDimension(),
        quantity: Math.floor(linesScanned),
        sourceRef: scanId,
      },
    });
    return true;
  } catch (err) {
    if ((err as { code?: string })?.code === "P2002") return false; // already recorded for this scan
    throw err;
  }
}

export type UsageBatch = {
  subscriptionId: string;
  licenseArn: string;
  accountId: string;
  dimension: string;
  /** The earliest usage in the hour. Fixed once the hour is over, so a retry sends the same one. */
  timestamp: Date;
  /** Lines of code, summed over the hour. */
  lines: number;
  /** What AWS is sent: whole units of the listing. */
  quantity: number;
  ids: string[];
};
export type SendResult = "Success" | "DuplicateRecord" | "CustomerNotSubscribed" | "retry";
export type UsageSender = (batches: UsageBatch[]) => Promise<SendResult[]>;

/**
 * Lines to the listing's unit. Rounded down, so a buyer is never billed for a
 * unit they did not fully use.
 * ponytail: the part of an hour under one unit is dropped, not carried to the
 * next hour (under six cents an hour at the agreed price). Carry it forward if
 * that ever matters.
 */
export const linesToUnits = (lines: number, linesPerUnit = awsLinesPerUnit()) =>
  Math.floor(lines / linesPerUnit);

const awsKey = (arn?: string, dim?: string, t?: Date) => `${arn}|${dim}|${t?.getTime()}`;

/** Sends up to 25 records to AWS. Anything AWS did not answer for is tried again next time. */
const sendToAws: UsageSender = async (batches) => {
  try {
    const { MarketplaceMeteringClient, BatchMeterUsageCommand } = await import(
      "@aws-sdk/client-marketplace-metering"
    );
    const client = new MarketplaceMeteringClient({ region: awsMarketplaceRegion() });
    // No ProductCode: with a LicenseArn on each record, AWS says not to send one.
    const r = await client.send(
      new BatchMeterUsageCommand({
        UsageRecords: batches.map((b) => ({
          Timestamp: b.timestamp,
          Dimension: b.dimension,
          Quantity: b.quantity,
          CustomerAWSAccountId: b.accountId,
          LicenseArn: b.licenseArn,
        })),
      }),
    );
    const answers = new Map(
      (r.Results ?? []).map((x) => [
        awsKey(x.UsageRecord?.LicenseArn, x.UsageRecord?.Dimension, x.UsageRecord?.Timestamp),
        x.Status as SendResult,
      ]),
    );
    return batches.map(
      (b) => answers.get(awsKey(b.licenseArn, b.dimension, b.timestamp)) ?? "retry",
    );
  } catch (err) {
    // The error's name only: never the request, which names the buyer.
    logger.error(
      { error: (err as Error)?.name ?? "error" },
      "[aws-marketplace] usage report failed",
    );
    return batches.map(() => "retry");
  }
};

type ReportDb = Pick<PrismaClient, "awsSubscription" | "awsUsageRecord">;

/**
 * Reports every finished hour of unreported usage. For a subscription that has
 * ended, the unfinished hour is reported too, because AWS stops accepting its
 * usage soon after it ends. Returns how many hours were settled.
 */
export async function reportDueUsage(
  send: UsageSender = sendToAws,
  now = new Date(),
  db: ReportDb = prisma,
): Promise<number> {
  if (!awsMarketplaceEnabled()) return 0;

  const rows = await db.awsUsageRecord.findMany({
    where: { outcome: null },
    orderBy: { usedAt: "asc" },
    take: 1000,
    select: {
      id: true,
      dimension: true,
      quantity: true,
      usedAt: true,
      subscription: {
        select: { id: true, licenseArn: true, awsAccountId: true, status: true },
      },
    },
  });
  if (rows.length === 0) return 0;

  const settle = (ids: string[], outcome: "reported" | "not-subscribed" | "expired" | "too-small") =>
    db.awsUsageRecord.updateMany({
      where: { id: { in: ids } },
      data: { outcome, reportedAt: new Date() },
    });

  const batches = new Map<string, UsageBatch>();
  const expired: string[] = [];
  for (const r of rows) {
    const sub = r.subscription;
    const used = r.usedAt.getTime();
    if (now.getTime() - used > TOO_OLD) {
      expired.push(r.id);
      continue;
    }
    const hour = Math.floor(used / HOUR) * HOUR;
    const finished = hour + HOUR + GRACE <= now.getTime();
    if (!finished && sub.status !== "ended") continue;
    const key = `${sub.id}|${r.dimension}|${hour}`;
    const b = batches.get(key);
    if (b) {
      b.lines += r.quantity;
      b.ids.push(r.id);
    } else {
      batches.set(key, {
        subscriptionId: sub.id,
        licenseArn: sub.licenseArn,
        accountId: sub.awsAccountId,
        dimension: r.dimension,
        timestamp: r.usedAt, // rows come oldest first
        lines: r.quantity,
        quantity: 0,
        ids: [r.id],
      });
    }
  }

  if (expired.length) {
    logger.error(
      { count: expired.length },
      "[aws-marketplace] usage records are older than 24h and can no longer be billed",
    );
    await settle(expired, "expired");
  }

  let settled = 0;
  const due: UsageBatch[] = [];
  for (const b of batches.values()) {
    b.quantity = linesToUnits(b.lines);
    if (b.quantity > 0) due.push(b);
    else {
      // AWS takes whole units and refuses zero. Nothing to bill for this hour.
      await settle(b.ids, "too-small");
      settled++;
    }
  }

  for (let i = 0; i < due.length; i += 25) {
    const chunk = due.slice(i, i + 25);
    const results = await send(chunk);
    for (const [n, b] of chunk.entries()) {
      const result = results[n];
      if (result === "Success" || result === "DuplicateRecord") {
        await settle(b.ids, "reported");
        settled++;
      } else if (result === "CustomerNotSubscribed") {
        // AWS no longer knows this buyer as subscribed: the subscription is over.
        await db.awsSubscription.updateMany({
          where: { id: b.subscriptionId, status: { not: "ended" } },
          data: { status: "ended", endedAt: new Date() },
        });
        await settle(b.ids, "not-subscribed");
        settled++;
      }
    }
  }
  return settled;
}
