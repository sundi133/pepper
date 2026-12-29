// Applies AWS Marketplace subscription events (specs/001-aws-marketplace-saas,
// requirements 20 and 21). AWS puts them on EventBridge in the seller account;
// one rule there forwards them to an SQS queue, and the worker's timer reads it.
import type { PrismaClient } from "@/generated/prisma/client";
import { prisma } from "@/lib/prisma";
import { logger } from "@/lib/logger";
import {
  awsEventsQueueUrl,
  awsMarketplaceEnabled,
  awsMarketplaceRegion,
  awsProductCode,
} from "./config";

export type MarketplaceEvent = {
  source?: string;
  "detail-type"?: string;
  detail?: {
    license?: { arn?: string };
    product?: { code?: string };
    acceptor?: { accountId?: string };
  };
};

export type EventOutcome = "ended" | "already-ended" | "unknown-subscription" | "ignored";

// AWS writes the same license with and without the leading "arn:", so both are tried.
const arnForms = (arn: string) => {
  const bare = arn.replace(/^arn:/, "");
  return [bare, `arn:${bare}`];
};

type Db = Pick<PrismaClient, "awsSubscription">;

/**
 * "License Deprovisioned" is the event that says the buyer's access is over,
 * so it ends the subscription. The agreement events carry no license and are
 * followed by it. Everything else is skipped, including "License Updated": a
 * pay-as-you-go listing sells no quantity, so there is nothing to read again.
 * Events for another listing on the same seller account are skipped. Applying
 * the same event twice changes nothing the second time. A database error
 * throws, so the caller keeps the message and it is tried again.
 */
export async function applyMarketplaceEvent(
  ev: MarketplaceEvent,
  db: Db = prisma,
): Promise<EventOutcome> {
  if (ev?.source !== "aws.agreement-marketplace") return "ignored";
  if (!String(ev["detail-type"] ?? "").startsWith("License Deprovisioned")) return "ignored";
  const arn = ev.detail?.license?.arn;
  const code = ev.detail?.product?.code;
  if (!arn || (code && code !== awsProductCode())) return "ignored";

  const rows = await db.awsSubscription.findMany({
    where: { licenseArn: { in: arnForms(arn) } },
    select: { id: true, status: true, awsAccountId: true },
  });
  // The buyer's account in the event must be the one on record, when the event names one.
  const account = ev.detail?.acceptor?.accountId;
  const row = rows.find((r) => !account || r.awsAccountId === account);
  if (!row) return "unknown-subscription";
  if (row.status === "ended") return "already-ended";

  await db.awsSubscription.updateMany({
    where: { id: row.id, status: { not: "ended" } },
    data: { status: "ended", endedAt: new Date() },
  });
  return "ended";
}

export type EventQueue = {
  receive: () => Promise<Array<{ body: string; receipt: string }>>;
  remove: (receipt: string) => Promise<void>;
};

async function sqsQueue(url: string): Promise<EventQueue> {
  const { SQSClient, ReceiveMessageCommand, DeleteMessageCommand } = await import(
    "@aws-sdk/client-sqs"
  );
  const client = new SQSClient({ region: awsMarketplaceRegion() });
  return {
    receive: async () => {
      const r = await client.send(
        new ReceiveMessageCommand({ QueueUrl: url, MaxNumberOfMessages: 10, WaitTimeSeconds: 0 }),
      );
      return (r.Messages ?? []).map((m) => ({ body: m.Body ?? "", receipt: m.ReceiptHandle! }));
    },
    remove: async (receipt) => {
      await client.send(new DeleteMessageCommand({ QueueUrl: url, ReceiptHandle: receipt }));
    },
  };
}

// ponytail: at most 50 events per tick. A backlog after downtime drains over the next ticks.
const MAX_BATCHES_PER_TICK = 5;

/**
 * Reads the queue and applies each event. A message is removed only after its
 * event was applied, so one that fails stays in the queue and comes back. Does
 * nothing when the switch is off or no queue is configured.
 */
export async function drainSubscriptionEvents(queue?: EventQueue, db: Db = prisma): Promise<number> {
  if (!awsMarketplaceEnabled()) return 0;
  const url = awsEventsQueueUrl();
  if (!queue && !url) return 0;
  const q = queue ?? (await sqsQueue(url!));
  let applied = 0;
  for (let batch = 0; batch < MAX_BATCHES_PER_TICK; batch++) {
    const messages = await q.receive();
    if (messages.length === 0) break;
    for (const m of messages) {
      let ev: MarketplaceEvent | null = null;
      try {
        ev = JSON.parse(m.body);
      } catch {
        // Not an event. Keeping it would only make it come back forever.
      }
      try {
        const outcome = ev ? await applyMarketplaceEvent(ev, db) : "ignored";
        if (outcome !== "ignored") {
          logger.info({ event: ev?.["detail-type"], outcome }, "[aws-marketplace] subscription event");
        }
        await q.remove(m.receipt);
        applied++;
      } catch (err) {
        logger.error(
          { error: (err as Error)?.name ?? "error" },
          "[aws-marketplace] event kept for retry",
        );
      }
    }
  }
  return applied;
}
