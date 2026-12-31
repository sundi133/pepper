// "May this organization start a scan?" (specs/001-aws-marketplace-saas,
// requirements 2, 11 and 12). Every path that creates a scan asks here, before
// it cancels a running scan or creates a row.
import type { PrismaClient } from "@/generated/prisma/client";
import { prisma } from "@/lib/prisma";
import { OWN_LLM_KEY_REQUIRED, ownLlmKey } from "@/lib/llm-gateway";
import { awsListingUrl, awsMarketplaceEnabled } from "./config";

export type ScanAccess =
  | { allowed: true }
  /** `status` is the HTTP status a route answers with. */
  | { allowed: false; reason: string; status: 402 | 409 };

/** What an AWS Marketplace organization with no AI key of its own is told. Same rule as DAST. */
export const NO_AI_KEY_MESSAGE =
  "No AI model is connected. Organizations billed through AWS Marketplace use their own AI provider key: " +
  "add one in Settings → LLM Config, then start the scan again.";

const ALLOWED: ScanAccess = { allowed: true };

/** What a buyer whose subscription has ended is told. */
export function subscriptionEndedMessage(): string {
  const url = awsListingUrl();
  return (
    "Your AWS Marketplace subscription has ended, so new scans cannot start. " +
    "Your past results are still available. Subscribe again " +
    (url ? `at ${url}` : "from the Votal SAST listing on AWS Marketplace") +
    " to scan again."
  );
}

/** The decision alone: subscription rows in, answer out. */
export function decideScanAccess(rows: ReadonlyArray<{ status: string }>): ScanAccess {
  // No subscription at all: a direct customer. Nothing changes for them.
  if (rows.length === 0) return ALLOWED;
  if (rows.some((r) => r.status === "active")) return ALLOWED;
  return { allowed: false, reason: subscriptionEndedMessage(), status: 402 };
}

type Db = Pick<PrismaClient, "awsSubscription" | "orgSettings">;

export async function scanAccess(organizationId: string, db: Db = prisma): Promise<ScanAccess> {
  // Switched off: no AWS customers here, and the table may not exist.
  if (!awsMarketplaceEnabled()) return ALLOWED;
  const rows = await db.awsSubscription.findMany({
    where: { organizationId },
    select: { status: true },
  });
  const access = decideScanAccess(rows);
  if (!access.allowed || rows.length === 0) return access;

  // An AWS customer never runs on Votal's keys, so with no key of its own the
  // scan is stopped here and the buyer is asked to add one, instead of running
  // (and being billed) without AI analysis. A local model needs no key.
  const settings = await db.orgSettings.findUnique({
    where: { organizationId },
    select: { llmApiKey: true, llmProvider: true },
  });
  if (
    settings?.llmProvider !== "ollama" &&
    ownLlmKey(settings?.llmApiKey) === OWN_LLM_KEY_REQUIRED
  ) {
    return { allowed: false, reason: NO_AI_KEY_MESSAGE, status: 409 };
  }
  return access;
}
