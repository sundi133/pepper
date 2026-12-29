// "May this organization start a scan?" (specs/001-aws-marketplace-saas,
// requirements 2, 11 and 12). Every path that creates a scan asks here, before
// it cancels a running scan or creates a row.
import type { PrismaClient } from "@/generated/prisma/client";
import { prisma } from "@/lib/prisma";
import { awsListingUrl, awsMarketplaceEnabled } from "./config";

export type ScanAccess = { allowed: true } | { allowed: false; reason: string };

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
  return { allowed: false, reason: subscriptionEndedMessage() };
}

type Db = Pick<PrismaClient, "awsSubscription">;

export async function scanAccess(organizationId: string, db: Db = prisma): Promise<ScanAccess> {
  // Switched off: no AWS customers here, and the table may not exist.
  if (!awsMarketplaceEnabled()) return ALLOWED;
  const rows = await db.awsSubscription.findMany({
    where: { organizationId },
    select: { status: true },
  });
  return decideScanAccess(rows);
}
