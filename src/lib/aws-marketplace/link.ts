// Links the AWS subscription a buyer arrived with to their organization
// (specs/001-aws-marketplace-saas, requirements 7 to 10 and 13). The caller has
// already checked that the user is an administrator of the organization, and
// took the subscription id from the signed cookie, never from the request.
import type { PrismaClient } from "@/generated/prisma/client";
import { prisma } from "@/lib/prisma";
import { isInstanceLlmKey } from "@/lib/llm-gateway";
import { awsMarketplaceEnabled } from "./config";
import { verifyPendingSubscription } from "./pending-cookie";

export type LinkResult = { ok: true } | { ok: false; status: number; reason: string };

export const LINK_GONE_MESSAGE = "That AWS Marketplace subscription no longer exists.";
export const LINK_TAKEN_MESSAGE =
  "This AWS Marketplace subscription is already linked to another organization.";
export const LINK_ENDED_MESSAGE =
  "This AWS Marketplace subscription has ended. Subscribe again in AWS Marketplace.";

/**
 * Links the subscription named by the buyer's signed cookie. Null when the
 * switch is off or the browser carries no valid cookie, so the caller changes
 * nothing for everyone who did not arrive from AWS.
 */
export async function linkFromCookie(
  cookieValue: string | undefined,
  organizationId: string,
  email?: string | null,
): Promise<LinkResult | null> {
  if (!awsMarketplaceEnabled()) return null;
  const subscriptionId = verifyPendingSubscription(cookieValue);
  if (!subscriptionId) return null;
  return linkSubscription({ subscriptionId, organizationId, email });
}

type Tx = Pick<PrismaClient, "awsSubscription" | "orgSettings">;
type Db = { $transaction: <T>(fn: (tx: Tx) => Promise<T>) => Promise<T> };

/**
 * Makes an unlinked, pending subscription active for one organization. In the
 * same transaction the organization is marked as using only its own AI key,
 * and a saved key that is really the instance's is removed, so the buyer is
 * asked for theirs. Either all of it happens or none of it.
 */
export async function linkSubscription(
  p: { subscriptionId: string; organizationId: string; email?: string | null },
  db: Db = prisma as unknown as Db,
): Promise<LinkResult> {
  return db.$transaction(async (tx): Promise<LinkResult> => {
    const row = await tx.awsSubscription.findUnique({
      where: { id: p.subscriptionId },
      select: { organizationId: true, status: true },
    });
    if (!row) return { ok: false, status: 404, reason: LINK_GONE_MESSAGE };
    if (row.organizationId === p.organizationId) return { ok: true };
    if (row.organizationId) return { ok: false, status: 409, reason: LINK_TAKEN_MESSAGE };
    if (row.status !== "pending") return { ok: false, status: 409, reason: LINK_ENDED_MESSAGE };

    // The filters repeat the checks above so two links at once cannot both win.
    const linked = await tx.awsSubscription.updateMany({
      where: { id: p.subscriptionId, organizationId: null, status: "pending" },
      data: {
        organizationId: p.organizationId,
        status: "active",
        linkedAt: new Date(),
        ...(p.email ? { contactEmail: p.email } : {}),
      },
    });
    if (linked.count !== 1) return { ok: false, status: 409, reason: LINK_TAKEN_MESSAGE };

    const settings = await tx.orgSettings.findUnique({
      where: { organizationId: p.organizationId },
      select: { llmApiKey: true },
    });
    const dropKey = isInstanceLlmKey(settings?.llmApiKey) ? { llmApiKey: null } : {};
    await tx.orgSettings.upsert({
      where: { organizationId: p.organizationId },
      create: { organizationId: p.organizationId, requireOwnLlmKey: true },
      update: { requireOwnLlmKey: true, ...dropKey },
    });
    return { ok: true };
  });
}
