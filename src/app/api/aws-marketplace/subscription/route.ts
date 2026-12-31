// What the signed-in user's organization should be shown about AWS Marketplace
// (specs/001-aws-marketplace-saas, requirements 7, 12 and 22): a subscription
// waiting to be linked, an ended one, and for administrators the lines scanned
// this month. A direct customer gets nothing to show.
import { NextRequest, NextResponse } from "next/server";
import { getActiveOrgId, requireAuth, requireRole } from "@/lib/auth-guard";
import { prisma } from "@/lib/prisma";
import { awsMarketplaceEnabled } from "@/lib/aws-marketplace/config";
import {
  PENDING_AWS_SUBSCRIPTION_COOKIE,
  verifyPendingSubscription,
} from "@/lib/aws-marketplace/pending-cookie";
import { subscriptionEndedMessage } from "@/lib/aws-marketplace/scan-access";
import { OWN_LLM_KEY_REQUIRED, ownLlmKey } from "@/lib/llm-gateway";

export async function GET(req: NextRequest) {
  if (!awsMarketplaceEnabled()) {
    return NextResponse.json({ error: "Not found" }, { status: 404 });
  }
  const auth = await requireAuth();
  if ("error" in auth) return auth.error;
  const organizationId = await getActiveOrgId(auth.session);
  if (!organizationId) return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  const isAdmin = !("error" in (await requireRole(organizationId, "ADMIN")));

  // The waiting subscription comes only from the signed cookie, and counts
  // only while nobody has linked it.
  const pendingId = verifyPendingSubscription(
    req.cookies.get(PENDING_AWS_SUBSCRIPTION_COOKIE)?.value,
  );
  const [waiting, subs] = await Promise.all([
    pendingId
      ? prisma.awsSubscription.findFirst({
          where: { id: pendingId, status: "pending", organizationId: null },
          select: { id: true },
        })
      : null,
    prisma.awsSubscription.findMany({
      where: { organizationId },
      select: { status: true },
    }),
  ]);

  const base = { pending: !!waiting, canLink: isAdmin };
  if (subs.length === 0) return NextResponse.json({ ...base, subscription: null });

  const active = subs.some((s) => s.status === "active");
  const now = new Date();
  const monthStart = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 1));
  const [usage, settings] = await Promise.all([
    // Billing figures are for administrators only.
    isAdmin
      ? prisma.awsUsageRecord.aggregate({
          _sum: { quantity: true },
          where: { subscription: { organizationId }, usedAt: { gte: monthStart } },
        })
      : null,
    prisma.orgSettings.findUnique({
      where: { organizationId },
      select: { requireOwnLlmKey: true, llmApiKey: true, llmProvider: true },
    }),
  ]);

  return NextResponse.json({
    ...base,
    subscription: {
      status: active ? "active" : "ended",
      ...(active ? {} : { message: subscriptionEndedMessage() }),
      ...(usage ? { linesThisMonth: usage._sum.quantity ?? 0 } : {}),
      // AI analysis runs only on the buyer's own key (a local model needs none).
      needsAiKey:
        active &&
        settings?.requireOwnLlmKey === true &&
        settings.llmProvider !== "ollama" &&
        ownLlmKey(settings.llmApiKey) === OWN_LLM_KEY_REQUIRED,
    },
  });
}
