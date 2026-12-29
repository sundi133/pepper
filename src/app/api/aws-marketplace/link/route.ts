// Links the AWS subscription a signed-in buyer arrived with to the
// organization they are working in (specs/001-aws-marketplace-saas,
// requirements 7 and 9). The subscription comes only from the signed cookie.
import { NextRequest, NextResponse } from "next/server";
import { getActiveOrgId, requireAuth, requireRole } from "@/lib/auth-guard";
import { writeAuditLog, ipFromHeaders } from "@/lib/audit-log";
import { awsMarketplaceEnabled } from "@/lib/aws-marketplace/config";
import { linkFromCookie } from "@/lib/aws-marketplace/link";
import {
  PENDING_AWS_SUBSCRIPTION_COOKIE,
  pendingSubscriptionClearCookie,
} from "@/lib/aws-marketplace/pending-cookie";

export async function POST(req: NextRequest) {
  if (!awsMarketplaceEnabled()) {
    return NextResponse.json({ error: "Not found" }, { status: 404 });
  }
  const auth = await requireAuth();
  if ("error" in auth) return auth.error;

  const organizationId = await getActiveOrgId(auth.session);
  if (!organizationId) return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  // Linking decides who is billed, so only an administrator may do it.
  const role = await requireRole(organizationId, "ADMIN");
  if ("error" in role) {
    return NextResponse.json(
      { error: "Only an administrator can link an AWS Marketplace subscription." },
      { status: 403 },
    );
  }

  const result = await linkFromCookie(
    req.cookies.get(PENDING_AWS_SUBSCRIPTION_COOKIE)?.value,
    organizationId,
    auth.session.user.email,
  );
  if (!result) {
    return NextResponse.json(
      {
        error:
          "No AWS Marketplace subscription is waiting to be linked in this browser. Open Votal SAST under your subscriptions in AWS Marketplace and choose Set up your account.",
      },
      { status: 400 },
    );
  }
  if (!result.ok) {
    return NextResponse.json({ error: result.reason }, { status: result.status });
  }

  await writeAuditLog({
    organizationId,
    userId: auth.session.user.id,
    action: "settings.aws_subscription.linked",
    resource: "organization",
    resourceId: organizationId,
    ipAddress: ipFromHeaders(req.headers),
  });

  const res = NextResponse.json({ linked: true, organizationId });
  res.headers.append("set-cookie", pendingSubscriptionClearCookie());
  return res;
}
