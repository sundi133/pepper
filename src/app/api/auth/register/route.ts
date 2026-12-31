import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { logger } from "@/lib/logger";
import { ipFromHeaders, writeAuditLog } from "@/lib/audit-log";
import { isHcaptchaEnabled, verifyHcaptchaToken } from "@/lib/hcaptcha";
import {
  isPublicRegistrationEnabled,
  registerNewUser,
  RegisterUserError,
} from "@/lib/register-user";
import { linkFromCookie, type LinkResult } from "@/lib/aws-marketplace/link";
import {
  PENDING_AWS_SUBSCRIPTION_COOKIE,
  pendingSubscriptionClearCookie,
} from "@/lib/aws-marketplace/pending-cookie";

const registerSchema = z.object({
  email: z.string().trim().toLowerCase().email(),
  password: z.string().min(8, "Password must be at least 8 characters"),
  name: z.string().trim().max(100).optional(),
  organizationName: z
    .string()
    .trim()
    .min(2, "Organization name must be at least 2 characters")
    .max(100),
  captchaToken: z.string().optional(),
});

export async function POST(req: NextRequest) {
  if (!isPublicRegistrationEnabled()) {
    return NextResponse.json(
      {
        error:
          "Public registration is disabled. Ask an administrator to invite you.",
      },
      { status: 403 },
    );
  }

  try {
    const body = await req.json();
    const data = registerSchema.parse(body);

    if (isHcaptchaEnabled()) {
      const ok = await verifyHcaptchaToken(
        data.captchaToken,
        ipFromHeaders(req.headers),
      );
      if (!ok) {
        return NextResponse.json(
          { error: "Captcha verification failed. Please try again." },
          { status: 400 },
        );
      }
    }

    const { user, organization } = await registerNewUser(data);
    await writeAuditLog({
      organizationId: organization.id,
      userId: user.id,
      action: "user.created",
      resource: "user",
      resourceId: user.id,
      details: { email: user.email, method: "self_registration" },
      ipAddress: ipFromHeaders(req.headers),
    });

    // A buyer who arrived from AWS Marketplace carries their subscription in a
    // signed cookie: link it to the organization just created. Null for
    // everyone else. A failure here must not undo the sign-up; the cookie
    // stays, and the buyer is offered the link again after signing in.
    let aws: LinkResult | null = null;
    try {
      aws = await linkFromCookie(
        req.cookies.get(PENDING_AWS_SUBSCRIPTION_COOKIE)?.value,
        organization.id,
        user.email,
      );
      if (aws?.ok) {
        await writeAuditLog({
          organizationId: organization.id,
          userId: user.id,
          action: "settings.aws_subscription.linked",
          resource: "organization",
          resourceId: organization.id,
          ipAddress: ipFromHeaders(req.headers),
        });
      }
    } catch (error) {
      logger.error({ error }, "[aws-marketplace] link at sign-up failed");
    }

    const res = NextResponse.json(
      {
        user: {
          id: user.id,
          email: user.email,
          name: user.name,
        },
        organization: {
          id: organization.id,
          name: organization.name,
          slug: organization.slug,
        },
        ...(aws
          ? { awsSubscription: aws.ok ? { linked: true } : { linked: false, reason: aws.reason } }
          : {}),
      },
      { status: 201 },
    );
    if (aws?.ok) res.headers.append("set-cookie", pendingSubscriptionClearCookie());
    return res;
  } catch (error) {
    if (error instanceof z.ZodError) {
      return NextResponse.json(
        {
          error: error.issues[0]?.message || "Invalid input",
          details: error.issues,
        },
        { status: 400 },
      );
    }
    if (error instanceof RegisterUserError) {
      const status = error.code === "EMAIL_EXISTS" ? 409 : 403;
      return NextResponse.json({ error: error.message, code: error.code }, { status });
    }
    logger.error({ error }, "Registration failed");
    return NextResponse.json(
      { error: "Registration failed. Please try again." },
      { status: 500 },
    );
  }
}
