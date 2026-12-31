// Where AWS Marketplace sends a buyer's browser after they subscribe
// (specs/001-aws-marketplace-saas, requirements 3 to 6). AWS posts a form with
// one field, `x-amzn-marketplace-token`. Nothing else in it is trusted.
import { logger } from "@/lib/logger";
import { awsMarketplaceEnabled } from "@/lib/aws-marketplace/config";
import { registerPendingSubscription } from "@/lib/aws-marketplace/register";
import { pendingSubscriptionSetCookie } from "@/lib/aws-marketplace/pending-cookie";

const text = (body: string, status: number) =>
  new Response(body, { status, headers: { "content-type": "text/plain; charset=utf-8" } });

// 303 so the browser follows with a GET instead of posting the token again.
const seeOther = (location: string, cookie?: string) =>
  new Response(null, {
    status: 303,
    headers: { location, ...(cookie ? { "set-cookie": cookie } : {}) },
  });

export async function POST(req: Request) {
  // Off unless switched on, so the address does not exist on other installs.
  if (!awsMarketplaceEnabled()) return text("Not found", 404);

  const form = await req.formData().catch(() => null);
  const token = form?.get("x-amzn-marketplace-token");
  if (typeof token !== "string" || !token.trim()) {
    return text("Missing AWS Marketplace token. Start again from AWS Marketplace.", 400);
  }

  let result: Awaited<ReturnType<typeof registerPendingSubscription>>;
  try {
    result = await registerPendingSubscription(token.trim());
  } catch (error) {
    logger.error({ error }, "[aws-marketplace] sign-up failed");
    return text("Sign-up is not available right now. Please try again in a few minutes.", 500);
  }
  if (!result.ok) return text(result.reason, 400);

  if (result.status === "ended") {
    return text(
      "This AWS Marketplace subscription has ended. Subscribe again in AWS Marketplace.",
      409,
    );
  }
  const signedIn = /next-auth\.session-token/.test(req.headers.get("cookie") ?? "");
  // Already set up: nothing to carry, the buyer only needs to sign in.
  if (result.linked) return seeOther(signedIn ? "/dashboard" : "/login");

  // The signed cookie carries the subscription to the code that links it after
  // the buyer registers or signs in. The page itself never sees it.
  return seeOther(
    signedIn ? "/dashboard?aws=1" : "/register?aws=1",
    pendingSubscriptionSetCookie(result.subscriptionId),
  );
}
