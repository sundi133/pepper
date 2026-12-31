// The cookie that carries a buyer's pending AWS subscription from the AWS
// sign-up route to the code that links it (specs/001-aws-marketplace-saas,
// requirement 6). Signed with HMAC so the browser cannot swap in another
// subscription's id.
import { createHmac, timingSafeEqual } from "node:crypto";

export const PENDING_AWS_SUBSCRIPTION_COOKIE = "pepper_aws_pending";
// Long enough to sign up after the weekend. Past that the buyer reopens the
// product in AWS Marketplace, which sends them through the sign-up route again.
export const PENDING_AWS_SUBSCRIPTION_MAX_AGE_S = 7 * 24 * 60 * 60;

function sign(body: string) {
  // The app's server-only secret. The prefix keeps this apart from anything
  // else signed with it.
  const secret = process.env.NEXTAUTH_SECRET?.trim();
  if (!secret) throw new Error("Missing signing secret (NEXTAUTH_SECRET)");
  return createHmac("sha256", secret).update(`aws-pending:${body}`).digest("base64url");
}

export function signPendingSubscription(subscriptionId: string, now = Date.now()) {
  const body = Buffer.from(
    JSON.stringify({ sid: subscriptionId, exp: now + PENDING_AWS_SUBSCRIPTION_MAX_AGE_S * 1000 }),
  ).toString("base64url");
  return `${body}.${sign(body)}`;
}

/** The subscription id, or null when the cookie is missing, altered or expired. */
export function verifyPendingSubscription(
  value: string | undefined | null,
  now = Date.now(),
): string | null {
  const [body, sig] = (value ?? "").split(".");
  if (!body || !sig) return null;
  const a = Buffer.from(sig);
  const b = Buffer.from(sign(body));
  if (a.length !== b.length || !timingSafeEqual(a, b)) return null;
  try {
    const json = JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
    if (typeof json?.sid !== "string" || typeof json?.exp !== "number") return null;
    return now > json.exp ? null : json.sid;
  } catch {
    return null;
  }
}

/** The Set-Cookie value that stores the pending subscription. */
export function pendingSubscriptionSetCookie(subscriptionId: string) {
  // Secure everywhere but local development, where the app is served over http.
  const secure = process.env.NODE_ENV === "production" ? "; Secure" : "";
  return (
    `${PENDING_AWS_SUBSCRIPTION_COOKIE}=${signPendingSubscription(subscriptionId)}; ` +
    `Path=/; Max-Age=${PENDING_AWS_SUBSCRIPTION_MAX_AGE_S}; HttpOnly; SameSite=Lax${secure}`
  );
}

/** The Set-Cookie value that removes it. */
export const pendingSubscriptionClearCookie = () =>
  `${PENDING_AWS_SUBSCRIPTION_COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax`;
