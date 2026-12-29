// Turns the token AWS Marketplace posts into a pending subscription row
// (specs/001-aws-marketplace-saas, requirements 3 to 5). The token is the only
// input trusted, and only after AWS resolves it.
import type { PrismaClient } from "@/generated/prisma/client";
import { prisma } from "@/lib/prisma";
import { logger } from "@/lib/logger";
import { awsMarketplaceRegion, awsProductCode } from "./config";

export type ResolvedCustomer = { awsAccountId: string; licenseArn: string; productCode: string };

export const REGISTER_REJECTED_MESSAGE =
  "AWS Marketplace did not accept this sign-up link. Start again from AWS Marketplace.";
export const REGISTER_WRONG_PRODUCT_MESSAGE =
  "This sign-up link is for a different product. Start again from the Votal SAST listing on AWS Marketplace.";

/** Asks AWS who the token belongs to. Throws when AWS rejects it or cannot be reached. */
export async function resolveMarketplaceToken(token: string): Promise<ResolvedCustomer> {
  const { MarketplaceMeteringClient, ResolveCustomerCommand } = await import(
    "@aws-sdk/client-marketplace-metering"
  );
  const client = new MarketplaceMeteringClient({ region: awsMarketplaceRegion() });
  const r = await client.send(new ResolveCustomerCommand({ RegistrationToken: token }));
  if (!r.CustomerAWSAccountId || !r.LicenseArn || !r.ProductCode) {
    throw new Error("AWS returned no account, license or product for this token");
  }
  return {
    awsAccountId: r.CustomerAWSAccountId,
    licenseArn: r.LicenseArn,
    productCode: r.ProductCode,
  };
}

export type RegisterResult =
  | { ok: true; subscriptionId: string; status: string; linked: boolean }
  | { ok: false; reason: string };

type Db = Pick<PrismaClient, "awsSubscription">;

/**
 * Resolves the token and makes sure one row exists for that subscription. A
 * second visit with the same subscription keeps the existing row and its
 * status, so a refresh cannot reset an active one.
 */
export async function registerPendingSubscription(
  token: string,
  resolve: (token: string) => Promise<ResolvedCustomer> = resolveMarketplaceToken,
  db: Db = prisma,
): Promise<RegisterResult> {
  const expected = awsProductCode();
  if (!expected) throw new Error("Missing AWS_MARKETPLACE_PRODUCT_CODE");

  let customer: ResolvedCustomer;
  try {
    customer = await resolve(token);
  } catch (e) {
    // The name only: an AWS error message can echo the token back.
    logger.warn({ error: (e as Error)?.name ?? "error" }, "[aws-marketplace] ResolveCustomer failed");
    return { ok: false, reason: REGISTER_REJECTED_MESSAGE };
  }
  if (customer.productCode !== expected) {
    return { ok: false, reason: REGISTER_WRONG_PRODUCT_MESSAGE };
  }
  if (!/^\d{12}$/.test(customer.awsAccountId)) {
    return { ok: false, reason: REGISTER_REJECTED_MESSAGE };
  }

  const row = await db.awsSubscription.upsert({
    where: { licenseArn: customer.licenseArn },
    create: {
      awsAccountId: customer.awsAccountId,
      licenseArn: customer.licenseArn,
      productCode: customer.productCode,
    },
    update: {},
    select: { id: true, status: true, organizationId: true },
  });
  return {
    ok: true,
    subscriptionId: row.id,
    status: row.status,
    linked: !!row.organizationId,
  };
}
