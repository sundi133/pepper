-- AWS Marketplace (specs/001-aws-marketplace-saas): subscriptions, usage to
-- report for billing, and the "own AI key only" mark on an organization.
--
-- Everything is additive. Idempotent: safe to run by hand in a SQL editor and
-- again by `prisma migrate deploy`, in either order.

CREATE TABLE IF NOT EXISTS "AwsSubscription" (
  "id" TEXT NOT NULL,
  "awsAccountId" TEXT NOT NULL,
  "licenseArn" TEXT NOT NULL,
  "productCode" TEXT,
  "organizationId" TEXT,
  "status" TEXT NOT NULL DEFAULT 'pending',
  "contactEmail" TEXT,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "linkedAt" TIMESTAMP(3),
  "endedAt" TIMESTAMP(3),
  CONSTRAINT "AwsSubscription_pkey" PRIMARY KEY ("id")
);

CREATE TABLE IF NOT EXISTS "AwsUsageRecord" (
  "id" TEXT NOT NULL,
  "subscriptionId" TEXT NOT NULL,
  "dimension" TEXT NOT NULL,
  "quantity" INTEGER NOT NULL,
  "usedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "sourceRef" TEXT,
  "outcome" TEXT,
  "reportedAt" TIMESTAMP(3),
  CONSTRAINT "AwsUsageRecord_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX IF NOT EXISTS "AwsSubscription_licenseArn_key" ON "AwsSubscription"("licenseArn");
CREATE INDEX IF NOT EXISTS "AwsSubscription_organizationId_idx" ON "AwsSubscription"("organizationId");
CREATE UNIQUE INDEX IF NOT EXISTS "AwsUsageRecord_sourceRef_key" ON "AwsUsageRecord"("sourceRef");
CREATE INDEX IF NOT EXISTS "AwsUsageRecord_outcome_usedAt_idx" ON "AwsUsageRecord"("outcome", "usedAt");

DO $$ BEGIN
  ALTER TABLE "AwsSubscription" ADD CONSTRAINT "AwsSubscription_organizationId_fkey"
    FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE SET NULL ON UPDATE CASCADE;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$ BEGIN
  ALTER TABLE "AwsUsageRecord" ADD CONSTRAINT "AwsUsageRecord_subscriptionId_fkey"
    FOREIGN KEY ("subscriptionId") REFERENCES "AwsSubscription"("id") ON DELETE CASCADE ON UPDATE CASCADE;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

ALTER TABLE "OrgSettings" ADD COLUMN IF NOT EXISTS "requireOwnLlmKey" BOOLEAN NOT NULL DEFAULT false;

-- Database-level checks, as on the DAST tables. Prisma does not manage CHECK
-- constraints, so they live only here. Safe to run twice.
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'AwsSubscription_awsAccountId_check') THEN
    ALTER TABLE "AwsSubscription" ADD CONSTRAINT "AwsSubscription_awsAccountId_check"
      CHECK ("awsAccountId" ~ '^[0-9]{12}$');
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'AwsSubscription_status_check') THEN
    ALTER TABLE "AwsSubscription" ADD CONSTRAINT "AwsSubscription_status_check"
      CHECK ("status" IN ('pending', 'active', 'ended'));
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'AwsUsageRecord_quantity_check') THEN
    ALTER TABLE "AwsUsageRecord" ADD CONSTRAINT "AwsUsageRecord_quantity_check"
      CHECK ("quantity" > 0);
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'AwsUsageRecord_outcome_check') THEN
    ALTER TABLE "AwsUsageRecord" ADD CONSTRAINT "AwsUsageRecord_outcome_check"
      CHECK ("outcome" IN ('reported', 'not-subscribed', 'expired', 'too-small'));
  END IF;
END $$;

-- As on the DAST tables: only the server reads or writes these. The hosted
-- database is Supabase, whose Data API serves the public schema; with row
-- level security on and no policy, that API can neither read nor write them.
-- The app connects as the tables' owner, which row level security does not
-- restrict. Harmless on plain Postgres. Safe to run twice.
ALTER TABLE "AwsSubscription" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "AwsUsageRecord" ENABLE ROW LEVEL SECURITY;
