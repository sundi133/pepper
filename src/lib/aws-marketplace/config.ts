// Settings for the AWS Marketplace listing (specs/001-aws-marketplace-saas).
// Read on each call, so a test can set them and a restart is all a change needs.

/** The switch for everything AWS Marketplace. Off: no table is read and AWS is never called. */
export const awsMarketplaceEnabled = () => process.env.AWS_MARKETPLACE_ENABLED === "true";

/** Where AWS is called. */
export const awsMarketplaceRegion = () => process.env.AWS_MARKETPLACE_REGION?.trim() || "us-east-1";

/**
 * What every AWS client here is built with. The keys have their own names on
 * purpose: under the standard AWS names they would also be picked up by other
 * code on the same server, such as the container scanner's registry login.
 * With neither set, AWS's usual lookup applies (for example a server role).
 */
export const awsClientConfig = () => {
  const accessKeyId = process.env.AWS_MARKETPLACE_ACCESS_KEY_ID?.trim();
  const secretAccessKey = process.env.AWS_MARKETPLACE_SECRET_ACCESS_KEY?.trim();
  return {
    region: awsMarketplaceRegion(),
    ...(accessKeyId && secretAccessKey ? { credentials: { accessKeyId, secretAccessKey } } : {}),
  };
};

/** Our listing's product code. A token or event for any other product is refused. */
export const awsProductCode = () => process.env.AWS_MARKETPLACE_PRODUCT_CODE?.trim() || null;

/** The listing's public page, for "subscribe again" links. Null until it is set. */
export const awsListingUrl = () => process.env.AWS_MARKETPLACE_LISTING_URL?.trim() || null;

/** The usage unit's API name on the listing. */
export const awsUsageDimension = () =>
  process.env.AWS_MARKETPLACE_DIMENSION?.trim() || "thousand_lines_scanned";

/** How many lines of code make one unit of the listing. */
export const awsLinesPerUnit = () => {
  const n = Number(process.env.AWS_MARKETPLACE_LINES_PER_UNIT);
  return Number.isInteger(n) && n > 0 ? n : 1000;
};

/** The SQS queue that receives the listing's subscription events. Null: none is read. */
export const awsEventsQueueUrl = () => process.env.AWS_MARKETPLACE_EVENTS_QUEUE_URL?.trim() || null;

/** Where AWS posts the buyer after they subscribe. Also named in src/middleware.ts. */
export const AWS_REGISTER_PATH = "/api/aws-marketplace/register";
