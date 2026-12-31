import { getHcaptchaSiteKey } from "@/lib/hcaptcha";
import { awsMarketplaceEnabled } from "@/lib/aws-marketplace/config";
import { RegisterForm } from "./register-form";

// Read the captcha site key from runtime env on each request so it can be
// supplied via deployment variables without rebuilding the image.
export const dynamic = "force-dynamic";

export default async function RegisterPage({
  searchParams,
}: {
  searchParams: Promise<{ aws?: string }>;
}) {
  // ?aws=1 is where the AWS Marketplace sign-up address sends a new buyer.
  const fromAws = awsMarketplaceEnabled() && (await searchParams).aws === "1";
  return <RegisterForm captchaSiteKey={getHcaptchaSiteKey()} fromAws={fromAws} />;
}
