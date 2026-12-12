import type { Metadata } from "next";
import { redirect } from "next/navigation";
import { LandingPage } from "@/components/landing/landing-page";
import { getSession } from "@/lib/auth-guard";
import { isPublicRegistrationEnabled } from "@/lib/register-user";

export const metadata: Metadata = {
  title: "Pepper — AI-native code security that shows its work",
  description:
    "Pepper scans code, dependencies, secrets, infrastructure and compiled apps, verifies every finding with AI, and opens the fix. Runs on your infrastructure, with your models.",
};

export default async function Home() {
  // Signed-in users go straight to the app, exactly as before; the session check
  // is the same one the dashboard layout uses.
  const session = await getSession();
  if (session?.user?.id) {
    redirect("/dashboard");
  }

  return <LandingPage registrationOpen={isPublicRegistrationEnabled()} />;
}
