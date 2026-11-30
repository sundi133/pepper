import type { Metadata } from "next";
import { headers } from "next/headers";
import localFont from "next/font/local";
import "./globals.css";
import { Providers } from "./providers";
import { Toaster } from "@/components/ui/sonner";

// Self-hosted (src/app/fonts, OFL-1.1, from @fontsource-variable): the build no
// longer fetches Google Fonts, whose responses vary by region and broke the
// Railway image build. Latin variable fonts cover every weight the app uses.
const interSans = localFont({
  src: "./fonts/InterVariable-latin.woff2",
  variable: "--font-geist-sans",
  weight: "100 900",
  display: "swap",
});

const jetbrainsMono = localFont({
  src: "./fonts/JetBrainsMonoVariable-latin.woff2",
  variable: "--font-geist-mono",
  weight: "100 800",
  display: "swap",
});

export const metadata: Metadata = {
  title: "Pepper - Static Code Analyzer",
  description: "On-Prem LLM-Assisted Static Code Analysis Platform",
};

export default async function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  // Nonce minted by middleware; forwarded to next-themes so its pre-hydration
  // inline script is allowed by the nonce-based CSP (VA-02).
  const nonce = (await headers()).get("x-nonce") ?? undefined;

  return (
    <html lang="en" suppressHydrationWarning>
      <body
        className={`${interSans.variable} ${jetbrainsMono.variable} antialiased`}
      >
        <Providers nonce={nonce}>
          {children}
          <Toaster />
        </Providers>
      </body>
    </html>
  );
}
