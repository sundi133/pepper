import { headers } from "next/headers";
import { agentDetectionTag } from "@/lib/agent-detection";

export default async function AuthLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  // Shield AI agent detection on login and register (src/lib/agent-detection.ts).
  // Off unless the hosted deployment sets the SHIELD_AGD_* variables.
  const tag = agentDetectionTag();
  const nonce = tag ? ((await headers()).get("x-nonce") ?? undefined) : undefined;

  return (
    <>
      {tag && (
        <script
          async
          src={tag.src}
          integrity={tag.integrity}
          crossOrigin="anonymous"
          data-site={tag.siteKey}
          data-collector={tag.collector}
          nonce={nonce}
        />
      )}
      {children}
    </>
  );
}
