"use client";

// What an organization is shown about AWS Marketplace: a subscription waiting
// to be linked, a missing AI key, an ended subscription, and on the dashboard
// the lines scanned this month. Shows nothing for a direct customer. The
// dashboard layout renders this only when the AWS Marketplace switch is on.
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useState } from "react";
import useSWR from "swr";
import { Button } from "@/components/ui/button";

type Info = {
  pending: boolean;
  canLink: boolean;
  subscription: {
    status: "active" | "ended";
    message?: string;
    linesThisMonth?: number;
    needsAiKey: boolean;
  } | null;
};

const fetcher = async (url: string): Promise<Info | null> => {
  const res = await fetch(url);
  return res.ok ? res.json() : null;
};

const box = "mb-4 rounded-lg border bg-card px-4 py-3 text-sm";

export function AwsMarketplaceNotice() {
  const { data, mutate } = useSWR("/api/aws-marketplace/subscription", fetcher);
  const onDashboard = usePathname() === "/dashboard";
  const router = useRouter();
  const [linking, setLinking] = useState(false);
  const [error, setError] = useState("");

  if (!data) return null;
  const sub = data.subscription;

  async function link() {
    setLinking(true);
    setError("");
    try {
      const res = await fetch("/api/aws-marketplace/link", { method: "POST" });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(typeof body.error === "string" ? body.error : "Could not link the subscription.");
        return;
      }
      await mutate();
      router.refresh();
    } catch {
      setError("Could not link the subscription. Try again.");
    } finally {
      setLinking(false);
    }
  }

  return (
    <>
      {data.pending && (
        <div className={box} role="status">
          <p className="font-medium">Your AWS Marketplace subscription is not linked yet</p>
          <p className="mt-1 text-muted-foreground">
            Link it to this organization so its scans are billed through AWS.
            {!data.canLink && " Only an administrator of this organization can do that."}
          </p>
          {data.canLink && (
            <Button className="mt-3" size="sm" onClick={link} disabled={linking}>
              {linking ? "Linking…" : "Link to this organization"}
            </Button>
          )}
          {error && (
            <p className="mt-2 text-destructive" role="alert">
              {error}
            </p>
          )}
        </div>
      )}

      {sub?.status === "ended" && (
        <div className={box} role="status">
          <p className="font-medium">AWS Marketplace subscription ended</p>
          <p className="mt-1 text-muted-foreground">{sub.message}</p>
        </div>
      )}

      {sub?.needsAiKey && (
        <div className={box} role="status">
          <p className="font-medium">Add your AI key to turn on AI analysis</p>
          <p className="mt-1 text-muted-foreground">
            Organizations billed through AWS Marketplace use their own AI provider key. Until one
            is added, scans run without AI analysis.{" "}
            <Link href="/settings/llm" className="underline underline-offset-4">
              Open LLM Config
            </Link>
          </p>
        </div>
      )}

      {onDashboard && sub?.status === "active" && sub.linesThisMonth !== undefined && (
        <div className={box}>
          <span className="font-medium">Billed through AWS Marketplace</span>
          <span className="text-muted-foreground">
            {" · "}Active{" · "}
            {sub.linesThisMonth.toLocaleString("en-US")} lines scanned this month
          </span>
        </div>
      )}
    </>
  );
}
