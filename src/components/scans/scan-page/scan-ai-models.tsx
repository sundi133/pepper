"use client";

import { Sparkles } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { scanModelsUsed } from "@/lib/scan-progress";
import type { ScanData } from "./types";

/**
 * AI models used for this scan, recorded per scanner at scan time. Persists
 * after completion and reflects the model that actually ran, not the org's
 * current LLM setting. Renders nothing for non-AI scans (nothing recorded).
 */
export function ScanAiModels({ scan }: { scan: ScanData }) {
  const models = scanModelsUsed(
    scan.scannerProgress as Record<string, unknown> | null,
  );
  if (!models) return null;
  return (
    <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
      <span className="inline-flex items-center gap-1 text-[11px] font-medium text-muted-foreground">
        <Sparkles className="h-3 w-3" aria-hidden />
        AI models
      </span>
      {Object.entries(models).map(([scanner, m]) => (
        <Badge
          key={scanner}
          variant="outline"
          className="gap-1.5 text-xs font-normal"
          title={m.provider ? `${scanner} · ${m.provider}` : scanner}
        >
          <span className="font-medium text-muted-foreground">
            {scanner}
          </span>
          <span className="text-foreground">
            {m.model}
          </span>
          {m.provider && (
            <span className="text-muted-foreground">
              ({m.provider})
            </span>
          )}
        </Badge>
      ))}
    </div>
  );
}
