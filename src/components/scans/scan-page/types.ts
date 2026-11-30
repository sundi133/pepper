import type { useScanPolling } from "@/hooks/use-scan-polling";

/** The scan record as the page receives it (SWR data, untyped like the page). */
export type ScanData = NonNullable<ReturnType<typeof useScanPolling>["scan"]>;

export type Finding = {
  id: string;
  scanner: string;
  severity: string;
  title: string;
  description: string;
  status?: string;
  filePath?: string;
  startLine?: number;
  endLine?: number;
  snippet?: string;
  ruleId?: string;
  cweId?: string;
  cveId?: string;
  confidence?: number;
  riskScore?: number | null;
  isNew?: boolean | null;
  metadata?: Record<string, unknown>;
};
