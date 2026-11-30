"use client";

import {
  Check,
  ChevronDown,
  Download,
  FileDown,
  FileSignature,
  FileText,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuCheckboxItem,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { reasoningTails } from "@/lib/scan-progress";
import type { ScanData } from "./types";

/** PDF-by-section export, SBOM/VEX/signature downloads, and the AI reasoning entry. */
export function ScanExportMenu({
  scan,
  scanId,
  exportSections,
  exportableSections,
  toggleExportSection,
  openPdfExport,
  artifactTypes,
  verifying,
  verifySignatures,
  openReasoning,
}: {
  scan: ScanData;
  scanId: string;
  exportSections: string[];
  exportableSections: Array<{ id: string; title: string; total: number }>;
  toggleExportSection: (id: string, checked: boolean) => void;
  openPdfExport: (sections: string[]) => void;
  artifactTypes: string[];
  verifying: boolean;
  verifySignatures: () => Promise<void>;
  openReasoning: () => void;
}) {
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button
          variant="ghost"
          className="h-8 gap-1 px-2 text-xs text-muted-foreground hover:text-foreground"
        >
          <FileDown className="h-3.5 w-3.5" />
          Export
          <ChevronDown className="h-3 w-3" />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent
        align="end"
        className="min-w-[16rem] max-h-[26rem] overflow-y-auto"
      >
        <DropdownMenuLabel>PDF by section</DropdownMenuLabel>
        <DropdownMenuItem
          className="cursor-pointer"
          onClick={() => openPdfExport([])}
        >
          <FileDown className="mr-2 h-4 w-4" aria-hidden />
          All sections
          {exportSections.length === 0 ? (
            <Check className="ml-auto h-4 w-4" aria-hidden />
          ) : null}
        </DropdownMenuItem>
        {exportableSections.map((section) => (
          <DropdownMenuCheckboxItem
            key={section.id}
            checked={exportSections.includes(section.id)}
            onCheckedChange={(checked) =>
              toggleExportSection(section.id, checked)
            }
            onSelect={(event) => event.preventDefault()}
            className="cursor-pointer text-xs"
          >
            {section.title}
            <span className="ml-auto text-muted-foreground text-xs">
              {section.total}
            </span>
          </DropdownMenuCheckboxItem>
        ))}
        <DropdownMenuItem
          className="cursor-pointer text-foreground"
          disabled={exportSections.length === 0}
          onClick={() => openPdfExport(exportSections)}
        >
          <Download className="mr-2 h-4 w-4" aria-hidden />
          Export selected sections
        </DropdownMenuItem>
        {scan.status === "COMPLETED" && (
          <>
            <DropdownMenuSeparator />
            <DropdownMenuLabel>Software bill of materials</DropdownMenuLabel>
            <DropdownMenuItem
              className="cursor-pointer"
              onClick={() =>
                window.open(`/api/scans/${scanId}/artifacts/cyclonedx`, "_blank")
              }
            >
              <FileText className="mr-2 h-4 w-4" aria-hidden />
              SBOM (CycloneDX)
            </DropdownMenuItem>
            <DropdownMenuItem
              className="cursor-pointer"
              onClick={() =>
                window.open(`/api/scans/${scanId}/artifacts/spdx`, "_blank")
              }
            >
              <FileText className="mr-2 h-4 w-4" aria-hidden />
              SBOM (SPDX)
            </DropdownMenuItem>
            {artifactTypes.includes("VEX_OPENVEX") && (
              <DropdownMenuItem
                className="cursor-pointer"
                onClick={() =>
                  window.open(`/api/scans/${scanId}/artifacts/openvex`, "_blank")
                }
              >
                <FileText className="mr-2 h-4 w-4" aria-hidden />
                VEX (OpenVEX)
              </DropdownMenuItem>
            )}
            {artifactTypes.includes("VEX_CYCLONEDX") && (
              <DropdownMenuItem
                className="cursor-pointer"
                onClick={() =>
                  window.open(`/api/scans/${scanId}/artifacts/cyclonedx-vex`, "_blank")
                }
              >
                <FileText className="mr-2 h-4 w-4" aria-hidden />
                VEX (CycloneDX)
              </DropdownMenuItem>
            )}
            {artifactTypes.includes("SIGNATURE") && (
              <>
                <DropdownMenuSeparator />
                <DropdownMenuLabel>Signatures</DropdownMenuLabel>
                <DropdownMenuItem
                  className="cursor-pointer"
                  onClick={() =>
                    window.open(`/api/scans/${scanId}/artifacts/signature`, "_blank")
                  }
                >
                  <FileSignature className="mr-2 h-4 w-4" aria-hidden />
                  Signature file
                </DropdownMenuItem>
                <DropdownMenuItem
                  className="cursor-pointer"
                  disabled={verifying}
                  onClick={() => void verifySignatures()}
                >
                  <ShieldCheck className="mr-2 h-4 w-4" aria-hidden />
                  {verifying ? "Verifying…" : "Verify signatures"}
                </DropdownMenuItem>
              </>
            )}
            {/* The full AI reasoning trace, when an AI scanner produced
                one (the live tails persist under __reasoning__). */}
            {reasoningTails(
              scan.scannerProgress as Record<string, unknown> | null,
            ) && (
              <>
                <DropdownMenuSeparator />
                <DropdownMenuItem
                  className="cursor-pointer"
                  onClick={openReasoning}
                >
                  <Sparkles className="mr-2 h-4 w-4" aria-hidden />
                  View AI reasoning
                </DropdownMenuItem>
              </>
            )}
          </>
        )}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}
