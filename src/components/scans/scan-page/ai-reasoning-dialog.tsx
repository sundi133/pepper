"use client";

import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";

/** The scan's full AI reasoning trace, shown inline instead of only as a download. */
export function AiReasoningDialog({
  scanId,
  reasoningOpen,
  setReasoningOpen,
  reasoningLoading,
  reasoningError,
  reasoningText,
}: {
  scanId: string;
  reasoningOpen: boolean;
  setReasoningOpen: (open: boolean) => void;
  reasoningLoading: boolean;
  reasoningError: string;
  reasoningText: string;
}) {
  return (
    <Dialog open={reasoningOpen} onOpenChange={setReasoningOpen}>
      <DialogContent className="max-h-[85vh] overflow-y-auto sm:max-w-3xl">
        <DialogHeader>
          <DialogTitle>AI reasoning</DialogTitle>
        </DialogHeader>
        <p className="text-xs text-muted-foreground">
          How the AI scanners reached their findings — the full trace per scanner.
        </p>
        <div className="mt-2 rounded-md border border-border bg-chatcn-bg-subtle p-4">
          {reasoningLoading ? (
            <p className="text-sm text-muted-foreground">Loading…</p>
          ) : reasoningError ? (
            <p className="text-sm text-red-600">{reasoningError}</p>
          ) : (
            <pre className="whitespace-pre-wrap break-words font-mono text-xs leading-relaxed text-foreground">
              {reasoningText || "No reasoning trace was recorded for this scan."}
            </pre>
          )}
        </div>
        <DialogFooter>
          <Button
            variant="outline"
            size="sm"
            onClick={() =>
              window.open(`/api/scans/${scanId}/artifacts/ai-reasoning`, "_blank")
            }
          >
            Download .md
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
