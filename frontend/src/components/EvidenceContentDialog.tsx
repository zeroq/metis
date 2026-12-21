import { useEffect, useId, useRef } from "react";

import { useEvidenceContent } from "../hooks/useMetisQueries";
import { getErrorMessage } from "../lib/errors";
import type { EvidenceArtifact } from "../types/api";
import { Button } from "./ui/Button";
import { InlineAlert, LoadingState } from "./ui/StatePanels";

interface EvidenceContentDialogProps {
  slug: string;
  artifact: EvidenceArtifact;
  onClose: () => void;
}

const FOCUSABLE_SELECTOR =
  'button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])';

function formatContent(content: string): string {
  const trimmed = content.trim();
  if (!trimmed) {
    return "";
  }
  try {
    return JSON.stringify(JSON.parse(trimmed) as unknown, null, 2);
  } catch {
    // Not a single JSON value; try newline-delimited JSON records.
  }
  const lines = trimmed.split(/\r?\n/).filter((line) => line.trim());
  if (lines.length > 1) {
    try {
      const records = lines.map((line) => JSON.parse(line) as unknown);
      return JSON.stringify(records, null, 2);
    } catch {
      // Fall back to the original text below.
    }
  }
  return content;
}

export function EvidenceContentDialog({
  slug,
  artifact,
  onClose,
}: EvidenceContentDialogProps) {
  const titleId = useId();
  const descriptionId = useId();
  const dialogRef = useRef<HTMLDivElement>(null);
  const contentQuery = useEvidenceContent(slug, artifact.id);

  useEffect(() => {
    function handleKeyDown(event: KeyboardEvent) {
      if (event.key === "Escape") {
        onClose();
        return;
      }
      if (event.key !== "Tab") {
        return;
      }
      const dialog = dialogRef.current;
      if (!dialog) {
        return;
      }
      const focusable = Array.from(
        dialog.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR),
      ).filter((element) => !element.hasAttribute("disabled"));
      if (focusable.length === 0) {
        return;
      }
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      const active = document.activeElement;
      if (event.shiftKey && active === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && active === last) {
        event.preventDefault();
        first.focus();
      }
    }
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [onClose]);

  const formattedContent =
    contentQuery.data === undefined ? "" : formatContent(contentQuery.data);
  const isJson =
    formattedContent !== "" && formattedContent !== contentQuery.data;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4"
      role="presentation"
    >
      <div
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={descriptionId}
        className="flex max-h-[85vh] w-full max-w-3xl flex-col rounded-lg border border-slate-200 bg-white shadow-xl"
      >
        <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-200 p-5">
          <div>
            <h2 id={titleId} className="text-lg font-semibold text-slate-900">
              Evidence content
            </h2>
            <p id={descriptionId} className="mt-1 text-sm text-slate-600">
              {artifact.artifact_type} · {artifact.media_type}
              {isJson ? " · pretty-printed JSON" : ""}
            </p>
          </div>
          <Button variant="secondary" onClick={onClose} autoFocus>
            Close
          </Button>
        </div>
        <div className="overflow-auto p-5">
          {contentQuery.isLoading && (
            <LoadingState label="Loading evidence content…" />
          )}
          {contentQuery.isError && (
            <InlineAlert message={getErrorMessage(contentQuery.error)} />
          )}
          {contentQuery.data !== undefined && formattedContent === "" && (
            <p className="text-sm text-slate-600">
              This evidence artifact is empty.
            </p>
          )}
          {formattedContent !== "" && (
            <pre
              aria-label="Evidence content body"
              className="max-h-[60vh] overflow-auto rounded-md bg-slate-950 p-4 text-xs leading-relaxed text-slate-100"
            >
              {formattedContent}
            </pre>
          )}
        </div>
      </div>
    </div>
  );
}
