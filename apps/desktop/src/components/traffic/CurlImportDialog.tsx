import { useEffect, useId, useRef, useState } from "react";
import { type CurlImport, parseCurl } from "../../lib/curlImport";
import type { RawRequest } from "../../lib/rawHttp";
import { CloseIcon } from "../PentaIcons";
import { RuneCallout } from "../RunePrimitives";

interface CurlImportDialogProps {
  open: boolean;
  onClose: () => void;
  onImport: (request: RawRequest) => void;
}

/** Paste a curl command, preview what it parses to, and hand the request to Repeater. */
export function CurlImportDialog({ open, onClose, onImport }: CurlImportDialogProps) {
  const titleId = useId();
  const [command, setCommand] = useState("");
  const textareaRef = useRef<HTMLTextAreaElement | null>(null);

  useEffect(() => {
    if (!open) return;
    setCommand("");
    const rafId = requestAnimationFrame(() => textareaRef.current?.focus());
    return () => cancelAnimationFrame(rafId);
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown, true);
    return () => window.removeEventListener("keydown", onKeyDown, true);
  }, [open, onClose]);

  if (!open) return null;

  let parsed: CurlImport | null = null;
  let error: string | null = null;
  if (command.trim()) {
    try {
      parsed = parseCurl(command);
    } catch (e) {
      error = e instanceof Error ? e.message : String(e);
    }
  }
  const submit = () => {
    if (parsed) onImport(parsed.request);
  };

  return (
    <div
      className="wb-modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby={titleId}
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="wb-modal" style={{ width: "min(720px, 100%)", maxHeight: "82vh" }}>
        <div className="rune-dialog-head">
          <h2 id={titleId} style={{ fontSize: "var(--text-md)", fontWeight: 600, margin: 0 }}>
            New Repeater tab from cURL
          </h2>
          <button
            type="button"
            className="wb-term-icon-btn"
            aria-label="Close cURL import"
            onClick={onClose}
          >
            <CloseIcon size={14} />
          </button>
        </div>
        <div
          style={{
            display: "flex",
            flexDirection: "column",
            gap: "var(--space-sm)",
            padding: "var(--space-md)",
            overflow: "auto",
          }}
        >
          <textarea
            ref={textareaRef}
            aria-label="cURL command"
            className="mono"
            rows={10}
            spellCheck={false}
            placeholder={
              "curl 'https://example.com/api' -H 'Accept: application/json' --data-raw '…'"
            }
            value={command}
            onChange={(e) => setCommand(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) {
                e.preventDefault();
                submit();
              }
            }}
            style={{ width: "100%", resize: "vertical", fontSize: "var(--text-xs)" }}
          />
          {error && <RuneCallout tone="danger" title="Cannot import" description={error} />}
          {parsed && parsed.warnings.length > 0 && (
            <RuneCallout
              tone="warn"
              title="Imported with warnings"
              description={
                <ul style={{ margin: 0, paddingLeft: "var(--space-md)" }}>
                  {parsed.warnings.map((w) => (
                    <li key={w}>{w}</li>
                  ))}
                </ul>
              }
            />
          )}
          {parsed && (
            <div className="mono" style={{ fontSize: "var(--text-xs)", wordBreak: "break-all" }}>
              {parsed.request.method} {parsed.request.url} ·{" "}
              {Object.keys(parsed.request.headers).length} headers
              {parsed.request.body ? ` · ${parsed.request.body.length} byte body` : ""}
            </div>
          )}
          <div className="wb-toolbar-group" style={{ justifyContent: "flex-end" }}>
            <button type="button" className="wb-btn" onClick={onClose}>
              Cancel
            </button>
            <button
              type="button"
              className="wb-btn wb-btn-primary"
              disabled={!parsed}
              title="Open in a new Repeater tab (Cmd+Enter)"
              onClick={submit}
            >
              Open in Repeater
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
