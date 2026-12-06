import { useEffect, useRef } from "react";
import type { PendingApproval } from "../lib/types";
import { CodeViewer } from "./CodeViewer";
import { CloseIcon, ShieldWarningIcon } from "./PentaIcons";
import { RuneBadge } from "./RunePrimitives";

interface Props {
  approval: PendingApproval | null;
  onApprove: () => void;
  onDeny: () => void;
}

const FOCUSABLE_SELECTOR =
  'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

export function ApprovalModal({ approval, onApprove, onDeny }: Props) {
  const dialogRef = useRef<HTMLDivElement | null>(null);
  const cancelBtnRef = useRef<HTMLButtonElement | null>(null);
  const onDenyRef = useRef(onDeny);
  onDenyRef.current = onDeny;

  const isOpen = approval !== null;

  useEffect(() => {
    if (!isOpen || typeof document === "undefined") {
      return;
    }
    const previousFocus =
      document.activeElement instanceof HTMLElement ? document.activeElement : null;
    // Fail-closed: focus Cancel by default so accidental Enter/Space denies the intrusive action.
    cancelBtnRef.current?.focus();

    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onDenyRef.current();
        return;
      }
      if (e.key !== "Tab") {
        return;
      }
      const container = dialogRef.current;
      if (!container) {
        return;
      }
      const focusable = Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR));
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (!first || !last) {
        e.preventDefault();
        return;
      }
      const active = document.activeElement;
      if (e.shiftKey) {
        if (active === first || !container.contains(active)) {
          e.preventDefault();
          last.focus();
        }
      } else if (active === last || !container.contains(active)) {
        e.preventDefault();
        first.focus();
      }
    };

    window.addEventListener("keydown", handleKeyDown);
    return () => {
      window.removeEventListener("keydown", handleKeyDown);
      previousFocus?.focus();
    };
  }, [isOpen]);

  if (!approval) {
    return null;
  }

  return (
    <div
      ref={dialogRef}
      className="wb-modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="approval-title"
      aria-describedby="approval-summary approval-reason"
    >
      <div className="wb-modal">
        <div className="rune-dialog-head">
          <div className="wb-toolbar-group">
            <ShieldWarningIcon size={17} style={{ color: "var(--sem-warn)" }} />
            <h2 id="approval-title" style={{ fontSize: "var(--text-md)", fontWeight: 600 }}>
              Operator approval required
            </h2>
          </div>
          <button
            type="button"
            className="wb-term-icon-btn"
            aria-label="Close dialog"
            onClick={onDeny}
          >
            <CloseIcon size={14} />
          </button>
        </div>

        <div className="rune-dialog-body">
          <div
            id="approval-summary"
            className="wb-toolbar-group"
            style={{ justifyContent: "space-between" }}
          >
            <p style={{ fontSize: "var(--text-sm)", color: "var(--ink-primary)" }}>
              {approval.actionSummary}
            </p>
            <RuneBadge variant="warn">{approval.risk}</RuneBadge>
          </div>

          <CodeViewer
            code={approval.commandPreview}
            language="bash"
            label="Command preview"
            showLineNumbers={false}
          />

          <p
            id="approval-reason"
            style={{ fontSize: "var(--text-xs)", color: "var(--ink-secondary)" }}
          >
            {approval.reason}
          </p>
        </div>

        <div className="rune-dialog-footer">
          <button ref={cancelBtnRef} type="button" className="wb-btn wb-btn-ghost" onClick={onDeny}>
            Cancel
          </button>
          <button type="button" className="wb-btn wb-btn-primary" onClick={onApprove}>
            Paste to terminal
          </button>
        </div>
      </div>
    </div>
  );
}
