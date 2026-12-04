import type { PendingApproval } from "../lib/types";
import { CodeViewer } from "./CodeViewer";
import { CloseIcon, ShieldWarningIcon } from "./PentaIcons";
import { RuneBadge } from "./RunePrimitives";

interface Props {
  approval: PendingApproval | null;
  onApprove: () => void;
  onDeny: () => void;
}

export function ApprovalModal({ approval, onApprove, onDeny }: Props) {
  if (!approval) {
    return null;
  }

  return (
    <div
      className="wb-modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="approval-title"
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
          <div className="wb-toolbar-group" style={{ justifyContent: "space-between" }}>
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

          <p style={{ fontSize: "var(--text-xs)", color: "var(--ink-secondary)" }}>
            {approval.reason}
          </p>
        </div>

        <div className="rune-dialog-footer">
          <button type="button" className="wb-btn wb-btn-ghost" onClick={onDeny}>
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
