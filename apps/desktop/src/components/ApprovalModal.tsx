import type { PendingApproval } from "../lib/types";
import { CodeViewer } from "./CodeViewer";
import { AlertShieldIcon } from "./PentaIcons";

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
        <div className="wb-toolbar-group">
          <AlertShieldIcon size={17} strokeWidth={1.6} style={{ color: "var(--accent)" }} />
          <h2 id="approval-title" style={{ fontSize: "var(--text-md)", fontWeight: 600 }}>
            Operator approval required
          </h2>
        </div>

        <p style={{ fontSize: "var(--text-sm)", color: "var(--ink-primary)" }}>
          {approval.actionSummary}
        </p>

        <CodeViewer
          code={approval.commandPreview}
          language="bash"
          label={`Command preview (${approval.risk})`}
          showLineNumbers={false}
        />

        <p style={{ fontSize: "var(--text-xs)", color: "var(--ink-muted)" }}>{approval.reason}</p>

        <div className="wb-toolbar-group" style={{ justifyContent: "flex-end", marginTop: 4 }}>
          <button type="button" className="wb-btn" onClick={onDeny}>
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
