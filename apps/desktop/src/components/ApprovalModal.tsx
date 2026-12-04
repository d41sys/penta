import { ShieldAlert } from "lucide-react";
import type { PendingApproval } from "../lib/types";

interface Props {
  approval: PendingApproval | null;
  onDeny: () => void;
  onApprove: () => void;
}

export function ApprovalModal({ approval, onDeny, onApprove }: Props) {
  if (!approval) {
    return null;
  }

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Intrusive action approval"
      className="penta-modal-backdrop"
    >
      <div className="penta-modal">
        <div className="penta-subbar-group" style={{ justifyContent: "space-between" }}>
          <span
            className="penta-subbar-group"
            style={{ fontWeight: 600, color: "var(--color-accent)" }}
          >
            <ShieldAlert size={16} />
            Operator approval required
          </span>
          <span className="penta-tag penta-tag-accent">{approval.risk}</span>
        </div>
        <p style={{ fontWeight: 500, color: "var(--color-ink)" }}>{approval.actionSummary}</p>
        <p style={{ color: "var(--color-muted)" }}>{approval.reason}</p>
        <div className="penta-code-block" style={{ marginBlock: 0 }}>
          <pre>{approval.commandPreview}</pre>
        </div>
        <div
          className="penta-subbar-group"
          style={{ justifyContent: "flex-end", marginTop: "var(--space-xs)" }}
        >
          <button type="button" className="penta-btn" onClick={onDeny}>
            Deny
          </button>
          <button type="button" className="penta-btn penta-btn-primary" onClick={onApprove}>
            Approve once
          </button>
        </div>
      </div>
    </div>
  );
}
