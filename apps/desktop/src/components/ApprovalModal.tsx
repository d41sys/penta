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
      aria-label="Intrusive Action Approval"
      style={{
        position: "fixed",
        inset: 0,
        background: "rgba(15, 23, 42, 0.36)",
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        padding: "1rem",
        zIndex: 50,
      }}
    >
      <div
        style={{
          width: "100%",
          maxWidth: "520px",
          background: "var(--penta-surface)",
          border: "1px solid var(--penta-accent)",
          borderRadius: "8px",
          padding: "1.2rem 1.3rem",
          boxShadow: "0 14px 36px rgba(15, 23, 42, 0.16)",
          display: "flex",
          flexDirection: "column",
          gap: "0.7rem",
        }}
      >
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <span
            style={{
              display: "inline-flex",
              alignItems: "center",
              gap: "0.45rem",
              color: "var(--penta-accent)",
              fontWeight: 600,
              fontSize: "13.5px",
            }}
          >
            <ShieldAlert size={16} />
            Operator Approval Required
          </span>
          <span className="penta-pill penta-pill-accent">{approval.risk}</span>
        </div>
        <p style={{ fontSize: "12.5px", color: "var(--penta-ink)", fontWeight: 500 }}>
          {approval.actionSummary}
        </p>
        <p style={{ fontSize: "12px", color: "var(--penta-muted)" }}>{approval.reason}</p>
        <pre
          className="penta-mono"
          style={{
            padding: "0.65rem",
            borderRadius: "5px",
            background: "var(--penta-paper)",
            border: "1px solid var(--penta-rule)",
            fontSize: "11.5px",
            overflowX: "auto",
          }}
        >
          {approval.commandPreview}
        </pre>
        <div
          style={{
            display: "flex",
            justifyContent: "flex-end",
            gap: "0.5rem",
            marginTop: "0.2rem",
          }}
        >
          <button type="button" className="penta-btn" onClick={onDeny}>
            Deny
          </button>
          <button type="button" className="penta-btn penta-btn-primary" onClick={onApprove}>
            Approve Once
          </button>
        </div>
      </div>
    </div>
  );
}
