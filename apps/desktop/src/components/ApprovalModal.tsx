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
        background: "rgba(30, 41, 59, 0.35)",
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
          background: "#ffffff",
          border: "1.5px solid var(--penta-accent)",
          borderRadius: "6px",
          padding: "1.25rem",
          display: "flex",
          flexDirection: "column",
          gap: "0.75rem",
        }}
      >
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <strong style={{ color: "var(--penta-accent)", fontSize: "14px" }}>
            Operator Approval Required
          </strong>
          <span className="penta-pill penta-pill-accent">{approval.risk}</span>
        </div>
        <p style={{ fontSize: "12.5px", color: "var(--penta-ink)" }}>{approval.actionSummary}</p>
        <p style={{ fontSize: "12px", color: "var(--penta-muted)" }}>{approval.reason}</p>
        <pre
          style={{
            padding: "0.6rem",
            borderRadius: "4px",
            background: "var(--penta-paper-2)",
            border: "1px solid var(--penta-rule)",
            fontFamily: "var(--penta-mono)",
            fontSize: "11px",
            overflowX: "auto",
          }}
        >
          {approval.commandPreview}
        </pre>
        <div style={{ display: "flex", justifyContent: "flex-end", gap: "0.5rem" }}>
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
