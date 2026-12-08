import { useState } from "react";
import {
  type AgentEntry,
  FINISH_LABEL,
  type FinishReason,
  resolveAgentToolCall,
  type ToolCallStatus,
} from "../../lib/agentTasks";
import { RuneBadge, RuneCallout } from "../RunePrimitives";

type ToolEntry = Extract<AgentEntry, { kind: "tool" }>;

const STATUS_LABEL: Record<ToolCallStatus, string> = {
  pending_approval: "waiting for approval",
  running: "running",
  done: "done",
  rejected: "rejected",
  cancelled: "cancelled",
};

const STATUS_VARIANT: Record<ToolCallStatus, "warn" | "info" | "ok" | "danger" | "subtle"> = {
  pending_approval: "warn",
  running: "info",
  done: "ok",
  rejected: "danger",
  cancelled: "subtle",
};

const FINISH_TONE: Record<FinishReason, "ok" | "warn" | "danger"> = {
  answered: "ok",
  goal_achieved: "ok",
  goal_impossible: "warn",
  turn_limit: "warn",
  cancelled: "warn",
  error: "danger",
};

export function AgentTranscript({
  taskId,
  entries,
  streamText,
  onError,
}: {
  taskId: number;
  entries: AgentEntry[];
  streamText: string;
  onError: (message: string) => void;
}) {
  return (
    <div className="codex-thread-inner">
      {entries.map((entry, index) => {
        // Entries are append-only, so position plus time is a stable key.
        const key = `${index}-${entry.atMs}`;
        switch (entry.kind) {
          case "user":
            return (
              <div key={key} className="codex-turn codex-turn-user">
                <div className="codex-user-bubble">
                  {(entry.goal || entry.skills.length > 0 || entry.attachments.length > 0) && (
                    <div className="wb-row-wrap" style={{ marginBottom: "var(--space-2xs)" }}>
                      {entry.goal && <RuneBadge variant="accent">Goal: {entry.goal}</RuneBadge>}
                      {entry.skills.map((skill) => (
                        <RuneBadge key={skill} variant="subtle" mono>
                          /{skill}
                        </RuneBadge>
                      ))}
                      {entry.attachments.map((label) => (
                        <RuneBadge key={label} variant="neutral">
                          {label}
                        </RuneBadge>
                      ))}
                    </div>
                  )}
                  <div style={{ whiteSpace: "pre-wrap" }}>{entry.text}</div>
                </div>
              </div>
            );
          case "assistant":
            return (
              <article key={key} className="codex-turn codex-turn-agent">
                <div className="codex-agent-body" style={{ whiteSpace: "pre-wrap" }}>
                  {entry.text}
                </div>
              </article>
            );
          case "tool":
            return <ToolCard key={key} taskId={taskId} entry={entry} onError={onError} />;
          default:
            return (
              <RuneCallout
                key={key}
                tone={FINISH_TONE[entry.reason]}
                title={FINISH_LABEL[entry.reason]}
              >
                {entry.detail && <div style={{ whiteSpace: "pre-wrap" }}>{entry.detail}</div>}
              </RuneCallout>
            );
        }
      })}
      {streamText && (
        <article
          className="codex-turn codex-turn-agent"
          role="status"
          aria-live="polite"
          aria-label="Agent is replying"
        >
          <div className="codex-agent-body" style={{ whiteSpace: "pre-wrap" }}>
            {streamText}
          </div>
        </article>
      )}
    </div>
  );
}

function ToolCard({
  taskId,
  entry,
  onError,
}: {
  taskId: number;
  entry: ToolEntry;
  onError: (message: string) => void;
}) {
  const [redirect, setRedirect] = useState("");
  const [busy, setBusy] = useState(false);
  const pending = entry.status === "pending_approval";

  const resolve = async (decision: "approve" | "approve_always" | "reject") => {
    setBusy(true);
    try {
      await resolveAgentToolCall(
        taskId,
        entry.callId,
        decision,
        decision === "reject" ? redirect.trim() : "",
      );
    } catch (err) {
      onError(String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="pro-tool-card" data-tool-status={entry.status}>
      <div className="pro-tool-head">
        <span className="wb-toolbar-group">
          <span className="mono">{entry.name}</span>
          <RuneBadge variant={STATUS_VARIANT[entry.status]}>{STATUS_LABEL[entry.status]}</RuneBadge>
        </span>
      </div>
      <div className="pro-tool-body wb-stack">
        <details open={pending}>
          <summary>Arguments</summary>
          <pre className="wb-code-pre">{JSON.stringify(entry.arguments, null, 2)}</pre>
        </details>
        {entry.result !== null && (
          <details>
            <summary>Result</summary>
            <pre className="wb-code-pre">{entry.result}</pre>
          </details>
        )}
        {pending && (
          <form
            className="wb-stack"
            onSubmit={(e) => {
              e.preventDefault();
              void resolve("reject");
            }}
          >
            <div className="wb-row-wrap">
              <button
                type="button"
                className="wb-btn wb-btn-xs wb-btn-primary"
                disabled={busy}
                onClick={() => void resolve("approve")}
              >
                Approve
              </button>
              <button
                type="button"
                className="wb-btn wb-btn-xs"
                disabled={busy}
                onClick={() => void resolve("approve_always")}
              >
                Always allow {entry.name}
              </button>
            </div>
            <div className="wb-row-wrap">
              <input
                aria-label="Redirect message"
                className="wb-input"
                style={{ flex: 1, minWidth: 160 }}
                placeholder="Tell the agent what to do instead (optional)"
                value={redirect}
                onChange={(e) => setRedirect(e.target.value)}
              />
              <button type="submit" className="wb-btn wb-btn-xs wb-btn-danger" disabled={busy}>
                Reject
              </button>
            </div>
          </form>
        )}
      </div>
    </div>
  );
}
