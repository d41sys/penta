import { useEffect, useMemo, useState } from "react";
import { findTraffic } from "../../lib/ipc";
import {
  highlightEvidence,
  type IssueRecord,
  issueProofTrafficIds,
  parseIssueSummary,
} from "../../lib/issues";
import { type MessageSide, trafficMessage } from "../../lib/messageActions";
import type { TrafficEntry } from "../../lib/types";
import { useMessageActions } from "../MessageContextMenu";
import { Button } from "../ui";

const MAX_RENDERED_CHARS = 200_000;

function HighlightedMessage({
  trafficId,
  side,
  raw,
  evidence,
}: {
  trafficId: number;
  side: MessageSide;
  raw: string;
  evidence: string[];
}) {
  const { bind } = useMessageActions();
  const truncated = raw.length > MAX_RENDERED_CHARS;
  const segments = useMemo(
    () => highlightEvidence(truncated ? raw.slice(0, MAX_RENDERED_CHARS) : raw, evidence),
    [raw, evidence, truncated],
  );
  const matches = segments.filter((s) => s.match).length;
  return (
    <section
      className="wb-pane"
      style={{ flex: 1, minWidth: 0 }}
      aria-label={`Proof ${side} #${trafficId}`}
      tabIndex={-1}
      {...bind(trafficMessage(trafficId, side))}
    >
      <div className="wb-muted" style={{ fontSize: "var(--text-xs)", padding: "2px 0" }}>
        {side === "request" ? "Request" : "Response"}
        {evidence.length > 0 && ` · ${matches} evidence match${matches === 1 ? "" : "es"}`}
        {truncated && " · showing the first 200 000 characters"}
      </div>
      <pre
        className="mono wb-scroll"
        style={{
          margin: 0,
          maxHeight: 320,
          whiteSpace: "pre-wrap",
          wordBreak: "break-all",
          fontSize: "var(--text-xs)",
          padding: "var(--space-xs)",
          background: "var(--surface-sunken, rgba(0,0,0,0.2))",
          borderRadius: 4,
        }}
      >
        {segments.map((s, idx) =>
          s.match ? (
            // biome-ignore lint/suspicious/noArrayIndexKey: segments are positional and static
            <mark key={idx}>{s.text}</mark>
          ) : (
            // biome-ignore lint/suspicious/noArrayIndexKey: segments are positional and static
            <span key={idx}>{s.text}</span>
          ),
        )}
      </pre>
    </section>
  );
}

/** Proof exchanges of an issue: links to each (with message actions) and the selected one's
 * request and response with the scanner's evidence highlighted. */
export function IssueEvidence({ issue }: { issue: IssueRecord }) {
  const { bind } = useMessageActions();
  const proofIds = useMemo(() => issueProofTrafficIds(issue), [issue]);
  const evidence = useMemo(() => parseIssueSummary(issue.summary).evidence, [issue.summary]);
  const [activeId, setActiveId] = useState<number | null>(proofIds[0] ?? null);
  const [exchange, setExchange] = useState<TrafficEntry | null>(null);
  const [missing, setMissing] = useState(false);

  useEffect(() => {
    setActiveId(proofIds[0] ?? null);
  }, [proofIds]);

  useEffect(() => {
    setExchange(null);
    setMissing(false);
    if (activeId === null) return;
    let cancelled = false;
    void findTraffic(activeId)
      .then((entry) => {
        if (cancelled) return;
        setExchange(entry);
        setMissing(entry === null);
      })
      .catch(() => {
        if (!cancelled) setMissing(true);
      });
    return () => {
      cancelled = true;
    };
  }, [activeId]);

  if (proofIds.length === 0) {
    return (
      <div className="wb-muted" style={{ fontSize: "var(--text-xs)" }}>
        No proof exchange is linked to this issue.
      </div>
    );
  }

  return (
    <div className="wb-stack" style={{ gap: "var(--space-xs)" }}>
      <div className="wb-row-wrap" style={{ gap: 6 }}>
        <strong style={{ fontSize: "var(--text-xs)" }}>Proof exchanges</strong>
        {proofIds.map((id) => {
          const selection = { ...trafficMessage(id, "request"), analysisOnly: true };
          return (
            <Button
              key={id}
              size="sm"
              variant={id === activeId ? "primary" : "secondary"}
              className="mono"
              title="Show this exchange; right-click for message actions"
              {...bind(selection)}
              onClick={() => setActiveId(id)}
            >
              #{id}
            </Button>
          );
        })}
      </div>
      {evidence.length > 0 && (
        <div className="wb-row-wrap" style={{ gap: 4, fontSize: "var(--text-xs)" }}>
          <span className="wb-muted">Evidence:</span>
          {evidence.map((ev) => (
            <mark key={ev} className="mono">
              {ev}
            </mark>
          ))}
        </div>
      )}
      {missing && (
        <div className="wb-muted" style={{ fontSize: "var(--text-xs)" }}>
          Exchange #{activeId} is no longer in the traffic history, so its bytes cannot be shown.
        </div>
      )}
      {exchange && activeId !== null && (
        <>
          <div className="mono wb-muted" style={{ fontSize: "var(--text-xs)" }}>
            {exchange.method} {exchange.host}
            {exchange.path} → {exchange.statusCode}
          </div>
          <div className="wb-split-h" style={{ display: "flex", gap: "var(--space-xs)" }}>
            <HighlightedMessage
              trafficId={activeId}
              side="request"
              raw={exchange.requestRaw}
              evidence={evidence}
            />
            <HighlightedMessage
              trafficId={activeId}
              side="response"
              raw={exchange.responseRaw}
              evidence={evidence}
            />
          </div>
        </>
      )}
    </div>
  );
}
