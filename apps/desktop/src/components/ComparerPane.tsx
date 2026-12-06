import { useEffect, useState } from "react";
import { invokeNative } from "../lib/ipc";
import type { DiffResultItem, TrafficExchangeItem } from "../lib/types";
import { PlayIcon } from "./PentaIcons";
import { ProSelect } from "./ProSelect";
import { RuneBadge, RuneCallout, RuneSwitch } from "./RunePrimitives";

interface Props {
  exchanges: TrafficExchangeItem[];
  seed?: { left?: string; right?: string } | null;
  onConsumeSeed?: () => void;
}

export function previewDiff(left: string, right: string, ignoreWs: boolean): DiffResultItem {
  const norm = (s: string) => (ignoreWs ? s.trim().replace(/\s+/g, " ") : s);
  const a = left.split(/\r?\n/);
  const b = right.split(/\r?\n/);
  const max = Math.max(a.length, b.length);
  const lines: DiffResultItem["lines"] = [];
  let added = 0;
  let removed = 0;
  let equal = 0;
  for (let i = 0; i < max; i++) {
    const la = a[i];
    const rb = b[i];
    if (la !== undefined && rb !== undefined && norm(la) === norm(rb)) {
      equal++;
      lines.push({ op: "equal", left_line: i + 1, right_line: i + 1, text: rb });
    } else {
      if (la !== undefined) {
        removed++;
        lines.push({ op: "removed", left_line: i + 1, right_line: null, text: la });
      }
      if (rb !== undefined) {
        added++;
        lines.push({ op: "added", left_line: null, right_line: i + 1, text: rb });
      }
    }
  }
  const encoder = new TextEncoder();
  return {
    added_lines: added,
    removed_lines: removed,
    equal_lines: equal,
    left_bytes: encoder.encode(left).byteLength,
    right_bytes: encoder.encode(right).byteLength,
    lines,
  };
}

export function ComparerPane({ exchanges, seed, onConsumeSeed }: Props) {
  const [leftText, setLeftText] = useState(
    'HTTP/1.1 200 OK\nX-Role: user_a\n{"invoice_id": 101, "owner": "alice"}',
  );
  const [rightText, setRightText] = useState(
    'HTTP/1.1 200 OK\nX-Role: user_b\n{"invoice_id": 101, "owner": "alice", "leaked": true}',
  );
  const [ignoreWs, setIgnoreWs] = useState(false);
  const [diff, setDiff] = useState<DiffResultItem | null>(null);
  const [compareError, setCompareError] = useState<string | null>(null);

  useEffect(() => {
    if (!seed) {
      return;
    }
    if (seed.left !== undefined) {
      setLeftText(seed.left);
    }
    if (seed.right !== undefined) {
      setRightText(seed.right);
    }
    onConsumeSeed?.();
  }, [seed, onConsumeSeed]);

  const handleCompare = async () => {
    setCompareError(null);
    try {
      const res = await invokeNative<DiffResultItem>("compute_text_diff_cmd", {
        left: leftText,
        right: rightText,
        ignoreWhitespace: ignoreWs,
      });
      setDiff(res ?? previewDiff(leftText, rightText, ignoreWs));
    } catch (err) {
      setCompareError(`Diff computation failed: ${String(err)}`);
    }
  };

  const trafficOptions = [
    { value: "", label: "Load from HTTP History..." },
    ...exchanges.slice(0, 40).map((ex) => ({
      value: String(ex.id),
      label: `#${ex.id} ${ex.method} ${ex.path} (${ex.statusCode})`,
    })),
  ];

  const loadExchange = (idStr: string, side: "left" | "right") => {
    const found = exchanges.find((e) => String(e.id) === idStr);
    if (!found) {
      return;
    }
    const content = found.responseRaw || found.requestRaw;
    if (side === "left") {
      setLeftText(content);
    } else {
      setRightText(content);
    }
  };

  return (
    <div className="wb-pane" style={{ flex: 1 }}>
      <div className="wb-toolbar">
        <div className="wb-toolbar-group">
          <ProSelect
            ariaLabel="Load left exchange"
            value=""
            options={trafficOptions}
            onChange={(v) => loadExchange(v, "left")}
          />
          <ProSelect
            ariaLabel="Load right exchange"
            value=""
            options={trafficOptions}
            onChange={(v) => loadExchange(v, "right")}
          />
        </div>
        <div className="wb-toolbar-group">
          <span style={{ fontSize: "var(--text-xs)", color: "var(--ink-secondary)" }}>
            Ignore whitespace
          </span>
          <RuneSwitch
            checked={ignoreWs}
            ariaLabel="Ignore whitespace differences"
            onToggle={() => setIgnoreWs((v) => !v)}
          />
          <button
            type="button"
            className="wb-btn wb-btn-primary"
            onClick={() => void handleCompare()}
          >
            <PlayIcon size={13} />
            Compare
          </button>
        </div>
      </div>

      {compareError && (
        <div style={{ padding: "var(--space-xs) var(--space-md) 0" }}>
          <RuneCallout
            tone="danger"
            description={compareError}
            onDismiss={() => setCompareError(null)}
          />
        </div>
      )}

      <div
        style={{
          padding: "var(--space-sm) var(--space-md)",
          borderBottom: "1px solid var(--border-subtle)",
          display: "grid",
          gridTemplateColumns: "1fr 1fr",
          gap: "var(--space-sm)",
        }}
      >
        <textarea
          aria-label="Comparer left input"
          className="wb-textarea mono"
          rows={5}
          value={leftText}
          onChange={(e) => setLeftText(e.target.value)}
        />
        <textarea
          aria-label="Comparer right input"
          className="wb-textarea mono"
          rows={5}
          value={rightText}
          onChange={(e) => setRightText(e.target.value)}
        />
      </div>

      {!diff ? (
        <div className="wb-empty">
          <strong>Visual Request / Response Comparer</strong>
          <span>
            Pick two captured exchanges or paste payloads above, then click Compare to inspect
            line-by-line deltas.
          </span>
        </div>
      ) : (
        <div className="wb-pane" style={{ flex: 1 }}>
          <div
            className="wb-toolbar-group"
            style={{
              padding: "var(--space-xs) var(--space-md)",
              borderBottom: "1px solid var(--border-subtle)",
            }}
          >
            <RuneBadge variant="ok" mono>
              +{diff.added_lines} added
            </RuneBadge>
            <RuneBadge variant="danger" mono>
              -{diff.removed_lines} removed
            </RuneBadge>
            <RuneBadge variant="neutral" mono>
              {diff.equal_lines} unchanged
            </RuneBadge>
            <span
              className="mono"
              style={{ fontSize: "var(--text-xs)", color: "var(--ink-muted)" }}
            >
              {diff.left_bytes}B vs {diff.right_bytes}B
            </span>
          </div>
          <div className="wb-scroll">
            <table className="wb-table">
              <thead>
                <tr>
                  <th style={{ width: 48 }}>L</th>
                  <th style={{ width: 48 }}>R</th>
                  <th style={{ width: 32 }}>Op</th>
                  <th>Content</th>
                </tr>
              </thead>
              <tbody>
                {diff.lines.map((ln) => (
                  <tr
                    key={`${ln.op}-${ln.left_line ?? "n"}-${ln.right_line ?? "n"}`}
                    style={{
                      background:
                        ln.op === "added"
                          ? "var(--success-tint)"
                          : ln.op === "removed"
                            ? "var(--danger-tint)"
                            : "transparent",
                    }}
                  >
                    <td className="mono" style={{ color: "var(--ink-muted)" }}>
                      {ln.left_line ?? ""}
                    </td>
                    <td className="mono" style={{ color: "var(--ink-muted)" }}>
                      {ln.right_line ?? ""}
                    </td>
                    <td className="mono" style={{ fontWeight: 700 }}>
                      {ln.op === "added" ? "+" : ln.op === "removed" ? "-" : " "}
                    </td>
                    <td className="mono" style={{ whiteSpace: "pre-wrap", wordBreak: "break-all" }}>
                      {ln.text}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
