import { useEffect, useMemo, useState } from "react";
import type { UiLocale } from "../lib/appearance";
import { tr } from "../lib/i18n";
import { invokeNative } from "../lib/ipc";
import { type MessageSelection, trafficMessage } from "../lib/messageActions";
import type { DiffResultItem, TrafficExchangeItem } from "../lib/types";
import { useMessageActions } from "./MessageContextMenu";
import { PlayIcon } from "./PentaIcons";
import { ProSelect } from "./ProSelect";
import { RuneBadge, RuneCallout, RuneSwitch } from "./RunePrimitives";
import { SlidingSeg } from "./SlidingSeg";

export type DiffLayout = "unified" | "side_by_side";

export interface SideBySideDiffRow {
  id: string;
  leftLine: number | null;
  leftText: string;
  leftKind: "equal" | "removed" | "empty";
  rightLine: number | null;
  rightText: string;
  rightKind: "equal" | "added" | "empty";
}

interface CompareInput {
  text: string;
  selection?: MessageSelection;
}

interface Props {
  exchanges: TrafficExchangeItem[];
  seed?: { left?: string; right?: string } | null;
  onConsumeSeed?: () => void;
  locale?: UiLocale;
  initialLayout?: DiffLayout;
  initialDiff?: DiffResultItem | null;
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

export function buildSideBySideRows(lines: DiffResultItem["lines"]): SideBySideDiffRow[] {
  const rows: SideBySideDiffRow[] = [];
  let removedBuf: DiffResultItem["lines"] = [];
  let addedBuf: DiffResultItem["lines"] = [];
  let seq = 0;

  const flushHunk = () => {
    const count = Math.max(removedBuf.length, addedBuf.length);
    for (let i = 0; i < count; i++) {
      const rem = removedBuf[i];
      const add = addedBuf[i];
      rows.push({
        id: `hunk-${seq++}-${rem?.left_line ?? "n"}-${add?.right_line ?? "n"}`,
        leftLine: rem?.left_line ?? null,
        leftText: rem?.text ?? "",
        leftKind: rem ? "removed" : "empty",
        rightLine: add?.right_line ?? null,
        rightText: add?.text ?? "",
        rightKind: add ? "added" : "empty",
      });
    }
    removedBuf = [];
    addedBuf = [];
  };

  for (const ln of lines) {
    if (ln.op === "equal") {
      flushHunk();
      rows.push({
        id: `eq-${seq++}-${ln.left_line ?? "n"}-${ln.right_line ?? "n"}`,
        leftLine: ln.left_line ?? null,
        leftText: ln.text,
        leftKind: "equal",
        rightLine: ln.right_line ?? null,
        rightText: ln.text,
        rightKind: "equal",
      });
    } else if (ln.op === "removed") {
      removedBuf.push(ln);
    } else {
      addedBuf.push(ln);
    }
  }
  flushHunk();
  return rows;
}

export function ComparerPane({
  exchanges,
  seed,
  onConsumeSeed,
  locale = "en",
  initialLayout = "unified",
  initialDiff = null,
}: Props) {
  const { bind } = useMessageActions();
  const [left, setLeft] = useState<CompareInput>({
    text: 'HTTP/1.1 200 OK\nX-Role: user_a\n{"invoice_id": 101, "owner": "alice"}',
  });
  const [right, setRight] = useState<CompareInput>({
    text: 'HTTP/1.1 200 OK\nX-Role: user_b\n{"invoice_id": 101, "owner": "alice", "leaked": true}',
  });
  const leftText = left.text;
  const rightText = right.text;
  const [ignoreWs, setIgnoreWs] = useState(false);
  const [diffLayout, setDiffLayout] = useState<DiffLayout>(initialLayout);
  const [diff, setDiff] = useState<DiffResultItem | null>(initialDiff);
  const [compareError, setCompareError] = useState<string | null>(null);

  useEffect(() => {
    if (!seed) {
      return;
    }
    if (seed.left !== undefined) {
      setLeft({ text: seed.left });
    }
    if (seed.right !== undefined) {
      setRight({ text: seed.right });
    }
    onConsumeSeed?.();
  }, [seed, onConsumeSeed]);

  const sideBySideRows = useMemo(() => (diff ? buildSideBySideRows(diff.lines) : []), [diff]);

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
    { value: "", label: tr(locale, "comparer.loadHistory") },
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
    const input = {
      text: found.responseRaw || found.requestRaw,
      selection: trafficMessage(found.id, found.responseRaw ? "response" : "request"),
    };
    if (side === "left") setLeft(input);
    else setRight(input);
  };

  return (
    <div className="wb-pane" style={{ flex: 1 }}>
      <div className="wb-toolbar">
        <div className="wb-toolbar-group">
          <ProSelect
            ariaLabel={tr(locale, "comparer.loadLeft")}
            value=""
            options={trafficOptions}
            onChange={(v) => loadExchange(v, "left")}
          />
          <ProSelect
            ariaLabel={tr(locale, "comparer.loadRight")}
            value=""
            options={trafficOptions}
            onChange={(v) => loadExchange(v, "right")}
          />
        </div>
        <div className="wb-toolbar-group">
          <SlidingSeg activeKey={diffLayout}>
            <button
              type="button"
              aria-pressed={diffLayout === "unified"}
              className={`wb-seg-btn ${diffLayout === "unified" ? "active" : ""}`}
              onClick={() => setDiffLayout("unified")}
            >
              {tr(locale, "comparer.layoutUnified")}
            </button>
            <button
              type="button"
              aria-pressed={diffLayout === "side_by_side"}
              className={`wb-seg-btn ${diffLayout === "side_by_side" ? "active" : ""}`}
              onClick={() => setDiffLayout("side_by_side")}
            >
              {tr(locale, "comparer.layoutSideBySide")}
            </button>
          </SlidingSeg>
          <span style={{ fontSize: "var(--text-xs)", color: "var(--ink-secondary)" }}>
            {tr(locale, "comparer.ignoreWhitespace")}
          </span>
          <RuneSwitch
            checked={ignoreWs}
            ariaLabel={tr(locale, "comparer.ignoreWhitespace")}
            onToggle={() => setIgnoreWs((v) => !v)}
          />
          <button
            type="button"
            className="wb-btn wb-btn-primary"
            onClick={() => void handleCompare()}
          >
            <PlayIcon size={13} />
            {tr(locale, "action.compare")}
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
          {...bind(left.selection ?? null)}
          onChange={(e) => setLeft({ text: e.target.value })}
        />
        <textarea
          aria-label="Comparer right input"
          className="wb-textarea mono"
          rows={5}
          value={rightText}
          {...bind(right.selection ?? null)}
          onChange={(e) => setRight({ text: e.target.value })}
        />
      </div>

      {!diff ? (
        <div className="wb-empty">
          <strong>{tr(locale, "comparer.emptyTitle")}</strong>
          <span>{tr(locale, "comparer.emptyDesc")}</span>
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
              +{diff.added_lines} {tr(locale, "comparer.added")}
            </RuneBadge>
            <RuneBadge variant="danger" mono>
              -{diff.removed_lines} {tr(locale, "comparer.removed")}
            </RuneBadge>
            <RuneBadge variant="neutral" mono>
              {diff.equal_lines} {tr(locale, "comparer.unchanged")}
            </RuneBadge>
            <span
              className="mono"
              style={{ fontSize: "var(--text-xs)", color: "var(--ink-muted)" }}
            >
              {diff.left_bytes}B vs {diff.right_bytes}B
            </span>
          </div>
          <div className="wb-scroll">
            {diffLayout === "side_by_side" ? (
              <table className="wb-table" aria-label="Side-by-side diff view">
                <thead>
                  <tr>
                    <th style={{ width: 44 }}>L</th>
                    <th style={{ width: "45%" }}>{tr(locale, "comparer.leftColumn")}</th>
                    <th style={{ width: 44 }}>R</th>
                    <th style={{ width: "45%" }}>{tr(locale, "comparer.rightColumn")}</th>
                  </tr>
                </thead>
                <tbody>
                  {sideBySideRows.map((row) => (
                    <tr key={row.id}>
                      <td
                        className="mono"
                        style={{
                          color: "var(--ink-muted)",
                          background:
                            row.leftKind === "removed" ? "var(--danger-tint)" : "transparent",
                        }}
                      >
                        {row.leftLine ?? ""}
                      </td>
                      <td
                        className="mono"
                        style={{
                          whiteSpace: "pre-wrap",
                          wordBreak: "break-all",
                          borderRight: "1px solid var(--border-subtle)",
                          background:
                            row.leftKind === "removed" ? "var(--danger-tint)" : "transparent",
                        }}
                      >
                        {row.leftText}
                      </td>
                      <td
                        className="mono"
                        style={{
                          color: "var(--ink-muted)",
                          background:
                            row.rightKind === "added" ? "var(--success-tint)" : "transparent",
                        }}
                      >
                        {row.rightLine ?? ""}
                      </td>
                      <td
                        className="mono"
                        style={{
                          whiteSpace: "pre-wrap",
                          wordBreak: "break-all",
                          background:
                            row.rightKind === "added" ? "var(--success-tint)" : "transparent",
                        }}
                      >
                        {row.rightText}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : (
              <table className="wb-table" aria-label="Unified diff view">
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
                      <td
                        className="mono"
                        style={{ whiteSpace: "pre-wrap", wordBreak: "break-all" }}
                      >
                        {ln.text}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
