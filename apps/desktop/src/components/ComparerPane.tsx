import { type ReactNode, useEffect, useMemo, useRef, useState } from "react";
import type { UiLocale } from "../lib/appearance";
import { bytesToHex, hexDumpRows, textToBytes } from "../lib/bytes";
import { tr } from "../lib/i18n";
import { invokeNative } from "../lib/ipc";
import { type MessageSelection, trafficMessage } from "../lib/messageActions";
import { notify } from "../lib/notify";
import type { ByteDiffItem, DiffResultItem, TrafficExchangeItem, WordDiffItem } from "../lib/types";
import { useMessageActions } from "./MessageContextMenu";
import { PlayIcon } from "./PentaIcons";
import { ProSelect } from "./ProSelect";
import { RuneBadge, RuneCallout, RuneSwitch } from "./RunePrimitives";
import { SlidingSeg } from "./SlidingSeg";
import {
  Button,
  Pressable,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeaderCell,
  TableRow,
  TextArea,
} from "./ui";

export type DiffLayout = "unified" | "side_by_side";
export type DiffMode = "line" | "word" | "byte";

/** Bytes rendered in the hex view; larger inputs list their changed ranges only. */
const MAX_HEX_VIEW_BYTES = 64 * 1024;
const MAX_LISTED_RANGES = 200;
const NATIVE_ONLY =
  "Word and byte diffs run in the Penta desktop app; this preview cannot run them.";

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

/**
 * Per-byte change flags for each side of a byte diff: `true` where the byte was removed
 * (left) or added (right).
 */
export function byteChangeMasks(
  diff: ByteDiffItem,
  leftLen: number,
  rightLen: number,
): { left: Uint8Array; right: Uint8Array } {
  const left = new Uint8Array(leftLen);
  const right = new Uint8Array(rightLen);
  for (const r of diff.ranges) {
    if (r.op === "removed") left.fill(1, r.left_offset, Math.min(leftLen, r.left_offset + r.len));
    if (r.op === "added") right.fill(1, r.right_offset, Math.min(rightLen, r.right_offset + r.len));
  }
  return { left, right };
}

/**
 * Keep two scroll containers aligned. Only the pane the pointer or focus is in drives the
 * other, so panes of different heights never bounce scroll positions back and forth.
 */
function useSyncedScroll() {
  const left = useRef<HTMLDivElement | null>(null);
  const right = useRef<HTMLDivElement | null>(null);
  const active = useRef<"left" | "right">("left");
  const bind = (side: "left" | "right") => {
    const self = side === "left" ? left : right;
    const other = side === "left" ? right : left;
    const claim = () => {
      active.current = side;
    };
    return {
      ref: self,
      onMouseEnter: claim,
      onTouchStart: claim,
      onFocus: claim,
      onScroll: () => {
        const from = self.current;
        const to = other.current;
        if (active.current !== side || !from || !to) return;
        const span = from.scrollHeight - from.clientHeight;
        to.scrollTop = span > 0 ? (from.scrollTop / span) * (to.scrollHeight - to.clientHeight) : 0;
        to.scrollLeft = from.scrollLeft;
      },
    };
  };
  return { left: bind("left"), right: bind("right") };
}

const SYNCED_PANE_STYLE = {
  overflow: "auto",
  maxHeight: "60vh",
  margin: 0,
  padding: "var(--space-sm)",
  whiteSpace: "pre-wrap",
  wordBreak: "break-all",
} as const;

function SyncedPair({
  locale,
  renderSide,
}: {
  locale: UiLocale;
  renderSide: (side: "left" | "right") => ReactNode;
}) {
  const sync = useSyncedScroll();
  return (
    <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", minHeight: 0 }}>
      {(["left", "right"] as const).map((side) => {
        const { ref, ...handlers } = sync[side];
        return (
          <section
            key={side}
            aria-label={`${tr(locale, side === "left" ? "comparer.leftColumn" : "comparer.rightColumn")} diff pane`}
            style={{ borderRight: side === "left" ? "1px solid var(--border-subtle)" : undefined }}
          >
            <div ref={ref} className="mono" style={SYNCED_PANE_STYLE} {...handlers}>
              {renderSide(side)}
            </div>
          </section>
        );
      })}
    </div>
  );
}

const CHANGE_BG = { removed: "var(--danger-tint)", added: "var(--success-tint)" } as const;

function WordDiffView({ diff, locale }: { diff: WordDiffItem; locale: UiLocale }) {
  return (
    <SyncedPair
      locale={locale}
      renderSide={(side) => {
        const hidden = side === "left" ? "added" : "removed";
        return diff.spans.map((span, idx) =>
          span.op === hidden ? null : (
            <span
              // biome-ignore lint/suspicious/noArrayIndexKey: spans are positional and repeat
              key={idx}
              style={span.op === "equal" ? undefined : { background: CHANGE_BG[span.op] }}
            >
              {span.text}
            </span>
          ),
        );
      }}
    />
  );
}

function ByteDiffView({
  diff,
  left,
  right,
  locale,
}: {
  diff: ByteDiffItem;
  left: Uint8Array;
  right: Uint8Array;
  locale: UiLocale;
}) {
  const masks = useMemo(
    () => byteChangeMasks(diff, left.length, right.length),
    [diff, left.length, right.length],
  );
  const changed = diff.ranges.filter((r) => r.op !== "equal");
  const tooLarge = left.length > MAX_HEX_VIEW_BYTES || right.length > MAX_HEX_VIEW_BYTES;
  return (
    <>
      {!tooLarge && (
        <SyncedPair
          locale={locale}
          renderSide={(side) => {
            const bytes = side === "left" ? left : right;
            const mask = side === "left" ? masks.left : masks.right;
            const bg = side === "left" ? CHANGE_BG.removed : CHANGE_BG.added;
            return hexDumpRows(bytes).map((row) => (
              <div key={row.offset}>
                <span style={{ color: "var(--ink-muted)" }}>
                  {row.offset.toString(16).padStart(8, "0")}{" "}
                </span>
                {Array.from(row.bytes, (b, i) => (
                  <span
                    // biome-ignore lint/suspicious/noArrayIndexKey: byte cells are positional
                    key={i}
                    style={mask[row.offset + i] ? { background: bg } : undefined}
                  >
                    {bytesToHex(Uint8Array.of(b))}{" "}
                  </span>
                ))}
              </div>
            ));
          }}
        />
      )}
      <Table aria-label="Changed byte ranges">
        <TableHead>
          <TableRow>
            <TableHeaderCell>Op</TableHeaderCell>
            <TableHeaderCell>{tr(locale, "comparer.leftColumn")} offset</TableHeaderCell>
            <TableHeaderCell>{tr(locale, "comparer.rightColumn")} offset</TableHeaderCell>
            <TableHeaderCell>Length</TableHeaderCell>
          </TableRow>
        </TableHead>
        <TableBody>
          {changed.slice(0, MAX_LISTED_RANGES).map((r) => (
            <TableRow
              key={`${r.op}-${r.left_offset}-${r.right_offset}`}
              style={{ background: r.op === "equal" ? undefined : CHANGE_BG[r.op] }}
            >
              <TableCell className="mono">{r.op === "added" ? "+" : "-"}</TableCell>
              <TableCell className="mono">0x{r.left_offset.toString(16)}</TableCell>
              <TableCell className="mono">0x{r.right_offset.toString(16)}</TableCell>
              <TableCell className="mono">{r.len}</TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </>
  );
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
  const [mode, setMode] = useState<DiffMode>("line");
  const [wordDiff, setWordDiff] = useState<WordDiffItem | null>(null);
  const [byteDiff, setByteDiff] = useState<{
    diff: ByteDiffItem;
    left: Uint8Array;
    right: Uint8Array;
  } | null>(null);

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
    try {
      if (mode === "word") {
        const res = await invokeNative<WordDiffItem>("compute_word_diff_cmd", {
          left: leftText,
          right: rightText,
          ignoreWhitespace: ignoreWs,
        });
        if (!res) notify(NATIVE_ONLY, "error");
        setWordDiff(res);
        return;
      }
      if (mode === "byte") {
        const res = await invokeNative<ByteDiffItem>("compute_byte_diff_cmd", {
          left: leftText,
          right: rightText,
        });
        if (!res) notify(NATIVE_ONLY, "error");
        setByteDiff(
          res && { diff: res, left: textToBytes(leftText), right: textToBytes(rightText) },
        );
        return;
      }
      const res = await invokeNative<DiffResultItem>("compute_text_diff_cmd", {
        left: leftText,
        right: rightText,
        ignoreWhitespace: ignoreWs,
      });
      setDiff(res ?? previewDiff(leftText, rightText, ignoreWs));
    } catch (err) {
      notify(`Diff computation failed: ${String(err)}`, "error");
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
          <SlidingSeg activeKey={mode}>
            {(["line", "word", "byte"] as const).map((m) => (
              <Pressable
                key={m}
                aria-pressed={mode === m}
                className={`wb-seg-btn ${mode === m ? "active" : ""}`}
                onClick={() => setMode(m)}
              >
                {tr(
                  locale,
                  m === "line"
                    ? "comparer.modeLine"
                    : m === "word"
                      ? "comparer.modeWord"
                      : "comparer.modeByte",
                )}
              </Pressable>
            ))}
          </SlidingSeg>
          {mode === "line" && (
            <SlidingSeg activeKey={diffLayout}>
              <Pressable
                aria-pressed={diffLayout === "unified"}
                className={`wb-seg-btn ${diffLayout === "unified" ? "active" : ""}`}
                onClick={() => setDiffLayout("unified")}
              >
                {tr(locale, "comparer.layoutUnified")}
              </Pressable>
              <Pressable
                aria-pressed={diffLayout === "side_by_side"}
                className={`wb-seg-btn ${diffLayout === "side_by_side" ? "active" : ""}`}
                onClick={() => setDiffLayout("side_by_side")}
              >
                {tr(locale, "comparer.layoutSideBySide")}
              </Pressable>
            </SlidingSeg>
          )}
          {mode !== "byte" && (
            <>
              <span style={{ fontSize: "var(--text-xs)", color: "var(--ink-secondary)" }}>
                {tr(locale, "comparer.ignoreWhitespace")}
              </span>
              <RuneSwitch
                checked={ignoreWs}
                ariaLabel={tr(locale, "comparer.ignoreWhitespace")}
                onToggle={() => setIgnoreWs((v) => !v)}
              />
            </>
          )}
          <Button variant="primary" onClick={() => void handleCompare()}>
            <PlayIcon size={13} />
            {tr(locale, "action.compare")}
          </Button>
        </div>
      </div>

      <div
        style={{
          padding: "var(--space-sm) var(--space-md)",
          borderBottom: "1px solid var(--border-subtle)",
          display: "grid",
          gridTemplateColumns: "1fr 1fr",
          gap: "var(--space-sm)",
        }}
      >
        <TextArea
          aria-label="Comparer left input"
          className="mono"
          rows={5}
          value={leftText}
          {...bind(left.selection ?? null)}
          onChange={(e) => setLeft({ text: e.target.value })}
        />
        <TextArea
          aria-label="Comparer right input"
          className="mono"
          rows={5}
          value={rightText}
          {...bind(right.selection ?? null)}
          onChange={(e) => setRight({ text: e.target.value })}
        />
      </div>

      {mode === "word" && wordDiff ? (
        <div className="wb-pane" style={{ flex: 1 }}>
          <div
            className="wb-toolbar-group"
            style={{
              padding: "var(--space-xs) var(--space-md)",
              borderBottom: "1px solid var(--border-subtle)",
            }}
          >
            <RuneBadge variant="ok" mono>
              +{wordDiff.added_words} {tr(locale, "comparer.added")}
            </RuneBadge>
            <RuneBadge variant="danger" mono>
              -{wordDiff.removed_words} {tr(locale, "comparer.removed")}
            </RuneBadge>
            <RuneBadge variant="neutral" mono>
              {wordDiff.equal_words} {tr(locale, "comparer.unchanged")}
            </RuneBadge>
            <span
              className="mono"
              style={{ fontSize: "var(--text-xs)", color: "var(--ink-muted)" }}
            >
              {wordDiff.left_bytes}B vs {wordDiff.right_bytes}B
            </span>
          </div>
          {wordDiff.coarse && (
            <RuneCallout tone="info" description={tr(locale, "comparer.coarse")} />
          )}
          {wordDiff.truncated && (
            <RuneCallout tone="warn" description={tr(locale, "comparer.truncated")} />
          )}
          <WordDiffView diff={wordDiff} locale={locale} />
        </div>
      ) : mode === "byte" && byteDiff ? (
        <div className="wb-pane wb-scroll" style={{ flex: 1 }}>
          <div
            className="wb-toolbar-group"
            style={{
              padding: "var(--space-xs) var(--space-md)",
              borderBottom: "1px solid var(--border-subtle)",
            }}
          >
            <RuneBadge variant="ok" mono>
              +{byteDiff.diff.added_bytes}B {tr(locale, "comparer.added")}
            </RuneBadge>
            <RuneBadge variant="danger" mono>
              -{byteDiff.diff.removed_bytes}B {tr(locale, "comparer.removed")}
            </RuneBadge>
            <RuneBadge variant="neutral" mono>
              {byteDiff.diff.equal_bytes}B {tr(locale, "comparer.unchanged")}
            </RuneBadge>
            <span
              className="mono"
              style={{ fontSize: "var(--text-xs)", color: "var(--ink-muted)" }}
            >
              {byteDiff.diff.left_len}B vs {byteDiff.diff.right_len}B
            </span>
          </div>
          {byteDiff.diff.coarse && (
            <RuneCallout tone="info" description={tr(locale, "comparer.coarse")} />
          )}
          {byteDiff.diff.truncated && (
            <RuneCallout tone="warn" description={tr(locale, "comparer.truncated")} />
          )}
          <ByteDiffView
            diff={byteDiff.diff}
            left={byteDiff.left}
            right={byteDiff.right}
            locale={locale}
          />
        </div>
      ) : mode !== "line" || !diff ? (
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
              <Table aria-label="Side-by-side diff view">
                <TableHead>
                  <TableRow>
                    <TableHeaderCell style={{ width: 44 }}>L</TableHeaderCell>
                    <TableHeaderCell style={{ width: "45%" }}>
                      {tr(locale, "comparer.leftColumn")}
                    </TableHeaderCell>
                    <TableHeaderCell style={{ width: 44 }}>R</TableHeaderCell>
                    <TableHeaderCell style={{ width: "45%" }}>
                      {tr(locale, "comparer.rightColumn")}
                    </TableHeaderCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {sideBySideRows.map((row) => (
                    <TableRow key={row.id}>
                      <TableCell
                        className="mono"
                        style={{
                          color: "var(--ink-muted)",
                          background:
                            row.leftKind === "removed" ? "var(--danger-tint)" : "transparent",
                        }}
                      >
                        {row.leftLine ?? ""}
                      </TableCell>
                      <TableCell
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
                      </TableCell>
                      <TableCell
                        className="mono"
                        style={{
                          color: "var(--ink-muted)",
                          background:
                            row.rightKind === "added" ? "var(--success-tint)" : "transparent",
                        }}
                      >
                        {row.rightLine ?? ""}
                      </TableCell>
                      <TableCell
                        className="mono"
                        style={{
                          whiteSpace: "pre-wrap",
                          wordBreak: "break-all",
                          background:
                            row.rightKind === "added" ? "var(--success-tint)" : "transparent",
                        }}
                      >
                        {row.rightText}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            ) : (
              <Table aria-label="Unified diff view">
                <TableHead>
                  <TableRow>
                    <TableHeaderCell style={{ width: 48 }}>L</TableHeaderCell>
                    <TableHeaderCell style={{ width: 48 }}>R</TableHeaderCell>
                    <TableHeaderCell style={{ width: 32 }}>Op</TableHeaderCell>
                    <TableHeaderCell>Content</TableHeaderCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {diff.lines.map((ln) => (
                    <TableRow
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
                      <TableCell className="mono" style={{ color: "var(--ink-muted)" }}>
                        {ln.left_line ?? ""}
                      </TableCell>
                      <TableCell className="mono" style={{ color: "var(--ink-muted)" }}>
                        {ln.right_line ?? ""}
                      </TableCell>
                      <TableCell className="mono" style={{ fontWeight: 700 }}>
                        {ln.op === "added" ? "+" : ln.op === "removed" ? "-" : " "}
                      </TableCell>
                      <TableCell
                        className="mono"
                        style={{ whiteSpace: "pre-wrap", wordBreak: "break-all" }}
                      >
                        {ln.text}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
