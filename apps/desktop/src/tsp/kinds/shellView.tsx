/**
 * `shell`: a shell command as the host's `ShellVizPresentation` lays it out (Raw ↔ Pseudo, with
 * its color/inline/idioms/effects/unwrap layers already applied by the producer), with each
 * command's execution state: the playhead on the running leaf, `×` on failures, inactive spans
 * dimmed and a 500 ms trail on each completion. https://docs.stencil.so/tern/elements/text.html#shell
 * The row look (gutter marks, faint inactive spans, `‹ name = value ›` notes) follows omp's
 * shell-viz painter (MIT, packages/coding-agent/src/ui/styles/tools/shell-viz.ts).
 */

import { type CSSProperties, type MouseEvent, type ReactNode, useRef, useState } from "react";
import type { TspMenuEntry } from "../protocol";
import { type SurfaceContextValue, useSurface, useViewState } from "../view/context";
import { cx, type KindViewProps, num } from "../view/node";
import { openMenu } from "../view/popups";
import {
  keepTerminalFocus,
  MoreButton,
  previewLines,
  TvMini,
  useAnsiScreen,
  useDisclosure,
} from "./termView";

// Wire types of `packages/wire/src/shell-viz.ts` (omp, MIT).
type ShellVizLayer = "color" | "inline" | "idioms" | "effects" | "unwrap";
type ShellState = "pending" | "running" | "ok" | "fail" | "skipped";

interface ShellVizSegment {
  text: string;
  style?: string;
  node?: string;
  range?: [number, number];
  executionNode?: string;
  tip?: string;
  expanded?: string;
  language?: string;
  state?: ShellState;
  active?: boolean;
  executedAtNs?: number;
  executionSeq?: number;
}

interface ShellVizEffect {
  kind: string;
  glyph: string;
  label: string;
  why: string;
}

interface ShellVizWatch {
  name: string;
  value: string;
  fullLength?: number;
  scope?: string;
  node?: string;
  range?: [number, number];
  setterSeq?: number;
  scopeId?: string;
}

interface ShellVizRow {
  id: string;
  depth: number;
  node?: string;
  range?: [number, number];
  role?: string;
  state?: ShellState;
  active?: boolean;
  executedAtNs?: number;
  executionSeq?: number;
  segments: ShellVizSegment[];
  effects: ShellVizEffect[];
  annotations?: ShellVizWatch[];
  meta?: string;
  detail?: string;
}

interface ShellVizPresentation {
  preferences: {
    view: "raw" | "pseudo";
    layers: Record<ShellVizLayer, boolean>;
    split: boolean;
    cursor?: number;
    playing: boolean;
    speed: number;
    selectedNode?: string;
    expandedNodes: string[];
  };
  rows: ShellVizRow[];
  original: ShellVizRow[];
  watches: ShellVizWatch[];
  output: string;
  timeline: {
    length: number;
    cursor: number;
    elapsedNs: number;
    durationNs: number;
    trimmed?: boolean;
  };
  running?: boolean;
  executing?: boolean;
  message?: string;
}

/** The presentation prop, when it has the wire shape this view reads. */
function presentationOf(value: unknown): ShellVizPresentation | undefined {
  if (
    value &&
    typeof value === "object" &&
    "rows" in value &&
    Array.isArray(value.rows) &&
    "preferences" in value &&
    value.preferences &&
    typeof value.preferences === "object" &&
    "timeline" in value &&
    value.timeline &&
    typeof value.timeline === "object"
  ) {
    // Shape checked above; the producer is omp's own typed `ShellVizPresentation`.
    const presentation = value as ShellVizPresentation;
    return {
      ...presentation,
      original: Array.isArray(presentation.original) ? presentation.original : [],
      watches: Array.isArray(presentation.watches) ? presentation.watches : [],
      output: typeof presentation.output === "string" ? presentation.output : "",
    };
  }
  return undefined;
}

const LAYERS: ReadonlyArray<[ShellVizLayer, string]> = [
  ["color", "Color"],
  ["inline", "Inline vars"],
  ["idioms", "Idioms"],
  ["effects", "Effects"],
  ["unwrap", "Unwrap"],
];

/** Style tokens that keep their look with Color off. */
const SEMANTIC: Record<string, true> = { chip: true, badge: true, secret: true };

/** Nerd Font glyphs replacing the `/dev/null` discard badge, by style token (as omp draws them). */
const DISCARD_ICONS: Record<string, string> = {
  "badge-discard-out": "\u{f164d}",
  "badge-discard-err": "\u{f14bc}",
  "badge-discard-all": "\u{f0581}",
};

const TRAIL_MS = 500;

const TOKEN = /^[A-Za-z][\w-]*$/;

/** A row's or segment's execution identity: the governing command, else its source node. */
function executionOf(segment: ShellVizSegment, row: ShellVizRow): string | undefined {
  return segment.executionNode ?? segment.node ?? row.node;
}

/** Stable React keys for id-less items: their text, with a count for repeats. */
function occurrenceKeys(values: readonly string[]): string[] {
  const seen = new Map<string, number>();
  return values.map((value) => {
    const n = seen.get(value) ?? 0;
    seen.set(value, n + 1);
    return `${value}#${n}`;
  });
}

function overlaps(a: [number, number] | undefined, b: [number, number] | null): boolean {
  return Boolean(a && b && a[0] < b[1] && b[0] < a[1]);
}

function formatNs(ns: number): string {
  const ms = ns / 1_000_000;
  if (ms < 1000) {
    return `${Math.round(ms)}ms`;
  }
  const s = ms / 1000;
  return s < 60 ? `${s.toFixed(1)}s` : `${Math.floor(s / 60)}m${Math.round(s % 60)}s`;
}

/** A watch's full value, scope and setter, for its note's hover and details. */
function watchDetail(watch: ShellVizWatch): string {
  const truncated =
    watch.fullLength !== undefined && watch.fullLength > watch.value.length
      ? ` [${watch.fullLength} bytes; retained value truncated]`
      : "";
  const scope = watch.scope ? ` (${watch.scope})` : "";
  const setter = watch.range ? `\nset at ${watch.range[0]}–${watch.range[1]}` : "";
  return `${watch.name} = ${JSON.stringify(watch.value)}${scope}${truncated}${setter}`;
}

/**
 * Completion trails: each actual completion (execution identity + `executionSeq`) fades from full
 * brightness over 500 ms, from when this mount first saw it. A historical mount, or an explicit
 * seek/reset (a new `replayEpoch`), takes the completions it finds as already faded. The returned
 * function gives a trailing completion's animation delay: fixed at its first paint, so a repaint
 * or patch never restarts the fade.
 */
function useTrails(
  rows: readonly ShellVizRow[],
  liveOrigin: boolean,
  epoch: number | undefined,
): (key: string) => number | undefined {
  const ref = useRef<{
    seen: Map<string, number>;
    delays: Map<string, number>;
    epoch: number | undefined;
  } | null>(null);
  const now = performance.now();
  const first = ref.current === null;
  const state = ref.current ?? { seen: new Map(), delays: new Map(), epoch };
  ref.current = state;
  const rebase = !first && state.epoch !== epoch;
  if (rebase) {
    state.seen.clear();
    state.delays.clear();
  }
  // A live mount's first snapshot keeps its fast-command trails; nothing else replays old ones.
  const ancient = rebase || (first && !liveOrigin);
  for (const row of rows) {
    for (const segment of row.segments) {
      const execution = executionOf(segment, row);
      if (
        execution !== undefined &&
        segment.executionSeq !== undefined &&
        (segment.state === "ok" || segment.state === "fail")
      ) {
        const key = `${execution}#${segment.executionSeq}`;
        if (!state.seen.has(key)) state.seen.set(key, ancient ? Number.NEGATIVE_INFINITY : now);
      }
    }
  }
  state.epoch = epoch;
  return (key) => {
    const elapsed = now - (state.seen.get(key) ?? Number.NEGATIVE_INFINITY);
    if (elapsed >= TRAIL_MS) {
      return undefined;
    }
    const delay = state.delays.get(key) ?? -elapsed;
    state.delays.set(key, delay);
    return delay;
  };
}

interface RowContext {
  ctx: SurfaceContextValue;
  id: string;
  presentation: ShellVizPresentation;
  color: boolean;
  effects: boolean;
  dimming: boolean;
  steps: boolean;
  inspector: boolean;
  focus: ReadonlySet<string>;
  expanded: ReadonlySet<string>;
  hoverStep: string | null;
  setHoverStep: (exec: string | null) => void;
  /** The source range hovered in the other split pane. */
  linked: [number, number] | null;
  setHover: (pane: "original" | "visual", range: [number, number] | null) => void;
  /** A trailing completion's animation delay (ms, ≤ 0), or undefined once it faded. */
  trail: (key: string) => number | undefined;
  playheadRow: string | undefined;
  noteOpen: string | null;
  setNoteOpen: (key: string | null) => void;
  send: (value: string) => void;
}

function Segment({
  segment,
  row,
  pane,
  rc,
  failMark,
  last,
}: {
  segment: ShellVizSegment;
  row: ShellVizRow;
  pane: "original" | "visual";
  rc: RowContext;
  failMark: boolean;
  last: boolean;
}): ReactNode {
  const tokens = (segment.style ?? "").split(/\s+/).filter((token) => TOKEN.test(token));
  const semantic = tokens.filter((token) => SEMANTIC[token] || token.startsWith("badge"));
  const shown = rc.color ? tokens : semantic;
  const execution = executionOf(segment, row);
  const active = segment.active === true;
  const state = segment.state ?? row.state;
  const inactive = (rc.dimming && !(segment.active ?? row.active)) || state === "skipped";
  const trailKey =
    execution !== undefined && segment.executionSeq !== undefined
      ? `${execution}#${segment.executionSeq}`
      : undefined;
  const trailDelay = rc.dimming && trailKey && !active ? rc.trail(trailKey) : undefined;
  const discard = tokens.find((token) => token in DISCARD_ICONS);
  // A row's structural trailing LF (or CRLF) is the row break itself.
  const text = discard
    ? ` ${DISCARD_ICONS[discard]}`
    : last
      ? segment.text.replace(/\r?\n$/, "")
      : segment.text;
  const chipNode = segment.node ?? row.node;
  const chip = segment.expanded !== undefined && chipNode !== undefined;
  const open = chip && rc.expanded.has(chipNode);
  const stepping = rc.steps && execution !== undefined;
  const className = cx(
    "sf-shell-segment",
    ...shown.map((token) => `sv-${token}`),
    discard && "sf-t-icon",
    active && rc.dimming && "active",
    inactive && "sv-dim",
    trailDelay !== undefined && "sf-shell-trail",
    state === "fail" && "sv-fail",
    stepping && "sv-step",
    stepping && rc.hoverStep === execution && "sv-step-hover",
    execution !== undefined && rc.focus.has(execution) && "sv-focus",
    rc.linked && overlaps(segment.range, rc.linked) && "sv-linked",
    chip && "sv-chip",
    open && "open",
  );
  const style =
    trailDelay !== undefined
      ? ({ "--sv-trail-delay": `${trailDelay}ms` } as CSSProperties)
      : undefined;
  const common = {
    className,
    style,
    title: segment.tip ?? (chip ? segment.expanded : undefined),
    "data-exec": stepping ? execution : undefined,
    "aria-current":
      execution !== undefined && rc.focus.has(execution) ? ("step" as const) : undefined,
    onMouseEnter: () => {
      if (stepping) rc.setHoverStep(execution ?? null);
      if (segment.range) rc.setHover(pane, segment.range);
    },
    onMouseLeave: () => {
      if (stepping) rc.setHoverStep(null);
      if (segment.range) rc.setHover(pane, null);
    },
  };
  const mark = failMark ? (
    <span className={cx("sf-shell-fail-mark", inactive && "sv-dim")} title="Failed">
      ×{" "}
    </span>
  ) : null;
  if (chip) {
    return (
      <>
        {mark}
        <button
          type="button"
          {...common}
          aria-expanded={open}
          onMouseDown={keepTerminalFocus}
          onClick={(event) => {
            event.stopPropagation();
            rc.send(`expand:${chipNode}`);
          }}
        >
          {open ? segment.expanded : text}
        </button>
      </>
    );
  }
  if (stepping) {
    return (
      <>
        {mark}
        <button
          type="button"
          {...common}
          onMouseDown={keepTerminalFocus}
          onClick={(event) => {
            event.stopPropagation();
            rc.send(`select:${execution}`);
          }}
        >
          {text}
        </button>
      </>
    );
  }
  return (
    <>
      {mark}
      <span {...common}>{text}</span>
    </>
  );
}

function Notes({
  row,
  rc,
  muted,
}: {
  row: ShellVizRow;
  rc: RowContext;
  muted: boolean;
}): ReactNode {
  const notes = row.annotations ?? [];
  if (notes.length === 0) {
    return null;
  }
  return (
    <span className={cx("sf-shell-annotations", muted && "sv-dim")}>
      {notes.map((watch) => {
        const key = `${row.id}:${watch.scopeId ?? watch.scope ?? ""}:${watch.name}`;
        const shortened = watch.fullLength !== undefined && watch.fullLength > watch.value.length;
        return (
          <button
            key={key}
            type="button"
            className={cx("sf-shell-annotation", rc.noteOpen === key && "open")}
            title={watchDetail(watch)}
            aria-expanded={rc.noteOpen === key}
            onMouseDown={keepTerminalFocus}
            onClick={(event) => {
              event.stopPropagation();
              rc.setNoteOpen(rc.noteOpen === key ? null : key);
            }}
          >
            <span className="sv-var">{watch.name}</span>
            <span className="sv-eq"> = </span>
            <span className="sv-str">
              {JSON.stringify(watch.value)}
              {shortened ? "…" : ""}
            </span>
          </button>
        );
      })}
    </span>
  );
}

function Row({
  row,
  pane,
  rc,
  className,
  caret,
}: {
  row: ShellVizRow;
  pane: "original" | "visual";
  rc: RowContext;
  className?: string;
  caret?: boolean;
}): ReactNode {
  const failedInSegments = row.segments.some((segment) => segment.state === "fail");
  const structural = row.role === "head" || row.role === "mid" || row.role === "tail";
  const failedStatement = row.state === "fail" && !failedInSegments && !structural;
  const muted = rc.dimming && !row.active;
  const marked = new Set<string>();
  const segmentKeys = occurrenceKeys(
    row.segments.map((segment) => `${segment.node ?? ""}:${segment.range?.join("-") ?? ""}`),
  );
  const openNote = (row.annotations ?? []).find(
    (watch) => rc.noteOpen === `${row.id}:${watch.scopeId ?? watch.scope ?? ""}:${watch.name}`,
  );
  return (
    <div
      className={cx(
        "sf-shell-row",
        row.role && `r-${row.role}`,
        row.state && `s-${row.state}`,
        row.active && "active",
        className,
      )}
      data-row={row.id}
      style={{ "--sv-depth": String(Math.max(0, row.depth)) } as CSSProperties}
    >
      {failedStatement ? (
        <span className="sf-shell-gutter sv-fail" title={row.meta ?? "Failed"}>
          ×
        </span>
      ) : rc.playheadRow === row.id && pane === "visual" ? (
        <span className="sf-shell-gutter sf-shell-playhead" title="Running" />
      ) : null}
      {rc.inspector && row.node !== undefined && pane === "visual" ? (
        <button
          type="button"
          className={cx(
            "sf-shell-node-select",
            rc.presentation.preferences.selectedNode === row.node && "on",
          )}
          title="Command details"
          aria-label="Command details"
          onMouseDown={keepTerminalFocus}
          onClick={(event) => {
            event.stopPropagation();
            rc.send(`select:${row.node}`);
          }}
        />
      ) : null}
      <div className="sf-shell-line">
        {rc.effects && row.effects.length > 0 ? (
          <span className={cx("sf-shell-effects", muted && "sv-dim")}>
            {row.effects.map((effect) => (
              <span
                key={effect.kind}
                className="sf-shell-effect"
                data-effect={effect.kind}
                title={`${effect.label}: ${effect.why}`}
              >
                {effect.glyph}
              </span>
            ))}{" "}
          </span>
        ) : null}
        {row.segments.map((segment, index) => {
          const execution = executionOf(segment, row);
          const failMark =
            segment.state === "fail" && execution !== undefined && !marked.has(execution);
          if (failMark && execution !== undefined) marked.add(execution);
          return (
            <Segment
              key={segmentKeys[index]}
              segment={segment}
              row={row}
              pane={pane}
              rc={rc}
              failMark={failMark}
              last={index === row.segments.length - 1}
            />
          );
        })}
        {caret ? <span className="sf-shell-caret" aria-hidden="true" /> : null}
        {row.meta ? (
          <span className={cx("sf-shell-meta", row.state === "fail" && "sv-fail")}>{row.meta}</span>
        ) : null}
        {pane === "visual" ? <Notes row={row} rc={rc} muted={muted} /> : null}
      </div>
      {openNote ? <div className="sf-shell-note-detail">{watchDetail(openNote)}</div> : null}
    </div>
  );
}

/** The rows a clamped preview shows: a window around its cursor, under the scope heads it is in. */
function previewWindow(
  rows: readonly ShellVizRow[],
  lines: number,
  presentation: ShellVizPresentation,
  stream: boolean,
): { pinned: ShellVizRow[]; window: ShellVizRow[] } {
  let cursor = 0;
  if (stream) {
    cursor = rows.length - 1;
  } else if (presentation.executing || presentation.running) {
    const running = rows.findIndex((row) => row.segments.some((segment) => segment.active));
    cursor = running === -1 ? 0 : running;
  } else {
    const failed = rows.findIndex(
      (row) => row.state === "fail" || row.segments.some((segment) => segment.state === "fail"),
    );
    cursor = failed === -1 ? 0 : failed;
  }
  let start = Math.max(0, Math.min(cursor - 2, rows.length - lines));
  const pinned: ShellVizRow[] = [];
  if (start > 0) {
    const cap = Math.floor(lines / 3);
    let depth = rows[start]?.depth ?? 0;
    for (let at = start - 1; at >= 0 && pinned.length < cap && depth > 0; at--) {
      const row = rows[at] as ShellVizRow;
      if (row.depth < depth) {
        depth = row.depth;
        if (row.role === "head") pinned.unshift(row);
      }
    }
    // The pinned heads take lines from the window, which still ends where it did.
    start = Math.min(rows.length - 1, start + pinned.length);
  }
  return { pinned, window: rows.slice(start, start + lines - pinned.length) };
}

/** The inspector's replay controls (Play/Pause, Step, Reset, Live, speed and the seek slider). */
function Replay({
  presentation,
  send,
}: {
  presentation: ShellVizPresentation;
  send: (value: string) => void;
}): ReactNode {
  const { timeline, preferences } = presentation;
  const empty = timeline.length === 0;
  const reason = empty ? "No retained history to replay" : undefined;
  const cursor = preferences.cursor ?? timeline.length;
  const button = (value: string, label: string, on = false) => (
    <button
      type="button"
      className={cx("sf-shell-replay-btn", on && "on")}
      disabled={empty}
      title={reason ?? label}
      onMouseDown={keepTerminalFocus}
      onClick={(event) => {
        event.stopPropagation();
        send(value);
      }}
    >
      {label}
    </button>
  );
  return (
    <div className="sf-shell-replay">
      {preferences.playing ? button("pause", "Pause") : button("play", "Play")}
      {button("step", "Step")}
      {button("reset", "Reset")}
      {button("live", "Live", preferences.cursor === undefined)}
      <span className="sf-shell-speed">
        {[0.5, 1, 2, 4].map((speed) => (
          <span key={speed}>
            {button(`speed:${speed}`, `${speed}×`, preferences.speed === speed)}
          </span>
        ))}
      </span>
      <input
        type="range"
        className="sf-shell-seek"
        data-keeps-focus
        min={0}
        max={timeline.length}
        value={Math.min(cursor, timeline.length)}
        disabled={empty}
        title={reason ?? "Seek"}
        aria-label="Seek"
        onChange={(event) => send(`seek:${event.currentTarget.value}`)}
        onKeyDown={(event) => {
          const action =
            event.key === "ArrowRight"
              ? "step"
              : event.key === "ArrowLeft"
                ? `seek:${Math.max(0, cursor - 1)}`
                : event.key === "Home"
                  ? "reset"
                  : event.key === "End"
                    ? "live"
                    : undefined;
          if (action) {
            event.preventDefault();
            send(action);
          }
        }}
      />
      <span className="sf-shell-clock">
        {formatNs(timeline.elapsedNs)} / {formatNs(timeline.durationNs)}
      </span>
    </div>
  );
}

/** The selected command's details: row detail, tips, expansions, variables and effects. */
function Details({ presentation }: { presentation: ShellVizPresentation }): ReactNode {
  const prefs = presentation.preferences;
  const selected = presentation.rows.find(
    (row) =>
      prefs.selectedNode !== undefined &&
      (row.node === prefs.selectedNode ||
        row.segments.some((segment) => segment.node === prefs.selectedNode)),
  );
  if (!selected) {
    return null;
  }
  const lines: string[] = [];
  if (selected.detail) lines.push(selected.detail);
  for (const segment of selected.segments) {
    if (segment.tip) lines.push(segment.tip);
    const node = segment.node ?? selected.node;
    if (segment.expanded && node !== undefined && prefs.expandedNodes.includes(node)) {
      lines.push(segment.expanded);
    }
  }
  for (const watch of selected.annotations ?? []) lines.push(watchDetail(watch));
  for (const effect of selected.effects) lines.push(`${effect.label}: ${effect.why}`);
  return (
    <section className="sf-shell-details open" aria-label="Command details">
      {occurrenceKeys(lines).map((key, index) => (
        <div key={key} className="sf-shell-detail">
          {lines[index]}
        </div>
      ))}
    </section>
  );
}

function Output({ text }: { text: string }): ReactNode {
  const screen = useAnsiScreen(text);
  return (
    <div className="sf-shell-output">
      <TvMini screen={screen} from={0} to={screen.lineCount()} />
    </div>
  );
}

/** See the module docs. */
export function ShellView({ node, root }: KindViewProps): ReactNode {
  const ctx = useSurface();
  const p = node.p;
  const presentation = presentationOf(p.presentation);
  const disclosure = useDisclosure(node);
  const [hoverStep, setHoverStep] = useState<string | null>(null);
  const [hover, setHoverState] = useState<{ pane: string; range: [number, number] } | null>(null);
  const [noteOpen, setNoteOpen] = useState<string | null>(null);
  const preview = previewLines(p.preview);
  const [openFor, setOpenFor] = useViewState<string | null>(node, "shell.open", null);
  const trail = useTrails(presentation?.rows ?? [], p.liveOrigin === true, num(p.replayEpoch));

  if (!presentation) {
    return <div {...root} />;
  }
  const prefs = presentation.preferences;
  const inspector = p.inspector === true;
  const steps = p.steps === true;
  const stream = p.stream === true;
  const split = prefs.split && prefs.view !== "raw";
  const send = (value: string) => ctx.emit({ ev: "action", id: node.id, act: "shell-viz", value });
  // Nothing dims before the run's first retained record.
  const dimming =
    (presentation.running === true || presentation.executing === true) &&
    presentation.timeline.length > 0;
  const playheadRow = dimming
    ? presentation.rows.find((row) => row.segments.some((segment) => segment.active))?.id
    : undefined;
  const rc: RowContext = {
    ctx,
    id: node.id,
    presentation,
    color: prefs.layers.color,
    effects: prefs.layers.effects,
    dimming,
    steps,
    inspector,
    focus: new Set(
      Array.isArray(p.focus) ? p.focus.filter((item) => typeof item === "string") : [],
    ),
    expanded: new Set(prefs.expandedNodes),
    hoverStep,
    setHoverStep,
    linked: null,
    setHover: (pane, range) => setHoverState(range ? { pane, range } : null),
    trail,
    playheadRow,
    noteOpen,
    setNoteOpen,
    send,
  };
  // A hovered source range lights up only in the opposite pane.
  const paneContext = (pane: "original" | "visual"): RowContext =>
    split && hover && hover.pane !== pane ? { ...rc, linked: hover.range } : rc;

  const rows = presentation.rows;
  const previewKey = preview === undefined ? "" : String(preview);
  const expanded = openFor === previewKey;
  const disclosed = disclosure !== null && !disclosure.folded;
  const clampable =
    preview !== undefined &&
    preview > 0 &&
    rows.length > preview &&
    !inspector &&
    !split &&
    !disclosed;
  const clamped = clampable && (disclosure !== null || !expanded);
  const { pinned, window } = clamped
    ? previewWindow(rows, preview, presentation, stream)
    : { pinned: [], window: rows };
  const lastRow = rows[rows.length - 1];
  const unlocated = presentation.watches.filter((watch) => watch.node === undefined);

  const visual = (
    <div className="sf-shell-visual" data-pane={prefs.view}>
      {split ? <div className="sf-shell-pane-head">Pseudo</div> : null}
      {pinned.map((row) => (
        <Row
          key={`pin:${row.id}`}
          row={row}
          pane="visual"
          rc={paneContext("visual")}
          className="sf-shell-pinned"
        />
      ))}
      {window.map((row) => (
        <Row
          key={row.id}
          row={row}
          pane="visual"
          rc={paneContext("visual")}
          caret={stream && row === lastRow}
        />
      ))}
      {unlocated.length > 0 ? (
        <div className="sf-shell-row sf-shell-unlocated">
          <div className="sf-shell-line">
            <span className="sf-shell-meta">Unlocated variable setters</span>
            <Notes
              row={{ id: "unlocated", depth: 0, segments: [], effects: [], annotations: unlocated }}
              rc={rc}
              muted={false}
            />
          </div>
        </div>
      ) : null}
    </div>
  );

  const onMenu = (event: MouseEvent<HTMLButtonElement>) => {
    event.stopPropagation();
    const box = event.currentTarget.getBoundingClientRect();
    const entries: TspMenuEntry[] = [
      ...LAYERS.map(([layer, label]) => ({
        id: `layer:${layer}`,
        label,
        checked: prefs.layers[layer],
      })),
      "-",
      {
        id: "split",
        label: "Split",
        checked: prefs.split,
        ...(prefs.view === "raw" ? { disabled: "Raw is single-pane" } : {}),
      },
      { id: "inspect", label: "Inspect" },
    ];
    openMenu(ctx.sf, entries, box.left, box.bottom + 2, (entry) => send(entry.id));
  };

  return (
    <div
      {...root}
      className={cx(
        root.className,
        steps && "sv-steps",
        dimming && "sv-running",
        !prefs.layers.color && "sv-mono",
        clamped && "clamped",
        inspector && "inspector",
      )}
      data-view={prefs.view}
      data-lang={typeof p.lang === "string" ? p.lang : undefined}
      data-cwd={typeof p.cwd === "string" ? p.cwd : undefined}
    >
      <div className="sf-shell-toolbar">
        <span className="sf-shell-view-toggle">
          {(["raw", "pseudo"] as const).map((view) => (
            <button
              key={view}
              type="button"
              className={cx(prefs.view === view && "on")}
              aria-pressed={prefs.view === view}
              onMouseDown={keepTerminalFocus}
              onClick={(event) => {
                event.stopPropagation();
                if (prefs.view !== view) send(`view:${view}`);
              }}
            >
              {view === "raw" ? "Raw" : "Pseudo"}
            </button>
          ))}
        </span>
        <button
          type="button"
          className="sf-shell-menu-trigger"
          aria-label="Shell view options"
          title="Shell view options"
          onMouseDown={keepTerminalFocus}
          onClick={onMenu}
        >
          <svg className="ico" viewBox="0 0 16 16" aria-hidden="true">
            <path d="M3 4.5h10M3 8h10M3 11.5h10" />
          </svg>
        </button>
      </div>
      {inspector && presentation.message ? (
        <div className="sf-shell-message">{presentation.message}</div>
      ) : null}
      {inspector ? <Replay presentation={presentation} send={send} /> : null}
      <div className={cx("sf-shell-panes", split && "split")}>
        {split ? (
          <div className="sf-shell-original">
            <div className="sf-shell-pane-head">Original</div>
            {presentation.original.map((row) => (
              <Row key={row.id} row={row} pane="original" rc={paneContext("original")} />
            ))}
          </div>
        ) : null}
        {visual}
      </div>
      {clampable ? (
        <MoreButton
          className="sf-shell-more"
          label={disclosure || !expanded ? "Expand" : "Show less"}
          open={!clamped}
          title="Show the whole command"
          onClick={() => {
            if (disclosure) disclosure.expand();
            else setOpenFor(expanded ? null : previewKey);
          }}
        />
      ) : null}
      {inspector ? <Details presentation={presentation} /> : null}
      {inspector && presentation.output ? <Output text={presentation.output} /> : null}
      {inspector && presentation.timeline.trimmed ? (
        <div className="sf-shell-message warn">
          Replay history/output trimmed to retained limits
        </div>
      ) : null}
    </div>
  );
}
