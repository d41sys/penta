/** Progress and motion kinds: https://docs.stencil.so/tern/elements/motion.html */

import {
  type CSSProperties,
  type ReactNode,
  useCallback,
  useEffect,
  useId,
  useLayoutEffect,
  useRef,
  useSyncExternalStore,
} from "react";
import type { TspDocument } from "../document";
import type { TspSpan } from "../protocol";
import { useSurface } from "../view/context";
import { cx, type KindView, type KindViewProps, num, str } from "../view/node";
import { plainText, Spans } from "../view/spans";
import { IconGlyph } from "./icons";
import { ChartView } from "./motionChart";
import {
  blockShares,
  clampParts,
  easeOutCubic,
  formatDuration,
  formatRate,
  slotKey,
  tokenColor,
} from "./motionMath";
import "../styles/motion.css";

type Vars = CSSProperties & Record<`--${string}`, string | number>;

function prefersReducedMotion(): boolean {
  return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

function clamp01(value: number): number {
  return Math.min(1, Math.max(0, value));
}

/**
 * ARIA of a meter drawn with custom DOM (a track, a ring, a grid): a native `<meter>` can't hold
 * those parts, so the node takes the `meter` role.
 */
function meterRole(now: number | undefined, max: number, label?: string, text?: string) {
  return {
    role: "meter",
    "aria-valuemin": 0,
    "aria-valuemax": max,
    "aria-valuenow": now,
    "aria-label": label,
    "aria-valuetext": text,
  };
}

/** Whether a Spans prop has any text to show. */
function hasText(text: unknown): boolean {
  return plainText(text) !== "";
}

// ─── spinner ────────────────────────────────────────────────────────────────

const STRIPS: Readonly<Record<string, readonly string[]>> = {
  braille: ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"],
  starburst: ["·", "✢", "✳", "✶", "✻", "✽", "✻", "✶", "✳", "✢"],
};
const SPINNER_STYLES = new Set(["braille", "dots", "starburst", "orbit"]);

/** Penta's Spindle mark: a lens turning about its long axis, threads crossing it. */
function Spindle(): ReactNode {
  return (
    <span className="sf-spindle" aria-hidden="true">
      <svg viewBox="0 0 16 16" aria-hidden="true">
        <g className="spin">
          <path className="body" d="M8 1.5C11.2 4.6 11.2 11.4 8 14.5C4.8 11.4 4.8 4.6 8 1.5Z" />
          <path className="thread" d="M5.7 5.2H10.3M5.2 8H10.8M5.7 10.8H10.3" />
        </g>
      </svg>
    </span>
  );
}

function SpinnerIndicator({ style, spindle }: { style: string; spindle: boolean }): ReactNode {
  if (spindle) {
    return <Spindle />;
  }
  if (style === "dots") {
    return (
      <span className="sf-dots" aria-hidden="true">
        <i />
        <i />
        <i />
      </span>
    );
  }
  if (style === "orbit") {
    return (
      <span className="sf-orbit" aria-hidden="true">
        <i />
      </span>
    );
  }
  const frames = STRIPS[style] ?? STRIPS.braille ?? [];
  return (
    <span className={cx("sf-spin", style)} aria-hidden="true">
      <span className="strip">
        {frames.map((frame, i) => (
          // Frames repeat within a strip; their place is their identity.
          <span key={slotKey("k", i)}>{frame}</span>
        ))}
      </span>
    </span>
  );
}

function SpinnerView({ node, root }: KindViewProps): ReactNode {
  const { doc } = useSurface();
  const p = node.p;
  const style = typeof p.style === "string" && SPINNER_STYLES.has(p.style) ? p.style : "braille";
  const parent = node.parent ? doc.get(node.parent) : undefined;
  const spindle =
    style === "starburst" && (parent?.p.chatPart === "working" || parent?.p.role === "omp.working");
  const label = plainText(p.label);
  const aria = typeof p.aria === "string" ? {} : { role: "img", "aria-label": label || "Working" };
  return (
    <span {...root} {...aria}>
      <SpinnerIndicator style={style} spindle={spindle} />
      <span className={cx("lbl", !label && "sf-hidden")}>
        <Spans text={p.label} />
      </span>
    </span>
  );
}

// ─── shimmer ────────────────────────────────────────────────────────────────

function ShimmerView({ node, root }: KindViewProps): ReactNode {
  const p = node.p;
  const text: string | readonly TspSpan[] = Array.isArray(p.spans)
    ? (p.spans as TspSpan[])
    : (str(p.text) ?? "");
  const palette =
    p.palette && typeof p.palette === "object" ? (p.palette as Record<string, unknown>) : {};
  const style: Vars = { ...root.style };
  const lo = tokenColor(palette.low);
  const mid = tokenColor(palette.mid);
  const hi = tokenColor(palette.high);
  if (lo) style["--sh-lo"] = lo;
  if (mid) style["--sh-mid"] = mid;
  if (hi) style["--sh-hi"] = hi;
  return (
    <span
      {...root}
      className={cx(root.className, p.mode === "kitt" && "kitt")}
      role="status"
      style={style}
      aria-label={root["aria-label"] ?? plainText(text)}
    >
      <span className="sf-fx-shimmer">
        <Spans text={text} />
      </span>
    </span>
  );
}

// ─── elapsed ────────────────────────────────────────────────────────────────

/** One clock for every running timer on screen: a 100 ms tick while any timer listens. */
const clockListeners = new Set<() => void>();
let clockTimer = 0;

function subscribeClock(listener: () => void): () => void {
  clockListeners.add(listener);
  if (!clockTimer) {
    clockTimer = window.setInterval(() => {
      for (const notify of clockListeners) notify();
    }, 100);
  }
  return () => {
    clockListeners.delete(listener);
    if (clockListeners.size === 0) {
      window.clearInterval(clockTimer);
      clockTimer = 0;
    }
  };
}

function noSubscription(): () => void {
  return () => {};
}

/**
 * When each timer's `age` arrived, per document and node id, so a remount (a node moved between
 * regions, a hidden pane shown again) keeps counting from the same start.
 */
const anchors = new WeakMap<TspDocument, Map<string, { age: number; at: number }>>();

function anchorOf(doc: TspDocument, id: string, age: number): { age: number; at: number } {
  let byId = anchors.get(doc);
  if (!byId) {
    byId = new Map();
    anchors.set(doc, byId);
  }
  let anchor = byId.get(id);
  if (!anchor || anchor.age !== age) {
    anchor = { age, at: performance.now() };
    byId.set(id, anchor);
  }
  return anchor;
}

/** Milliseconds a timer shows at `now`: counting up from a positive age, down to 0 from a negative one. */
function timerMs(anchor: { age: number; at: number }, now: number): number {
  const since = Math.max(0, now - anchor.at);
  return anchor.age >= 0 ? anchor.age + since : Math.max(0, -anchor.age - since);
}

function ElapsedView({ node, root }: KindViewProps): ReactNode {
  const { doc } = useSurface();
  const p = node.p;
  const age = num(p.age) ?? 0;
  const stopped = num(p.stopped);
  const format = p.format === "clock" ? "clock" : "short";
  const anchor = anchorOf(doc, node.id, age);
  const running = stopped === undefined && (age >= 0 || timerMs(anchor, performance.now()) > 0);
  const text = useSyncExternalStore(running ? subscribeClock : noSubscription, () =>
    formatDuration(stopped ?? timerMs(anchor, performance.now()), format),
  );
  return (
    <span {...root} role="timer">
      {text}
    </span>
  );
}

// ─── rate ───────────────────────────────────────────────────────────────────

const RATE_EASE_MS = 420;

function RateView({ node, root }: KindViewProps): ReactNode {
  const value = num(node.p.value) ?? 0;
  const unit = str(node.p.unit);
  const element = useRef<HTMLElement | null>(null);
  const shown = useRef<number | null>(null);
  const rootRef = root.ref;
  const ref = useCallback(
    (el: HTMLElement | null) => {
      element.current = el;
      rootRef(el);
    },
    [rootRef],
  );
  // The view owns the text (no React children), so easing frames never fight reconciliation.
  useLayoutEffect(() => {
    const el = element.current;
    if (!el) {
      return undefined;
    }
    const from = shown.current;
    if (from === null || from === value || prefersReducedMotion()) {
      shown.current = value;
      el.textContent = formatRate(value, unit);
      return undefined;
    }
    const start = performance.now();
    let frame = 0;
    const step = (now: number) => {
      const t = (now - start) / RATE_EASE_MS;
      const current = from + (value - from) * easeOutCubic(t);
      shown.current = current;
      el.textContent = formatRate(current, unit);
      if (t < 1) {
        frame = requestAnimationFrame(step);
      }
    };
    frame = requestAnimationFrame(step);
    return () => cancelAnimationFrame(frame);
  }, [value, unit]);
  return <span {...root} ref={ref} />;
}

// ─── progress ───────────────────────────────────────────────────────────────

function ProgressView({ node, root }: KindViewProps): ReactNode {
  const value = num(node.p.value);
  const percent = value === undefined ? undefined : Math.round(clamp01(value) * 100);
  return (
    <div
      {...root}
      className={cx(root.className, percent === undefined && "indeterminate")}
      role="progressbar"
      aria-valuemin={0}
      aria-valuemax={100}
      aria-valuenow={percent}
    >
      <div className="track">
        <div
          className="fill"
          style={percent === undefined ? undefined : { width: `${percent}%` }}
        />
      </div>
      <span className={cx("lbl", !hasText(node.p.label) && "sf-hidden")}>
        <Spans text={node.p.label} />
      </span>
    </div>
  );
}

// ─── meter ──────────────────────────────────────────────────────────────────

interface MeterPart {
  start: number;
  value: number;
  color?: string;
  gap: boolean;
  hatch: boolean;
  label?: string;
}

interface MeterMark {
  at: number;
  tone?: string;
  title?: string;
  icon?: string;
}

const METER_STYLES = new Set(["bar", "ring", "blocks", "wave"]);
const METER_SIZES = new Set(["sm", "md", "lg"]);
const BLOCK_ROWS: Readonly<Record<string, number>> = { sm: 2, md: 5, lg: 10 };

function meterParts(raw: unknown): MeterPart[] | undefined {
  if (!Array.isArray(raw) || raw.length === 0) {
    return undefined;
  }
  const entries = raw.filter((e): e is Record<string, unknown> => !!e && typeof e === "object");
  const values = clampParts(entries.map((e) => num(e.value) ?? 0));
  let start = 0;
  return entries.map((entry, i) => {
    const value = values[i] ?? 0;
    const part: MeterPart = {
      start,
      value,
      color: tokenColor(entry.token),
      gap: entry.token === "track",
      hatch: entry.hatch === true,
      label: str(entry.label),
    };
    start += value;
    return part;
  });
}

function meterMarks(raw: unknown): MeterMark[] {
  if (!Array.isArray(raw)) {
    return [];
  }
  return raw.flatMap((entry) => {
    if (!entry || typeof entry !== "object" || !("at" in entry)) {
      return [];
    }
    const at = num(entry.at);
    if (at === undefined) {
      return [];
    }
    const e: Record<string, unknown> = entry;
    return [{ at: clamp01(at), tone: str(e.tone), title: str(e.title), icon: str(e.icon) }];
  });
}

/** `[data-level]` from the thresholds: `bad` at or past `bad`, else `warn` at or past `warn`. */
function meterLevel(value: number | undefined, thresholds: unknown): "warn" | "bad" | undefined {
  if (value === undefined || !thresholds || typeof thresholds !== "object") {
    return undefined;
  }
  const t = thresholds as { warn?: unknown; bad?: unknown };
  const bad = num(t.bad);
  const warn = num(t.warn);
  if (bad !== undefined && value >= bad) return "bad";
  if (warn !== undefined && value >= warn) return "warn";
  return undefined;
}

/** A mask that breaks a bar track for each icon mark, `--sf-mt-gap` wide. */
function gapMask(marks: readonly MeterMark[]): string {
  const stops = marks
    .filter((mark) => mark.icon)
    .map((mark) => mark.at * 100)
    .sort((a, b) => a - b)
    .map((at) => {
      const lo = `calc(${at}% - var(--sf-mt-gap, 14px) / 2)`;
      const hi = `calc(${at}% + var(--sf-mt-gap, 14px) / 2)`;
      return `#000 ${lo}, transparent ${lo}, transparent ${hi}, #000 ${hi}`;
    });
  return `linear-gradient(90deg, #000 0, ${stops.join(", ")}, #000 100%)`;
}

/** Grows each fill from zero over 0.6 s the first time the meter shows (`meter-fill`). */
function useMeterFill(box: { current: Element | null }): void {
  useLayoutEffect(() => {
    const el = box.current;
    if (!el || prefersReducedMotion()) {
      return;
    }
    const options = { duration: 600, easing: "cubic-bezier(0.16, 1, 0.3, 1)" };
    for (const fill of el.querySelectorAll<HTMLElement>(".sf-mt-fill, .sf-mt-part")) {
      fill.animate(
        [
          { left: "0%", width: "0%" },
          { left: fill.style.left || "0%", width: fill.style.width },
        ],
        options,
      );
    }
    for (const arc of el.querySelectorAll<SVGElement>(".sf-mt-ring .arc")) {
      arc.animate(
        [
          { strokeDasharray: "0 100", strokeDashoffset: "0" },
          {
            strokeDasharray: arc.style.strokeDasharray,
            strokeDashoffset: arc.style.strokeDashoffset,
          },
        ],
        options,
      );
    }
  }, [box]);
}

function MeterBar({
  value,
  parts,
  marks,
}: {
  value: number | undefined;
  parts: MeterPart[] | undefined;
  marks: MeterMark[];
}): ReactNode {
  const gapped = marks.some((mark) => mark.icon);
  const last = parts ? parts.length - 1 : -1;
  return (
    <div className={cx("sf-mt-track", gapped && "gapped")}>
      <div className="sf-mt-in" style={gapped ? { maskImage: gapMask(marks) } : undefined}>
        {gapped && <div className="sf-mt-rail" />}
        {parts
          ? parts.map((part, i) => (
              <div
                // Parts are positional: a part's place on the track is its identity.
                key={slotKey("k", i)}
                className={cx(
                  "sf-mt-part",
                  i === 0 && "first",
                  i === last && "last",
                  part.hatch && "hatch",
                  part.gap && "gap",
                )}
                title={part.label}
                style={
                  {
                    left: `${part.start * 100}%`,
                    width: `${part.value * 100}%`,
                    ...(part.color ? { "--pc": part.color } : {}),
                  } as Vars
                }
              />
            ))
          : value !== undefined && (
              <div className="sf-mt-fill" style={{ width: `${value * 100}%` }} />
            )}
      </div>
      {marks.map((mark, i) => (
        <div
          key={slotKey("k", i)}
          className={cx("sf-mt-mark", mark.icon && "icon")}
          data-tone={mark.tone}
          title={mark.title}
          style={{ left: `${mark.at * 100}%` }}
        >
          {mark.icon && <IconGlyph name={mark.icon} />}
        </div>
      ))}
    </div>
  );
}

const RING_R = 6;

function MeterRing({
  value,
  parts,
  marks,
}: {
  value: number | undefined;
  parts: MeterPart[] | undefined;
  marks: MeterMark[];
}): ReactNode {
  const arcs: MeterPart[] = parts ?? [{ start: 0, value: value ?? 0, gap: false, hatch: false }];
  return (
    <svg className="sf-mt-ring" viewBox="0 0 16 16" aria-hidden="true">
      <circle className="track" cx="8" cy="8" r={RING_R} />
      <g transform="rotate(-90 8 8)">
        {arcs.map((arc, i) => (
          <circle
            key={slotKey("k", i)}
            className={cx(
              "arc",
              arc.gap && "gap",
              arc.hatch && "hatch",
              arc.value <= 0 && "sf-hidden",
            )}
            cx="8"
            cy="8"
            r={RING_R}
            pathLength={100}
            style={
              {
                strokeDasharray: `${arc.value * 100} 100`,
                strokeDashoffset: `${-arc.start * 100}`,
                ...(arc.color ? { "--pc": arc.color } : {}),
              } as Vars
            }
          >
            {arc.label && <title>{arc.label}</title>}
          </circle>
        ))}
      </g>
      {marks.map((mark, i) => {
        const angle = mark.at * Math.PI * 2 - Math.PI / 2;
        const cos = Math.cos(angle);
        const sin = Math.sin(angle);
        return (
          <line
            key={slotKey("k", i)}
            className="mark"
            data-tone={mark.tone}
            x1={8 + cos * (RING_R - 2.2)}
            y1={8 + sin * (RING_R - 2.2)}
            x2={8 + cos * (RING_R + 2.2)}
            y2={8 + sin * (RING_R + 2.2)}
          />
        );
      })}
    </svg>
  );
}

function MeterBlocks({
  value,
  parts,
  cells,
}: {
  value: number | undefined;
  parts: MeterPart[] | undefined;
  cells: number;
}): ReactNode {
  const out: Array<{ on: boolean; part?: MeterPart }> = [];
  if (parts) {
    const shares = blockShares(
      parts.map((part) => part.value),
      cells,
    );
    parts.forEach((part, i) => {
      for (let n = 0; n < (shares[i] ?? 0); n++) out.push({ on: !part.gap, part });
    });
  } else {
    const on = Math.round((value ?? 0) * cells);
    for (let n = 0; n < on; n++) out.push({ on: true });
  }
  while (out.length < cells) out.push({ on: false });
  return (
    <div className="sf-mt-blocks">
      {out.slice(0, cells).map((cell, i) => (
        <i
          // Cells are a fixed grid; the index is the cell.
          key={slotKey("c", i)}
          className={cx(cell.on && "on", cell.part?.hatch && "hatch")}
          title={cell.part?.label}
          style={cell.part?.color ? ({ "--pc": cell.part.color } as Vars) : undefined}
        />
      ))}
    </div>
  );
}

/** Two waves travel across mirrored round bars whose height eases to `level` (90 ms time constant). */
function MeterWave({ level }: { level: number }): ReactNode {
  const box = useRef<HTMLSpanElement | null>(null);
  const canvas = useRef<HTMLCanvasElement | null>(null);
  const target = useRef(level);
  const current = useRef(0);
  target.current = level;
  const active = level > 0;
  useEffect(() => {
    const host = box.current;
    const cv = canvas.current;
    const g = cv?.getContext("2d");
    if (!host || !cv || !g) {
      return undefined;
    }
    let timer = 0;
    let last = performance.now();
    const paint = () => {
      const now = performance.now();
      const style = getComputedStyle(host);
      const still =
        prefersReducedMotion() || style.getPropertyValue("--sf-wave").trim() === "still";
      const dt = now - last;
      last = now;
      current.current = still
        ? target.current
        : target.current + (current.current - target.current) * Math.exp(-dt / 90);
      const dpr = window.devicePixelRatio || 1;
      const w = host.clientWidth;
      const h = host.clientHeight;
      if (cv.width !== Math.round(w * dpr) || cv.height !== Math.round(h * dpr)) {
        cv.width = Math.round(w * dpr);
        cv.height = Math.round(h * dpr);
      }
      g.setTransform(dpr, 0, 0, dpr, 0, 0);
      g.clearRect(0, 0, w, h);
      g.fillStyle = style.color;
      const bar = h >= 40 ? 3 : 2;
      const count = Math.max(1, Math.floor((w + bar) / (bar * 2)));
      const t = still ? 0 : now;
      const lvl = clamp01(current.current);
      for (let i = 0; i < count; i++) {
        const swing =
          0.6 * Math.sin(i * 0.38 + t * 0.0042) + 0.4 * Math.sin(i * 0.17 - t * 0.0027 + 1.3);
        const bh = Math.max(bar, h * lvl * (0.3 + 0.7 * Math.abs(swing)));
        const x = i * bar * 2;
        g.beginPath();
        g.roundRect(x, (h - bh) / 2, bar, bh, bar / 2);
        g.fill();
      }
      // A silent wave rests as a row of dots; a held one checks back for the pane to show again.
      if (active || current.current >= 0.002) {
        timer = window.setTimeout(paint, still ? 250 : 1000 / 30);
      }
    };
    paint();
    return () => window.clearTimeout(timer);
  }, [active]);
  return (
    <span className="sf-mt-wave" aria-hidden="true" ref={box}>
      <canvas ref={canvas} />
    </span>
  );
}

function MeterView({ node, root }: KindViewProps): ReactNode {
  const p = node.p;
  const box = useRef<HTMLElement | null>(null);
  const rootRef = root.ref;
  const ref = useCallback(
    (el: HTMLElement | null) => {
      box.current = el;
      rootRef(el);
    },
    [rootRef],
  );
  useMeterFill(box);
  const shape = typeof p.style === "string" && METER_STYLES.has(p.style) ? p.style : "bar";
  const size = typeof p.size === "string" && METER_SIZES.has(p.size) ? p.size : "sm";
  const raw = num(p.value);
  const value = raw === undefined ? undefined : clamp01(raw);
  const parts = meterParts(p.parts);
  const marks = meterMarks(p.marks);
  const shown = parts ? parts.reduce((sum, part) => sum + part.value, 0) : value;
  const level = meterLevel(value, p.thresholds);
  const steps = num(p.steps);
  const stepped =
    shape === "blocks" &&
    steps !== undefined &&
    Number.isInteger(steps) &&
    steps >= 1 &&
    steps <= 20
      ? steps
      : undefined;
  const title =
    root.title ??
    (parts?.some((part) => part.label)
      ? parts
          .filter((part) => part.label)
          .map((part) => `${part.label} ${Math.round(part.value * 100)}%`)
          .join(" · ")
      : undefined);
  const style: Vars = { ...root.style };
  if (shown !== undefined) style["--sf-meter"] = shown;
  let gauge: ReactNode;
  if (shape === "ring") {
    gauge = <MeterRing value={value} parts={parts} marks={marks} />;
  } else if (shape === "blocks") {
    gauge = (
      <MeterBlocks value={value} parts={parts} cells={stepped ?? (BLOCK_ROWS[size] ?? 2) * 10} />
    );
  } else if (shape === "wave") {
    gauge = <MeterWave level={shown ?? 0} />;
  } else {
    gauge = <MeterBar value={value} parts={parts} marks={marks} />;
  }
  return (
    <div
      {...root}
      ref={ref}
      className={cx(root.className, shown === undefined && "unknown")}
      data-style={shape}
      data-size={size}
      data-level={level}
      data-steps={stepped}
      {...meterRole(
        shown === undefined ? undefined : Math.round(shown * 100),
        100,
        root["aria-label"],
      )}
      title={title}
      style={style}
    >
      {gauge}
      {hasText(p.label) && (
        <span className="sf-mt-lbl">
          <Spans text={p.label} />
        </span>
      )}
      {hasText(p.total) && (
        <span className="sf-mt-total">
          <Spans text={p.total} />
        </span>
      )}
    </div>
  );
}

// ─── effort ─────────────────────────────────────────────────────────────────

const EFFORT_LEVELS = ["off", "minimal", "low", "medium", "high", "xhigh", "max"];

function EffortView({ node, root }: KindViewProps): ReactNode {
  const fire = useId();
  const level = str(node.p.level) ?? "";
  const rung = EFFORT_LEVELS.indexOf(level);
  return (
    <span
      {...root}
      className={cx(root.className, rung < 0 && "unknown")}
      data-level={level || undefined}
      {...meterRole(
        Math.max(0, rung),
        6,
        root["aria-label"] ?? "Thinking effort",
        level || undefined,
      )}
      style={{ ...root.style, "--rung": Math.max(0, rung) } as Vars}
    >
      <svg className="sf-eff" viewBox="0 0 16 16" aria-hidden="true">
        <defs>
          <linearGradient id={fire} x1="0" y1="1" x2="0" y2="0">
            <stop className="lo" offset="0" />
            <stop className="hi" offset="1" />
          </linearGradient>
        </defs>
        <path
          className="crown"
          fill={`url(#${fire})`}
          d="M3.6 6.2C3.4 3.9 4.8 2.6 5.3 0.9C5.9 2.4 6.4 3.1 7 3.5C7.3 1.9 7.9 0.6 8.9-1C9.3 1.2 10.1 2.4 10.7 3.3C11.2 2.6 11.5 1.8 11.6 0.9C12.6 2.4 12.7 4.4 12.4 6.2C11.3 4.8 9.8 4.1 8 4.1C6.2 4.1 4.7 4.8 3.6 6.2Z"
        />
        <circle className="track" cx="8" cy="9" r="5.25" />
        <circle className="arc" cx="8" cy="9" r="5.25" pathLength={6} transform="rotate(-90 8 9)" />
        <circle className="blaze" cx="8" cy="9" r="5.25" stroke={`url(#${fire})`} />
        <path
          className="ember"
          fill={`url(#${fire})`}
          d="M8 6.6C8.9 7.6 9.7 8.4 9.7 9.6C9.7 10.6 8.9 11.3 8 11.3C7.1 11.3 6.3 10.6 6.3 9.6C6.3 8.8 6.8 8.3 7.2 7.8C7.4 8.4 7.7 8.7 8 8.8C8.2 8.1 8.1 7.4 8 6.6Z"
        />
      </svg>
    </span>
  );
}

export const MOTION_VIEWS: Record<string, KindView> = {
  spinner: SpinnerView,
  shimmer: ShimmerView,
  elapsed: ElapsedView,
  rate: RateView,
  progress: ProgressView,
  meter: MeterView,
  chart: ChartView,
  effort: EffortView,
};
