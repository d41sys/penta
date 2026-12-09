/**
 * Pure math behind the motion kinds (https://docs.stencil.so/tern/elements/motion.html): timer
 * and rate text, chart value domains and number formats, the scatter frontier and axis ticks,
 * and meter block shares. No DOM, no view imports.
 */

import ompDark from "../theme/omp/dark.json";

/** `elapsed` text for `ms` (negative shows as zero): `12.3s`/`4m 05s`/`1h 02m` or `0:12`/`4:05`/`1:02:03`. */
export function formatDuration(ms: number, format: "short" | "clock"): string {
  const safe = Number.isFinite(ms) ? Math.max(0, ms) : 0;
  const total = Math.floor(safe / 1000);
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  const pad = (n: number) => String(n).padStart(2, "0");
  if (format === "clock") {
    return h > 0 ? `${h}:${pad(m)}:${pad(s)}` : `${m}:${pad(s)}`;
  }
  if (total < 60) {
    // Tenths, rounded down so the timer never runs ahead.
    const tenths = Math.floor(safe / 100);
    return `${Math.floor(tenths / 10)}.${tenths % 10}s`;
  }
  return h > 0 ? `${h}h ${pad(m)}m` : `${m}m ${pad(s)}s`;
}

/** Span tokens with a `--sf-c-<token>` colour. */
const COLOR_TOKENS = new Set([
  "muted",
  "dim",
  "accent",
  "success",
  "warning",
  "error",
  "info",
  "link",
  "num",
  "path",
  "key",
  "ins",
  "del",
  "code",
]);
const TONE_COLORS: Readonly<Record<string, string>> = {
  pending: "var(--live)",
  neutral: "var(--t1)",
  user: "var(--omp-customMessageLabel, var(--sf-user))",
};
const THEME_KEYS = new Set(Object.keys(ompDark.colors));
/** omp theme keys whose nearest semantic token isn't evident from the name. */
const NEAREST: Readonly<Record<string, string>> = {
  toolDiffAdded: "ins",
  toolDiffRemoved: "del",
  syntaxNumber: "num",
  syntaxType: "info",
  mdLink: "link",
  mdLinkUrl: "path",
  statusLinePath: "path",
  mdCode: "code",
  thinkingOff: "dim",
  thinkingMinimal: "muted",
  thinkingLow: "info",
  thinkingMedium: "accent",
  thinkingHigh: "warning",
  thinkingXhigh: "error",
};

function nearestToken(key: string): string {
  const near = NEAREST[key];
  if (near) return near;
  if (/error|Removed|Untracked|Dirty/.test(key)) return "error";
  if (/success|Added|Clean|Staged/.test(key)) return "success";
  if (/warning|Cost|Spend/.test(key)) return "warning";
  if (/muted|dim|Sep|Comment|Context|Border|Text/i.test(key)) return "muted";
  return "accent";
}

/**
 * The CSS colour a `token` names (its first space-separated word): a colour span token reads
 * `--sf-c-<token>`; an omp theme key reads `--omp-<key>` over its nearest semantic token's colour.
 * Undefined for a token that names no colour (`strong`, unknown words).
 */
export function tokenColor(token: unknown): string | undefined {
  if (typeof token !== "string") return undefined;
  const first = token.trim().split(/\s+/)[0] ?? "";
  if (COLOR_TOKENS.has(first)) return `var(--sf-c-${first})`;
  const tone = TONE_COLORS[first];
  if (tone) return tone;
  if (THEME_KEYS.has(first) && !first.endsWith("Bg")) {
    return `var(--omp-${first}, var(--sf-c-${nearestToken(first)}))`;
  }
  return undefined;
}

/** `rate` text: one decimal below 100, none from 100 up, then ` unit`. */
export function formatRate(value: number, unit?: string): string {
  const v = Number.isFinite(value) ? value : 0;
  const text = Math.abs(v) >= 99.95 ? String(Math.round(v)) : (Math.round(v * 10) / 10).toFixed(1);
  return unit ? `${text} ${unit}` : text;
}

/** Ease-out cubic, `t` in 0–1. */
export function easeOutCubic(t: number): number {
  const c = Math.min(1, Math.max(0, t));
  return 1 - (1 - c) ** 3;
}

/** A value with at most three significant digits, `k`/`M`/`B` suffixes and a true minus sign. */
export function shortNumber(value: number): string {
  if (!Number.isFinite(value)) {
    return "–";
  }
  const abs = Math.abs(value);
  const sign = value < 0 ? "−" : "";
  const scales: Array<[number, string]> = [
    [1e9, "B"],
    [1e6, "M"],
    [1e3, "k"],
  ];
  for (const [scale, suffix] of scales) {
    if (abs >= scale * 0.9995) {
      return `${sign}${sig3(abs / scale)}${suffix}`;
    }
  }
  return `${sign}${sig3(abs)}`;
}

function sig3(abs: number): string {
  if (abs === 0) {
    return "0";
  }
  const digits = Math.max(0, 2 - Math.floor(Math.log10(abs)));
  return String(Number(abs.toFixed(Math.min(digits, 6))));
}

/** A value with its unit: currency leads (`$51.4`), `%`/`×`/`°` attach (`64%`), words follow a space. */
export function withUnit(value: number, unit: string | undefined): string {
  const text = shortNumber(value);
  if (!unit) {
    return text;
  }
  if (/^[$€£¥]$/.test(unit)) {
    return text.startsWith("−") ? `−${unit}${text.slice(1)}` : `${unit}${text}`;
  }
  if (/^[%×°]/.test(unit)) {
    return `${text}${unit}`;
  }
  return `${text} ${unit}`;
}

const NICE = [1, 1.2, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10];

/** The smallest "nice" number (1, 1.2, 1.5, 2, 2.5, 3, 4, 5, 6 or 8 × 10ⁿ) at or above `value` > 0. */
function niceCeil(value: number): number {
  if (!(value > 0) || !Number.isFinite(value)) {
    return 1;
  }
  const power = 10 ** Math.floor(Math.log10(value));
  const step = NICE.find((n) => n * power >= value * (1 - 1e-9)) ?? 10;
  return step * power;
}

/**
 * A line/area chart's value domain: fixed `min`/`max` when given, else 0 (or a nice value below the
 * smallest negative) to a nice value just above the largest value or mark.
 */
export function lineDomain(
  values: readonly number[],
  fixedMin: number | undefined,
  fixedMax: number | undefined,
): [number, number] {
  const finite = values.filter(Number.isFinite);
  const hi = finite.length > 0 ? Math.max(...finite) : 0;
  const lo = finite.length > 0 ? Math.min(...finite) : 0;
  const min = fixedMin ?? (lo < 0 ? -niceCeil(-lo) : 0);
  const max = fixedMax ?? (hi > 0 ? niceCeil(hi * 1.04) : hi < 0 ? 0 : 1);
  return [min, max];
}

/** `value` as a 0–1 fraction of `[min, max]`, clamped; 0 when the domain is degenerate. */
export function fraction(value: number, min: number, max: number): number {
  if (!(max > min) || !Number.isFinite(min) || !Number.isFinite(max)) {
    return 0;
  }
  return Math.min(1, Math.max(0, (value - min) / (max - min)));
}

/** Indexes of `count` x labels to keep: all up to 8, else 8 spread evenly including both ends. */
export function thinLabels(count: number, keep = 8): number[] {
  if (count <= keep) {
    return Array.from({ length: count }, (_, i) => i);
  }
  const out = new Set<number>();
  for (let i = 0; i < keep; i++) {
    out.add(Math.round((i * (count - 1)) / (keep - 1)));
  }
  return [...out];
}

/** Cells each part fills in a grid of `cells`: rounded cumulative shares, so the total matches the rounded sum. */
export function blockShares(parts: readonly number[], cells: number): number[] {
  let sum = 0;
  let before = 0;
  return parts.map((part) => {
    sum += part;
    const upTo = Math.round(sum * cells);
    const n = Math.max(0, upTo - before);
    before = Math.max(before, upTo);
    return n;
  });
}

/** Parts clamped in order so they never sum past 1: an overflowing part is cut, later ones get 0. */
export function clampParts(parts: readonly number[]): number[] {
  let left = 1;
  return parts.map((part) => {
    const v = Math.min(left, Math.max(0, Number.isFinite(part) ? part : 0));
    left -= v;
    return v;
  });
}

export type Frontier = "up-left" | "up-right" | "down-left" | "down-right";

/**
 * Indexes of the points no other point beats toward `corner` (none at least as good on both
 * axes and better on one; equal points all stay), sorted by x.
 */
export function paretoFront(
  points: ReadonlyArray<{ x: number; y: number }>,
  corner: Frontier,
): number[] {
  const sx = corner.endsWith("left") ? -1 : 1;
  const sy = corner.startsWith("up") ? 1 : -1;
  const front: number[] = [];
  points.forEach((p, i) => {
    const beaten = points.some((q, j) => {
      if (j === i) return false;
      const dx = (q.x - p.x) * sx;
      const dy = (q.y - p.y) * sy;
      return dx >= 0 && dy >= 0 && (dx > 0 || dy > 0);
    });
    if (!beaten) front.push(i);
  });
  return front.sort((a, b) => (points[a]?.x ?? 0) - (points[b]?.x ?? 0));
}

/** Round linear ticks covering `[lo, hi]` (at most `count` + 1), with the padded domain they span. */
export function linearTicks(lo: number, hi: number, count: number): number[] {
  if (!(hi > lo)) {
    return [lo];
  }
  const raw = (hi - lo) / count;
  const power = 10 ** Math.floor(Math.log10(raw));
  const step = ([1, 2, 2.5, 5, 10].find((n) => n * power >= raw) ?? 10) * power;
  const ticks: number[] = [];
  for (let v = Math.ceil(lo / step - 1e-9) * step; v <= hi + step * 1e-9; v += step) {
    ticks.push(Number(v.toPrecision(12)));
  }
  return ticks;
}

/** Log₁₀ ticks over `[lo, hi]` (> 0): 1, 2, 5 × 10ⁿ, or powers of ten alone over a wide span. */
export function logTicks(lo: number, hi: number): number[] {
  const from = Math.floor(Math.log10(lo));
  const to = Math.ceil(Math.log10(hi));
  const mults = to - from > 3 ? [1] : [1, 2, 5];
  const ticks: number[] = [];
  for (let e = from; e <= to; e++) {
    for (const m of mults) {
      const v = Number((m * 10 ** e).toPrecision(12));
      if (v >= lo * (1 - 1e-9) && v <= hi * (1 + 1e-9)) ticks.push(v);
    }
  }
  return ticks;
}

/** The heatmap level of a cell value: `n` (no data), 0 (empty), 1–4. */
export function heatLevel(value: unknown): "n" | "0" | "1" | "2" | "3" | "4" {
  if (typeof value !== "number" || !Number.isFinite(value)) return "n";
  if (value <= 0) return "0";
  if (value <= 0.25) return "1";
  if (value <= 0.5) return "2";
  if (value <= 0.75) return "3";
  return "4";
}

/**
 * React key of an element whose place is its identity: bars, cells, series and dots that the
 * spec keeps by index so they ease in place instead of re-entering.
 */
export function slotKey(prefix: string, index: number): string {
  return `${prefix}${index}`;
}
