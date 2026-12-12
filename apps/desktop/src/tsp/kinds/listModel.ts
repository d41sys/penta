/**
 * Pure logic behind the list kinds (https://docs.stencil.so/tern/elements/lists.html): filter
 * marking, span cutting, the picker's catalog, row layout and windowing, fact formats.
 */

import type { TspSpan, TspText } from "../protocol";

/** A UTF-16 `[from, to)` range in a label's plain text. */
export type TextRange = readonly [number, number];

/** A run of a label after cutting it at marked ranges; `mark` runs are drawn as hits. */
export interface MarkedRun {
  span: TspSpan;
  mark: boolean;
}

/** Ranges as `[[0, 2]]` pairs or `{from, to}` tables, dropping malformed and empty ones. */
export function parseRanges(value: unknown): TextRange[] {
  if (!Array.isArray(value)) {
    return [];
  }
  const ranges: TextRange[] = [];
  for (const entry of value) {
    const pair = Array.isArray(entry)
      ? entry
      : entry && typeof entry === "object" && "from" in entry && "to" in entry
        ? [entry.from, entry.to]
        : [];
    const [from, to] = pair;
    if (typeof from === "number" && typeof to === "number" && to > from) {
      ranges.push([from, to]);
    }
  }
  return ranges.sort((a, b) => a[0] - b[0]);
}

/**
 * Where `query` marks `text`: the first contiguous case-insensitive occurrence of the trimmed
 * query, else a fuzzy subsequence match with adjacent hits merged; nothing when neither matches.
 */
export function filterRanges(text: string, query: string): TextRange[] {
  const needle = query.trim().toLowerCase();
  if (!needle) {
    return [];
  }
  const hay = text.toLowerCase();
  const at = hay.indexOf(needle);
  if (at >= 0) {
    return [[at, at + needle.length]];
  }
  const ranges: Array<[number, number]> = [];
  let next = 0;
  for (let index = 0; index < hay.length && next < needle.length; index += 1) {
    if (hay[index] !== needle[next]) {
      continue;
    }
    next += 1;
    const last = ranges[ranges.length - 1];
    if (last && last[1] === index) {
      last[1] = index + 1;
    } else {
      ranges.push([index, index + 1]);
    }
  }
  return next === needle.length ? ranges : [];
}

/** Cuts `text` at `ranges`, keeping each run's style; runs inside a range are marked. */
export function markRuns(text: TspText | unknown, ranges: readonly TextRange[]): MarkedRun[] {
  const spans: readonly TspSpan[] =
    typeof text === "string"
      ? [{ t: text }]
      : Array.isArray(text)
        ? (text as TspSpan[]).filter((span) => span && typeof span.t === "string")
        : [];
  const runs: MarkedRun[] = [];
  let offset = 0;
  for (const span of spans) {
    const start = offset;
    const end = start + span.t.length;
    offset = end;
    let at = start;
    for (const [from, to] of ranges) {
      if (to <= at || from >= end) {
        continue;
      }
      if (from > at) {
        runs.push({ span: { ...span, t: span.t.slice(at - start, from - start) }, mark: false });
        at = from;
      }
      const stop = Math.min(to, end);
      runs.push({ span: { ...span, t: span.t.slice(at - start, stop - start) }, mark: true });
      at = stop;
    }
    if (at < end) {
      runs.push({
        span: at === start ? span : { ...span, t: span.t.slice(at - start) },
        mark: false,
      });
    }
  }
  return runs;
}

/** `open-file` → `Open file`: the label a menu row gets from its id. */
export function labelFromId(id: string): string {
  const words = id.replace(/[-_]+/g, " ").trim();
  return words.charAt(0).toUpperCase() + words.slice(1);
}

/** `1,604`. */
export function thousands(value: number): string {
  return Math.round(value).toLocaleString("en-US");
}

/** A number as a compact fact: `3`, `1.5k`, `272k`, `1.6M`. */
export function compactNumber(value: number): string {
  const abs = Math.abs(value);
  const scaled = (divisor: number, unit: string) => {
    const amount = value / divisor;
    const text = Math.abs(amount) >= 100 ? String(Math.round(amount)) : amount.toFixed(1);
    return `${text.replace(/\.0$/, "")}${unit}`;
  };
  if (abs >= 1e9) return scaled(1e9, "B");
  if (abs >= 1e6) return scaled(1e6, "M");
  if (abs >= 1e3) return scaled(1e3, "k");
  return Number.isInteger(value) ? String(value) : value.toFixed(abs >= 10 ? 0 : 1);
}

/** Milliseconds as an elapsed timer: `12.3s`, `2m12s`, `1h5m`, `3d2h`. */
export function formatElapsed(ms: number): string {
  const seconds = Math.max(0, ms) / 1000;
  if (seconds < 60) {
    return `${seconds.toFixed(1)}s`;
  }
  const whole = Math.floor(seconds);
  if (whole < 3600) {
    return `${Math.floor(whole / 60)}m${whole % 60}s`;
  }
  if (whole < 86_400) {
    return `${Math.floor(whole / 3600)}h${Math.floor((whole % 3600) / 60)}m`;
  }
  return `${Math.floor(whole / 86_400)}d${Math.floor((whole % 86_400) / 3600)}h`;
}

/** The first two non-space characters of `text`, for an avatar. */
export function initials(text: string): string {
  return [...text.replace(/\s+/g, "")].slice(0, 2).join("").toUpperCase();
}

/** A stable hue (0–359) for an avatar seed. */
export function seedHue(seed: string): number {
  let hash = 2166136261;
  for (let index = 0; index < seed.length; index += 1) {
    hash = Math.imul(hash ^ seed.charCodeAt(index), 16777619);
  }
  return (hash >>> 0) % 360;
}

/* ─── Picker catalog and rows ─────────────────────────────────────────────── */

/** A picker row's data (`PickerItem`); fields are read defensively where drawn. */
export interface PickerItem {
  readonly id: string;
  readonly [field: string]: unknown;
}

interface PickerGroup {
  readonly group: string;
  readonly label: TspText;
  readonly count?: number;
}

export type PickerLayout = "rows" | "cards" | "timeline" | "tree" | "tiles";

function isItem(value: unknown): value is PickerItem {
  return (
    !!value &&
    typeof value === "object" &&
    "id" in value &&
    typeof value.id === "string" &&
    value.id !== ""
  );
}

/** The catalog after `items`, then `itemsAdd` upserts, then `itemsDel` removals. */
export function applyCatalog(
  base: ReadonlyMap<string, PickerItem> | undefined,
  items: unknown,
  add: unknown,
  del: unknown,
): Map<string, PickerItem> {
  const catalog = new Map<string, PickerItem>(Array.isArray(items) ? [] : base);
  if (Array.isArray(items)) {
    for (const item of items) {
      if (isItem(item)) catalog.set(item.id, item);
    }
  }
  if (Array.isArray(add)) {
    for (const item of add) {
      if (isItem(item)) catalog.set(item.id, item);
    }
  }
  if (Array.isArray(del)) {
    for (const id of del) {
      if (typeof id === "string") catalog.delete(id);
    }
  }
  return catalog;
}

export type PickerEntry =
  | { readonly kind: "item"; readonly item: PickerItem }
  | { readonly kind: "group"; readonly group: PickerGroup };

/** What `order` shows (catalog order when absent): known items and group headers. */
export function orderEntries(
  catalog: ReadonlyMap<string, PickerItem>,
  order: unknown,
  windowed: boolean,
): PickerEntry[] {
  if (!Array.isArray(order)) {
    return [...catalog.values()].map((item) => ({ kind: "item", item }));
  }
  const entries: PickerEntry[] = [];
  for (const entry of order) {
    if (typeof entry === "string") {
      const item = catalog.get(entry);
      if (item) entries.push({ kind: "item", item });
    } else if (
      !windowed &&
      entry &&
      typeof entry === "object" &&
      "group" in entry &&
      typeof entry.group === "string"
    ) {
      entries.push({ kind: "group", group: entry as PickerGroup });
    }
  }
  return entries;
}

/**
 * `flow = "up"`: the first item ends at the bottom, by the bar. Groups run last first, each
 * keeping its header over its items, which run last first too.
 */
export function flowUp(entries: readonly PickerEntry[]): PickerEntry[] {
  const blocks: PickerEntry[][] = [];
  for (const entry of entries) {
    if (entry.kind === "group" || blocks.length === 0) {
      blocks.push([entry]);
    } else {
      blocks[blocks.length - 1]?.push(entry);
    }
  }
  return blocks.reverse().flatMap((block) => {
    const [head, ...rest] = block;
    if (!head) return [];
    return head.kind === "group" ? [head, ...rest.reverse()] : [...block].reverse();
  });
}

/** Fixed row heights per layout, in px. */
function itemHeight(layout: PickerLayout, snug: boolean, item: PickerItem | undefined): number {
  switch (layout) {
    case "cards":
      return snug ? 48 : 54;
    case "timeline":
      return item?.node === "user" ? 34 : 26;
    case "tree":
      return 24;
    default:
      return snug ? 30 : 36;
  }
}

function groupHeight(snug: boolean): number {
  return snug ? 26 : 32;
}

/** One drawn row of the virtual list: an entry, or a placeholder of a `window`. */
type PickerSlot = PickerEntry | { readonly kind: "hole" };

/** The list's rows laid out top to bottom, possibly a window over a longer list. */
export interface PickerRows {
  readonly count: number;
  readonly height: number;
  top(index: number): number;
  rowHeight(index: number): number;
  /** The row at `y` px from the list's top (clamped). */
  indexAt(y: number): number;
  slot(index: number): PickerSlot;
  /** Index of item `id`, or -1 when it is not loaded. */
  indexOf(id: string): number;
}

/** Rows of a plain (unwindowed) list: each entry at its own height. */
export function plainRows(
  entries: readonly PickerEntry[],
  layout: PickerLayout,
  snug: boolean,
): PickerRows {
  const tops = new Float64Array(entries.length + 1);
  const byId = new Map<string, number>();
  entries.forEach((entry, index) => {
    const height =
      entry.kind === "group" ? groupHeight(snug) : itemHeight(layout, snug, entry.item);
    tops[index + 1] = (tops[index] ?? 0) + height;
    if (entry.kind === "item") byId.set(entry.item.id, index);
  });
  return {
    count: entries.length,
    height: tops[entries.length] ?? 0,
    top: (index) => tops[index] ?? 0,
    rowHeight: (index) => (tops[index + 1] ?? 0) - (tops[index] ?? 0),
    indexAt: (y) => {
      let low = 0;
      let high = entries.length - 1;
      while (low < high) {
        const mid = (low + high + 1) >> 1;
        if ((tops[mid] ?? 0) <= y) low = mid;
        else high = mid - 1;
      }
      return Math.max(0, low);
    },
    slot: (index) => entries[index] ?? { kind: "hole" },
    indexOf: (id) => byId.get(id) ?? -1,
  };
}

/** Largest list a `window` may describe. */
export const PICKER_WINDOW_MAX = 1_048_576;

/**
 * Rows of a `window`: `entries` are rows `at … at + entries.length - 1` of a list `size` long; the
 * rest are placeholders as tall as the first entry, so every row shares one height.
 */
export function windowRows(
  entries: readonly PickerEntry[],
  at: number,
  size: number,
  layout: PickerLayout,
  snug: boolean,
): PickerRows {
  const first = entries[0];
  const height = itemHeight(layout, snug, first?.kind === "item" ? first.item : undefined);
  const count = Math.max(0, Math.min(PICKER_WINDOW_MAX, Math.floor(size)));
  const start = Math.max(0, Math.floor(at));
  const byId = new Map<string, number>();
  entries.forEach((entry, index) => {
    if (entry.kind === "item" && start + index < count) byId.set(entry.item.id, start + index);
  });
  return {
    count,
    height: count * height,
    top: (index) => index * height,
    rowHeight: () => height,
    indexAt: (y) => Math.max(0, Math.min(count - 1, Math.floor(y / height))),
    slot: (index) => entries[index - start] ?? { kind: "hole" },
    indexOf: (id) => byId.get(id) ?? -1,
  };
}

/** Rows `[from, to)` drawn for a viewport at `scrollTop`, `overscan` rows past each edge. */
export function mountedSpan(
  rows: PickerRows,
  scrollTop: number,
  viewport: number,
  overscan: number,
): { from: number; to: number } {
  if (rows.count === 0) {
    return { from: 0, to: 0 };
  }
  const first = rows.indexAt(scrollTop);
  const last = rows.indexAt(scrollTop + Math.max(viewport, 1) - 1);
  return {
    from: Math.max(0, first - overscan),
    to: Math.min(rows.count, last + 1 + overscan),
  };
}

/** Whether rows `[from, to)` hold a placeholder of a window loading `[at, at + loaded)`. */
export function spanNeedsLoad(from: number, to: number, at: number, loaded: number): boolean {
  return from < to && (from < at || to > at + loaded);
}

/** The scroll offset that shows `[top, top + height)` in a viewport, moving the least. */
export function revealOffset(
  scrollTop: number,
  viewport: number,
  top: number,
  height: number,
  where: "start" | "end" | "nearest" = "nearest",
): number {
  if (where === "start") return top;
  if (where === "end") return top + height - viewport;
  if (top < scrollTop) return top;
  if (top + height > scrollTop + viewport) return top + height - viewport;
  return scrollTop;
}

/* ─── Fact columns ────────────────────────────────────────────────────────── */

export type ColumnFormat = "text" | "num" | "price" | "bar" | "time" | "elapsed" | "dim";

export const COLUMN_WIDTHS: Readonly<Record<ColumnFormat, number>> = {
  text: 96,
  num: 52,
  price: 76,
  bar: 44,
  time: 44,
  elapsed: 52,
  dim: 64,
};

export interface ColumnFit {
  readonly format: ColumnFormat;
  readonly priority: number;
  /** Width its widest value wants (text columns grow to it, up to 320px). */
  readonly wants: number;
}

/**
 * Column widths for `room` px of row and the label's `keep` px: text columns grow to their
 * widest value while there is room, narrow back before any column hides, then the lowest
 * priority columns hide first (the later of equal ones first). A hidden column's width is 0.
 */
export function fitColumns(columns: readonly ColumnFit[], room: number, keep = 260): number[] {
  const base = columns.map((column) => COLUMN_WIDTHS[column.format]);
  const grown = columns.map((column, index) =>
    column.format === "text"
      ? Math.max(base[index] ?? 0, Math.min(320, column.wants))
      : (base[index] ?? 0),
  );
  const sum = (widths: readonly number[]) => widths.reduce((total, width) => total + width, 0);
  if (room - sum(grown) >= keep) {
    return grown;
  }
  const widths = [...base];
  // Grow text columns into whatever room is left before anything hides.
  let spare = room - keep - sum(widths);
  if (spare >= 0) {
    return widths.map((width, index) => {
      const extra = Math.min(spare, (grown[index] ?? width) - width);
      spare -= extra;
      return width + extra;
    });
  }
  const order = columns
    .map((column, index) => ({ index, priority: column.priority }))
    .sort((a, b) => a.priority - b.priority || b.index - a.index);
  for (const { index } of order) {
    if (room - sum(widths) >= keep) break;
    widths[index] = 0;
  }
  return widths;
}

/** The `level` slider's heat (0–5) for the step at `index` of `count`. */
export function levelHeat(value: string, index: number, count: number): number {
  if (value === "off" || index <= 0 || count <= 1) {
    return 0;
  }
  return Math.max(1, Math.round((index / (count - 1)) * 5));
}
