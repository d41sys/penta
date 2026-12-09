/**
 * Cutting a `text` node's spans to fit (https://docs.stencil.so/tern/elements/text.html#text):
 * at the end, the start or the middle, a path span shortened by whole leading directories first.
 * A cut inside a span keeps that span's style, ellipsis included. Pure: the view measures.
 */

import type { TspSpan } from "../protocol";

export type Truncate = "end" | "start" | "middle";

const ELLIPSIS = "…";

function length(spans: readonly TspSpan[]): number {
  return spans.reduce((sum, span) => sum + span.t.length, 0);
}

/** The first `n` UTF-16 units of `spans`, never splitting a surrogate pair. */
function head(spans: readonly TspSpan[], n: number): TspSpan[] {
  const out: TspSpan[] = [];
  let left = n;
  for (const span of spans) {
    if (left <= 0) break;
    if (span.t.length <= left) {
      out.push(span);
      left -= span.t.length;
      continue;
    }
    let cut = left;
    if (cut > 0 && /[\uD800-\uDBFF]/.test(span.t[cut - 1] ?? "")) cut -= 1;
    if (cut > 0) out.push({ ...span, t: span.t.slice(0, cut) });
    break;
  }
  return out;
}

/** The last `n` UTF-16 units of `spans`, never splitting a surrogate pair. */
function tail(spans: readonly TspSpan[], n: number): TspSpan[] {
  const out: TspSpan[] = [];
  let left = n;
  for (const span of [...spans].reverse()) {
    if (left <= 0) break;
    if (span.t.length <= left) {
      out.unshift(span);
      left -= span.t.length;
      continue;
    }
    let from = span.t.length - left;
    if (/[\uDC00-\uDFFF]/.test(span.t[from] ?? "")) from += 1;
    if (from < span.t.length) out.unshift({ ...span, t: span.t.slice(from) });
    break;
  }
  return out;
}

/** Appends the ellipsis inside the last span (keeping its style). */
function endWith(spans: TspSpan[]): TspSpan[] {
  const last = spans[spans.length - 1];
  if (!last) return [{ t: ELLIPSIS }];
  return [...spans.slice(0, -1), { ...last, t: `${last.t}${ELLIPSIS}` }];
}

/** Prepends the ellipsis inside the first span. */
function startWith(spans: TspSpan[]): TspSpan[] {
  const first = spans[0];
  if (!first) return [{ t: ELLIPSIS }];
  return [{ ...first, t: `${ELLIPSIS}${first.t}` }, ...spans.slice(1)];
}

/** `spans` cut to `keep` units of text (plus the ellipsis) at `where`; trailing space before an end cut is dropped. */
export function cutSpans(spans: readonly TspSpan[], keep: number, where: Truncate): TspSpan[] {
  const total = length(spans);
  if (keep >= total) return [...spans];
  const n = Math.max(0, keep);
  if (where === "start") return startWith(tail(spans, n));
  if (where === "middle") {
    const front = head(spans, Math.ceil(n / 2));
    const back = tail(spans, Math.floor(n / 2));
    return [...endWith(front), ...back];
  }
  const kept = head(spans, n);
  const last = kept[kept.length - 1];
  if (last) kept[kept.length - 1] = { ...last, t: last.t.replace(/\s+$/, "") };
  return endWith(kept.filter((span, at) => span.t !== "" || at === kept.length - 1));
}

function isPathSpan(span: TspSpan): boolean {
  return (span.s ?? "").split(/\s+/).includes("path") && span.t.includes("/");
}

/** How many leading directories the first `path` span can drop. */
function droppableDirs(spans: readonly TspSpan[]): number {
  const path = spans.find(isPathSpan);
  if (!path) return 0;
  return path.t.replace(/^\//, "").split("/").length - 1;
}

/** `spans` with `k` leading directories of the first `path` span replaced by `…/`. */
function dropDirs(spans: readonly TspSpan[], k: number): TspSpan[] {
  const index = spans.findIndex(isPathSpan);
  if (index < 0 || k <= 0) return [...spans];
  const span = spans[index];
  if (!span) return [...spans];
  const parts = span.t.split("/");
  const lead = span.t.startsWith("/") ? 1 : 0;
  const rest = parts.slice(Math.min(parts.length - 1, lead + k));
  const out = [...spans];
  out[index] = { ...span, t: `${ELLIPSIS}/${rest.join("/")}` };
  return out;
}

/**
 * The longest cut of `spans` that `fits`: for `middle` with a path span, whole leading directories
 * go first, then the middle of the whole text is cut. `fits` must be monotone in the kept length.
 */
export function fitSpans(
  spans: readonly TspSpan[],
  where: Truncate,
  fits: (candidate: readonly TspSpan[]) => boolean,
): TspSpan[] {
  if (fits(spans)) return [...spans];
  let base: readonly TspSpan[] = spans;
  if (where === "middle") {
    const dirs = droppableDirs(spans);
    for (let k = 1; k <= dirs; k += 1) {
      const dropped = dropDirs(spans, k);
      if (fits(dropped)) return dropped;
      base = dropped;
    }
  }
  let low = 0;
  let high = length(base) - 1;
  let best = cutSpans(base, 0, where);
  while (low <= high) {
    const mid = (low + high) >> 1;
    const candidate = cutSpans(base, mid, where);
    if (fits(candidate)) {
      best = candidate;
      low = mid + 1;
    } else {
      high = mid - 1;
    }
  }
  return best;
}
