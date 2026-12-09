import type { UiLocale } from "../appearance";

/**
 * The pure maths of folding a finished command's output (Tern's `fold_output_lines`): which
 * buffer rows a fold hides, how many of them it keeps for unfolding, and re-wrapping kept rows
 * for a terminal whose width changed since they were hidden.
 */

/** Rows a fold shows above and below its fold row (Tern folds to the first and last lines). */
export const FOLD_EDGE_LINES = 5;

/** Most rows one command keeps: `foldLines` or an eighth of the scrollback, whichever is more. */
export function retentionCap(foldLines: number, scrollback: number): number {
  return Math.min(Math.max(foldLines, Math.floor(scrollback / 8)), scrollback);
}

interface FoldRange {
  /** The first row of the command's output, in buffer rows. */
  start: number;
  /** One past the last output row. */
  end: number;
  /** Hidden rows must end at or before this row (the first row of the visible screen). */
  limit: number;
  /** `foldOutputLines`: output longer than this folds; 0 never folds. */
  foldLines: number;
  scrollback: number;
}

interface FoldPlan {
  /** The first hidden row; the fold row takes its place. */
  hideStart: number;
  /** One past the last hidden row. */
  hideEnd: number;
  /** Hidden rows kept from the top of the hidden range, for unfolding. */
  keepBefore: number;
  /** Hidden rows kept from the bottom of the hidden range. */
  keepAfter: number;
  /** Hidden rows dropped between the two kept parts, over the retention cap. */
  dropped: number;
}

/** How `range` folds, or null when it stays as printed. */
export function planFold(range: FoldRange): FoldPlan | null {
  const { start, end, limit, foldLines, scrollback } = range;
  const total = end - start;
  if (foldLines <= 0 || total <= foldLines) {
    return null;
  }
  const edge = Math.min(FOLD_EDGE_LINES, Math.floor(foldLines / 2));
  const hideStart = start + edge;
  const hideEnd = Math.min(end - edge, limit);
  const hidden = hideEnd - hideStart;
  // One fold row replaces the hidden rows: hiding a single row saves nothing.
  if (hidden < 2) {
    return null;
  }
  const shown = total - hidden;
  const budget = Math.max(0, retentionCap(foldLines, scrollback) - shown);
  if (hidden <= budget) {
    return { hideStart, hideEnd, keepBefore: hidden, keepAfter: 0, dropped: 0 };
  }
  const keepBefore = Math.ceil(budget / 2);
  const keepAfter = budget - keepBefore;
  return { hideStart, hideEnd, keepBefore, keepAfter, dropped: hidden - budget };
}

/** The text of a fold row (`folded`, `open`) or of the row standing for dropped rows. */
export function foldLabel(
  count: number,
  kind: "folded" | "open" | "dropped",
  locale: UiLocale,
): string {
  const n = count.toLocaleString(locale);
  if (locale === "vi") {
    return kind === "folded"
      ? `⋯ ${n} dòng đã gập · Mở ra`
      : kind === "open"
        ? `⌃ ${n} dòng · Gập lại`
        : `⋯ ${n} dòng không được giữ`;
  }
  const lines = count === 1 ? "line" : "lines";
  return kind === "folded"
    ? `⋯ ${n} ${lines} folded · Unfold`
    : kind === "open"
      ? `⌃ ${n} ${lines} · Fold`
      : `⋯ ${n} ${lines} not kept`;
}

/** The part of an xterm.js buffer line that re-wrapping needs. */
export interface WrapRow {
  readonly length: number;
  isWrapped: boolean;
  getTrimmedLength(): number;
  /** 0 for the second cell of a wide character. */
  getWidth(col: number): number;
  hasContent(col: number): number | boolean;
  copyCellsFrom(src: this, srcCol: number, destCol: number, length: number, reverse: boolean): void;
}

/** How many of `row`'s cells belong to its logical line, given the row after it. */
function usedCells(row: WrapRow, next: WrapRow | undefined): number {
  if (!next?.isWrapped) {
    return row.getTrimmedLength();
  }
  // A wide character that did not fit at the end of a row leaves its last cell empty.
  const last = row.length - 1;
  if (last > 0 && !row.hasContent(last) && next.length > 1 && next.getWidth(0) === 2) {
    return last;
  }
  return row.length;
}

/**
 * `rows` re-wrapped to `cols` columns, keeping every cell's colours and never splitting a wide
 * character. `blank` makes an empty row `cols` wide. Rows already `cols` wide come back as is.
 */
export function rewrapRows<R extends WrapRow>(
  rows: readonly R[],
  cols: number,
  blank: () => R,
): R[] {
  if (rows.every((row) => row.length === cols)) {
    return [...rows];
  }
  const out: R[] = [];
  let dest: R | null = null;
  let x = 0;
  for (let i = 0; i < rows.length; i++) {
    const row = rows[i] as R;
    if (!row.isWrapped || dest === null) {
      dest = blank();
      dest.isWrapped = false;
      out.push(dest);
      x = 0;
    }
    const used = usedCells(row, rows[i + 1]);
    let col = 0;
    while (col < used) {
      if (x >= cols) {
        dest = blank();
        dest.isWrapped = true;
        out.push(dest);
        x = 0;
      }
      let n = Math.min(used - col, cols - x);
      // Never split a wide character: move it to the next row whole.
      if (n < used - col && row.getWidth(col + n) === 0) {
        n -= 1;
      }
      if (n <= 0) {
        if (x === 0) {
          n = Math.min(used - col, 1);
        } else {
          x = cols;
          continue;
        }
      }
      dest.copyCellsFrom(row, col, x, n, false);
      col += n;
      x += n;
    }
  }
  return out;
}
