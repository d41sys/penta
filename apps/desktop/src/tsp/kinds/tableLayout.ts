/**
 * `table` column sizing and cell truncation (https://docs.stencil.so/tern/elements/data.html#table):
 * pure functions over measured widths, so the view only measures and draws.
 */

export interface ColumnMeasure {
  /** Widest cell or header as drawn, padding included, in px. */
  natural: number;
  /** Share of spare width; 0 or less never grows. */
  grow: number;
  /** Lower hides first; ties hide the rightmost first. */
  priority: number;
}

/**
 * Width of each column in px, or null for a hidden one. Columns hide lowest priority first until
 * the rest fit (a `grow` column counting as at most `growCap`) or one is left; spare width goes to
 * `grow` columns by share; overflow takes `grow` columns down to `growCap` first, then shrinks
 * every column in proportion.
 */
export function layoutColumns(
  cols: readonly ColumnMeasure[],
  available: number,
  growCap: number,
): Array<number | null> {
  const fitWidth = (col: ColumnMeasure) =>
    col.grow > 0 ? Math.min(col.natural, growCap) : col.natural;
  const shown = cols.map((_, index) => index);
  const sum = (indices: readonly number[], width: (col: ColumnMeasure) => number) =>
    indices.reduce((total, index) => total + width(cols[index] as ColumnMeasure), 0);

  while (shown.length > 1 && sum(shown, fitWidth) > available) {
    let drop = 0;
    for (let at = 1; at < shown.length; at += 1) {
      if (
        (cols[shown[at] as number] as ColumnMeasure).priority <=
        (cols[shown[drop] as number] as ColumnMeasure).priority
      ) {
        drop = at;
      }
    }
    shown.splice(drop, 1);
  }

  const widths = new Map<number, number>(
    shown.map((index) => [index, (cols[index] as ColumnMeasure).natural]),
  );
  const total = sum(shown, (col) => col.natural);
  if (total <= available) {
    const shares = sum(shown, (col) => Math.max(0, col.grow));
    if (shares > 0) {
      const spare = available - total;
      for (const index of shown) {
        const col = cols[index] as ColumnMeasure;
        widths.set(index, col.natural + (spare * Math.max(0, col.grow)) / shares);
      }
    }
  } else {
    let excess = total - available;
    const give = (index: number) => {
      const col = cols[index] as ColumnMeasure;
      return col.grow > 0 ? Math.max(0, col.natural - growCap) : 0;
    };
    const givable = shown.reduce((acc, index) => acc + give(index), 0);
    if (givable > 0) {
      const take = Math.min(excess, givable);
      for (const index of shown) {
        widths.set(index, (widths.get(index) as number) - (take * give(index)) / givable);
      }
      excess -= take;
    }
    if (excess > 0) {
      const now = shown.reduce((acc, index) => acc + (widths.get(index) as number), 0);
      const scale = now > 0 ? Math.max(0, now - excess) / now : 0;
      for (const index of shown) {
        widths.set(index, (widths.get(index) as number) * scale);
      }
    }
  }
  return cols.map((_, index) => widths.get(index) ?? null);
}

/** Keeps the end of `text`: `…wxyz`, the longest that `fits`. */
export function truncateStart(text: string, fits: (candidate: string) => boolean): string {
  if (fits(text)) {
    return text;
  }
  const chars = Array.from(text);
  let low = 0;
  let high = chars.length;
  while (low < high) {
    const mid = Math.ceil((low + high) / 2);
    if (fits(`…${chars.slice(chars.length - mid).join("")}`)) low = mid;
    else high = mid - 1;
  }
  return `…${chars.slice(chars.length - low).join("")}`;
}

/** Keeps both ends of `text`; a path drops whole directories from its middle first. */
export function truncateMiddle(text: string, fits: (candidate: string) => boolean): string {
  if (fits(text)) {
    return text;
  }
  const segments = text.split("/");
  if (segments.length > 2) {
    const first = segments[0] as string;
    const last = segments[segments.length - 1] as string;
    const inner = segments.slice(1, -1);
    for (let drop = 1; drop <= inner.length; drop += 1) {
      const start = Math.floor((inner.length - drop) / 2);
      const candidate = [
        first,
        ...inner.slice(0, start),
        "…",
        ...inner.slice(start + drop),
        last,
      ].join("/");
      if (fits(candidate)) {
        return candidate;
      }
    }
  }
  const chars = Array.from(text);
  const cut = (keep: number) =>
    `${chars.slice(0, Math.ceil(keep / 2)).join("")}…${chars.slice(chars.length - Math.floor(keep / 2)).join("")}`;
  let low = 0;
  let high = chars.length - 1;
  while (low < high) {
    const mid = Math.ceil((low + high) / 2);
    if (fits(cut(mid))) low = mid;
    else high = mid - 1;
  }
  return cut(low);
}
