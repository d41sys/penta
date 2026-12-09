/**
 * Pure layout math for the chrome kinds: which status segments drop or truncate when the strip is
 * narrow (https://docs.stencil.so/tern/elements/chrome.html#status) and where an anchored overlay
 * card goes (https://docs.stencil.so/tern/elements/chrome.html#overlay).
 */

export interface StatusItem {
  /** Left or right group. */
  side: "l" | "r";
  /** A `seg` (only segments drop or truncate). */
  seg: boolean;
  priority: number;
  /** Width drawn whole, in px. */
  natural: number;
  /** `min.w` in px: the segment truncates down to it instead of dropping. */
  min?: number;
}

export interface StatusFit {
  /** Indexes hidden for room. */
  dropped: Set<number>;
  /** Indexes allowed to truncate. */
  shrinks: Set<number>;
}

/**
 * Drops the lowest-priority segments while the row overflows. On a tie the segment farthest from
 * its edge goes first: positions interleave from the edges inwards (left 1st, right 1st, left 2nd,
 * …) and the later position drops first. Segments with a minimum count only it and truncate. The
 * last segment standing stays and truncates.
 */
export function fitStatus(items: readonly StatusItem[], width: number, gap: number): StatusFit {
  const dropped = new Set<number>();
  const shrinks = new Set<number>();
  const left = items.flatMap((item, i) => (item.side === "l" ? [i] : []));
  const right = items.flatMap((item, i) => (item.side === "r" ? [i] : []));
  const edgeRank = new Map<number, number>();
  for (const [k, i] of left.entries()) edgeRank.set(i, 2 * k);
  for (const [k, i] of right.entries()) edgeRank.set(i, 2 * (right.length - 1 - k) + 1);

  const total = (count: (item: StatusItem) => number): number => {
    let sum = 0;
    let shown = 0;
    let groups = 0;
    for (const group of [left, right]) {
      let inGroup = 0;
      for (const i of group) {
        if (dropped.has(i)) continue;
        sum += count(items[i] as StatusItem);
        inGroup += 1;
      }
      if (inGroup > 0) {
        shown += inGroup;
        groups += 1;
      }
    }
    return sum + Math.max(0, shown - groups) * gap + (groups === 2 ? gap : 0);
  };
  const tight = (item: StatusItem): number =>
    item.min === undefined ? item.natural : Math.min(item.natural, item.min);
  const segsShown = () => items.filter((item, i) => item.seg && !dropped.has(i)).length;

  const order = items
    .flatMap((item, i) => (item.seg && item.min === undefined ? [i] : []))
    .sort((a, b) => {
      const pa = (items[a] as StatusItem).priority;
      const pb = (items[b] as StatusItem).priority;
      return pa !== pb ? pa - pb : (edgeRank.get(b) ?? 0) - (edgeRank.get(a) ?? 0);
    });
  for (const i of order) {
    if (total(tight) <= width || segsShown() <= 1) break;
    dropped.add(i);
  }
  if (total((item) => item.natural) > width) {
    items.forEach((item, i) => {
      if (item.seg && item.min !== undefined && !dropped.has(i)) shrinks.add(i);
    });
    if (segsShown() === 1 && total(tight) > width) {
      const last = items.findIndex((item, i) => item.seg && !dropped.has(i));
      if (last >= 0) shrinks.add(last);
    }
  }
  return { dropped, shrinks };
}

export interface Box {
  left: number;
  top: number;
  width: number;
  height: number;
}

export interface Placement {
  left: number;
  top: number;
  /** Set when the card is short of room on its side (its body scrolls). */
  maxHeight?: number;
  above: boolean;
}

const EDGE = 8;

/**
 * Places a card of `card` size beside `anchor` (both relative to the layer of `layer` size): on
 * `side` when it fits there or that side has at least as much room, else flipped; clamped 8px
 * inside the layer, with a max height when short of room.
 */
export function placeAnchored(
  layer: { width: number; height: number },
  anchor: Box,
  card: { width: number; height: number },
  side: "above" | "below",
  gap: number,
  left: number,
): Placement {
  const roomBelow = layer.height - EDGE - (anchor.top + anchor.height + gap);
  const roomAbove = anchor.top - gap - EDGE;
  const preferred = side === "above" ? roomAbove : roomBelow;
  const other = side === "above" ? roomBelow : roomAbove;
  const keep = card.height <= preferred || preferred >= other;
  const above = keep ? side === "above" : side !== "above";
  const room = Math.max(0, above ? roomAbove : roomBelow);
  const height = Math.min(card.height, room);
  const top = above ? anchor.top - gap - height : anchor.top + anchor.height + gap;
  const maxLeft = Math.max(EDGE, layer.width - EDGE - card.width);
  return {
    left: Math.min(Math.max(EDGE, left), maxLeft),
    top: Math.max(EDGE, top),
    ...(card.height > room ? { maxHeight: room } : {}),
    above,
  };
}
