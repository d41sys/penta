/** How stiff the band is: the share of each pixel pushed past an edge the screen first follows. */
const BAND_STIFFNESS = 0.55;
/** How fast the screen springs back (a critically damped spring's angular frequency, per ms). */
const SPRING_OMEGA = 0.02;
/** The spring has settled once the screen is this close to rest, in pixels. */
export const SPRING_REST_PX = 0.5;

/**
 * Which end of the scrollback a wheel step of `deltaY` pushes past: -1 the top, 1 the bottom,
 * 0 neither (the viewport still has rows to scroll that way). `viewportY` is the first row shown,
 * `baseY` the first row of the screen (the most the viewport scrolls down).
 */
export function overscrollEdge(viewportY: number, baseY: number, deltaY: number): -1 | 0 | 1 {
  if (deltaY < 0 && viewportY <= 0) return -1;
  if (deltaY > 0 && viewportY >= baseY) return 1;
  return 0;
}

/**
 * How far the screen shifts for `distance` pixels pushed past an edge (signed): each pixel moves
 * it less than the last, and it never reaches `limit` (UIScrollView's rubber band).
 */
export function rubberBand(distance: number, limit: number): number {
  if (limit <= 0 || distance === 0) return 0;
  const d = Math.abs(distance);
  return Math.sign(distance) * limit * (1 - 1 / ((d * BAND_STIFFNESS) / limit + 1));
}

/** The distance pushed past an edge that shifts the screen `offset` pixels: `rubberBand`'s inverse. */
export function rubberBandDistance(offset: number, limit: number): number {
  if (limit <= 0 || offset === 0) return 0;
  const share = Math.min(Math.abs(offset) / limit, 0.999);
  return (Math.sign(offset) * limit * (1 / (1 - share) - 1)) / BAND_STIFFNESS;
}

/** The shift `elapsedMs` after a screen shifted `offset` pixels was let go: it eases back to 0. */
export function springBack(offset: number, elapsedMs: number): number {
  const wt = SPRING_OMEGA * Math.max(0, elapsedMs);
  return offset * (1 + wt) * Math.exp(-wt);
}
