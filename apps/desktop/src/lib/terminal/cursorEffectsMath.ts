/** A rectangle in the overlay's CSS pixels. */
export interface Rect {
  readonly x: number;
  readonly y: number;
  readonly w: number;
  readonly h: number;
}

export interface Point {
  readonly x: number;
  readonly y: number;
}

/**
 * A move sets off a trail when it covers at least this many cells (kitty's
 * `cursor_trail_start_threshold`): typing one character never does.
 */
const TRAIL_MIN_CELLS = 2;
/** A move this far (in cell widths, centre to centre) is a jump that also sets off a pulse. */
export const PULSE_MIN_CELLS = 12;
/**
 * The cursor must have rested this long before it moves for the move to animate (kitty's
 * `cursor_trail` delay), so streaming output and full-screen redraws stay still.
 */
export const REST_MS = 80;

const clamp01 = (t: number): number => Math.min(1, Math.max(0, t));
export const easeOutCubic = (t: number): number => 1 - (1 - clamp01(t)) ** 3;
const easeOutQuart = (t: number): number => 1 - (1 - clamp01(t)) ** 4;
export const easeOutExpo = (t: number): number => {
  const c = clamp01(t);
  return c === 1 ? 1 : 1 - 2 ** (-10 * c);
};

export const center = (r: Rect): Point => ({ x: r.x + r.w / 2, y: r.y + r.h / 2 });
const lerp = (a: number, b: number, t: number): number => a + (b - a) * t;

/** How far a move from `from` to `to` goes, centre to centre, in widths of a `cellW` cell. */
export function moveCells(from: Rect, to: Rect, cellW: number): number {
  const a = center(from);
  const b = center(to);
  return cellW > 0 ? Math.hypot(b.x - a.x, b.y - a.y) / cellW : 0;
}

/** Which effects a move sets off, given its length in cells and how long the cursor had rested. */
export function classifyMove(cells: number, restedMs: number): { trail: boolean; pulse: boolean } {
  const rested = restedMs >= REST_MS;
  return {
    trail: rested && cells >= TRAIL_MIN_CELLS,
    pulse: rested && cells >= PULSE_MIN_CELLS,
  };
}

/**
 * Neovide's stretching warp at progress `t`: the cursor's four corners each travel from `from`
 * to `to`, the corners facing the move arriving first and the trailing ones last, so the cursor
 * stretches into a quad and snaps back. Corners in order top-left, top-right, bottom-right,
 * bottom-left.
 */
export function warpQuad(from: Rect, to: Rect, t: number): Point[] {
  const dx = center(to).x - center(from).x;
  const dy = center(to).y - center(from).y;
  const len = Math.hypot(dx, dy) || 1;
  const corners: Array<[number, number]> = [
    [0, 0],
    [1, 0],
    [1, 1],
    [0, 1],
  ];
  return corners.map(([cx, cy]) => {
    // How far this corner leads in the move's direction, from -1 (trailing) to 1 (leading).
    const lead = (((cx - 0.5) * dx) / len + ((cy - 0.5) * dy) / len) * 2;
    // Leading corners take 35 % of the time, trailing ones all of it.
    const span = 0.35 + (1 - clamp01((lead + 1) / 2)) * 0.65;
    const e = easeOutCubic(t / span);
    return {
      x: lerp(from.x + cx * from.w, to.x + cx * to.w, e),
      y: lerp(from.y + cy * from.h, to.y + cy * to.h, e),
    };
  });
}

/**
 * kitty's comet at progress `t`: its head reaches the new cursor fast, its tail follows slowly,
 * and the streak between them tapers from the cursor's breadth to a point.
 */
export function cometStreak(
  from: Rect,
  to: Rect,
  t: number,
): { head: Point; tail: Point; width: number } {
  const a = center(from);
  const b = center(to);
  const head = easeOutExpo(t / 0.3);
  const tail = easeOutQuart(t);
  // The cursor's breadth across the direction of travel: its height for a sideways move.
  const len = Math.hypot(b.x - a.x, b.y - a.y) || 1;
  const breadth = (Math.abs(b.y - a.y) * to.w + Math.abs(b.x - a.x) * to.h) / len;
  return {
    head: { x: lerp(a.x, b.x, head), y: lerp(a.y, b.y, head) },
    tail: { x: lerp(a.x, b.x, tail), y: lerp(a.y, b.y, tail) },
    width: Math.max(2, breadth * 0.85 * (1 - 0.35 * clamp01(t))),
  };
}

/** One particle of the blaze or sparks trails. */
export interface Particle {
  readonly x: number;
  readonly y: number;
  readonly vx: number;
  readonly vy: number;
  /** Seconds before it starts, so the trail fills in from tail to head. */
  readonly delay: number;
  /** Seconds it lives once started. */
  readonly life: number;
  readonly size: number;
  /** Random per particle, 0–1: hue and flicker. */
  readonly seed: number;
}

export type ParticleKind = "blaze" | "sparks";

/** Particles per cell of path, and at least this many. */
const PARTICLE_DENSITY: Record<ParticleKind, { perCell: number; min: number; max: number }> = {
  blaze: { perCell: 3, min: 18, max: 140 },
  sparks: { perCell: 2, min: 14, max: 90 },
};

/**
 * The particles of a `kind` trail from `from` to `to` (cells `cellW` × `cellH`), with `rng`
 * returning values in [0, 1). Blaze: embers along the path that rise and flicker out. Sparks:
 * bright dust flung out of the path that falls under gravity.
 */
export function spawnParticles(
  kind: ParticleKind,
  from: Rect,
  to: Rect,
  cellW: number,
  cellH: number,
  rng: () => number,
): Particle[] {
  const a = center(from);
  const b = center(to);
  const density = PARTICLE_DENSITY[kind];
  const cells = moveCells(from, to, cellW);
  const count = Math.round(Math.min(density.max, Math.max(density.min, cells * density.perCell)));
  const out: Particle[] = [];
  for (let i = 0; i < count; i += 1) {
    // Along the path, with the newest (nearest the cursor) last.
    const along = count === 1 ? 1 : i / (count - 1);
    const jitterX = (rng() - 0.5) * cellW;
    const jitterY = (rng() - 0.5) * cellH * 0.8;
    const seed = rng();
    if (kind === "blaze") {
      out.push({
        x: lerp(a.x, b.x, along) + jitterX,
        y: lerp(a.y, b.y, along) + jitterY,
        vx: (rng() - 0.5) * cellW * 1.5,
        vy: -(1.5 + rng() * 2.5) * cellH,
        delay: along * 0.08,
        life: 0.32 + rng() * 0.28,
        size: cellW * (0.5 + rng() * 0.6),
        seed,
      });
    } else {
      const angle = rng() * Math.PI * 2;
      const speed = (3 + rng() * 7) * cellW;
      out.push({
        x: lerp(a.x, b.x, along) + jitterX * 0.5,
        y: lerp(a.y, b.y, along) + jitterY * 0.5,
        vx: Math.cos(angle) * speed,
        vy: Math.sin(angle) * speed - cellH * 2,
        delay: along * 0.06,
        life: 0.3 + rng() * 0.35,
        size: Math.max(1.5, cellW * (0.22 + rng() * 0.2)),
        seed,
      });
    }
  }
  return out;
}

/** Sparks fall at this many cell heights per second squared; embers rise, slowing down. */
const SPARK_GRAVITY = 18;

/**
 * Where particle `p` is `elapsed` seconds after its trail started, how big and how opaque, or
 * null before it starts and after it dies. `life` is 0 at birth and 1 at death.
 */
export function particleAt(
  kind: ParticleKind,
  p: Particle,
  elapsed: number,
  cellH: number,
): { x: number; y: number; size: number; alpha: number; life: number } | null {
  const age = elapsed - p.delay;
  if (age < 0 || age > p.life) return null;
  const life = age / p.life;
  if (kind === "blaze") {
    // Rises and drifts, slowing (drag), shrinking as it burns out, flickering.
    const drag = 1 - Math.exp(-age * 4);
    const flicker = 0.75 + 0.25 * Math.sin((age * 40 + p.seed * 10) * (0.7 + p.seed));
    return {
      x: p.x + (p.vx * drag) / 4,
      y: p.y + (p.vy * drag) / 4,
      size: p.size * (1 - life * 0.7),
      alpha: (1 - life) ** 1.5 * flicker,
      life,
    };
  }
  return {
    x: p.x + p.vx * age * (1 - life * 0.4),
    y: p.y + p.vy * age + 0.5 * SPARK_GRAVITY * cellH * age * age,
    size: p.size * (1 - life * 0.5),
    alpha: (1 - life) ** 2,
    life,
  };
}

/**
 * The fading echoes of a move at progress `t`: ghost cursors left at `count` points along the
 * path, each appearing as the cursor passes it and fading out; nearest the cursor fade last.
 */
export function echoes(
  from: Rect,
  to: Rect,
  t: number,
  count: number,
): Array<Rect & { alpha: number }> {
  const out: Array<Rect & { alpha: number }> = [];
  for (let i = 0; i < count; i += 1) {
    const along = i / count;
    const born = along * 0.25;
    const age = (t - born) / (0.75 - along * 0.2);
    if (age < 0 || age > 1) continue;
    const scale = 1 - 0.25 * age;
    const w = lerp(from.w, to.w, along) * scale;
    const h = lerp(from.h, to.h, along) * scale;
    const c = {
      x: lerp(center(from).x, center(to).x, along),
      y: lerp(center(from).y, center(to).y, along),
    };
    out.push({
      x: c.x - w / 2,
      y: c.y - h / 2,
      w,
      h,
      alpha: (0.35 + 0.65 * along) * (1 - age) ** 1.3,
    });
  }
  return out;
}

/** The radius a ring from `origin` needs to reach every corner of a `width` × `height` area. */
export function coverRadius(origin: Point, width: number, height: number): number {
  return Math.max(
    Math.hypot(origin.x, origin.y),
    Math.hypot(width - origin.x, origin.y),
    Math.hypot(origin.x, height - origin.y),
    Math.hypot(width - origin.x, height - origin.y),
  );
}

/** How long the cursor takes to glide to its new cell, in ms (Tern's cursor glide). */
export const GLIDE_MS = 110;

/** The gliding cursor's rectangle `t` (0–1, linear time) of the way from `from` to `to`, eased out. */
export function glideRect(from: Rect, to: Rect, t: number): Rect {
  const k = easeOutCubic(t);
  return {
    x: lerp(from.x, to.x, k),
    y: lerp(from.y, to.y, k),
    w: lerp(from.w, to.w, k),
    h: lerp(from.h, to.h, k),
  };
}

/**
 * The part of `cell` a cursor of `shape` covers, as xterm.js draws it: a bar `width` pixels wide
 * on the cell's left, a one-pixel underline, or the whole cell (block, outline).
 */
export function cursorShapeRect(
  shape: "block" | "bar" | "underline" | "outline",
  cell: Rect,
  width: number,
): Rect {
  switch (shape) {
    case "bar":
      return { x: cell.x, y: cell.y, w: Math.max(1, width), h: cell.h };
    case "underline":
      return { x: cell.x, y: cell.y + cell.h - 1, w: cell.w, h: 1 };
    default:
      return cell;
  }
}

/** How long each effect plays, in ms. */
export const DURATION_MS = {
  warp: 170,
  comet: 300,
  blaze: 620,
  sparks: 650,
  echo: 380,
  ripple: 420,
  sonic_boom: 520,
  box_ripple: 420,
  box_boom: 520,
  bell: 700,
} as const;
