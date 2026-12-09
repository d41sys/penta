import type { Terminal } from "@xterm/xterm";
import type { CursorPulse, CursorShape, CursorTrail } from "../appearance";
import {
  center,
  classifyMove,
  cometStreak,
  coverRadius,
  cursorShapeRect,
  DURATION_MS,
  easeOutCubic,
  easeOutExpo,
  echoes,
  GLIDE_MS,
  glideRect,
  moveCells,
  type Particle,
  type ParticleKind,
  particleAt,
  type Rect,
  spawnParticles,
  warpQuad,
} from "./cursorEffectsMath";
import type { TerminalContext, TerminalFeature, TerminalFeatureFactory } from "./features";

/** One running effect: drawn each frame with its progress `t` (0–1) and seconds elapsed. */
interface Effect {
  readonly start: number;
  readonly duration: number;
  draw(g: CanvasRenderingContext2D, t: number, seconds: number): void;
}

interface Palette {
  /** The cursor colour as `r, g, b`. */
  readonly rgb: string;
  readonly dark: boolean;
}

const reducedMotion =
  typeof window === "undefined" ? null : window.matchMedia?.("(prefers-reduced-motion: reduce)");

/** `#rgb` / `#rrggbb` as `r, g, b`; the accent blue for anything else. */
function rgbOf(color: string | undefined): string {
  const hex = color && /^#([0-9a-f]{3}|[0-9a-f]{6})/i.exec(color)?.[1];
  if (!hex) return "27, 166, 224";
  const full = hex.length === 3 ? [...hex].map((c) => c + c).join("") : hex;
  return [0, 2, 4].map((i) => Number.parseInt(full.slice(i, i + 2), 16)).join(", ");
}

function roundRect(g: CanvasRenderingContext2D, r: Rect, radius: number): void {
  g.beginPath();
  g.roundRect(r.x, r.y, r.w, r.h, Math.max(0, Math.min(radius, r.w / 2, r.h / 2)));
}

function inflate(r: Rect, by: number): Rect {
  return { x: r.x - by, y: r.y - by, w: r.w + by * 2, h: r.h + by * 2 };
}

function trailEffect(
  kind: Exclude<CursorTrail, "off">,
  from: Rect,
  to: Rect,
  cell: { w: number; h: number },
  p: Palette,
  now: number,
): Effect {
  const duration = DURATION_MS[kind];
  const c = p.rgb;
  switch (kind) {
    case "warp":
      return {
        start: now,
        duration,
        draw(g, t) {
          const quad = warpQuad(from, to, t);
          // Fades only once it has nearly landed on the real cursor.
          const alpha = 0.9 * (1 - easeOutCubic((t - 0.55) / 0.45));
          g.fillStyle = `rgba(${c}, ${alpha})`;
          g.shadowColor = `rgba(${c}, ${alpha * 0.6})`;
          g.shadowBlur = cell.h * 0.4;
          g.beginPath();
          for (const pt of quad) g.lineTo(pt.x, pt.y);
          g.closePath();
          g.fill();
        },
      };
    case "comet":
      return {
        start: now,
        duration,
        draw(g, t) {
          const { head, tail, width } = cometStreak(from, to, t);
          const dx = head.x - tail.x;
          const dy = head.y - tail.y;
          const len = Math.hypot(dx, dy);
          const fade = 1 - easeOutCubic((t - 0.6) / 0.4);
          if (len > 0.5) {
            const nx = (-dy / len) * (width / 2);
            const ny = (dx / len) * (width / 2);
            const grad = g.createLinearGradient(tail.x, tail.y, head.x, head.y);
            grad.addColorStop(0, `rgba(${c}, 0)`);
            grad.addColorStop(0.55, `rgba(${c}, ${0.35 * fade})`);
            grad.addColorStop(1, `rgba(${c}, ${0.9 * fade})`);
            g.fillStyle = grad;
            g.shadowColor = `rgba(${c}, ${0.7 * fade})`;
            g.shadowBlur = width * 1.2;
            g.beginPath();
            g.moveTo(tail.x, tail.y);
            g.lineTo(head.x + nx, head.y + ny);
            g.arc(
              head.x,
              head.y,
              width / 2,
              Math.atan2(ny, nx),
              Math.atan2(-ny, -nx),
              dx * ny - dy * nx > 0,
            );
            g.closePath();
            g.fill();
          }
          // The glowing head.
          const r = width * 0.9;
          const glow = g.createRadialGradient(head.x, head.y, 0, head.x, head.y, r);
          glow.addColorStop(0, `rgba(255, 255, 255, ${0.7 * fade})`);
          glow.addColorStop(0.35, `rgba(${c}, ${0.6 * fade})`);
          glow.addColorStop(1, `rgba(${c}, 0)`);
          g.shadowBlur = 0;
          g.fillStyle = glow;
          g.beginPath();
          g.arc(head.x, head.y, r, 0, Math.PI * 2);
          g.fill();
        },
      };
    case "blaze":
    case "sparks":
      return particleEffect(kind, from, to, cell, p, now, duration);
    case "echo":
      return {
        start: now,
        duration,
        draw(g, t) {
          for (const ghost of echoes(from, to, t, 8)) {
            roundRect(g, ghost, Math.min(cell.w, cell.h) * 0.2);
            g.fillStyle = `rgba(${c}, ${ghost.alpha * 0.7})`;
            g.fill();
            g.lineWidth = 1;
            g.strokeStyle = `rgba(${c}, ${ghost.alpha})`;
            g.stroke();
          }
        },
      };
  }
}

function particleEffect(
  kind: ParticleKind,
  from: Rect,
  to: Rect,
  cell: { w: number; h: number },
  p: Palette,
  now: number,
  duration: number,
): Effect {
  const particles: Particle[] = spawnParticles(kind, from, to, cell.w, cell.h, Math.random);
  return {
    start: now,
    duration,
    draw(g, _t, seconds) {
      g.globalCompositeOperation = p.dark ? "lighter" : "source-over";
      for (const particle of particles) {
        const at = particleAt(kind, particle, seconds, cell.h);
        if (!at || at.size <= 0) continue;
        if (kind === "blaze") {
          // White-hot core to yellow, orange, then a red edge as it burns out.
          const hue = 52 - 46 * at.life - particle.seed * 8;
          const glow = g.createRadialGradient(at.x, at.y, 0, at.x, at.y, at.size);
          glow.addColorStop(0, `hsla(${hue + 8}, 100%, ${p.dark ? 78 : 60}%, ${at.alpha})`);
          glow.addColorStop(0.45, `hsla(${hue}, 100%, 55%, ${at.alpha * 0.7})`);
          glow.addColorStop(1, `hsla(${hue - 10}, 100%, 45%, 0)`);
          g.fillStyle = glow;
          g.beginPath();
          g.arc(at.x, at.y, at.size, 0, Math.PI * 2);
          g.fill();
        } else {
          // A short streak along its motion, with a hot core while young.
          const before = particleAt(
            kind,
            particle,
            Math.max(particle.delay, seconds - 0.04),
            cell.h,
          );
          g.lineCap = "round";
          g.lineWidth = at.size;
          g.strokeStyle = `rgba(${p.rgb}, ${at.alpha})`;
          g.beginPath();
          g.moveTo(before?.x ?? at.x, before?.y ?? at.y);
          g.lineTo(at.x, at.y);
          g.stroke();
          if (at.life < 0.45) {
            g.fillStyle = `rgba(255, 255, 255, ${at.alpha * (1 - at.life / 0.45)})`;
            g.beginPath();
            g.arc(at.x, at.y, at.size * 0.45, 0, Math.PI * 2);
            g.fill();
          }
        }
      }
    },
  };
}

function ring(
  g: CanvasRenderingContext2D,
  x: number,
  y: number,
  radius: number,
  band: number,
  rgb: string,
  alpha: number,
): void {
  const inner = Math.max(0, radius - band);
  const grad = g.createRadialGradient(x, y, inner, x, y, radius + band * 0.35);
  grad.addColorStop(0, `rgba(${rgb}, 0)`);
  grad.addColorStop(0.72, `rgba(${rgb}, ${alpha})`);
  grad.addColorStop(1, `rgba(${rgb}, 0)`);
  g.fillStyle = grad;
  g.beginPath();
  g.arc(x, y, radius + band * 0.35, 0, Math.PI * 2);
  g.fill();
}

function pulseEffect(
  kind: Exclude<CursorPulse, "off">,
  at: Rect,
  cell: { w: number; h: number },
  p: Palette,
  now: number,
): Effect {
  const duration = DURATION_MS[kind];
  const c = p.rgb;
  const { x, y } = center(at);
  switch (kind) {
    case "ripple":
      return {
        start: now,
        duration,
        draw(g, t) {
          // Two thin rings, the second a beat behind, like a drop in water.
          for (const [delay, strength] of [
            [0, 0.9],
            [0.18, 0.5],
          ] as const) {
            const local = (t - delay) / (1 - delay);
            if (local <= 0) continue;
            const radius = easeOutCubic(local) * cell.h * 3.2;
            g.lineWidth = 0.75 + 2.25 * (1 - local);
            g.strokeStyle = `rgba(${c}, ${strength * (1 - local) ** 1.5})`;
            g.beginPath();
            g.arc(x, y, Math.max(0.5, radius), 0, Math.PI * 2);
            g.stroke();
          }
        },
      };
    case "sonic_boom":
      return {
        start: now,
        duration,
        draw(g, t) {
          // A flash at the cursor, then a thick shock front racing out and thinning.
          const flash = 1 - easeOutCubic(t / 0.3);
          if (flash > 0) {
            const glow = g.createRadialGradient(x, y, 0, x, y, cell.h * 1.1);
            glow.addColorStop(0, `rgba(255, 255, 255, ${0.8 * flash})`);
            glow.addColorStop(0.4, `rgba(${c}, ${0.6 * flash})`);
            glow.addColorStop(1, `rgba(${c}, 0)`);
            g.fillStyle = glow;
            g.beginPath();
            g.arc(x, y, cell.h * 1.1, 0, Math.PI * 2);
            g.fill();
          }
          const radius = easeOutExpo(t) * cell.h * 5.5;
          ring(g, x, y, radius, cell.h * (1.1 - 0.8 * t), c, 0.85 * (1 - t) ** 1.2);
          const echo = (t - 0.12) / 0.88;
          if (echo > 0) {
            ring(g, x, y, easeOutExpo(echo) * cell.h * 4, cell.h * 0.4, c, 0.4 * (1 - echo) ** 2);
          }
        },
      };
    case "box_ripple":
      return {
        start: now,
        duration,
        draw(g, t) {
          for (const [delay, strength] of [
            [0, 0.9],
            [0.18, 0.5],
          ] as const) {
            const local = (t - delay) / (1 - delay);
            if (local <= 0) continue;
            roundRect(g, inflate(at, easeOutCubic(local) * cell.h * 2.2), cell.w * 0.35);
            g.lineWidth = 0.75 + 2.25 * (1 - local);
            g.strokeStyle = `rgba(${c}, ${strength * (1 - local) ** 1.5})`;
            g.stroke();
          }
        },
      };
    case "box_boom":
      return {
        start: now,
        duration,
        draw(g, t) {
          const flash = 1 - easeOutCubic(t / 0.3);
          if (flash > 0) {
            roundRect(g, inflate(at, cell.w * 0.15), cell.w * 0.2);
            g.fillStyle = `rgba(255, 255, 255, ${0.55 * flash})`;
            g.fill();
          }
          const grow = easeOutExpo(t) * cell.h * 3.6;
          const box = inflate(at, grow);
          const fade = (1 - t) ** 1.3;
          roundRect(g, box, cell.w * 0.5);
          g.fillStyle = `rgba(${c}, ${0.16 * fade})`;
          g.fill();
          g.shadowColor = `rgba(${c}, ${0.8 * fade})`;
          g.shadowBlur = cell.h * 0.8;
          g.lineWidth = cell.w * (0.5 - 0.35 * t);
          g.strokeStyle = `rgba(${c}, ${0.85 * fade})`;
          g.stroke();
        },
      };
  }
}

/** The bell's ripple: a soft wave from the cursor out past the pane's farthest corner. */
function bellEffect(at: Rect, width: number, height: number, p: Palette, now: number): Effect {
  const origin = center(at);
  const reach = coverRadius(origin, width, height);
  return {
    start: now,
    duration: DURATION_MS.bell,
    draw(g, t) {
      const radius = easeOutCubic(t) * reach;
      const band = Math.max(24, reach * 0.14) * (1 - 0.5 * t);
      ring(g, origin.x, origin.y, radius, band, p.rgb, 0.4 * (1 - t) ** 1.1);
    },
  };
}

/** DECSCUSR's `Ps` as a cursor shape; null for 0, the user's own. */
function decscusrShape(ps: number): CursorShape | null {
  if (ps === 3 || ps === 4) return "underline";
  if (ps === 5 || ps === 6) return "bar";
  return ps === 0 ? null : "block";
}

/** The cursor state xterm.js's renderers read (its core service). */
interface CursorCore {
  isCursorHidden: boolean;
  readonly isCursorInitialized: boolean;
}

/** `term`'s cursor state, or null if xterm.js's internals moved. */
function cursorCoreOf(term: Terminal): CursorCore | null {
  const core: unknown = Reflect.get(term, "_core");
  const service: unknown =
    core && typeof core === "object" ? Reflect.get(core, "coreService") : undefined;
  if (
    !service ||
    typeof service !== "object" ||
    typeof Reflect.get(service, "isCursorHidden") !== "boolean" ||
    typeof Reflect.get(service, "isCursorInitialized") !== "boolean"
  ) {
    return null;
  }
  return service as CursorCore;
}

/** xterm.js's own cursor, hidden while a glide draws it; what programs set (DECTCEM) is kept. */
interface CursorVeil {
  /** The program hid the cursor (CSI ? 25 l). */
  programHidden(): boolean;
  /** Puts the cursor state back as a plain field. */
  restore(): void;
}

/**
 * Both of xterm.js's renderers draw the cursor only while `isCursorHidden` is false: reading it
 * answers true while `veiled()` does too, and writes (the program's DECTCEM) land as before.
 */
function veilCursor(core: CursorCore, veiled: () => boolean): CursorVeil {
  let hidden = core.isCursorHidden;
  Object.defineProperty(core, "isCursorHidden", {
    configurable: true,
    enumerable: true,
    get: () => hidden || veiled(),
    set: (value: boolean) => {
      hidden = value;
    },
  });
  return {
    programHidden: () => hidden,
    restore: () => {
      Object.defineProperty(core, "isCursorHidden", {
        configurable: true,
        enumerable: true,
        writable: true,
        value: hidden,
      });
    },
  };
}

/**
 * Cursor trails and pulses, the bell's ripple and the cursor's glide (Tern's cursor trail, cursor
 * pulse, bell ripple and cursor glide), drawn on a canvas over the terminal. It animates only
 * while an effect or a glide plays.
 */
export const cursorEffects: TerminalFeatureFactory = (ctx: TerminalContext): TerminalFeature => {
  const { term, hostEl } = ctx;
  let canvas: HTMLCanvasElement | null = null;
  let g: CanvasRenderingContext2D | null = null;
  const effects: Effect[] = [];
  let frame = 0;
  let pendingMove = 0;
  /** Where the cursor was when last seen, and when it got there. */
  let anchor: Rect | null = null;
  let anchorAt = 0;
  /** The shape a program set with DECSCUSR, or null for the user's. */
  let programShape: CursorShape | null = null;
  /** Glide: xterm.js's cursor state, hidden through `veil` while `veiled`, set up while on. */
  const core = cursorCoreOf(term);
  let veil: CursorVeil | null = null;
  let veiled = false;
  /** The cell the drawn cursor last rested in, and the glide under way (cell rectangles). */
  let restCell: Rect | null = null;
  let glide: { from: Rect; to: Rect; start: number; landed: boolean } | null = null;

  const shape = (): CursorShape => programShape ?? ctx.appearance().cursorStyle;
  const still = () => reducedMotion?.matches === true || document.hidden || !hostEl.isConnected;
  const palette = (): Palette => ({
    rgb: rgbOf(term.options.theme?.cursor),
    dark: ctx.theme() === "dark",
  });

  const cellAndOrigin = () => {
    const screen = hostEl.querySelector<HTMLElement>(".xterm-screen");
    if (!screen || term.cols < 1 || term.rows < 1) return null;
    const w = screen.clientWidth / term.cols;
    const h = screen.clientHeight / term.rows;
    if (!(w > 0 && h > 0)) return null;
    const host = hostEl.getBoundingClientRect();
    const box = screen.getBoundingClientRect();
    return { w, h, x: box.left - host.left, y: box.top - host.top };
  };

  /** The cursor's cell in the overlay; null when off screen. */
  const cursorCell = (): Rect | null => {
    const buffer = term.buffer.active;
    const row = buffer.cursorY + buffer.baseY - buffer.viewportY;
    const geo = cellAndOrigin();
    if (!geo || row < 0 || row >= term.rows) return null;
    const col = Math.min(buffer.cursorX, term.cols - 1);
    return { x: geo.x + col * geo.w, y: geo.y + row * geo.h, w: geo.w, h: geo.h };
  };

  /** The cursor's rectangle in the overlay, as its current shape draws it; null when off screen. */
  const cursorRect = (): { rect: Rect; cell: { w: number; h: number } } | null => {
    const at = cursorCell();
    if (!at) return null;
    const cell = { w: at.w, h: at.h };
    switch (shape()) {
      case "bar":
        return { rect: { ...at, w: Math.max(2, term.options.cursorWidth ?? 1) }, cell };
      case "underline":
        return { rect: { ...at, y: at.y + at.h - 2, h: 2 }, cell };
      default:
        return { rect: at, cell };
    }
  };

  /** The shape xterm.js draws the cursor in now: the inactive style while unfocused. */
  const drawnShape = () =>
    term.element?.classList.contains("focus") === true
      ? shape()
      : (term.options.cursorInactiveStyle ?? "outline");

  /** A glide may hide xterm.js's cursor: it would draw one, and motion is welcome. */
  const canGlide = () =>
    veil !== null &&
    core?.isCursorInitialized === true &&
    !veil.programHidden() &&
    drawnShape() !== "none" &&
    !ctx.replaying() &&
    !still();

  /** Gives the cursor back to xterm.js, redrawing its row. */
  const unveil = () => {
    if (!veiled) return;
    veiled = false;
    const buffer = term.buffer.active;
    const row = buffer.cursorY + buffer.baseY - buffer.viewportY;
    if (row >= 0 && row < term.rows) term.refresh(row, row);
  };

  const endGlide = () => {
    glide = null;
    unveil();
  };

  const drawGlide = (into: CanvasRenderingContext2D, now: number) => {
    if (!glide) return;
    if (glide.landed) {
      // xterm.js has drawn its own cursor in the cell by this frame.
      glide = null;
      return;
    }
    const t = Math.min(1, (now - glide.start) / GLIDE_MS);
    if (t === 1) {
      // Landed: this frame still draws it, while xterm.js redraws its own for the next.
      restCell = glide.to;
      glide.landed = true;
      unveil();
    }
    const style = drawnShape();
    if (style === "none") return;
    const r = cursorShapeRect(
      style,
      glideRect(glide.from, glide.to, t),
      term.options.cursorWidth ?? 1,
    );
    const color = term.options.theme?.cursor ?? "#ffffff";
    if (style === "outline") {
      into.strokeStyle = color;
      into.lineWidth = 1;
      into.strokeRect(r.x + 0.5, r.y + 0.5, r.w - 1, r.h - 1);
    } else {
      into.fillStyle = color;
      into.fillRect(r.x, r.y, r.w, r.h);
    }
  };

  const ensureCanvas = (): CanvasRenderingContext2D | null => {
    if (!canvas) {
      canvas = document.createElement("canvas");
      canvas.className = "penta-cursor-fx";
      canvas.setAttribute("aria-hidden", "true");
      hostEl.appendChild(canvas);
    }
    const dpr = window.devicePixelRatio || 1;
    const width = Math.round(hostEl.clientWidth * dpr);
    const height = Math.round(hostEl.clientHeight * dpr);
    if (canvas.width !== width || canvas.height !== height) {
      canvas.width = width;
      canvas.height = height;
    }
    g = canvas.getContext("2d");
    g?.setTransform(dpr, 0, 0, dpr, 0, 0);
    return g;
  };

  const tick = (now: number) => {
    frame = 0;
    if (!g || !canvas) return;
    g.setTransform(1, 0, 0, 1, 0, 0);
    g.clearRect(0, 0, canvas.width, canvas.height);
    const dpr = window.devicePixelRatio || 1;
    for (let i = effects.length - 1; i >= 0; i -= 1) {
      const effect = effects[i];
      if (!effect) continue;
      const elapsed = now - effect.start;
      if (elapsed >= effect.duration) {
        effects.splice(i, 1);
        continue;
      }
      g.save();
      g.setTransform(dpr, 0, 0, dpr, 0, 0);
      effect.draw(g, Math.max(0, elapsed) / effect.duration, Math.max(0, elapsed) / 1000);
      g.restore();
    }
    g.save();
    g.setTransform(dpr, 0, 0, dpr, 0, 0);
    drawGlide(g, now);
    g.restore();
    if (effects.length > 0 || glide) {
      frame = requestAnimationFrame(tick);
    } else {
      // Idle: free the backing store until the next effect.
      canvas.width = 0;
      canvas.height = 0;
      g = null;
    }
  };

  const play = (effect: Effect) => {
    if (!ensureCanvas()) return;
    effects.push(effect);
    if (!frame) frame = requestAnimationFrame(tick);
  };

  const pulseAt = (rect: Rect, cell: { w: number; h: number }) => {
    const kind = ctx.appearance().cursorPulse;
    if (kind !== "off") play(pulseEffect(kind, rect, cell, palette(), performance.now()));
  };

  /** Glides from where the drawn cursor is towards the cell the cursor settled in. */
  const settleGlide = (now: number) => {
    if (!veil) return;
    const to = cursorCell();
    const from = glide ? glideRect(glide.from, glide.to, (now - glide.start) / GLIDE_MS) : restCell;
    if (!veiled) {
      restCell = to;
      return;
    }
    if (!to || !from || (from.x === to.x && from.y === to.y) || !canGlide() || !ensureCanvas()) {
      restCell = to;
      endGlide();
      return;
    }
    glide = { from, to, start: now, landed: false };
    // Draw the first step now: xterm.js paints this frame without its cursor.
    if (frame) cancelAnimationFrame(frame);
    tick(now);
  };

  /** Runs once per frame after the cursor moved: compares where it settled with where it was. */
  const settle = () => {
    pendingMove = 0;
    const now = performance.now();
    settleGlide(now);
    const seen = cursorRect();
    const from = anchor;
    const rested = now - anchorAt;
    if (!seen || (from && from.x === seen.rect.x && from.y === seen.rect.y)) {
      anchor = seen?.rect ?? null;
      return;
    }
    anchor = seen.rect;
    anchorAt = now;
    if (!from || still()) return;
    const { trail, pulse } = classifyMove(moveCells(from, seen.rect, seen.cell.w), rested);
    const kind = ctx.appearance().cursorTrail;
    if (trail && kind !== "off") {
      play(trailEffect(kind, from, seen.rect, seen.cell, palette(), now));
    }
    if (pulse) pulseAt(seen.rect, seen.cell);
  };

  const enabled = () => {
    const a = ctx.appearance();
    return a.cursorTrail !== "off" || a.cursorPulse !== "off" || veil !== null;
  };

  /** Takes over xterm.js's cursor while glide is on; off, leaves it exactly as it was. */
  const syncGlide = () => {
    const on = ctx.appearance().cursorGlide;
    if (on && !veil && core) {
      veil = veilCursor(core, () => veiled);
      restCell = null;
    } else if (!on && veil) {
      endGlide();
      veil.restore();
      veil = null;
    }
  };
  syncGlide();

  /** Scrolling and resizing move the cursor on screen without it moving: start afresh. */
  const restart = () => {
    anchor = null;
    restCell = null;
    endGlide();
  };

  const disposables = [
    term.onCursorMove(() => {
      // Hide xterm.js's cursor before it paints the new cell; the glide draws it from there.
      if (!veiled && canGlide()) veiled = true;
      if (!pendingMove && enabled()) pendingMove = requestAnimationFrame(settle);
    }),
    term.onScroll(restart),
    term.onResize(restart),
    term.onBell(() => {
      const a = ctx.appearance();
      if (!a.visualBell || !a.bellRipple || still()) return;
      const seen = cursorRect();
      if (seen) {
        play(
          bellEffect(
            seen.rect,
            hostEl.clientWidth,
            hostEl.clientHeight,
            palette(),
            performance.now(),
          ),
        );
      }
    }),
    // DECSCUSR (CSI Ps SP q): a program changing the cursor's shape sets off the pulse. The
    // handler only watches; xterm.js still applies the shape.
    term.parser.registerCsiHandler({ intermediates: " ", final: "q" }, (params) => {
      const before = shape();
      const ps = params[0];
      programShape = decscusrShape(typeof ps === "number" ? ps : 0);
      if (shape() !== before && !still()) {
        const seen = cursorRect();
        if (seen) pulseAt(seen.rect, seen.cell);
      }
      return false;
    }),
  ];

  return {
    appearanceChanged() {
      syncGlide();
      if (!enabled()) anchor = null;
    },
    dispose() {
      for (const d of disposables) d.dispose();
      if (frame) cancelAnimationFrame(frame);
      if (pendingMove) cancelAnimationFrame(pendingMove);
      glide = null;
      veiled = false;
      veil?.restore();
      canvas?.remove();
      effects.length = 0;
    },
  };
};
