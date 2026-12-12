import type { TerminalContext, TerminalFeature, TerminalFeatureFactory } from "./features";
import {
  overscrollEdge,
  rubberBand,
  rubberBandDistance,
  SPRING_REST_PX,
  springBack,
} from "./overscrollMath";

/** The wheel has let go this long after its last step past an edge: the screen springs back. */
const RELEASE_MS = 90;
/** The most the screen shifts, as a share of the pane's height. */
const LIMIT_SHARE = 0.12;

const reducedMotion =
  typeof window === "undefined" ? null : window.matchMedia?.("(prefers-reduced-motion: reduce)");

/**
 * Overscroll (Tern's `overscroll`): wheel and trackpad scrolling past the top or the bottom of
 * the scrollback shifts the screen a little, then springs it back. It only watches the wheel:
 * xterm.js still scrolls (with smooth scroll and scroll speed), and the alternate screen and
 * programs that track the mouse get the wheel as before.
 */
export const overscroll: TerminalFeatureFactory = (ctx: TerminalContext): TerminalFeature => {
  const { term, hostEl } = ctx;
  let offset = 0;
  let releaseTimer = 0;
  let frame = 0;

  const shift = (px: number) => {
    offset = px;
    const screen = term.element?.querySelector<HTMLElement>(".xterm-screen");
    if (screen) screen.style.transform = px === 0 ? "" : `translateY(${px}px)`;
  };

  const stop = () => {
    window.clearTimeout(releaseTimer);
    releaseTimer = 0;
    if (frame) cancelAnimationFrame(frame);
    frame = 0;
    if (offset !== 0) shift(0);
  };

  const release = () => {
    releaseTimer = 0;
    const from = offset;
    const start = performance.now();
    const step = (now: number) => {
      const at = springBack(from, now - start);
      if (Math.abs(at) < SPRING_REST_PX) {
        frame = 0;
        shift(0);
        return;
      }
      shift(at);
      frame = requestAnimationFrame(step);
    };
    frame = requestAnimationFrame(step);
  };

  const onWheel = (event: WheelEvent) => {
    if (
      !ctx.appearance().overscroll ||
      reducedMotion?.matches === true ||
      event.ctrlKey ||
      Math.abs(event.deltaY) <= Math.abs(event.deltaX)
    ) {
      return;
    }
    const buffer = term.buffer.active;
    if (buffer.type !== "normal" || term.modes.mouseTrackingMode !== "none") return;
    if (overscrollEdge(buffer.viewportY, buffer.baseY, event.deltaY) === 0) return;
    const rowPx = term.rows > 0 ? hostEl.clientHeight / term.rows : 16;
    const unit =
      event.deltaMode === WheelEvent.DOM_DELTA_LINE
        ? rowPx
        : event.deltaMode === WheelEvent.DOM_DELTA_PAGE
          ? hostEl.clientHeight
          : 1;
    const pushed = event.deltaY * unit * (term.options.scrollSensitivity ?? 1);
    const limit = hostEl.clientHeight * LIMIT_SHARE;
    if (frame) cancelAnimationFrame(frame);
    frame = 0;
    // Scrolling up past the top pulls the screen down; down past the bottom pushes it up.
    shift(rubberBand(rubberBandDistance(offset, limit) - pushed, limit));
    window.clearTimeout(releaseTimer);
    releaseTimer = window.setTimeout(release, RELEASE_MS);
  };

  // Capture: seen before xterm.js scrolls, so the edge test reads the rows shown before the step.
  hostEl.addEventListener("wheel", onWheel, { capture: true, passive: true });
  // The alternate screen or a resize leaves nothing to spring back from.
  const disposables = [term.buffer.onBufferChange(stop), term.onResize(stop)];

  return {
    appearanceChanged() {
      if (!ctx.appearance().overscroll) stop();
    },
    dispose() {
      stop();
      hostEl.removeEventListener("wheel", onWheel, { capture: true });
      for (const d of disposables) d.dispose();
    },
  };
};
