import { type RefObject, useEffect, useLayoutEffect, useRef } from "react";

interface BoxRect {
  left: number;
  top: number;
  width: number;
  height: number;
}

interface SpringState {
  x: number;
  y: number;
  w: number;
  h: number;
  vx: number;
  vy: number;
  vw: number;
  vh: number;
}

export function prefersReducedMotion(): boolean {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
    return false;
  }
  return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

function measureRelativeBox(container: HTMLElement, el: HTMLElement): BoxRect {
  const cRect = container.getBoundingClientRect();
  const eRect = el.getBoundingClientRect();
  return {
    left: eRect.left - cRect.left - container.clientLeft + container.scrollLeft,
    top: eRect.top - cRect.top - container.clientTop + container.scrollTop,
    width: eRect.width,
    height: eRect.height,
  };
}

interface FlipIndicatorOptions {
  /** Key that triggers re-measurement + spring glide when changed (null hides the indicator). */
  activeKey: string | number | null;
  /** Function returning the target element inside container to glide onto. */
  getTarget: (container: HTMLElement) => HTMLElement | null;
  /**
   * Approximate feel duration in ms (maps cleanly to spring stiffness/damping).
   * Lower values (~180-200) feel snappier for hover menus; 260-300 feel silky for tabs/pills.
   */
  duration?: number;
  /** Optional inset padding subtracted on left/right (e.g. menu horizontal margin). */
  fullWidthInset?: number;
}

function springParamsForDuration(durationMs: number): { stiffness: number; damping: number } {
  if (durationMs <= 200) {
    return { stiffness: 420, damping: 32 };
  }
  if (durationMs <= 240) {
    return { stiffness: 340, damping: 28 };
  }
  return { stiffness: 290, damping: 26 };
}

function applyBox(el: HTMLElement, x: number, y: number, w: number, h: number) {
  el.style.transform = `translate3d(${x.toFixed(2)}px, ${y.toFixed(2)}px, 0)`;
  el.style.width = `${w.toFixed(2)}px`;
  el.style.height = `${h.toFixed(2)}px`;
  el.style.visibility = "visible";
}

/**
 * Spring-physics `requestAnimationFrame` gliding indicator.
 *
 * Driven purely on `requestAnimationFrame` (like Framer Motion `layoutId`):
 *  - Immune to WKWebView / Safari same-frame CSS transition & WAAPI skips.
 *  - Immune to `ResizeObserver` cancelling animations mid-flight.
 *  - Smoothly interpolates position (`translate3d`) and pixel dimensions (`width`/`height`)
 *    without distorting corner radii.
 *  - Preserves velocity on rapid clicks/hovers for continuous mid-air redirection.
 */
export function useFlipIndicator(
  containerRef: RefObject<HTMLElement | null>,
  indicatorRef: RefObject<HTMLElement | null>,
  { activeKey, getTarget, duration = 260, fullWidthInset }: FlipIndicatorOptions,
) {
  const stateRef = useRef<SpringState | null>(null);
  const targetRef = useRef<BoxRect | null>(null);
  const activeKeyRef = useRef<string | number | null>(activeKey);
  activeKeyRef.current = activeKey;
  const rafRef = useRef<number | null>(null);
  const lastTimeRef = useRef<number>(0);
  const containerSizeRef = useRef<{ w: number; h: number }>({ w: 0, h: 0 });
  const getTargetRef = useRef(getTarget);
  getTargetRef.current = getTarget;

  const stopLoop = () => {
    if (rafRef.current !== null) {
      cancelAnimationFrame(rafRef.current);
      rafRef.current = null;
    }
  };

  const syncTarget = useRef<(animate: boolean) => void>(() => {});

  syncTarget.current = (animate: boolean) => {
    const container = containerRef.current;
    const indicator = indicatorRef.current;
    if (!container || !indicator) {
      return;
    }

    const targetEl = getTargetRef.current(container);
    if (!targetEl) {
      stopLoop();
      stateRef.current = null;
      targetRef.current = null;
      indicator.style.visibility = "hidden";
      return;
    }

    const rawNext = measureRelativeBox(container, targetEl);
    const next: BoxRect =
      fullWidthInset !== undefined
        ? {
            left: fullWidthInset,
            top: rawNext.top,
            width: Math.max(0, container.clientWidth - fullWidthInset * 2),
            height: rawNext.height,
          }
        : rawNext;

    if (next.width <= 0 || next.height <= 0) {
      stopLoop();
      stateRef.current = null;
      targetRef.current = null;
      indicator.style.visibility = "hidden";
      return;
    }

    containerSizeRef.current = { w: container.clientWidth, h: container.clientHeight };
    targetRef.current = next;

    const current = stateRef.current;
    const shouldAnimate =
      animate &&
      current !== null &&
      !prefersReducedMotion() &&
      typeof requestAnimationFrame === "function";

    if (!shouldAnimate) {
      stopLoop();
      stateRef.current = {
        x: next.left,
        y: next.top,
        w: next.width,
        h: next.height,
        vx: 0,
        vy: 0,
        vw: 0,
        vh: 0,
      };
      applyBox(indicator, next.left, next.top, next.width, next.height);
      return;
    }

    const moved =
      Math.abs(current.x - next.left) > 0.3 ||
      Math.abs(current.y - next.top) > 0.3 ||
      Math.abs(current.w - next.width) > 0.3 ||
      Math.abs(current.h - next.height) > 0.3;

    if (!moved && rafRef.current === null) {
      applyBox(indicator, next.left, next.top, next.width, next.height);
      return;
    }

    if (rafRef.current !== null) {
      return;
    }

    const { stiffness, damping } = springParamsForDuration(duration);
    lastTimeRef.current = performance.now();

    const tick = (now: number) => {
      const el = indicatorRef.current;
      const st = stateRef.current;
      const tgt = targetRef.current;
      if (!el || !st || !tgt) {
        rafRef.current = null;
        return;
      }

      const rawDt = Math.min(Math.max((now - lastTimeRef.current) / 1000, 0.001), 0.032);
      lastTimeRef.current = now;

      // 2 sub-steps keep semi-implicit Euler unconditionally stable at 60Hz & 120Hz
      const dt = rawDt * 0.5;
      for (let i = 0; i < 2; i++) {
        const ax = -stiffness * (st.x - tgt.left) - damping * st.vx;
        const ay = -stiffness * (st.y - tgt.top) - damping * st.vy;
        const aw = -stiffness * (st.w - tgt.width) - damping * st.vw;
        const ah = -stiffness * (st.h - tgt.height) - damping * st.vh;

        st.vx += ax * dt;
        st.vy += ay * dt;
        st.vw += aw * dt;
        st.vh += ah * dt;

        st.x += st.vx * dt;
        st.y += st.vy * dt;
        st.w += st.vw * dt;
        st.h += st.vh * dt;
      }

      const settled =
        Math.abs(st.x - tgt.left) < 0.15 &&
        Math.abs(st.y - tgt.top) < 0.15 &&
        Math.abs(st.w - tgt.width) < 0.15 &&
        Math.abs(st.h - tgt.height) < 0.15 &&
        Math.abs(st.vx) < 0.6 &&
        Math.abs(st.vy) < 0.6 &&
        Math.abs(st.vw) < 0.6 &&
        Math.abs(st.vh) < 0.6;

      if (settled) {
        st.x = tgt.left;
        st.y = tgt.top;
        st.w = tgt.width;
        st.h = tgt.height;
        st.vx = 0;
        st.vy = 0;
        st.vw = 0;
        st.vh = 0;
        applyBox(el, st.x, st.y, st.w, st.h);
        rafRef.current = null;
        return;
      }

      applyBox(el, st.x, st.y, Math.max(0, st.w), Math.max(0, st.h));
      rafRef.current = requestAnimationFrame(tick);
    };

    rafRef.current = requestAnimationFrame(tick);
  };

  // biome-ignore lint/correctness/useExhaustiveDependencies: activeKey drives spring target transitions
  useLayoutEffect(() => {
    if (activeKey === null) {
      const indicator = indicatorRef.current;
      stopLoop();
      stateRef.current = null;
      targetRef.current = null;
      if (indicator) {
        indicator.style.visibility = "hidden";
      }
      return;
    }
    syncTarget.current(true);
  }, [activeKey]);

  useEffect(() => {
    const container = containerRef.current;
    if (!container || typeof ResizeObserver === "undefined") {
      return;
    }
    const ro = new ResizeObserver(() => {
      const nextW = container.clientWidth;
      const nextH = container.clientHeight;
      if (nextW <= 0 || nextH <= 0 || activeKeyRef.current === null) {
        return;
      }
      const sizeChanged =
        Math.abs(nextW - containerSizeRef.current.w) >= 0.5 ||
        Math.abs(nextH - containerSizeRef.current.h) >= 0.5;
      if (stateRef.current !== null && !sizeChanged) {
        return;
      }
      containerSizeRef.current = { w: nextW, h: nextH };
      // If a spring is already gliding, smoothly retarget instead of cancelling it!
      syncTarget.current(rafRef.current !== null);
    });
    ro.observe(container);
    return () => ro.disconnect();
  }, [containerRef]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: clean up rAF on unmount
  useEffect(() => {
    return () => {
      stopLoop();
    };
  }, []);
}

const activeSlideRafs = new WeakMap<HTMLElement, number>();

/**
 * Spring-physics directional slide-in animation via `requestAnimationFrame`.
 * Always plays smoothly even when an element just switched from `display: none` in WKWebView.
 */
export function animateSlideEnter(
  el: HTMLElement | null,
  direction: "left" | "right" | "up" | "down" | "none",
  distance = 44,
  duration = 280,
): void {
  if (
    !el ||
    direction === "none" ||
    prefersReducedMotion() ||
    typeof requestAnimationFrame !== "function"
  ) {
    return;
  }

  const prevRaf = activeSlideRafs.get(el);
  if (prevRaf !== undefined) {
    cancelAnimationFrame(prevRaf);
    activeSlideRafs.delete(el);
  }

  const startX = direction === "right" ? distance : direction === "left" ? -distance : 0;
  const startY = direction === "down" ? distance : direction === "up" ? -distance : 0;
  const { stiffness, damping } = springParamsForDuration(duration);

  let x = startX;
  let y = startY;
  let vx = 0;
  let vy = 0;
  let progress = 0;

  // Apply starting transform immediately before paint
  el.style.transform = `translate3d(${x.toFixed(2)}px, ${y.toFixed(2)}px, 0)`;
  el.style.opacity = "0.25";

  let lastTime = 0;
  const tick = (now: number) => {
    if (lastTime === 0) {
      lastTime = now;
      const id = requestAnimationFrame(tick);
      activeSlideRafs.set(el, id);
      return;
    }

    const rawDt = Math.min(Math.max((now - lastTime) / 1000, 0.001), 0.032);
    lastTime = now;

    const dt = rawDt * 0.5;
    for (let i = 0; i < 2; i++) {
      const ax = -stiffness * x - damping * vx;
      const ay = -stiffness * y - damping * vy;
      vx += ax * dt;
      vy += ay * dt;
      x += vx * dt;
      y += vy * dt;
    }

    progress = Math.min(1, progress + rawDt / (duration * 0.0007));
    const settled =
      Math.abs(x) < 0.15 && Math.abs(y) < 0.15 && Math.abs(vx) < 0.6 && Math.abs(vy) < 0.6;

    if (settled) {
      el.style.transform = "";
      el.style.opacity = "";
      activeSlideRafs.delete(el);
      return;
    }

    el.style.transform = `translate3d(${x.toFixed(2)}px, ${y.toFixed(2)}px, 0)`;
    el.style.opacity = (0.25 + 0.75 * Math.min(1, progress)).toFixed(3);
    const id = requestAnimationFrame(tick);
    activeSlideRafs.set(el, id);
  };

  const firstId = requestAnimationFrame(tick);
  activeSlideRafs.set(el, firstId);
}

/**
 * Hook that replays a directional spring slide whenever `activeKey` changes.
 */
export function useDirectionalSlide<T extends string | number>(
  ref: RefObject<HTMLElement | null>,
  activeKey: T,
  orderedKeys?: readonly T[],
  distance = 32,
  duration = 260,
) {
  const prevKeyRef = useRef<T>(activeKey);

  // biome-ignore lint/correctness/useExhaustiveDependencies: orderedKeys is a stable order list; animate when activeKey changes
  useLayoutEffect(() => {
    const prevKey = prevKeyRef.current;
    prevKeyRef.current = activeKey;
    if (prevKey === activeKey) {
      return;
    }
    let dir: "left" | "right" | "up" = "right";
    if (orderedKeys && orderedKeys.length > 0) {
      const prevIdx = orderedKeys.indexOf(prevKey);
      const nextIdx = orderedKeys.indexOf(activeKey);
      if (prevIdx !== -1 && nextIdx !== -1) {
        dir = nextIdx >= prevIdx ? "right" : "left";
      }
    } else {
      dir = "up";
    }
    animateSlideEnter(ref.current, dir, distance, duration);
  }, [activeKey]);
}
