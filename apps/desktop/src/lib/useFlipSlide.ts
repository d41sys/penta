import { type RefObject, useEffect, useLayoutEffect, useRef } from "react";

export const GLIDE_EASING = "cubic-bezier(0.22, 1, 0.36, 1)";

interface BoxRect {
  left: number;
  top: number;
  width: number;
  height: number;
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
  /** Key that triggers re-measurement + FLIP glide when changed (null hides the indicator). */
  activeKey: string | number | null;
  /** Function returning the target element inside container to glide onto. */
  getTarget: (container: HTMLElement) => HTMLElement | null;
  /** Duration of the glide in ms. Default 260ms. */
  duration?: number;
  /** CSS easing curve. Default cubic-bezier(0.22, 1, 0.36, 1). */
  easing?: string;
  /** Optional inset padding subtracted on left/right (e.g. menu horizontal margin). */
  fullWidthInset?: number;
}

/**
 * GPU-composited FLIP gliding indicator using Web Animations API (`Element.animate`).
 *
 * Unlike CSS class-toggled transitions, this:
 *  - Always animates cleanly on click/hover #1 in WKWebView & Chromium (no same-frame skip).
 *  - Smoothly glides BOTH position AND size (`translate3d` + `scale`) purely on the GPU compositor.
 *  - Captures mid-flight visual coordinates on rapid clicks/hovers for seamless redirection.
 */
export function useFlipIndicator(
  containerRef: RefObject<HTMLElement | null>,
  indicatorRef: RefObject<HTMLElement | null>,
  {
    activeKey,
    getTarget,
    duration = 260,
    easing = GLIDE_EASING,
    fullWidthInset,
  }: FlipIndicatorOptions,
) {
  const prevBoxRef = useRef<BoxRect | null>(null);
  const animRef = useRef<Animation | null>(null);
  const getTargetRef = useRef(getTarget);
  getTargetRef.current = getTarget;

  const syncIndicator = useRef<(animate: boolean) => void>(() => {});

  // Keep options fresh inside ref-bound sync
  syncIndicator.current = (animate: boolean) => {
    const container = containerRef.current;
    const indicator = indicatorRef.current;
    if (!container || !indicator) {
      return;
    }

    const target = getTargetRef.current(container);
    if (!target) {
      animRef.current?.cancel();
      animRef.current = null;
      prevBoxRef.current = null;
      indicator.style.visibility = "hidden";
      return;
    }

    const rawNext = measureRelativeBox(container, target);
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
      indicator.style.visibility = "hidden";
      return;
    }

    let fromBox = prevBoxRef.current;
    if (animate && animRef.current && animRef.current.playState === "running") {
      fromBox = measureRelativeBox(container, indicator);
    }

    if (animRef.current) {
      animRef.current.cancel();
      animRef.current = null;
    }

    indicator.style.left = `${next.left}px`;
    indicator.style.top = `${next.top}px`;
    indicator.style.width = `${next.width}px`;
    indicator.style.height = `${next.height}px`;
    indicator.style.visibility = "visible";

    const moved =
      fromBox !== null &&
      (Math.abs(fromBox.left - next.left) > 0.5 ||
        Math.abs(fromBox.top - next.top) > 0.5 ||
        Math.abs(fromBox.width - next.width) > 0.5 ||
        Math.abs(fromBox.height - next.height) > 0.5);

    if (
      animate &&
      fromBox &&
      moved &&
      !prefersReducedMotion() &&
      typeof indicator.animate === "function"
    ) {
      const dx = fromBox.left - next.left;
      const dy = fromBox.top - next.top;
      const sx = next.width > 0 ? fromBox.width / next.width : 1;
      const sy = next.height > 0 ? fromBox.height / next.height : 1;

      animRef.current = indicator.animate(
        [
          { transform: `translate3d(${dx}px, ${dy}px, 0) scale(${sx}, ${sy})` },
          { transform: "translate3d(0, 0, 0) scale(1, 1)" },
        ],
        {
          duration,
          easing,
        },
      );
    }

    prevBoxRef.current = next;
  };

  // biome-ignore lint/correctness/useExhaustiveDependencies: activeKey explicitly drives indicator FLIP measurement
  useLayoutEffect(() => {
    if (activeKey === null) {
      const indicator = indicatorRef.current;
      animRef.current?.cancel();
      animRef.current = null;
      prevBoxRef.current = null;
      if (indicator) {
        indicator.style.visibility = "hidden";
      }
      return;
    }
    syncIndicator.current(true);
  }, [activeKey]);

  useEffect(() => {
    const container = containerRef.current;
    if (!container || typeof ResizeObserver === "undefined") {
      return;
    }
    const ro = new ResizeObserver(() => {
      if (prevBoxRef.current !== null) {
        syncIndicator.current(false);
      }
    });
    ro.observe(container);
    return () => ro.disconnect();
  }, [containerRef]);

  useEffect(() => {
    return () => {
      animRef.current?.cancel();
      animRef.current = null;
    };
  }, []);
}

const activeSlideAnims = new WeakMap<HTMLElement, Animation>();

/**
 * Triggers a GPU-composited directional slide-in animation via Web Animations API.
 * Guaranteed to play cleanly on every tab/sub-view switch (even after `display: none`).
 */
export function animateSlideEnter(
  el: HTMLElement | null,
  direction: "left" | "right" | "up" | "down" | "none",
  distance = 40,
  duration = 280,
): Animation | null {
  if (!el || direction === "none" || prefersReducedMotion() || typeof el.animate !== "function") {
    return null;
  }
  const prev = activeSlideAnims.get(el);
  if (prev) {
    prev.cancel();
  }
  const dx = direction === "right" ? distance : direction === "left" ? -distance : 0;
  const dy = direction === "down" ? distance : direction === "up" ? -distance : 0;
  const anim = el.animate(
    [
      { opacity: 0.25, transform: `translate3d(${dx}px, ${dy}px, 0)` },
      { opacity: 1, transform: "translate3d(0, 0, 0)" },
    ],
    {
      duration,
      easing: GLIDE_EASING,
    },
  );
  activeSlideAnims.set(el, anim);
  return anim;
}

/**
 * Hook that replays a directional slide animation whenever `activeKey` changes.
 */
export function useDirectionalSlide<T extends string | number>(
  ref: RefObject<HTMLElement | null>,
  activeKey: T,
  orderedKeys?: readonly T[],
  distance = 28,
  duration = 240,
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
