import type { CloseAnimation } from "./appearance";

/**
 * A closing pane or tab's exit: `crt` switches it off like a CRT (it collapses to a bright line,
 * then a dot), `fade` fades and shrinks it a little.
 */
const KEYFRAMES: Readonly<Record<Exclude<CloseAnimation, "none">, Keyframe[]>> = {
  crt: [
    { transform: "scale(1, 1)", filter: "brightness(1)", opacity: 1, offset: 0 },
    { transform: "scale(1, 0.008)", filter: "brightness(3)", opacity: 1, offset: 0.55 },
    { transform: "scale(0.06, 0.008)", filter: "brightness(4)", opacity: 1, offset: 0.85 },
    { transform: "scale(0, 0)", filter: "brightness(4)", opacity: 0, offset: 1 },
  ],
  fade: [
    { transform: "scale(1)", opacity: 1 },
    { transform: "scale(0.97)", opacity: 0 },
  ],
};

const TIMING: Readonly<Record<Exclude<CloseAnimation, "none">, KeyframeAnimationOptions>> = {
  crt: { duration: 300, easing: "cubic-bezier(0.55, 0, 0.75, 0.2)", fill: "forwards" },
  fade: { duration: 160, easing: "cubic-bezier(0.16, 1, 0.3, 1)", fill: "forwards" },
};

/**
 * Plays `style`'s exit on `el` and resolves once it ends (at once for `none`, without the element
 * or under reduced motion). The element keeps its last frame until the caller removes it; the
 * returned `undo` puts it back when the close doesn't go ahead after all.
 */
export async function playCloseAnimation(
  el: HTMLElement | null,
  style: CloseAnimation,
): Promise<{ undo: () => void }> {
  const reduced =
    typeof window.matchMedia === "function" &&
    window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (!el || style === "none" || reduced || typeof el.animate !== "function") {
    return { undo: () => {} };
  }
  const timing = TIMING[style];
  const animation = el.animate(KEYFRAMES[style], timing);
  // WebKit may drop an animation's `finished` for an element that leaves the layout mid-way.
  const deadline = new Promise<void>((resolve) =>
    window.setTimeout(resolve, Number(timing.duration) + 120),
  );
  await Promise.race([
    animation.finished.then(
      () => undefined,
      () => undefined,
    ),
    deadline,
  ]);
  return { undo: () => animation.cancel() };
}
