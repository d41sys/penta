import { type CSSProperties, type ReactNode, useRef, useState } from "react";
import { useFlipIndicator } from "../lib/useFlipSlide";

interface Props {
  children: ReactNode;
  activeKey: string;
  className?: string;
  style?: CSSProperties;
  /** Accessible name of the tab list. */
  ariaLabel?: string;
}

/**
 * Segmented control wrapper with spring-physics gliding active pill + gliding hover/focus pill.
 */
export function SlidingSeg({ children, activeKey, className = "", style, ariaLabel }: Props) {
  const wrapRef = useRef<HTMLDivElement | null>(null);
  const pillRef = useRef<HTMLSpanElement | null>(null);
  const hoverPillRef = useRef<HTMLSpanElement | null>(null);
  const hoveredElRef = useRef<HTMLElement | null>(null);
  const [hoverTick, setHoverTick] = useState(0);

  useFlipIndicator(wrapRef, pillRef, {
    activeKey,
    getTarget: (el) => el.querySelector<HTMLElement>(".wb-seg-btn.active"),
    duration: 280,
  });

  useFlipIndicator(wrapRef, hoverPillRef, {
    activeKey: hoveredElRef.current ? hoverTick : null,
    getTarget: () => hoveredElRef.current,
    duration: 190,
  });

  const trackTarget = (target: EventTarget | null) => {
    const btn = (target as HTMLElement | null)?.closest<HTMLElement>(".wb-seg-btn");
    if (btn && !btn.classList.contains("active") && btn !== hoveredElRef.current) {
      hoveredElRef.current = btn;
      setHoverTick((t) => t + 1);
    } else if (btn?.classList.contains("active") && hoveredElRef.current !== null) {
      hoveredElRef.current = null;
      setHoverTick((t) => t + 1);
    }
  };

  const clearTarget = () => {
    if (hoveredElRef.current !== null) {
      hoveredElRef.current = null;
      setHoverTick((t) => t + 1);
    }
  };

  return (
    <div
      ref={wrapRef}
      role="tablist"
      aria-label={ariaLabel}
      className={`wb-seg wb-seg-sliding ${className}`}
      style={style}
      onMouseOver={(e) => trackTarget(e.target)}
      onFocus={(e) => trackTarget(e.target)}
      onMouseLeave={clearTarget}
      onBlur={clearTarget}
    >
      <span ref={hoverPillRef} aria-hidden="true" className="wb-seg-hover-pill" />
      <span ref={pillRef} aria-hidden="true" className="wb-seg-pill" />
      {children}
    </div>
  );
}
