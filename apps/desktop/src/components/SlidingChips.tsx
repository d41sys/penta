import { type CSSProperties, type ReactNode, useRef } from "react";
import { useFlipIndicator } from "../lib/useFlipSlide";

interface Props {
  children: ReactNode;
  activeKey: string;
  className?: string;
  style?: CSSProperties;
}

/**
 * Horizontal filter chip bar with a GPU-composited FLIP gliding active pill.
 */
export function SlidingChips({ children, activeKey, className = "", style }: Props) {
  const wrapRef = useRef<HTMLDivElement | null>(null);
  const pillRef = useRef<HTMLSpanElement | null>(null);

  useFlipIndicator(wrapRef, pillRef, {
    activeKey,
    getTarget: (el) => el.querySelector<HTMLElement>(".pro-chip.active"),
    duration: 240,
  });

  return (
    <div ref={wrapRef} className={`pro-chip-group ${className}`} style={style}>
      <span ref={pillRef} aria-hidden="true" className="pro-chip-pill" />
      {children}
    </div>
  );
}
