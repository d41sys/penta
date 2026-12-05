import { type CSSProperties, type ReactNode, useRef } from "react";
import { useFlipIndicator } from "../lib/useFlipSlide";

interface Props {
  children: ReactNode;
  activeKey: string;
  className?: string;
  style?: CSSProperties;
}

/**
 * Segmented control wrapper with a GPU-composited FLIP gliding active pill indicator.
 * Glides both position and width smoothly via Web Animations API (`transform`-only).
 */
export function SlidingSeg({ children, activeKey, className = "", style }: Props) {
  const wrapRef = useRef<HTMLDivElement | null>(null);
  const pillRef = useRef<HTMLSpanElement | null>(null);

  useFlipIndicator(wrapRef, pillRef, {
    activeKey,
    getTarget: (el) => el.querySelector<HTMLElement>(".wb-seg-btn.active"),
    duration: 260,
  });

  return (
    <div ref={wrapRef} className={`wb-seg wb-seg-sliding ${className}`} style={style}>
      <span ref={pillRef} aria-hidden="true" className="wb-seg-pill" />
      {children}
    </div>
  );
}
