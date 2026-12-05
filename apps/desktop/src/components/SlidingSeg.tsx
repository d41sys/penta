import {
  type CSSProperties,
  type ReactNode,
  useCallback,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
} from "react";

interface Props {
  children: ReactNode;
  activeKey: string;
  className?: string;
  style?: CSSProperties;
}

/**
 * Segmented control wrapper with a GPU-composited sliding active pill indicator.
 * Animates only `transform` (zero layout thrash, Hallmark Gate 10a clean).
 */
export function SlidingSeg({ children, activeKey, className = "", style }: Props) {
  const wrapRef = useRef<HTMLDivElement | null>(null);
  const mountedRef = useRef(false);
  const [pill, setPill] = useState<{ left: number; width: number; animated: boolean }>({
    left: 0,
    width: 0,
    animated: false,
  });

  const measure = useCallback((animate: boolean) => {
    const el = wrapRef.current;
    if (!el) {
      return;
    }
    const active = el.querySelector<HTMLElement>(".wb-seg-btn.active");
    if (!active) {
      return;
    }
    setPill({
      left: active.offsetLeft,
      width: active.offsetWidth,
      animated: animate,
    });
  }, []);

  // biome-ignore lint/correctness/useExhaustiveDependencies: re-measure pill whenever active option changes
  useLayoutEffect(() => {
    measure(mountedRef.current);
    mountedRef.current = true;
  }, [activeKey, measure]);

  useEffect(() => {
    const el = wrapRef.current;
    if (!el || typeof ResizeObserver === "undefined") {
      return;
    }
    const ro = new ResizeObserver(() => measure(false));
    ro.observe(el);
    return () => ro.disconnect();
  }, [measure]);

  return (
    <div ref={wrapRef} className={`wb-seg wb-seg-sliding ${className}`} style={style}>
      {pill.width > 0 && (
        <span
          aria-hidden="true"
          className={`wb-seg-pill ${pill.animated ? "animated" : ""}`}
          style={{
            transform: `translate3d(${pill.left}px, 0, 0)`,
            width: pill.width,
          }}
        />
      )}
      {children}
    </div>
  );
}
