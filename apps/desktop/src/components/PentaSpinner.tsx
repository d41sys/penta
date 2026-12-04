export type SpinnerVariant = "orbit" | "dual-orbit" | "triad" | "pulse";

interface Props {
  variant?: SpinnerVariant;
  size?: number;
  label?: string;
  className?: string;
}

/**
 * Penta 3D Orbit Dot Spinner Set:
 * - `orbit`: true CSS 3D perspective tilted ring + 2 counter-phased depth-scaled dots
 * - `dual-orbit`: dual intersecting 3D orbital planes for agent / scan reasoning
 * - `triad`: 3 phase-offset dots orbiting around a tilted 3D plane
 * - `pulse`: minimal concentric orbital pulse for live recording indicators
 *
 * Pure GPU-composited transform + opacity animations, zero layout thrash,
 * and automatic `prefers-reduced-motion` fallback.
 */
export function PentaSpinner({ variant = "orbit", size = 16, label, className = "" }: Props) {
  return (
    <span
      role="status"
      aria-label={label ?? "Loading"}
      className={`penta-spinner penta-spinner-${variant} ${className}`}
      style={{ width: size, height: size }}
    >
      {variant === "orbit" && (
        <span className="penta-orbit-stage" aria-hidden="true">
          <span className="penta-orbit-core" />
          <span className="penta-orbit-plane plane-a">
            <span className="penta-orbit-node node-1" />
            <span className="penta-orbit-node node-2" />
          </span>
        </span>
      )}

      {variant === "dual-orbit" && (
        <span className="penta-orbit-stage" aria-hidden="true">
          <span className="penta-orbit-core" />
          <span className="penta-orbit-plane plane-a">
            <span className="penta-orbit-node node-1" />
          </span>
          <span className="penta-orbit-plane plane-b">
            <span className="penta-orbit-node node-2" />
          </span>
        </span>
      )}

      {variant === "triad" && (
        <span className="penta-orbit-stage" aria-hidden="true">
          <span className="penta-orbit-plane plane-triad">
            <span className="penta-orbit-node triad-1" />
            <span className="penta-orbit-node triad-2" />
            <span className="penta-orbit-node triad-3" />
          </span>
        </span>
      )}

      {variant === "pulse" && (
        <span className="penta-pulse-stage" aria-hidden="true">
          <span className="penta-pulse-ring" />
          <span className="penta-pulse-core" />
        </span>
      )}
    </span>
  );
}
