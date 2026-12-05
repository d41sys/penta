export type SpinnerVariant =
  | "orbit"
  | "dual-orbit"
  | "triad"
  | "helix"
  | "radar"
  | "neural"
  | "matrix"
  | "pulse";

interface Props {
  variant?: SpinnerVariant;
  size?: number;
  label?: string;
  className?: string;
}

/**
 * Penta 3D Orbit & Agent Reasoning Spinner Suite:
 * Loading:
 * - `orbit`: true CSS 3D perspective tilted ring + 2 counter-phased depth-scaled satellites
 * - `dual-orbit`: dual intersecting 3D gyroscopic planes
 * - `triad`: 3 phase-offset satellites chasing around a tilted 3D plane
 * - `helix`: 4-node 3D double-helix depth wave
 * - `radar`: security scan conic sweep beam + center lock
 * Agent Reasoning:
 * - `neural`: breathing reasoning core + 4 alternating cognitive orbital nodes
 * - `matrix`: 3x3 quantum lattice cascading diagonal wave
 * - `pulse`: minimal concentric live beacon
 *
 * Pure GPU transform + opacity animations, zero layout shift, `prefers-reduced-motion` safe.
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
          <span className="penta-el penta-orbit-core" />
          <span className="penta-orbit-plane plane-a">
            <span className="penta-el penta-orbit-node node-1" />
            <span className="penta-el penta-orbit-node node-2" />
          </span>
        </span>
      )}

      {variant === "dual-orbit" && (
        <span className="penta-orbit-stage" aria-hidden="true">
          <span className="penta-el penta-orbit-core" />
          <span className="penta-orbit-plane plane-a">
            <span className="penta-el penta-orbit-node node-1" />
          </span>
          <span className="penta-orbit-plane plane-b">
            <span className="penta-el penta-orbit-node node-2" />
          </span>
        </span>
      )}

      {variant === "triad" && (
        <span className="penta-orbit-stage" aria-hidden="true">
          <span className="penta-orbit-plane plane-triad">
            <span className="penta-el penta-orbit-node triad-1" />
            <span className="penta-el penta-orbit-node triad-2" />
            <span className="penta-el penta-orbit-node triad-3" />
          </span>
        </span>
      )}

      {variant === "helix" && (
        <span className="penta-helix-stage" aria-hidden="true">
          <span className="penta-el penta-helix-bar h-1" />
          <span className="penta-el penta-helix-bar h-2" />
          <span className="penta-el penta-helix-bar h-3" />
          <span className="penta-el penta-helix-bar h-4" />
        </span>
      )}

      {variant === "radar" && (
        <span className="penta-radar-stage" aria-hidden="true">
          <span className="penta-radar-sweep" />
          <span className="penta-el penta-radar-core" />
        </span>
      )}

      {variant === "neural" && (
        <span className="penta-neural-stage" aria-hidden="true">
          <span className="penta-el penta-neural-core" />
          <span className="penta-neural-arm arm-1">
            <span className="penta-el penta-neural-sat" />
          </span>
          <span className="penta-neural-arm arm-2">
            <span className="penta-el penta-neural-sat" />
          </span>
          <span className="penta-neural-arm arm-3">
            <span className="penta-el penta-neural-sat" />
          </span>
          <span className="penta-neural-arm arm-4">
            <span className="penta-el penta-neural-sat" />
          </span>
        </span>
      )}

      {variant === "matrix" && (
        <span className="penta-matrix-stage" aria-hidden="true">
          <span className="penta-el penta-matrix-cell mc-0" />
          <span className="penta-el penta-matrix-cell mc-1" />
          <span className="penta-el penta-matrix-cell mc-2" />
          <span className="penta-el penta-matrix-cell mc-3" />
          <span className="penta-el penta-matrix-cell mc-4" />
          <span className="penta-el penta-matrix-cell mc-5" />
          <span className="penta-el penta-matrix-cell mc-6" />
          <span className="penta-el penta-matrix-cell mc-7" />
          <span className="penta-el penta-matrix-cell mc-8" />
        </span>
      )}

      {variant === "pulse" && (
        <span className="penta-pulse-stage" aria-hidden="true">
          <span className="penta-pulse-ring" />
          <span className="penta-el penta-pulse-core" />
        </span>
      )}
    </span>
  );
}
