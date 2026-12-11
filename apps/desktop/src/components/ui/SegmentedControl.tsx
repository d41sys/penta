import type { CSSProperties, ReactNode } from "react";
import { SlidingSeg } from "../SlidingSeg";

/**
 * Pick one of a few short options (a mode, or the tabs of a pane), at the shared control
 * height; the selected segment is a raised tone that glides between options, never outlined.
 * Segments are tabs (`role="tab"` in a `tablist`), so it also serves as a pane's tab strip;
 * a label may carry a count or badge.
 *
 * @example
 * <SegmentedControl label="Theme" value={theme} onChange={setTheme}
 *   options={[{ value: "system", label: "System" }, { value: "dark", label: "Dark" }]} />
 * <SegmentedControl label="Intercept views" value={tab} onChange={setTab} className="wb-seg-fill"
 *   options={[{ value: "held", label: <>Held <RuneBadge>{n}</RuneBadge></>, title: "Paused messages" }]} />
 */
export function SegmentedControl<T extends string>({
  label,
  value,
  options,
  onChange,
  className,
  style,
}: {
  /** Accessible name of the group. */
  label: string;
  value: T;
  options: ReadonlyArray<{ value: T; label: ReactNode; title?: string; disabled?: boolean }>;
  onChange: (next: T) => void;
  /** Layout only (width, margins); the look is the control's own. */
  className?: string;
  style?: CSSProperties;
}) {
  return (
    <SlidingSeg activeKey={value} ariaLabel={label} className={className} style={style}>
      {options.map((opt) => (
        <button
          key={opt.value}
          type="button"
          role="tab"
          aria-selected={opt.value === value}
          title={opt.title}
          disabled={opt.disabled}
          className={`wb-seg-btn${opt.value === value ? " active" : ""}`}
          onClick={() => onChange(opt.value)}
        >
          {opt.label}
        </button>
      ))}
    </SlidingSeg>
  );
}
