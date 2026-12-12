import { type ReactNode, useId } from "react";

/**
 * Pick exactly one of a few options shown all at once, each with a round marker and its label.
 * For 2–5 short options in a toolbar prefer `SegmentedControl`.
 *
 * @example
 * <RadioGroup label="Payload position" value={mode} onChange={setMode}
 *   options={[{ value: "replace", label: "Replace" }, { value: "append", label: "Append" }]} />
 */
export function RadioGroup<T extends string>({
  label,
  value,
  options,
  onChange,
  inline = true,
}: {
  /** Accessible name of the group. */
  label: string;
  value: T;
  options: ReadonlyArray<{ value: T; label: ReactNode; disabled?: boolean }>;
  onChange: (next: T) => void;
  /** Options side by side (default) or stacked. */
  inline?: boolean;
}) {
  const name = useId();
  return (
    <div
      role="radiogroup"
      aria-label={label}
      className={`ui-radio-group${inline ? "" : " stacked"}`}
    >
      {options.map((opt) => (
        <label key={opt.value} className={`ui-check${opt.disabled ? " disabled" : ""}`}>
          <span className="ui-check-box round">
            <input
              type="radio"
              name={name}
              value={opt.value}
              checked={opt.value === value}
              disabled={opt.disabled}
              onChange={() => onChange(opt.value)}
            />
            <span className="ui-radio-dot" />
          </span>
          <span className="ui-check-label">{opt.label}</span>
        </label>
      ))}
    </div>
  );
}
