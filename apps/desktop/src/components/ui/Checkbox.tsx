import type { ReactNode, SyntheticEvent } from "react";
import { CheckIcon } from "../PentaIcons";

/**
 * Checkbox for picking items from a list (selection, not a setting: settings use `Switch`).
 * The box is a filled tone; checked takes the accent. Give it a visible label as children, or,
 * in a table cell, only an `aria-label`. `isolate` keeps its clicks and keys from reaching
 * ancestors (a selectable row that would otherwise also select or open).
 *
 * @example
 * <Checkbox checked={chosen.has(id)} onChange={() => toggle(id)}>{template.name}</Checkbox>
 * <Checkbox aria-label={`Select ${issue.title}`} checked={sel} onChange={setSel} isolate />
 */
export function Checkbox({
  checked,
  onChange,
  disabled = false,
  isolate = false,
  ...labelling
}: {
  checked: boolean;
  onChange: (next: boolean) => void;
  disabled?: boolean;
  isolate?: boolean;
} & (
  | { /** The visible label, also the accessible name. */ children: ReactNode }
  | { children?: undefined; "aria-label": string }
)) {
  const ariaLabel = "aria-label" in labelling ? labelling["aria-label"] : undefined;
  const stop = isolate ? (e: SyntheticEvent) => e.stopPropagation() : undefined;
  return (
    <label className={`ui-check${disabled ? " disabled" : ""}`} onClick={stop} onKeyDown={stop}>
      <span className="ui-check-box">
        <input
          type="checkbox"
          checked={checked}
          disabled={disabled}
          aria-label={ariaLabel}
          onChange={(e) => onChange(e.target.checked)}
        />
        <CheckIcon size={11} className="ui-check-mark" aria-hidden="true" />
      </span>
      {labelling.children !== undefined && (
        <span className="ui-check-label">{labelling.children}</span>
      )}
    </label>
  );
}
