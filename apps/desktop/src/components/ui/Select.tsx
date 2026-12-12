import { ProSelect, type SelectOption } from "../ProSelect";

/**
 * Dropdown at the shared control height. Its menu opens 4px under the trigger (above when it
 * does not fit), left edges aligned, at least as wide as the trigger. Arrow keys move, Enter picks,
 * Escape closes.
 *
 * @example
 * <Select label="Saved filters" value={saved} onChange={setSaved}
 *   options={[{ value: "", label: "Saved filters…" }, ...filters.map((f) => ({ value: f.id, label: f.name }))]} />
 */
export function Select<T extends string>({
  label,
  value,
  options,
  onChange,
}: {
  /** Accessible name of the trigger and its list. */
  label: string;
  value: T;
  options: Array<SelectOption<T>>;
  onChange: (next: T) => void;
}) {
  return <ProSelect ariaLabel={label} value={value} options={options} onChange={onChange} />;
}
