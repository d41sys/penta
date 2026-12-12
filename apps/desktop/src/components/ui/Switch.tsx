import { RuneSwitch } from "../RunePrimitives";

/**
 * On/off toggle that takes effect at once (no Save button behind it).
 *
 * @example
 * <Switch label="Record out-of-scope traffic" checked={record} onChange={setRecord} />
 */
export function Switch({
  label,
  checked,
  onChange,
}: {
  /** Accessible name; pair it with a visible row label (`Field` or a settings row). */
  label: string;
  checked: boolean;
  onChange: (next: boolean) => void;
}) {
  return <RuneSwitch ariaLabel={label} checked={checked} onToggle={() => onChange(!checked)} />;
}
