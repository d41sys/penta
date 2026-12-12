import type { ReactNode } from "react";
import { Checkbox, Field, TextArea, TextInput } from "../ui";

export function NumField({
  label,
  value,
  onChange,
  min,
  max,
  width = 80,
}: {
  label: string;
  value: number;
  onChange: (value: number) => void;
  min?: number;
  max?: number;
  width?: number;
}) {
  return (
    <Field label={label}>
      {(control) => (
        <TextInput
          {...control}
          mono
          type="number"
          style={{ width }}
          min={min}
          max={max}
          value={Number.isFinite(value) ? value : ""}
          onChange={(e) => onChange(Number(e.target.value))}
        />
      )}
    </Field>
  );
}

export function TextField({
  label,
  value,
  onChange,
  placeholder,
  width,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  width?: number;
}) {
  return (
    <Field label={label} style={width ? undefined : { flex: 1, minWidth: 140 }}>
      {(control) => (
        <TextInput
          {...control}
          mono
          style={width ? { width } : undefined}
          value={value}
          placeholder={placeholder}
          onChange={(e) => onChange(e.target.value)}
        />
      )}
    </Field>
  );
}

export function Check({
  label,
  checked,
  onChange,
}: {
  label: ReactNode;
  checked: boolean;
  onChange: (checked: boolean) => void;
}) {
  return (
    <Checkbox checked={checked} onChange={onChange}>
      {label}
    </Checkbox>
  );
}

export function LinesField({
  label,
  lines,
  onChange,
  rows = 6,
}: {
  label: string;
  lines: string[];
  onChange: (lines: string[]) => void;
  rows?: number;
}) {
  return (
    <Field label={label} style={{ flex: 1 }}>
      {(control) => (
        <TextArea
          {...control}
          className="mono"
          rows={rows}
          value={lines.join("\n")}
          onChange={(e) => onChange(e.target.value === "" ? [] : e.target.value.split(/\r?\n/))}
        />
      )}
    </Field>
  );
}
