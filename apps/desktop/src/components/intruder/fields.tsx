import type { ReactNode } from "react";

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
    <label className="wb-field">
      {label}
      <input
        type="number"
        className="wb-input mono"
        style={{ width }}
        min={min}
        max={max}
        value={Number.isFinite(value) ? value : ""}
        onChange={(e) => onChange(Number(e.target.value))}
      />
    </label>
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
    <label className="wb-field" style={width ? undefined : { flex: 1, minWidth: 140 }}>
      {label}
      <input
        className="wb-input mono"
        style={width ? { width } : undefined}
        value={value}
        placeholder={placeholder}
        onChange={(e) => onChange(e.target.value)}
      />
    </label>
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
    <label className="wb-row-wrap" style={{ fontSize: "var(--text-xs)" }}>
      <input type="checkbox" checked={checked} onChange={(e) => onChange(e.target.checked)} />
      {label}
    </label>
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
    <label className="wb-field" style={{ flex: 1 }}>
      {label}
      <textarea
        className="wb-textarea mono"
        rows={rows}
        value={lines.join("\n")}
        onChange={(e) => onChange(e.target.value === "" ? [] : e.target.value.split(/\r?\n/))}
      />
    </label>
  );
}
