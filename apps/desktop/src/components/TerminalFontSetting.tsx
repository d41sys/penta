import { useEffect, useState } from "react";
import { isFontAvailable, normalizeFontFamily, TERMINAL_FONT_CANDIDATES } from "../lib/appearance";
import { ProSelect } from "./ProSelect";

const BUILT_IN = "";
const OTHER = "__other__";

interface Props {
  value: string;
  onChange: (family: string) => void;
}

/** Settings row choosing the terminal font: installed monospace fonts, or any font by name. */
export function TerminalFontSetting({ value, onChange }: Props) {
  // Font detection measures canvas text, so it runs after mount, never during render.
  const [installed, setInstalled] = useState<string[] | null>(null);
  const [missing, setMissing] = useState(false);
  const [otherChosen, setOtherChosen] = useState(false);
  const [draft, setDraft] = useState<string | null>(null);

  useEffect(() => {
    setInstalled(TERMINAL_FONT_CANDIDATES.filter(isFontAvailable));
  }, []);

  useEffect(() => {
    setMissing(value !== BUILT_IN && !isFontAvailable(value));
  }, [value]);

  const listed = value === BUILT_IN || (installed ?? []).includes(value);
  const otherOpen = otherChosen || (installed !== null && !listed);
  const draftText = draft ?? (listed ? "" : value);

  const options = [
    { value: BUILT_IN, label: "Geist Mono (built-in)" },
    ...(installed ?? []).map((family) => ({ value: family, label: family })),
    ...(listed ? [] : [{ value, label: value }]),
    { value: OTHER, label: "Other font…" },
  ];

  const commitDraft = () => {
    const name = normalizeFontFamily(draftText);
    setDraft(null);
    if (name !== value) onChange(name);
  };

  return (
    <div className="pro-row">
      <div className="pro-row-meta">
        <span className="pro-row-label">Terminal font</span>
        <span className="pro-row-hint" role={missing ? "alert" : undefined}>
          {missing
            ? `"${value}" is not installed on this Mac; terminals use Geist Mono.`
            : "Installed monospace fonts, or any font by name. Applies to open terminals."}
        </span>
      </div>
      <div className="pro-row-control">
        <ProSelect
          ariaLabel="Terminal font"
          value={otherOpen ? OTHER : value}
          options={options}
          onChange={(next) => {
            setOtherChosen(next === OTHER);
            if (next !== OTHER) onChange(next);
          }}
        />
        {otherOpen && (
          <input
            className="wb-input"
            aria-label="Terminal font name"
            placeholder="Font name, e.g. MesloLGS NF"
            value={draftText}
            onChange={(e) => setDraft(e.target.value)}
            onBlur={commitDraft}
            onKeyDown={(e) => {
              if (e.key === "Enter") commitDraft();
            }}
          />
        )}
      </div>
    </div>
  );
}
