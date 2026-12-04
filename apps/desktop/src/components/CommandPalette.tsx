import { useEffect, useMemo, useRef, useState } from "react";
import { MagnifierIcon } from "./PentaIcons";
import { RuneKeybind } from "./RunePrimitives";

export interface PaletteAction {
  id: string;
  label: string;
  group: string;
  shortcut?: string;
  run: () => void;
}

interface Props {
  open: boolean;
  actions: PaletteAction[];
  onClose: () => void;
}

export function CommandPalette({ open, actions, onClose }: Props) {
  const [query, setQuery] = useState("");
  const [cursor, setCursor] = useState(0);
  const inputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (open) {
      setQuery("");
      setCursor(0);
      requestAnimationFrame(() => inputRef.current?.focus());
    }
  }, [open]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) {
      return actions;
    }
    return actions.filter(
      (a) => a.label.toLowerCase().includes(q) || a.group.toLowerCase().includes(q),
    );
  }, [actions, query]);

  if (!open) {
    return null;
  }

  const clampedCursor = Math.min(cursor, Math.max(0, filtered.length - 1));

  const execute = (action: PaletteAction | undefined) => {
    if (!action) {
      return;
    }
    onClose();
    action.run();
  };

  return (
    <div
      className="wb-modal-backdrop top"
      role="dialog"
      aria-modal="true"
      aria-label="Command palette"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) {
          onClose();
        }
      }}
    >
      <div className="wb-palette">
        <div className="wb-palette-input-row">
          <MagnifierIcon size={15} style={{ color: "var(--ink-muted)" }} />
          <input
            ref={inputRef}
            aria-label="Command palette search"
            className="wb-palette-input"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setCursor(0);
            }}
            onKeyDown={(e) => {
              if (e.key === "Escape") {
                e.preventDefault();
                onClose();
              } else if (e.key === "ArrowDown") {
                e.preventDefault();
                setCursor((c) => Math.min(filtered.length - 1, c + 1));
              } else if (e.key === "ArrowUp") {
                e.preventDefault();
                setCursor((c) => Math.max(0, c - 1));
              } else if (e.key === "Enter") {
                e.preventDefault();
                execute(filtered[clampedCursor]);
              }
            }}
            placeholder="Jump to view, toggle proxy, start lab, switch theme…"
          />
          <button type="button" className="wb-btn wb-btn-xs wb-btn-ghost" onClick={onClose}>
            Esc
          </button>
        </div>

        <div className="wb-palette-list">
          {filtered.length === 0 ? (
            <div
              style={{ padding: "var(--space-md)", textAlign: "center", color: "var(--ink-muted)" }}
            >
              No matching commands
            </div>
          ) : (
            filtered.map((item, idx) => (
              <button
                key={item.id}
                type="button"
                className={`wb-palette-item ${idx === clampedCursor ? "selected" : ""}`}
                onMouseEnter={() => setCursor(idx)}
                onClick={() => execute(item)}
              >
                <span className="wb-palette-item-main">
                  <span className="wb-palette-group">{item.group}</span>
                  <span className="wb-palette-label">{item.label}</span>
                </span>
                {item.shortcut && <RuneKeybind shortcut={item.shortcut} />}
              </button>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
