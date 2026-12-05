import { type ReactNode, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { MagnifierIcon } from "./PentaIcons";
import { RuneBadge, RuneKeybind } from "./RunePrimitives";

export interface PaletteAction {
  id: string;
  label: string;
  group: string;
  keywords?: string;
  icon?: ReactNode;
  shortcut?: string;
  run: () => void;
}

interface Props {
  open: boolean;
  actions: PaletteAction[];
  onClose: () => void;
}

function fuzzyScore(query: string, text: string): number {
  const q = query.toLowerCase();
  const t = text.toLowerCase();
  if (!q) {
    return 1;
  }
  const exactIdx = t.indexOf(q);
  if (exactIdx !== -1) {
    return 100 - exactIdx;
  }
  let qi = 0;
  let score = 0;
  let streak = 0;
  for (let ti = 0; ti < t.length && qi < q.length; ti++) {
    if (t[ti] === q[qi]) {
      qi++;
      streak++;
      score += 10 + streak * 3;
    } else {
      streak = 0;
    }
  }
  return qi === q.length ? score : -1;
}

function renderHighlighted(label: string, query: string): ReactNode {
  const q = query.trim().toLowerCase();
  if (!q) {
    return label;
  }
  const lower = label.toLowerCase();
  const idx = lower.indexOf(q);
  if (idx !== -1) {
    return (
      <>
        {label.slice(0, idx)}
        <mark className="wb-palette-match">{label.slice(idx, idx + q.length)}</mark>
        {label.slice(idx + q.length)}
      </>
    );
  }
  const out: ReactNode[] = [];
  let qi = 0;
  for (let i = 0; i < label.length; i++) {
    if (qi < q.length && lower[i] === q[qi]) {
      out.push(
        <mark key={`${i}-${label[i]}`} className="wb-palette-match">
          {label[i]}
        </mark>,
      );
      qi++;
    } else {
      out.push(label[i]);
    }
  }
  return out;
}

export function CommandPalette({ open, actions, onClose }: Props) {
  const [query, setQuery] = useState("");
  const [cursor, setCursor] = useState(0);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const listRef = useRef<HTMLDivElement | null>(null);
  const itemRefs = useRef<Map<number, HTMLButtonElement>>(new Map());
  const [slider, setSlider] = useState<{ top: number; height: number; ready: boolean }>({
    top: 0,
    height: 0,
    ready: false,
  });

  useEffect(() => {
    if (open) {
      setQuery("");
      setCursor(0);
      requestAnimationFrame(() => inputRef.current?.focus());
    }
  }, [open]);

  const filtered = useMemo(() => {
    const q = query.trim();
    if (!q) {
      return actions;
    }
    return actions
      .map((a) => ({
        action: a,
        score: Math.max(
          fuzzyScore(q, a.label),
          fuzzyScore(q, `${a.group} ${a.label} ${a.keywords ?? ""}`) - 12,
        ),
      }))
      .filter((entry) => entry.score > 0)
      .sort((a, b) => b.score - a.score)
      .map((entry) => entry.action);
  }, [actions, query]);

  const grouped = useMemo(() => {
    const map = new Map<string, Array<{ action: PaletteAction; flatIndex: number }>>();
    filtered.forEach((action, flatIndex) => {
      const list = map.get(action.group) ?? [];
      list.push({ action, flatIndex });
      map.set(action.group, list);
    });
    return Array.from(map.entries());
  }, [filtered]);

  const clampedCursor = Math.min(cursor, Math.max(0, filtered.length - 1));

  useLayoutEffect(() => {
    if (!open || filtered.length === 0) {
      setSlider({ top: 0, height: 0, ready: false });
      return;
    }
    const el = itemRefs.current.get(clampedCursor);
    const list = listRef.current;
    if (!el || !list) {
      setSlider((prev) => ({ ...prev, height: 0 }));
      return;
    }
    el.scrollIntoView({ block: "nearest" });
    setSlider((prev) => ({
      top: el.offsetTop,
      height: el.offsetHeight,
      ready: prev.height > 0,
    }));
  }, [open, clampedCursor, filtered.length]);

  if (!open) {
    return null;
  }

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
            placeholder="Search views, splits, daemons, or actions…"
          />
          <RuneBadge variant="subtle" mono>
            {filtered.length}
          </RuneBadge>
          <button type="button" className="wb-btn wb-btn-xs wb-btn-ghost" onClick={onClose}>
            Esc
          </button>
        </div>

        <div ref={listRef} className="wb-palette-list">
          {slider.height > 0 && (
            <span
              aria-hidden="true"
              className={`tern-list-slider ${slider.ready ? "animated" : ""}`}
              style={{
                transform: `translate3d(0, ${slider.top}px, 0)`,
                height: slider.height,
              }}
            />
          )}
          {grouped.length === 0 ? (
            <div
              style={{ padding: "var(--space-md)", textAlign: "center", color: "var(--ink-muted)" }}
            >
              No matching commands
            </div>
          ) : (
            grouped.map(([groupName, entries]) => (
              <div key={groupName}>
                <div className="wb-palette-section">{groupName}</div>
                {entries.map(({ action, flatIndex }) => (
                  <button
                    key={action.id}
                    ref={(node) => {
                      if (node) {
                        itemRefs.current.set(flatIndex, node);
                      } else {
                        itemRefs.current.delete(flatIndex);
                      }
                    }}
                    type="button"
                    className={`wb-palette-item ${flatIndex === clampedCursor ? "selected" : ""}`}
                    onMouseEnter={() => setCursor(flatIndex)}
                    onClick={() => execute(action)}
                  >
                    <span className="wb-palette-item-main">
                      {action.icon && <span className="wb-palette-icon">{action.icon}</span>}
                      <span className="wb-palette-label">
                        {renderHighlighted(action.label, query)}
                      </span>
                    </span>
                    {action.shortcut && <RuneKeybind shortcut={action.shortcut} />}
                  </button>
                ))}
              </div>
            ))
          )}
        </div>

        <div className="wb-palette-footer">
          <div className="wb-palette-hints">
            <span className="wb-palette-hint">
              <RuneKeybind shortcut="↑↓" variant="ghost" />
              <span>Navigate</span>
            </span>
            <span className="wb-palette-hint">
              <RuneKeybind shortcut="↵" variant="ghost" />
              <span>Run</span>
            </span>
            <span className="wb-palette-hint">
              <RuneKeybind shortcut="Esc" variant="ghost" />
              <span>Close</span>
            </span>
          </div>
          <span className="mono">Penta Command</span>
        </div>
      </div>
    </div>
  );
}
