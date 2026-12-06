import {
  type ReactNode,
  useEffect,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { useFlipIndicator } from "../lib/useFlipSlide";
import { MagnifierIcon } from "./PentaIcons";
import { RuneKeybind } from "./RunePrimitives";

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
  const baseId = useId();
  const listboxId = `${baseId}-listbox`;
  const [query, setQuery] = useState("");
  const [cursor, setCursor] = useState(0);
  const dialogRef = useRef<HTMLDivElement | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const listRef = useRef<HTMLDivElement | null>(null);
  const sliderRef = useRef<HTMLSpanElement | null>(null);
  const itemRefs = useRef<Map<number, HTMLButtonElement>>(new Map());
  const prevFocusRef = useRef<HTMLElement | null>(null);
  const wasOpenRef = useRef(false);

  useEffect(() => {
    if (open) {
      wasOpenRef.current = true;
      if (typeof document !== "undefined" && document.activeElement instanceof HTMLElement) {
        prevFocusRef.current = document.activeElement;
      }
      setQuery("");
      setCursor(0);
      const rafId = requestAnimationFrame(() => inputRef.current?.focus());
      return () => cancelAnimationFrame(rafId);
    }
    if (wasOpenRef.current) {
      wasOpenRef.current = false;
      const target = prevFocusRef.current;
      prevFocusRef.current = null;
      target?.focus();
    }
    return undefined;
  }, [open]);

  useEffect(() => {
    if (!open) {
      return;
    }
    const onGlobalKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onClose();
        return;
      }
      if (e.key === "Tab") {
        const container = dialogRef.current;
        if (!container) {
          return;
        }
        const focusable = Array.from(
          container.querySelectorAll<HTMLElement>(
            'input:not([disabled]), button:not([disabled]):not([tabindex="-1"]), [tabindex]:not([tabindex="-1"])',
          ),
        );
        if (focusable.length === 0) {
          e.preventDefault();
          return;
        }
        const first = focusable[0];
        const last = focusable[focusable.length - 1];
        const active = document.activeElement;
        if (!first || !last) {
          return;
        }
        if (e.shiftKey) {
          if (active === first || !container.contains(active)) {
            e.preventDefault();
            last.focus();
          }
        } else if (active === last || !container.contains(active)) {
          e.preventDefault();
          first.focus();
        }
      }
    };
    window.addEventListener("keydown", onGlobalKeyDown, true);
    return () => window.removeEventListener("keydown", onGlobalKeyDown, true);
  }, [open, onClose]);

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
  const activeActionId = filtered[clampedCursor]?.id ?? null;
  const activeDescendantId = activeActionId ? `${baseId}-opt-${activeActionId}` : undefined;

  useLayoutEffect(() => {
    if (!open || filtered.length === 0) {
      return;
    }
    const el = itemRefs.current.get(clampedCursor);
    el?.scrollIntoView({ block: "nearest" });
  }, [open, clampedCursor, filtered.length]);

  useFlipIndicator(listRef, sliderRef, {
    activeKey: open && activeActionId ? `${query}:${clampedCursor}:${activeActionId}` : null,
    getTarget: () => itemRefs.current.get(clampedCursor) ?? null,
    duration: 200,
    fullWidthInset: 4,
  });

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
      <div ref={dialogRef} className="wb-palette">
        <div className="wb-palette-input-row">
          <MagnifierIcon size={15} style={{ color: "var(--ink-muted)" }} aria-hidden="true" />
          <input
            ref={inputRef}
            role="combobox"
            aria-label="Command palette search"
            aria-expanded={open}
            aria-controls={listboxId}
            aria-autocomplete="list"
            aria-activedescendant={activeDescendantId}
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
                setCursor((c) => Math.min(Math.max(0, filtered.length - 1), c + 1));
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
          <span className="wb-palette-count" aria-live="polite">
            {filtered.length}
          </span>
          <button
            type="button"
            className="wb-palette-esc"
            aria-label="Close command palette"
            onClick={onClose}
          >
            Esc
          </button>
        </div>

        <div
          ref={listRef}
          id={listboxId}
          role="listbox"
          aria-label="Command palette results"
          className="wb-palette-list"
        >
          <span ref={sliderRef} aria-hidden="true" className="tern-list-slider" />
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
                    id={`${baseId}-opt-${action.id}`}
                    ref={(node) => {
                      if (node) {
                        itemRefs.current.set(flatIndex, node);
                      } else {
                        itemRefs.current.delete(flatIndex);
                      }
                    }}
                    type="button"
                    role="option"
                    aria-selected={flatIndex === clampedCursor}
                    tabIndex={-1}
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
