import {
  type ReactNode,
  useEffect,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import type { PaneKind } from "../lib/types";
import { useFlipIndicator } from "../lib/useFlipSlide";
import { DEFAULT_KEYBOARD_SHORTCUTS, type KeyboardShortcutItem } from "./KeyboardShortcutsModal";
import { InfoCircleIcon, MagnifierIcon, ShieldWarningIcon } from "./PentaIcons";
import { RuneKeybind } from "./RunePrimitives";
import { isEditableShortcutTarget } from "./TrafficPane";

export interface PaletteAction {
  id: string;
  label: string;
  group: string;
  keywords?: string;
  icon?: ReactNode;
  shortcut?: string;
  run: () => void;
}

export interface SideQuestionShortcutResult {
  isShortcut: boolean;
  question: string;
}

/**
 * Detect `/btw` or `/btw <question>` shortcuts typed directly in the Command Palette.
 */
export function parseSideQuestionShortcut(query: string): SideQuestionShortcutResult {
  const trimmed = query.trim();
  const match = /^\/btw(?:\s+([\s\S]*))?$/i.exec(trimmed);
  if (!match) {
    return { isShortcut: false, question: "" };
  }
  return {
    isShortcut: true,
    question: (match[1] ?? "").trim(),
  };
}

export const SHOW_KEYBOARD_SHORTCUTS_ACTION_ID = "show-keyboard-shortcuts";

export const SHOW_KEYBOARD_SHORTCUTS_KEYWORDS = [
  "shortcuts",
  "keys",
  "help",
  "hotkeys",
  "?",
] as const;

export interface WorkbenchShortcutDoc {
  readonly id: string;
  readonly keys: readonly string[];
  readonly shortcutBadge: string;
  readonly label: string;
  readonly description: string;
  readonly category: "workbench" | "proxy" | "terminal";
}

export const KEYBOARD_FLOW_SHORTCUT_DOCS: readonly WorkbenchShortcutDoc[] = [
  {
    id: "terminal-focus-persistent",
    category: "terminal",
    keys: ["Cmd/Ctrl", "J"],
    shortcutBadge: "⌘J",
    label: "Focus Persistent Terminal",
    description: "Focus the active terminal pane or open a shell without leaving your workflow.",
  },
  {
    id: "workbench-toggle-sidebar",
    category: "workbench",
    keys: ["Cmd/Ctrl", "B"],
    shortcutBadge: "⌘B",
    label: "Toggle Tools Sidebar",
    description: "Open or focus the Tools & Guides sidebar pane.",
  },
  {
    id: "proxy-history-nav-next",
    category: "proxy",
    keys: ["J", "↓"],
    shortcutBadge: "J",
    label: "Next Traffic Row",
    description: "Step down through HTTP History rows (ignored while typing in inputs).",
  },
  {
    id: "proxy-history-nav-prev",
    category: "proxy",
    keys: ["K", "↑"],
    shortcutBadge: "K",
    label: "Previous Traffic Row",
    description: "Step up through HTTP History rows (ignored while typing in inputs).",
  },
  {
    id: "proxy-send-to-repeater",
    category: "proxy",
    keys: ["Cmd/Ctrl", "R"],
    shortcutBadge: "⌘R",
    label: "Send Selected to Repeater",
    description: "Send the selected HTTP History exchange to Repeater without reloading.",
  },
  {
    id: "proxy-history-filter-focus",
    category: "proxy",
    keys: ["Cmd/Ctrl", "F"],
    shortcutBadge: "⌘F",
    label: "Focus Traffic Filter",
    description: "Focus and select the HTTP History FTS5 / HTTPQL search filter.",
  },
  {
    id: "workbench-clear-or-dismiss",
    category: "workbench",
    keys: ["Esc"],
    shortcutBadge: "Esc",
    label: "Clear Filter / Dismiss Overlay",
    description: "Clear active HTTP History filters or close open menus and modals.",
  },
];

export const QUICK_PANE_SHORTCUT_MAP: Readonly<Record<string, PaneKind>> = {
  "1": "history",
  "2": "intercept",
  "3": "repeater",
  "4": "findings",
  "5": "graph",
  "6": "agent",
  "7": "tools",
  "8": "notes",
  ",": "settings",
};

export const WORKBENCH_KEYBOARD_SHORTCUTS: readonly KeyboardShortcutItem[] = (() => {
  const existingIds = new Set(DEFAULT_KEYBOARD_SHORTCUTS.map((s) => s.id));
  const extra: KeyboardShortcutItem[] = KEYBOARD_FLOW_SHORTCUT_DOCS.filter(
    (doc) => !existingIds.has(doc.id),
  ).map((doc) => ({
    id: doc.id,
    category: doc.category,
    keys: doc.keys,
    label: doc.label,
    description: doc.description,
  }));
  return [...DEFAULT_KEYBOARD_SHORTCUTS, ...extra];
})();

export type GlobalWorkbenchShortcutAction =
  | { readonly kind: "none" }
  | { readonly kind: "toggle_palette" }
  | { readonly kind: "focus_terminal" }
  | { readonly kind: "toggle_tools_sidebar" }
  | { readonly kind: "new_terminal_tab" }
  | { readonly kind: "split_terminal"; readonly direction: "horizontal" | "vertical" }
  | { readonly kind: "close_focused_pane" }
  | { readonly kind: "open_pane"; readonly paneKind: PaneKind }
  | { readonly kind: "open_shortcuts" }
  | { readonly kind: "dismiss_overlay" };

export function resolveGlobalWorkbenchShortcut(
  event: {
    key: string;
    metaKey?: boolean;
    ctrlKey?: boolean;
    altKey?: boolean;
    shiftKey?: boolean;
    target?: unknown;
  },
  context: {
    hasActiveTab: boolean;
    hasOpenOverlay?: boolean;
  },
): GlobalWorkbenchShortcutAction {
  const hasPrimaryMod = Boolean(event.metaKey || event.ctrlKey);
  const hasAlt = Boolean(event.altKey);

  if (!hasPrimaryMod && !hasAlt) {
    if (event.key === "Escape" && context.hasOpenOverlay) {
      return { kind: "dismiss_overlay" };
    }
    if (event.key === "?" && !isEditableShortcutTarget(event.target)) {
      return { kind: "open_shortcuts" };
    }
    return { kind: "none" };
  }

  if (!hasPrimaryMod || hasAlt) {
    return { kind: "none" };
  }

  const key = event.key.toLowerCase();
  if (key === "k" && !event.shiftKey) {
    return { kind: "toggle_palette" };
  }
  if (key === "j" && !event.shiftKey) {
    return { kind: "focus_terminal" };
  }
  if (key === "b" && !event.shiftKey) {
    return { kind: "toggle_tools_sidebar" };
  }
  if (key === "t" && !event.shiftKey) {
    return { kind: "new_terminal_tab" };
  }
  if (key === "d") {
    return { kind: "split_terminal", direction: event.shiftKey ? "vertical" : "horizontal" };
  }
  if (key === "w" && !event.shiftKey && context.hasActiveTab) {
    return { kind: "close_focused_pane" };
  }
  if (!event.shiftKey && Object.hasOwn(QUICK_PANE_SHORTCUT_MAP, event.key)) {
    const paneKind = QUICK_PANE_SHORTCUT_MAP[event.key];
    if (paneKind) {
      return { kind: "open_pane", paneKind };
    }
  }
  return { kind: "none" };
}

export interface InterceptWarningCueProps {
  interceptEnabled: boolean;
  heldCount: number;
  onJumpToIntercept: () => void;
  onToggleIntercept: (enabled: boolean) => void;
}

export function InterceptWarningCue({
  interceptEnabled,
  heldCount,
  onJumpToIntercept,
  onToggleIntercept,
}: InterceptWarningCueProps) {
  if (!interceptEnabled && heldCount <= 0) {
    return null;
  }
  const safeCount = Math.max(0, Math.floor(heldCount));
  const statusLabel = interceptEnabled ? "INTERCEPT ON" : "INTERCEPT HELD";
  return (
    <div
      className="tern-intercept-cue"
      role="status"
      aria-live="polite"
      data-intercept-active={interceptEnabled ? "true" : "false"}
    >
      <button
        type="button"
        className="tern-intercept-cue-jump"
        aria-label={`${statusLabel} — ${safeCount} held. Jump to Intercept queue`}
        title={
          interceptEnabled
            ? `Proxy intercept is ON (${safeCount} held). Click to open Intercept queue (⌘2).`
            : `${safeCount} intercepted request(s) still held. Click to open Intercept queue (⌘2).`
        }
        onClick={onJumpToIntercept}
      >
        <span className="tern-intercept-cue-dot" aria-hidden="true" />
        <ShieldWarningIcon size={13} aria-hidden="true" />
        <span>{statusLabel}</span>
        <span className="tern-intercept-cue-count mono">{safeCount} held</span>
      </button>
      <button
        type="button"
        className="tern-intercept-cue-toggle"
        aria-label={interceptEnabled ? "Turn intercept off" : "Turn intercept on"}
        title={interceptEnabled ? "Disable live proxy intercept" : "Enable live proxy intercept"}
        onClick={() => onToggleIntercept(!interceptEnabled)}
      >
        {interceptEnabled ? "Off" : "Resume"}
      </button>
    </div>
  );
}

export function createShowKeyboardShortcutsAction(onOpenShortcuts?: () => void): PaletteAction {
  return {
    id: SHOW_KEYBOARD_SHORTCUTS_ACTION_ID,
    label: "Show Keyboard Shortcuts",
    group: "Help",
    keywords: SHOW_KEYBOARD_SHORTCUTS_KEYWORDS.join(" "),
    icon: <InfoCircleIcon size={14} aria-hidden="true" />,
    shortcut: "?",
    run: () => onOpenShortcuts?.(),
  };
}

export function executePaletteAction(
  action: PaletteAction | undefined,
  onClose: () => void,
): boolean {
  if (!action) {
    return false;
  }
  onClose();
  action.run();
  return true;
}

interface Props {
  open: boolean;
  actions: PaletteAction[];
  onClose: () => void;
  onOpenSideQuestion?: (initialQuestion?: string) => void;
  onOpenShortcuts?: () => void;
  initialQuery?: string;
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

export function CommandPalette({
  open,
  actions,
  onClose,
  onOpenSideQuestion,
  onOpenShortcuts,
  initialQuery = "",
}: Props) {
  const baseId = useId();
  const listboxId = `${baseId}-listbox`;
  const [query, setQuery] = useState(initialQuery);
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
      setQuery(initialQuery);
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
  }, [open, initialQuery]);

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

  const btwShortcut = useMemo(() => parseSideQuestionShortcut(query), [query]);

  const filtered = useMemo(() => {
    const q = query.trim();
    const hasExistingBtw = actions.some((a) => a.id === "btw-side-question");
    const btwBaseAction: PaletteAction = {
      id: "btw-side-question",
      label: "Ask Side-Question (/btw)",
      group: "Side Question",
      keywords: "/btw btw side question read-only ask drawer",
      icon: <InfoCircleIcon size={14} aria-hidden="true" />,
      shortcut: "/btw",
      run: () => onOpenSideQuestion?.(),
    };

    if (btwShortcut.isShortcut) {
      const shortcutActions: PaletteAction[] = [];
      if (btwShortcut.question.length > 0) {
        shortcutActions.push({
          id: "btw-side-question-query",
          label: `Ask /btw: ${btwShortcut.question}`,
          group: "Side Question",
          keywords: "/btw side question ask",
          icon: <InfoCircleIcon size={14} aria-hidden="true" />,
          shortcut: "↵",
          run: () => onOpenSideQuestion?.(btwShortcut.question),
        });
      }
      if (!hasExistingBtw) {
        shortcutActions.push(btwBaseAction);
      }
      const otherMatches = actions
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
      return [...shortcutActions, ...otherMatches];
    }

    const hasExistingShortcuts = actions.some((a) => a.id === SHOW_KEYBOARD_SHORTCUTS_ACTION_ID);
    const pool: PaletteAction[] = [...actions];
    if (onOpenSideQuestion && !hasExistingBtw) {
      pool.push(btwBaseAction);
    }
    if (onOpenShortcuts && !hasExistingShortcuts) {
      pool.push(createShowKeyboardShortcutsAction(onOpenShortcuts));
    }
    if (!q) {
      return pool;
    }
    return pool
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
  }, [actions, btwShortcut, onOpenSideQuestion, onOpenShortcuts, query]);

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
    executePaletteAction(action, onClose);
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
              } else if (e.key === "Home") {
                e.preventDefault();
                setCursor(0);
              } else if (e.key === "End") {
                e.preventDefault();
                setCursor(Math.max(0, filtered.length - 1));
              } else if (e.key === "Enter") {
                e.preventDefault();
                execute(filtered[clampedCursor]);
              }
            }}
            placeholder="Search views, splits, daemons, actions, or /btw…"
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
                        {renderHighlighted(
                          action.label,
                          action.id === "btw-side-question-query"
                            ? btwShortcut.question
                            : action.id === "btw-side-question" && btwShortcut.isShortcut
                              ? "/btw"
                              : query,
                        )}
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
            {onOpenShortcuts && (
              <button
                type="button"
                className="wb-palette-hint"
                style={{
                  border: "none",
                  background: "transparent",
                  padding: 0,
                  color: "inherit",
                  cursor: "pointer",
                }}
                onClick={() => {
                  onClose();
                  onOpenShortcuts();
                }}
              >
                <RuneKeybind shortcut="?" variant="ghost" />
                <span>Shortcuts</span>
              </button>
            )}
          </div>
          <span className="mono">Penta Command</span>
        </div>
      </div>
    </div>
  );
}
