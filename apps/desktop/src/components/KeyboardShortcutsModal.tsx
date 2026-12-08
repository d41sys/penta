import { useEffect, useId, useMemo, useRef, useState } from "react";
import { PANE_CATALOG } from "../lib/splitTree";
import { CloseIcon, InfoCircleIcon, MagnifierIcon } from "./PentaIcons";

export type ShortcutCategory = "workbench" | "views" | "messages" | "editors";

export interface KeyboardShortcutItem {
  id: string;
  category: ShortcutCategory;
  keys: readonly string[];
  label: string;
  description: string;
}

export interface ShortcutCategoryGroup {
  category: ShortcutCategory;
  label: string;
  items: KeyboardShortcutItem[];
}

export const SHORTCUT_CATEGORIES: readonly ShortcutCategory[] = [
  "workbench",
  "views",
  "messages",
  "editors",
];

export const SHORTCUT_CATEGORY_LABELS: Readonly<Record<ShortcutCategory, string>> = {
  workbench: "Workbench",
  views: "Open views",
  messages: "HTTP messages",
  editors: "Editors",
};

const GLYPHS: Readonly<Record<string, string>> = {
  "⌘": "Cmd/Ctrl",
  "⇧": "Shift",
  "⌥": "Alt",
  "⏎": "Enter",
};

/** Split a palette badge such as `⌘⇧D` into keycaps: `["Cmd/Ctrl", "Shift", "D"]`. */
export function parseShortcutGlyphs(shortcut: string): string[] {
  const keys: string[] = [];
  let rest = "";
  for (const char of shortcut) {
    const named = GLYPHS[char];
    if (named) keys.push(named);
    else rest += char;
  }
  if (rest) keys.push(rest.length === 1 ? rest.toUpperCase() : rest);
  return keys;
}

/** Chords handled by the workbench itself rather than a pane or palette entry. */
const WORKBENCH_SHORTCUTS: readonly KeyboardShortcutItem[] = [
  {
    id: "workbench-command-palette",
    category: "workbench",
    keys: ["Cmd/Ctrl", "K"],
    label: "Command palette",
    description: "Search views, settings, actions and workspaces.",
  },
  {
    id: "workbench-keyboard-shortcuts",
    category: "workbench",
    keys: ["?"],
    label: "Keyboard shortcuts",
    description: "Show this list. Cmd/Ctrl+/ works too, even while typing.",
  },
  {
    id: "workbench-split-right",
    category: "workbench",
    keys: ["Cmd/Ctrl", "D"],
    label: "Split shell right",
    description: "Open a shell beside the focused pane.",
  },
  {
    id: "workbench-split-down",
    category: "workbench",
    keys: ["Cmd/Ctrl", "Shift", "D"],
    label: "Split shell down",
    description: "Open a shell below the focused pane.",
  },
  {
    id: "workbench-close-pane",
    category: "workbench",
    keys: ["Cmd/Ctrl", "W"],
    label: "Close pane",
    description: "Close the focused pane, or its tab when it is the last pane.",
  },
  {
    id: "messages-send-repeater",
    category: "messages",
    keys: ["Cmd/Ctrl", "R"],
    label: "Send to Repeater",
    description: "Send the selected request from History, Intercept or a viewer to Repeater.",
  },
  {
    id: "messages-actions-menu",
    category: "messages",
    keys: ["Shift", "F10"],
    label: "Message actions menu",
    description: "Open the send-to menu for the selected message (or the context-menu key).",
  },
  {
    id: "editors-repeater-send",
    category: "editors",
    keys: ["Cmd/Ctrl", "Enter"],
    label: "Send request",
    description: "Send the request in the Repeater editor.",
  },
  {
    id: "editors-history-filter",
    category: "editors",
    keys: ["Cmd/Ctrl", "F"],
    label: "Filter history",
    description: "Focus the HTTP History filter; Escape clears it.",
  },
  {
    id: "editors-save-note",
    category: "editors",
    keys: ["Cmd/Ctrl", "S"],
    label: "Save note",
    description: "Save the open note in Notes & Files.",
  },
];

interface CatalogEntry {
  kind: string;
  title: string;
  shortcut?: string;
  desc: string;
}

interface PaletteShortcut {
  id: string;
  label: string;
  shortcut?: string;
}

/**
 * The shortcuts that really exist: fixed workbench chords, one per pane in the catalog that
 * declares a shortcut, and any palette entry with a badge whose keys are not listed yet.
 */
export function buildKeyboardShortcuts(
  catalog: readonly CatalogEntry[] = PANE_CATALOG,
  palette: readonly PaletteShortcut[] = [],
): KeyboardShortcutItem[] {
  const items = [...WORKBENCH_SHORTCUTS];
  const taken = new Set(items.map((item) => item.keys.join("+")));
  const add = (item: KeyboardShortcutItem) => {
    const combo = item.keys.join("+");
    if (taken.has(combo)) return;
    taken.add(combo);
    items.push(item);
  };
  for (const pane of catalog) {
    if (!pane.shortcut) continue;
    add({
      id: `view-${pane.kind}`,
      category: "views",
      keys: parseShortcutGlyphs(pane.shortcut),
      label: `Open ${pane.title}`,
      description: pane.desc,
    });
  }
  for (const action of palette) {
    if (!action.shortcut || !/^[⌘⇧⌥]/.test(action.shortcut)) continue;
    add({
      id: `palette-${action.id}`,
      category: "workbench",
      keys: parseShortcutGlyphs(action.shortcut),
      label: action.label,
      description: "Also in the command palette.",
    });
  }
  return items;
}

export const DEFAULT_KEYBOARD_SHORTCUTS: readonly KeyboardShortcutItem[] = buildKeyboardShortcuts();

/**
 * Filter keyboard shortcuts by optional category and case-insensitive search query
 * across label, description, keycaps, and category name.
 */
export function filterKeyboardShortcuts(
  items: readonly KeyboardShortcutItem[],
  query: string,
  category: ShortcutCategory | "all" = "all",
): KeyboardShortcutItem[] {
  const normalizedQuery = query.trim().toLowerCase();
  return items.filter((item) => {
    if (category !== "all" && item.category !== category) {
      return false;
    }
    if (!normalizedQuery) {
      return true;
    }
    const categoryLabel = SHORTCUT_CATEGORY_LABELS[item.category].toLowerCase();
    const joinedPlus = item.keys.join("+").toLowerCase();
    const joinedSpace = item.keys.join(" ").toLowerCase();
    return (
      item.label.toLowerCase().includes(normalizedQuery) ||
      item.description.toLowerCase().includes(normalizedQuery) ||
      item.category.toLowerCase().includes(normalizedQuery) ||
      categoryLabel.includes(normalizedQuery) ||
      joinedPlus.includes(normalizedQuery) ||
      joinedSpace.includes(normalizedQuery) ||
      item.keys.some((keycap) => keycap.toLowerCase().includes(normalizedQuery))
    );
  });
}

/**
 * Group shortcuts into deterministic category sections, omitting empty categories.
 */
export function groupShortcutsByCategory(
  items: readonly KeyboardShortcutItem[],
): ShortcutCategoryGroup[] {
  const buckets = new Map<ShortcutCategory, KeyboardShortcutItem[]>();
  for (const category of SHORTCUT_CATEGORIES) {
    buckets.set(category, []);
  }
  for (const item of items) {
    const bucket = buckets.get(item.category);
    if (bucket) {
      bucket.push(item);
    }
  }
  const groups: ShortcutCategoryGroup[] = [];
  for (const category of SHORTCUT_CATEGORIES) {
    const bucket = buckets.get(category);
    if (bucket && bucket.length > 0) {
      groups.push({
        category,
        label: SHORTCUT_CATEGORY_LABELS[category],
        items: bucket,
      });
    }
  }
  return groups;
}

/**
 * Determine whether a keydown key should dismiss the Keyboard Shortcuts modal.
 */
export function shouldDismissShortcutsModal(key: string): boolean {
  return key === "Escape";
}

function buildKeycapTokens(
  itemId: string,
  keys: readonly string[],
): Array<{ id: string; keycap: string }> {
  const counts = new Map<string, number>();
  return keys.map((keycap) => {
    const occurrence = counts.get(keycap) ?? 0;
    counts.set(keycap, occurrence + 1);
    return { id: `${itemId}-${keycap}-${occurrence}`, keycap };
  });
}

export interface KeyboardShortcutsModalProps {
  open: boolean;
  onClose: () => void;
  shortcuts?: readonly KeyboardShortcutItem[];
  initialQuery?: string;
  initialCategory?: ShortcutCategory | "all";
}

export function KeyboardShortcutsModal({
  open,
  onClose,
  shortcuts = DEFAULT_KEYBOARD_SHORTCUTS,
  initialQuery = "",
  initialCategory = "all",
}: KeyboardShortcutsModalProps) {
  const baseId = useId();
  const titleId = `${baseId}-title`;
  const descriptionId = `${baseId}-description`;
  const [query, setQuery] = useState(initialQuery);
  const [selectedCategory, setSelectedCategory] = useState<ShortcutCategory | "all">(
    initialCategory,
  );
  const dialogRef = useRef<HTMLDivElement | null>(null);
  const searchInputRef = useRef<HTMLInputElement | null>(null);
  const prevFocusRef = useRef<HTMLElement | null>(null);
  const wasOpenRef = useRef(false);

  useEffect(() => {
    if (open) {
      wasOpenRef.current = true;
      if (typeof document !== "undefined" && document.activeElement instanceof HTMLElement) {
        prevFocusRef.current = document.activeElement;
      }
      setQuery(initialQuery);
      setSelectedCategory(initialCategory);
      const rafId = requestAnimationFrame(() => searchInputRef.current?.focus());
      return () => cancelAnimationFrame(rafId);
    }
    if (wasOpenRef.current) {
      wasOpenRef.current = false;
      const target = prevFocusRef.current;
      prevFocusRef.current = null;
      target?.focus();
    }
    return undefined;
  }, [open, initialQuery, initialCategory]);

  useEffect(() => {
    if (!open) {
      return;
    }
    const onGlobalKeyDown = (e: KeyboardEvent) => {
      if (shouldDismissShortcutsModal(e.key)) {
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

  const filtered = useMemo(
    () => filterKeyboardShortcuts(shortcuts, query, selectedCategory),
    [shortcuts, query, selectedCategory],
  );

  const grouped = useMemo(() => groupShortcutsByCategory(filtered), [filtered]);

  if (!open) {
    return null;
  }

  const categoryButtons: ReadonlyArray<{ id: ShortcutCategory | "all"; label: string }> = [
    { id: "all", label: "All" },
    ...SHORTCUT_CATEGORIES.map((category) => ({
      id: category,
      label: SHORTCUT_CATEGORY_LABELS[category],
    })),
  ];

  const hasActiveFilter = query.trim().length > 0 || selectedCategory !== "all";

  return (
    <div
      className="wb-modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby={titleId}
      aria-describedby={descriptionId}
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) {
          onClose();
        }
      }}
    >
      <div
        ref={dialogRef}
        className="wb-modal"
        style={{ width: "min(680px, 100%)", maxHeight: "82vh" }}
      >
        <div className="rune-dialog-head">
          <div className="wb-toolbar-group">
            <InfoCircleIcon size={16} aria-hidden="true" style={{ color: "var(--accent)" }} />
            <div>
              <h2 id={titleId} style={{ fontSize: "var(--text-md)", fontWeight: 600, margin: 0 }}>
                Keyboard Shortcuts
              </h2>
              <p
                id={descriptionId}
                style={{
                  fontSize: "var(--text-xs)",
                  color: "var(--ink-secondary)",
                  margin: "2px 0 0",
                }}
              >
                Every shortcut Penta handles today, from the workbench, the view catalog and the
                command palette. Press Escape to close.
              </p>
            </div>
          </div>
          <button
            type="button"
            className="wb-term-icon-btn"
            aria-label="Close keyboard shortcuts"
            onClick={onClose}
          >
            <CloseIcon size={14} aria-hidden="true" />
          </button>
        </div>

        <div
          className="rune-dialog-body"
          style={{ gap: "var(--space-sm)", overflow: "hidden", minHeight: 0 }}
        >
          <div className="wb-toolbar-group" style={{ width: "100%" }}>
            <MagnifierIcon
              size={14}
              aria-hidden="true"
              style={{ color: "var(--ink-muted)", flexShrink: 0 }}
            />
            <input
              ref={searchInputRef}
              type="search"
              aria-label="Filter keyboard shortcuts"
              className="wb-input"
              style={{ flex: 1 }}
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              onKeyDown={(e) => {
                if (shouldDismissShortcutsModal(e.key)) {
                  e.preventDefault();
                  onClose();
                }
              }}
              placeholder="Filter by action, description, category, or key…"
            />
            <span
              className="mono"
              aria-live="polite"
              style={{
                fontSize: "var(--text-xs)",
                color: "var(--ink-muted)",
                whiteSpace: "nowrap",
              }}
            >
              {filtered.length} {filtered.length === 1 ? "shortcut" : "shortcuts"}
            </span>
          </div>

          <fieldset
            aria-label="Shortcut categories"
            className="wb-toolbar-group"
            style={{
              border: 0,
              margin: 0,
              padding: 0,
              flexWrap: "wrap",
              gap: "var(--space-xs)",
            }}
          >
            {categoryButtons.map((cat) => {
              const pressed = selectedCategory === cat.id;
              return (
                <button
                  key={cat.id}
                  type="button"
                  aria-pressed={pressed}
                  className={`wb-btn wb-btn-xs ${pressed ? "wb-btn-primary" : "wb-btn-ghost"}`}
                  onClick={() => setSelectedCategory(cat.id)}
                >
                  {cat.label}
                </button>
              );
            })}
          </fieldset>

          <div
            className="wb-scroll"
            style={{
              display: "flex",
              flexDirection: "column",
              gap: "var(--space-md)",
              maxHeight: "48vh",
              paddingRight: "2px",
            }}
          >
            {grouped.length === 0 ? (
              <div
                role="status"
                style={{
                  padding: "var(--space-lg) var(--space-md)",
                  textAlign: "center",
                  color: "var(--ink-secondary)",
                  display: "flex",
                  flexDirection: "column",
                  alignItems: "center",
                  gap: "var(--space-xs)",
                }}
              >
                <span style={{ fontWeight: 600, color: "var(--ink-primary)" }}>
                  No matching shortcuts
                </span>
                <span style={{ fontSize: "var(--text-xs)", color: "var(--ink-muted)" }}>
                  {query.trim()
                    ? `No keyboard shortcuts match "${query.trim()}".`
                    : "No keyboard shortcuts are available in this category."}
                </span>
                {hasActiveFilter && (
                  <button
                    type="button"
                    className="wb-btn wb-btn-xs wb-btn-ghost"
                    onClick={() => {
                      setQuery("");
                      setSelectedCategory("all");
                    }}
                  >
                    Reset filters
                  </button>
                )}
              </div>
            ) : (
              grouped.map((group) => {
                const headingId = `${baseId}-cat-${group.category}`;
                return (
                  <section
                    key={group.category}
                    aria-labelledby={headingId}
                    style={{ display: "flex", flexDirection: "column", gap: "var(--space-xs)" }}
                  >
                    <h3
                      id={headingId}
                      style={{
                        fontSize: "var(--text-xs)",
                        fontWeight: 600,
                        textTransform: "uppercase",
                        letterSpacing: "0.04em",
                        color: "var(--ink-muted)",
                        margin: 0,
                      }}
                    >
                      {group.label}
                    </h3>
                    <ul
                      style={{
                        listStyle: "none",
                        margin: 0,
                        padding: 0,
                        display: "flex",
                        flexDirection: "column",
                        gap: "6px",
                      }}
                    >
                      {group.items.map((item) => (
                        <li
                          key={item.id}
                          style={{
                            display: "flex",
                            alignItems: "center",
                            justifyContent: "space-between",
                            gap: "var(--space-md)",
                            padding: "8px 10px",
                            borderRadius: "var(--radius-sm)",
                            border: "1px solid var(--border-subtle)",
                            background: "var(--surface-subtle)",
                          }}
                        >
                          <div style={{ minWidth: 0 }}>
                            <div
                              style={{
                                fontSize: "var(--text-sm)",
                                fontWeight: 600,
                                color: "var(--ink-primary)",
                              }}
                            >
                              {item.label}
                            </div>
                            <div
                              style={{
                                fontSize: "var(--text-xs)",
                                color: "var(--ink-secondary)",
                                marginTop: "2px",
                              }}
                            >
                              {item.description}
                            </div>
                          </div>
                          <span className="rune-keybind neutral" style={{ flexShrink: 0 }}>
                            {buildKeycapTokens(item.id, item.keys).map((token) => (
                              <kbd key={token.id} className="rune-keycap">
                                {token.keycap}
                              </kbd>
                            ))}
                          </span>
                        </li>
                      ))}
                    </ul>
                  </section>
                );
              })
            )}
          </div>
        </div>

        <div className="rune-dialog-footer" style={{ justifyContent: "space-between" }}>
          <span
            style={{
              fontSize: "var(--text-xs)",
              color: "var(--ink-muted)",
              display: "inline-flex",
              alignItems: "center",
              gap: "6px",
            }}
          >
            <kbd className="rune-keycap">Esc</kbd>
            <span>to dismiss</span>
          </span>
          <button type="button" className="wb-btn wb-btn-ghost" onClick={onClose}>
            Done
          </button>
        </div>
      </div>
    </div>
  );
}
