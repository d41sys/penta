import { useEffect, useId, useMemo, useRef, useState } from "react";
import { CloseIcon, InfoCircleIcon, MagnifierIcon } from "./PentaIcons";

export type ShortcutCategory = "workbench" | "proxy" | "agent" | "terminal" | "static_re";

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
  "proxy",
  "agent",
  "terminal",
  "static_re",
];

export const SHORTCUT_CATEGORY_LABELS: Readonly<Record<ShortcutCategory, string>> = {
  workbench: "Workbench",
  proxy: "Proxy & Traffic",
  agent: "Agent & Mentor",
  terminal: "Terminal",
  static_re: "Static RE",
};

export const DEFAULT_KEYBOARD_SHORTCUTS: readonly KeyboardShortcutItem[] = [
  {
    id: "workbench-command-palette",
    category: "workbench",
    keys: ["Cmd/Ctrl", "K"],
    label: "Command Palette",
    description: "Open the command palette to search views, splits, daemons, and actions.",
  },
  {
    id: "workbench-keyboard-shortcuts",
    category: "workbench",
    keys: ["?"],
    label: "Keyboard Shortcuts",
    description: "Open this keyboard shortcuts reference modal.",
  },
  {
    id: "workbench-split-pane",
    category: "workbench",
    keys: ["Cmd/Ctrl", "D"],
    label: "Split Pane",
    description: "Split the focused workspace pane horizontally (add Shift for vertical split).",
  },
  {
    id: "workbench-focus-pane",
    category: "workbench",
    keys: ["Cmd/Ctrl", "1..8"],
    label: "Focus Pane",
    description:
      "Jump directly to a numbered workbench pane or close focused pane with Cmd/Ctrl+W.",
  },
  {
    id: "proxy-repeater-send",
    category: "proxy",
    keys: ["Cmd/Ctrl", "Enter"],
    label: "Repeater Send",
    description: "Send the active HTTP Repeater request and inspect the response.",
  },
  {
    id: "proxy-intercept-toggle",
    category: "proxy",
    keys: ["Cmd/Ctrl", "I"],
    label: "Proxy Intercept Toggle",
    description: "Toggle live HTTP proxy request interception on or off.",
  },
  {
    id: "proxy-intruder-launch",
    category: "proxy",
    keys: ["Cmd/Ctrl", "Shift", "I"],
    label: "Intruder Launch",
    description: "Launch the configured Intruder fuzzing campaign against in-scope targets.",
  },
  {
    id: "agent-quick-side-question",
    category: "agent",
    keys: ["/btw"],
    label: "Quick Side Question",
    description: "Open the context-isolated read-only /btw side-question drawer from the palette.",
  },
  {
    id: "agent-focus-mentor",
    category: "agent",
    keys: ["Cmd/Ctrl", "6"],
    label: "Focus Agent Mentor",
    description: "Switch focus to the autonomous Agent & Mentor pane.",
  },
  {
    id: "terminal-clear",
    category: "terminal",
    keys: ["Cmd/Ctrl", "L"],
    label: "Terminal Clear",
    description: "Clear the active terminal viewport.",
  },
  {
    id: "terminal-new-tab",
    category: "terminal",
    keys: ["Cmd/Ctrl", "T"],
    label: "Terminal New Tab",
    description: "Open a new integrated shell tab in the workspace.",
  },
  {
    id: "static-re-triage-filter",
    category: "static_re",
    keys: ["Cmd/Ctrl", "F"],
    label: "Static RE Triage Filter",
    description: "Filter functions, strings, and findings in the Static RE Triage pane.",
  },
  {
    id: "static-re-copy-yara-x",
    category: "static_re",
    keys: ["Cmd/Ctrl", "Shift", "Y"],
    label: "Copy YARA-X",
    description: "Copy the generated YARA-X signature from Static RE Triage to the clipboard.",
  },
];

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
                Browse and filter Penta workbench, proxy, agent, terminal, and static reversing
                shortcuts. Press Escape to close.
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
