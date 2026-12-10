import { useEffect, useId, useMemo, useRef, useState } from "react";
import {
  type CommandId,
  chordKeycaps,
  KEY_COMMANDS,
  type ResolvedKeymap,
  resolveKeymap,
} from "../lib/keymap";
import { PANE_CATALOG } from "../lib/splitTree";
import { CloseIcon, InfoCircleIcon, MagnifierIcon } from "./PentaIcons";

export type ShortcutCategory = "workbench" | "views" | "messages" | "editors";

export interface KeyboardShortcutItem {
  id: string;
  category: ShortcutCategory;
  /** Each chord that runs it, as keycaps: `[["Cmd", "K"]]`. */
  chords: readonly (readonly string[])[];
  label: string;
  description: string;
}

export interface ShortcutCategoryGroup {
  category: ShortcutCategory;
  label: string;
  items: KeyboardShortcutItem[];
}

const SHORTCUT_CATEGORIES: readonly ShortcutCategory[] = [
  "workbench",
  "views",
  "messages",
  "editors",
];

const SHORTCUT_CATEGORY_LABELS: Readonly<Record<ShortcutCategory, string>> = {
  workbench: "Workbench",
  views: "Open views",
  messages: "HTTP messages",
  editors: "Editors",
};

/** Keys handled inside panes and editors, which the keymap does not cover. */
const PANE_SHORTCUTS: readonly KeyboardShortcutItem[] = [
  {
    id: "messages-send-repeater",
    category: "messages",
    chords: [["Cmd/Ctrl", "R"]],
    label: "Send to Repeater",
    description: "Send the selected request from History, Intercept or a viewer to Repeater.",
  },
  {
    id: "messages-actions-menu",
    category: "messages",
    chords: [["Shift", "F10"]],
    label: "Message actions menu",
    description: "Open the send-to menu for the selected message (or the context-menu key).",
  },
  {
    id: "editors-repeater-send",
    category: "editors",
    chords: [["Cmd/Ctrl", "Enter"]],
    label: "Send request",
    description: "Send the request in the Repeater editor.",
  },
  {
    id: "editors-history-filter",
    category: "editors",
    chords: [["Cmd/Ctrl", "F"]],
    label: "Filter history",
    description: "Focus the HTTP History filter; Escape clears it.",
  },
  {
    id: "editors-save-note",
    category: "editors",
    chords: [["Cmd/Ctrl", "S"]],
    label: "Save note",
    description: "Save the open note in Notes & Files.",
  },
];

const COMMAND_DESCRIPTIONS: Readonly<Partial<Record<CommandId, string>>> = {
  "palette.toggle": "Search views, settings, actions and workspaces.",
  "shortcuts.toggle": "Show this list. Its unmodified key works outside text fields.",
  "pane.close": "Close the focused pane, or its tab when it is the last pane.",
  "split.right":
    "Open a shell beside or below the focused pane, as Settings › General › ⌘D splits says.",
  "split.down": "Open a shell beside or below the focused pane, the other way from Split terminal.",
  "pane.focus.left": "Focus the pane to the left; past the edge, as Settings › General says.",
  "pane.focus.right": "Focus the pane to the right; past the edge, as Settings › General says.",
  "pane.focus.up": "Focus the pane above; past the edge, as Settings › General says.",
  "pane.focus.down": "Focus the pane below; past the edge, as Settings › General says.",
  "font.bigger": "Make terminal text larger.",
  "font.smaller": "Make terminal text smaller.",
  "font.reset": "Return terminal text to its set size.",
  "intercept.toggle":
    "Start or stop holding proxied messages at Intercept; works while the message editor has focus.",
  "intercept.forward":
    "Send the selected held message on, with any edits; works while the message editor has focus.",
  "intercept.drop":
    "Drop the selected held message; the client gets a 502 page and History marks it dropped.",
};

const PANE_DESCRIPTIONS: ReadonlyMap<string, string> = new Map(
  PANE_CATALOG.map((pane) => [`open.${pane.kind}`, pane.desc]),
);

/**
 * The shortcuts that really exist: every keymap command with a chord (the user's own from
 * Settings → Keyboard included), then the keys panes and editors handle themselves.
 */
export function buildKeyboardShortcuts(
  keymap: ResolvedKeymap,
  mac?: boolean,
): KeyboardShortcutItem[] {
  const items: KeyboardShortcutItem[] = [];
  for (const command of KEY_COMMANDS) {
    const chords = keymap.chordsOf(command.id);
    if (chords.length === 0) continue;
    items.push({
      id: `command-${command.id}`,
      category: command.group === "views" ? "views" : "workbench",
      chords: chords.map((chord) => chordKeycaps(chord, mac)),
      label: command.label,
      description:
        COMMAND_DESCRIPTIONS[command.id] ??
        PANE_DESCRIPTIONS.get(command.id) ??
        "Also in the command palette.",
    });
  }
  return [...items, ...PANE_SHORTCUTS];
}

export const DEFAULT_KEYBOARD_SHORTCUTS: readonly KeyboardShortcutItem[] = buildKeyboardShortcuts(
  resolveKeymap({}),
);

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
    const keycaps = item.chords.flat();
    const joinedPlus = item.chords.map((keys) => keys.join("+").toLowerCase());
    const joinedSpace = item.chords.map((keys) => keys.join(" ").toLowerCase());
    return (
      item.label.toLowerCase().includes(normalizedQuery) ||
      item.description.toLowerCase().includes(normalizedQuery) ||
      item.category.toLowerCase().includes(normalizedQuery) ||
      categoryLabel.includes(normalizedQuery) ||
      joinedPlus.some((joined) => joined.includes(normalizedQuery)) ||
      joinedSpace.some((joined) => joined.includes(normalizedQuery)) ||
      keycaps.some((keycap) => keycap.toLowerCase().includes(normalizedQuery))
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
                Every shortcut Penta handles, your own from Settings → Keyboard included. Press
                Escape to close.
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
                          <span
                            className="rune-keybind neutral"
                            style={{ flexShrink: 0, gap: "var(--space-xs)" }}
                          >
                            {item.chords.map((keys, index) => (
                              <span key={keys.join("+")} className="rune-keybind">
                                {index > 0 && (
                                  <span style={{ color: "var(--ink-muted)" }} aria-hidden="true">
                                    or
                                  </span>
                                )}
                                {buildKeycapTokens(item.id, keys).map((token) => (
                                  <kbd key={token.id} className="rune-keycap">
                                    {token.keycap}
                                  </kbd>
                                ))}
                              </span>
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
