import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import {
  CommandPalette,
  createShowKeyboardShortcutsAction,
  executePaletteAction,
  type PaletteAction,
  SHOW_KEYBOARD_SHORTCUTS_ACTION_ID,
} from "./components/CommandPalette";
import {
  buildKeyboardShortcuts,
  DEFAULT_KEYBOARD_SHORTCUTS,
  filterKeyboardShortcuts,
  groupShortcutsByCategory,
  type KeyboardShortcutItem,
  KeyboardShortcutsModal,
  parseShortcutGlyphs,
  shouldDismissShortcutsModal,
} from "./components/KeyboardShortcutsModal";
import { PANE_CATALOG } from "./lib/splitTree";

describe("keyboard shortcuts derived from the catalog", () => {
  it("lists one Open entry per catalog pane that declares a shortcut, with its keys", () => {
    const views = DEFAULT_KEYBOARD_SHORTCUTS.filter((item) => item.category === "views");
    const declared = PANE_CATALOG.filter((pane) => pane.shortcut);
    expect(views.map((item) => item.label)).toEqual(declared.map((pane) => `Open ${pane.title}`));
    const history = views.find((item) => item.id === "view-history");
    expect(history?.keys).toEqual(["Cmd/Ctrl", "1"]);
    const settings = views.find((item) => item.id === "view-settings");
    expect(settings?.keys).toEqual(["Cmd/Ctrl", ","]);
  });

  it("follows catalog changes and skips panes without a shortcut", () => {
    const items = buildKeyboardShortcuts([
      { kind: "a", title: "Alpha", shortcut: "⌘9", desc: "first" },
      { kind: "b", title: "Beta", desc: "no key" },
    ]);
    const views = items.filter((item) => item.category === "views");
    expect(views).toEqual([
      {
        id: "view-a",
        category: "views",
        keys: ["Cmd/Ctrl", "9"],
        label: "Open Alpha",
        description: "first",
      },
    ]);
  });

  it("adds palette badges once and never duplicates a chord already listed", () => {
    const items = buildKeyboardShortcuts(
      [],
      [
        { id: "split", label: "Split Terminal down", shortcut: "⌘⇧D" },
        { id: "zoom", label: "Zoom in", shortcut: "⌘=" },
        { id: "btw", label: "Ask", shortcut: "/btw" },
      ],
    );
    const combos = items.map((item) => item.keys.join("+"));
    expect(new Set(combos).size).toBe(combos.length);
    expect(items.find((item) => item.id === "palette-zoom")?.keys).toEqual(["Cmd/Ctrl", "="]);
    expect(items.some((item) => item.id === "palette-split")).toBe(false);
    expect(items.some((item) => item.id === "palette-btw")).toBe(false);
  });

  it("parses palette glyph badges into keycaps", () => {
    expect(parseShortcutGlyphs("⌘⇧D")).toEqual(["Cmd/Ctrl", "Shift", "D"]);
    expect(parseShortcutGlyphs("⌘,")).toEqual(["Cmd/Ctrl", ","]);
  });
});

describe("Issue #173 — KeyboardShortcutsModal pure helpers", () => {
  it("filterKeyboardShortcuts matches by label, description, keycap and category", () => {
    expect(filterKeyboardShortcuts(DEFAULT_KEYBOARD_SHORTCUTS, "   ")).toHaveLength(
      DEFAULT_KEYBOARD_SHORTCUTS.length,
    );
    expect(
      filterKeyboardShortcuts(DEFAULT_KEYBOARD_SHORTCUTS, "  SEND to repeater ").map((i) => i.id),
    ).toEqual(["messages-send-repeater"]);
    expect(
      filterKeyboardShortcuts(DEFAULT_KEYBOARD_SHORTCUTS, "cmd/ctrl+enter").map((i) => i.id),
    ).toEqual(["editors-repeater-send"]);
    expect(filterKeyboardShortcuts(DEFAULT_KEYBOARD_SHORTCUTS, "?").map((i) => i.id)).toEqual([
      "workbench-keyboard-shortcuts",
    ]);
    const messages = filterKeyboardShortcuts(DEFAULT_KEYBOARD_SHORTCUTS, "", "messages");
    expect(messages.every((item) => item.category === "messages")).toBe(true);
    expect(filterKeyboardShortcuts(DEFAULT_KEYBOARD_SHORTCUTS, "repeater", "views")).toEqual(
      DEFAULT_KEYBOARD_SHORTCUTS.filter(
        (item) => item.category === "views" && /repeater/i.test(item.label + item.description),
      ),
    );
  });

  it("groupShortcutsByCategory groups in canonical category order and omits empty groups", () => {
    const shuffled: KeyboardShortcutItem[] = [
      {
        id: "ed-1",
        category: "editors",
        keys: ["Cmd/Ctrl", "F"],
        label: "Filter",
        description: "",
      },
      {
        id: "wb-1",
        category: "workbench",
        keys: ["Cmd/Ctrl", "K"],
        label: "Palette",
        description: "",
      },
      {
        id: "msg-1",
        category: "messages",
        keys: ["Cmd/Ctrl", "R"],
        label: "Send",
        description: "",
      },
      { id: "wb-2", category: "workbench", keys: ["?"], label: "Shortcuts", description: "" },
    ];
    const grouped = groupShortcutsByCategory(shuffled);
    expect(grouped.map((g) => g.category)).toEqual(["workbench", "messages", "editors"]);
    expect(grouped[0]?.items.map((item) => item.id)).toEqual(["wb-1", "wb-2"]);
    expect(groupShortcutsByCategory([])).toEqual([]);
  });

  it("shouldDismissShortcutsModal returns true only for Escape", () => {
    expect(shouldDismissShortcutsModal("Escape")).toBe(true);
    expect(shouldDismissShortcutsModal("?")).toBe(false);
    expect(shouldDismissShortcutsModal("escape")).toBe(false);
  });
});

describe("Issue #173 — KeyboardShortcutsModal WCAG 2.1 AA rendering & XSS safety", () => {
  it("returns null (empty markup) when closed", () => {
    const html = renderToStaticMarkup(<KeyboardShortcutsModal open={false} onClose={() => {}} />);
    expect(html).toBe("");
  });

  it("renders accessible dialog semantics, search input, category aria-pressed filters, sections, and kbd keycaps when open", () => {
    const html = renderToStaticMarkup(<KeyboardShortcutsModal open onClose={() => {}} />);

    expect(html).toContain('role="dialog"');
    expect(html).toContain('aria-modal="true"');

    const labelledByMatch = /aria-labelledby="([^"]+)"/.exec(html);
    const describedByMatch = /aria-describedby="([^"]+)"/.exec(html);
    expect(labelledByMatch?.[1]).toBeTruthy();
    expect(describedByMatch?.[1]).toBeTruthy();
    expect(html).toContain(`<h2 id="${labelledByMatch?.[1]}"`);
    expect(html).toContain(`<p id="${describedByMatch?.[1]}"`);

    expect(html).toContain('aria-label="Close keyboard shortcuts"');
    expect(html).toContain('type="search"');
    expect(html).toContain('aria-label="Filter keyboard shortcuts"');
    expect(html).toContain('aria-pressed="true"');
    expect(html).toContain('aria-pressed="false"');
    expect(html).toContain("<section ");
    expect(html).toContain('<kbd class="rune-keycap">Cmd/Ctrl</kbd>');
    expect(html).toContain('<kbd class="rune-keycap">?</kbd>');
    expect(html).toContain('<kbd class="rune-keycap">F10</kbd>');
    expect(html).toContain("Command palette");
    expect(html).toContain("Send to Repeater");
    expect(html).toContain("Open HTTP History");
  });

  it("renders clean empty state when no shortcuts match the initial query", () => {
    const html = renderToStaticMarkup(
      <KeyboardShortcutsModal
        open
        onClose={() => {}}
        initialQuery="nonexistent-shortcut-xyz"
        initialCategory="messages"
      />,
    );

    expect(html).toContain("No matching shortcuts");
    expect(html).toContain("nonexistent-shortcut-xyz");
    expect(html).toContain("Reset filters");
    expect(html).not.toContain("<section ");
  });

  it("escapes adversarial XSS payloads in shortcut labels, descriptions, keycaps, and queries", () => {
    const xssPayload = "<img src=x onerror=alert(1)>";
    const scriptPayload = "<script>alert(1)</script>";
    const adversarialShortcuts: KeyboardShortcutItem[] = [
      {
        id: "xss-item",
        category: "workbench",
        keys: [xssPayload],
        label: `Label ${xssPayload}`,
        description: `Desc ${scriptPayload}`,
      },
    ];

    const matchedHtml = renderToStaticMarkup(
      <KeyboardShortcutsModal
        open
        onClose={() => {}}
        shortcuts={adversarialShortcuts}
        initialQuery={xssPayload}
      />,
    );
    expect(matchedHtml).not.toContain("<img");
    expect(matchedHtml).not.toContain("<script");
    expect(matchedHtml).toContain("&lt;img src=x onerror=alert(1)&gt;");
    expect(matchedHtml).toContain("&lt;script&gt;alert(1)&lt;/script&gt;");

    const emptyHtml = renderToStaticMarkup(
      <KeyboardShortcutsModal
        open
        onClose={() => {}}
        shortcuts={DEFAULT_KEYBOARD_SHORTCUTS}
        initialQuery={xssPayload}
      />,
    );
    expect(emptyHtml).not.toContain("<img");
    expect(emptyHtml).toContain("&lt;img src=x onerror=alert(1)&gt;");
  });
});

describe("Issue #173 — CommandPalette Show Keyboard Shortcuts integration", () => {
  const baseActions: PaletteAction[] = [
    { id: "open-term", label: "New Terminal", group: "Workspace", run: () => {} },
  ];

  it("renders Show Keyboard Shortcuts command with ? badge when onOpenShortcuts is provided", () => {
    const html = renderToStaticMarkup(
      <CommandPalette open actions={baseActions} onClose={() => {}} onOpenShortcuts={() => {}} />,
    );

    expect(html).toContain("Show Keyboard Shortcuts");
    expect(html).toContain(SHOW_KEYBOARD_SHORTCUTS_ACTION_ID);
    expect(html).toContain('<kbd class="rune-keycap">?</kbd>');
  });

  it("matches Show Keyboard Shortcuts via shortcuts, keys, help, hotkeys, and ? queries", () => {
    for (const query of ["shortcuts", "keys", "help", "hotkeys", "?"]) {
      const html = renderToStaticMarkup(
        <CommandPalette
          open
          actions={baseActions}
          onClose={() => {}}
          onOpenShortcuts={() => {}}
          initialQuery={query}
        />,
      );
      expect(html).toContain(SHOW_KEYBOARD_SHORTCUTS_ACTION_ID);
    }
  });

  it("preserves backward compatibility when onOpenShortcuts is omitted and preserves /btw commands", () => {
    const withoutPropHtml = renderToStaticMarkup(
      <CommandPalette open actions={baseActions} onClose={() => {}} />,
    );
    expect(withoutPropHtml).not.toContain("Show Keyboard Shortcuts");
    expect(withoutPropHtml).toContain("New Terminal");

    const withBothHtml = renderToStaticMarkup(
      <CommandPalette
        open
        actions={baseActions}
        onClose={() => {}}
        onOpenSideQuestion={() => {}}
        onOpenShortcuts={() => {}}
        initialQuery="/btw check headers"
      />,
    );
    expect(withBothHtml).toContain("btw-side-question-query");
    expect(withBothHtml).toContain("check headers");
  });

  it("dispatches onClose then onOpenShortcuts cleanly when Show Keyboard Shortcuts is triggered", () => {
    const callOrder: string[] = [];
    const onClose = vi.fn(() => {
      callOrder.push("close");
    });
    const onOpenShortcuts = vi.fn(() => {
      callOrder.push("open-shortcuts");
    });

    const action = createShowKeyboardShortcutsAction(onOpenShortcuts);
    expect(action.id).toBe(SHOW_KEYBOARD_SHORTCUTS_ACTION_ID);
    expect(action.label).toBe("Show Keyboard Shortcuts");
    expect(action.shortcut).toBe("?");
    expect(action.keywords).toContain("shortcuts");
    expect(action.keywords).toContain("keys");
    expect(action.keywords).toContain("help");
    expect(action.keywords).toContain("hotkeys");
    expect(action.keywords).toContain("?");

    const executed = executePaletteAction(action, onClose);
    expect(executed).toBe(true);
    expect(onClose).toHaveBeenCalledTimes(1);
    expect(onOpenShortcuts).toHaveBeenCalledTimes(1);
    expect(callOrder).toEqual(["close", "open-shortcuts"]);

    // Safe no-op when onOpenShortcuts is undefined
    const noopAction = createShowKeyboardShortcutsAction(undefined);
    const noopClose = vi.fn();
    expect(() => executePaletteAction(noopAction, noopClose)).not.toThrow();
    expect(noopClose).toHaveBeenCalledTimes(1);
    expect(executePaletteAction(undefined, noopClose)).toBe(false);
  });
});
