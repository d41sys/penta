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
  DEFAULT_KEYBOARD_SHORTCUTS,
  filterKeyboardShortcuts,
  groupShortcutsByCategory,
  type KeyboardShortcutItem,
  KeyboardShortcutsModal,
  SHORTCUT_CATEGORIES,
  shouldDismissShortcutsModal,
} from "./components/KeyboardShortcutsModal";

describe("Issue #173 — KeyboardShortcutsModal pure helpers", () => {
  it("DEFAULT_KEYBOARD_SHORTCUTS covers all 5 Penta shortcut categories and core actions", () => {
    const categoriesPresent = new Set(DEFAULT_KEYBOARD_SHORTCUTS.map((item) => item.category));
    for (const category of SHORTCUT_CATEGORIES) {
      expect(categoriesPresent.has(category)).toBe(true);
    }

    const labels = DEFAULT_KEYBOARD_SHORTCUTS.map((item) => item.label);
    expect(labels).toContain("Command Palette");
    expect(labels).toContain("Keyboard Shortcuts");
    expect(labels).toContain("Quick Side Question");
    expect(labels).toContain("Split Pane");
    expect(labels).toContain("Focus Pane");
    expect(labels).toContain("Repeater Send");
    expect(labels).toContain("Proxy Intercept Toggle");
    expect(labels).toContain("Intruder Launch");
    expect(labels).toContain("Terminal Clear");
    expect(labels).toContain("Terminal New Tab");
    expect(labels).toContain("Static RE Triage Filter");
    expect(labels).toContain("Copy YARA-X");
  });

  it("filterKeyboardShortcuts matches by label, description, keycap, category, case-insensitively with whitespace trimming", () => {
    expect(filterKeyboardShortcuts(DEFAULT_KEYBOARD_SHORTCUTS, "   ")).toHaveLength(
      DEFAULT_KEYBOARD_SHORTCUTS.length,
    );

    const byLabel = filterKeyboardShortcuts(DEFAULT_KEYBOARD_SHORTCUTS, "  REPEATER send  ");
    expect(byLabel.map((item) => item.id)).toEqual(["proxy-repeater-send"]);

    const byDescription = filterKeyboardShortcuts(DEFAULT_KEYBOARD_SHORTCUTS, "fuzzing campaign");
    expect(byDescription.map((item) => item.id)).toEqual(["proxy-intruder-launch"]);

    const bySingleKeycap = filterKeyboardShortcuts(DEFAULT_KEYBOARD_SHORTCUTS, "?");
    expect(bySingleKeycap.map((item) => item.id)).toEqual(["workbench-keyboard-shortcuts"]);

    const byKeyChord = filterKeyboardShortcuts(DEFAULT_KEYBOARD_SHORTCUTS, "cmd/ctrl+enter");
    expect(byKeyChord.map((item) => item.id)).toEqual(["proxy-repeater-send"]);

    const bySlashKeycap = filterKeyboardShortcuts(DEFAULT_KEYBOARD_SHORTCUTS, "/BTW");
    expect(bySlashKeycap.map((item) => item.id)).toEqual(["agent-quick-side-question"]);

    const byCategoryArg = filterKeyboardShortcuts(DEFAULT_KEYBOARD_SHORTCUTS, "", "static_re");
    expect(byCategoryArg.map((item) => item.id)).toEqual([
      "static-re-triage-filter",
      "static-re-copy-yara-x",
    ]);

    const byCategoryAndQuery = filterKeyboardShortcuts(
      DEFAULT_KEYBOARD_SHORTCUTS,
      "yara-x",
      "static_re",
    );
    expect(byCategoryAndQuery.map((item) => item.id)).toEqual(["static-re-copy-yara-x"]);

    const mismatchedCategory = filterKeyboardShortcuts(
      DEFAULT_KEYBOARD_SHORTCUTS,
      "yara-x",
      "proxy",
    );
    expect(mismatchedCategory).toEqual([]);

    const byCategoryQuery = filterKeyboardShortcuts(DEFAULT_KEYBOARD_SHORTCUTS, "static_re");
    expect(byCategoryQuery.map((item) => item.id)).toEqual([
      "static-re-triage-filter",
      "static-re-copy-yara-x",
    ]);
  });

  it("groupShortcutsByCategory groups deterministically in canonical category order and omits empty groups", () => {
    const shuffled: KeyboardShortcutItem[] = [
      {
        id: "re-1",
        category: "static_re",
        keys: ["Cmd/Ctrl", "F"],
        label: "Filter RE",
        description: "Filter symbols",
      },
      {
        id: "wb-1",
        category: "workbench",
        keys: ["Cmd/Ctrl", "K"],
        label: "Palette",
        description: "Open palette",
      },
      {
        id: "term-1",
        category: "terminal",
        keys: ["Cmd/Ctrl", "L"],
        label: "Clear",
        description: "Clear terminal",
      },
      {
        id: "wb-2",
        category: "workbench",
        keys: ["?"],
        label: "Shortcuts",
        description: "Show shortcuts",
      },
    ];

    const grouped = groupShortcutsByCategory(shuffled);
    expect(grouped.map((g) => g.category)).toEqual(["workbench", "terminal", "static_re"]);
    expect(grouped[0]?.items.map((item) => item.id)).toEqual(["wb-1", "wb-2"]);
    expect(grouped[1]?.items.map((item) => item.id)).toEqual(["term-1"]);
    expect(grouped[2]?.items.map((item) => item.id)).toEqual(["re-1"]);
    expect(groupShortcutsByCategory([])).toEqual([]);
  });

  it("shouldDismissShortcutsModal returns true only for Escape", () => {
    expect(shouldDismissShortcutsModal("Escape")).toBe(true);
    expect(shouldDismissShortcutsModal("Enter")).toBe(false);
    expect(shouldDismissShortcutsModal("Tab")).toBe(false);
    expect(shouldDismissShortcutsModal("?")).toBe(false);
    expect(shouldDismissShortcutsModal("escape")).toBe(false);
    expect(shouldDismissShortcutsModal("")).toBe(false);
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
    expect(html).toContain('<kbd class="rune-keycap">/btw</kbd>');
    expect(html).toContain("Command Palette");
    expect(html).toContain("Repeater Send");
    expect(html).toContain("Copy YARA-X");
  });

  it("renders clean empty state when no shortcuts match the initial query", () => {
    const html = renderToStaticMarkup(
      <KeyboardShortcutsModal
        open
        onClose={() => {}}
        initialQuery="nonexistent-shortcut-xyz"
        initialCategory="proxy"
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
