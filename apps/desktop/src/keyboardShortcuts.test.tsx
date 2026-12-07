import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import {
  CommandPalette,
  createShowKeyboardShortcutsAction,
  executePaletteAction,
  InterceptWarningCue,
  KEYBOARD_FLOW_SHORTCUT_DOCS,
  type PaletteAction,
  QUICK_PANE_SHORTCUT_MAP,
  resolveGlobalWorkbenchShortcut,
  SHOW_KEYBOARD_SHORTCUTS_ACTION_ID,
  WORKBENCH_KEYBOARD_SHORTCUTS,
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
import { isEditableShortcutTarget, resolveTrafficKeyboardAction } from "./components/TrafficPane";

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

function hexRelativeLuminance(hex: string): number {
  const clean = hex.trim().replace(/^#/, "");
  const r = Number.parseInt(clean.slice(0, 2), 16) / 255;
  const g = Number.parseInt(clean.slice(2, 4), 16) / 255;
  const b = Number.parseInt(clean.slice(4, 6), 16) / 255;
  const linearize = (c: number) => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4);
  return 0.2126 * linearize(r) + 0.7152 * linearize(g) + 0.0722 * linearize(b);
}

function wcagContrastRatio(hexA: string, hexB: string): number {
  const l1 = hexRelativeLuminance(hexA);
  const l2 = hexRelativeLuminance(hexB);
  const lighter = Math.max(l1, l2);
  const darker = Math.min(l1, l2);
  return (lighter + 0.05) / (darker + 0.05);
}

describe("S1-4 — Keyboard-First Flow & Zero Shortcut Collisions", () => {
  const historyCtx = {
    section: "history" as const,
    hasActiveFilter: false,
    columnsMenuOpen: false,
    isFilterInputFocused: false,
    hasSelection: true,
  };

  it("navigates with J/K and arrows outside inputs, and strictly ignores them inside editable elements", () => {
    const nonEditable = { tagName: "DIV", isContentEditable: false };
    expect(resolveTrafficKeyboardAction({ key: "j", target: nonEditable }, historyCtx)).toEqual({
      kind: "nav_next",
    });
    expect(resolveTrafficKeyboardAction({ key: "k", target: nonEditable }, historyCtx)).toEqual({
      kind: "nav_prev",
    });
    expect(
      resolveTrafficKeyboardAction({ key: "ArrowDown", target: nonEditable }, historyCtx),
    ).toEqual({ kind: "nav_next" });
    expect(
      resolveTrafficKeyboardAction({ key: "ArrowUp", target: nonEditable }, historyCtx),
    ).toEqual({ kind: "nav_prev" });

    const editableTargets = [
      { tagName: "INPUT" },
      { tagName: "input" },
      { tagName: "TEXTAREA" },
      { tagName: "SELECT" },
      { tagName: "DIV", isContentEditable: true },
      {
        tagName: "DIV",
        getAttribute: (name: string) => (name === "contenteditable" ? "true" : null),
      },
      {
        tagName: "SPAN",
        closest: (selector: string) => (selector.includes("contenteditable") ? {} : null),
      },
    ];

    for (const target of editableTargets) {
      expect(isEditableShortcutTarget(target)).toBe(true);
      expect(resolveTrafficKeyboardAction({ key: "j", target }, historyCtx)).toEqual({
        kind: "none",
      });
      expect(resolveTrafficKeyboardAction({ key: "k", target }, historyCtx)).toEqual({
        kind: "none",
      });
      expect(resolveTrafficKeyboardAction({ key: "ArrowDown", target }, historyCtx)).toEqual({
        kind: "none",
      });
      expect(resolveTrafficKeyboardAction({ key: "ArrowUp", target }, historyCtx)).toEqual({
        kind: "none",
      });
    }
  });

  it("handles Cmd/Ctrl+R Send to Repeater, Cmd/Ctrl+Enter execute, Cmd/Ctrl+F filter focus, and Esc clear/dismiss", () => {
    expect(resolveTrafficKeyboardAction({ key: "r", metaKey: true }, historyCtx)).toEqual({
      kind: "send_to_repeater",
    });
    expect(resolveTrafficKeyboardAction({ key: "R", ctrlKey: true }, historyCtx)).toEqual({
      kind: "send_to_repeater",
    });
    expect(
      resolveTrafficKeyboardAction(
        { key: "r", metaKey: true },
        { ...historyCtx, hasSelection: false },
      ),
    ).toEqual({ kind: "none" });

    expect(
      resolveTrafficKeyboardAction(
        { key: "Enter", metaKey: true },
        {
          section: "repeater",
          hasActiveFilter: false,
          hasSelection: false,
          canExecuteRepeater: true,
        },
      ),
    ).toEqual({ kind: "execute_repeater" });
    expect(
      resolveTrafficKeyboardAction(
        { key: "Enter", ctrlKey: true },
        {
          section: "repeater",
          hasActiveFilter: false,
          hasSelection: false,
          canExecuteRepeater: false,
        },
      ),
    ).toEqual({ kind: "none" });
    expect(
      resolveTrafficKeyboardAction(
        { key: "Enter", metaKey: true },
        {
          section: "intercept",
          hasActiveFilter: false,
          hasSelection: false,
          canExecuteIntercept: true,
        },
      ),
    ).toEqual({ kind: "execute_intercept" });

    expect(resolveTrafficKeyboardAction({ key: "f", metaKey: true }, historyCtx)).toEqual({
      kind: "focus_filter",
    });
    expect(resolveTrafficKeyboardAction({ key: "f", ctrlKey: true }, historyCtx)).toEqual({
      kind: "focus_filter",
    });

    // Esc closes columns menu first, then clears active filter
    expect(
      resolveTrafficKeyboardAction(
        { key: "Escape" },
        { ...historyCtx, hasActiveFilter: true, columnsMenuOpen: true },
      ),
    ).toEqual({ kind: "close_columns_menu" });
    expect(
      resolveTrafficKeyboardAction(
        { key: "Escape" },
        { ...historyCtx, hasActiveFilter: true, columnsMenuOpen: false },
      ),
    ).toEqual({ kind: "clear_filter" });
    expect(
      resolveTrafficKeyboardAction(
        { key: "Escape", target: { tagName: "INPUT" } },
        { ...historyCtx, hasActiveFilter: true, isFilterInputFocused: true },
      ),
    ).toEqual({ kind: "clear_filter" });

    // Esc dismisses global overlays only when one is open (leaving TrafficPane Esc free otherwise)
    expect(
      resolveGlobalWorkbenchShortcut(
        { key: "Escape" },
        { hasActiveTab: true, hasOpenOverlay: true },
      ),
    ).toEqual({ kind: "dismiss_overlay" });
    expect(
      resolveGlobalWorkbenchShortcut(
        { key: "Escape" },
        { hasActiveTab: true, hasOpenOverlay: false },
      ),
    ).toEqual({ kind: "none" });
  });

  it("enforces ZERO collisions between Cmd+K / Cmd+J / Cmd+B / Cmd+1..8 and traffic shortcuts", () => {
    const globalChords: Array<{
      event: { key: string; metaKey: boolean };
      expectedKind: string;
    }> = [
      { event: { key: "k", metaKey: true }, expectedKind: "toggle_palette" },
      { event: { key: "j", metaKey: true }, expectedKind: "focus_terminal" },
      { event: { key: "b", metaKey: true }, expectedKind: "toggle_tools_sidebar" },
      ...Object.keys(QUICK_PANE_SHORTCUT_MAP).map((digit) => ({
        event: { key: digit, metaKey: true },
        expectedKind: "open_pane",
      })),
    ];

    for (const { event, expectedKind } of globalChords) {
      const globalAction = resolveGlobalWorkbenchShortcut(event, { hasActiveTab: true });
      expect(globalAction.kind, `global shortcut for Cmd+${event.key}`).toBe(expectedKind);

      for (const section of ["history", "intercept", "repeater"] as const) {
        const trafficAction = resolveTrafficKeyboardAction(event, {
          section,
          hasActiveFilter: true,
          hasSelection: true,
          canExecuteRepeater: true,
          canExecuteIntercept: true,
        });
        expect(
          trafficAction.kind,
          `Cmd+${event.key} must never collide in TrafficPane(${section})`,
        ).toBe("none");
      }
    }

    // Traffic shortcuts must never trigger global workbench shortcuts
    const trafficOnlyChords = [
      { key: "j" },
      { key: "k" },
      { key: "r", metaKey: true },
      { key: "f", metaKey: true },
      { key: "Enter", metaKey: true },
    ];
    for (const event of trafficOnlyChords) {
      expect(
        resolveGlobalWorkbenchShortcut(event, { hasActiveTab: true, hasOpenOverlay: false }).kind,
      ).toBe("none");
    }
  });

  it("surfaces S1-4 keyboard flow shortcuts in WORKBENCH_KEYBOARD_SHORTCUTS and KeyboardShortcutsModal", () => {
    expect(KEYBOARD_FLOW_SHORTCUT_DOCS.length).toBeGreaterThanOrEqual(7);
    const ids = new Set(WORKBENCH_KEYBOARD_SHORTCUTS.map((s) => s.id));
    expect(ids.has("terminal-focus-persistent")).toBe(true);
    expect(ids.has("workbench-toggle-sidebar")).toBe(true);
    expect(ids.has("proxy-history-nav-next")).toBe(true);
    expect(ids.has("proxy-history-nav-prev")).toBe(true);
    expect(ids.has("proxy-send-to-repeater")).toBe(true);
    expect(ids.has("proxy-history-filter-focus")).toBe(true);

    const html = renderToStaticMarkup(
      <KeyboardShortcutsModal open shortcuts={WORKBENCH_KEYBOARD_SHORTCUTS} onClose={() => {}} />,
    );
    expect(html).toContain("Send Selected to Repeater");
    expect(html).toContain("Next Traffic Row");
    expect(html).toContain("Focus Persistent Terminal");
    expect(html).toContain("Toggle Tools Sidebar");
  });
});

describe("S1-4 — Global Amber Intercept Warning Cue & WCAG AA Contrast", () => {
  it("renders nothing when intercept is OFF and 0 requests are held", () => {
    const html = renderToStaticMarkup(
      <InterceptWarningCue
        interceptEnabled={false}
        heldCount={0}
        onJumpToIntercept={() => {}}
        onToggleIntercept={() => {}}
      />,
    );
    expect(html).toBe("");
  });

  it("renders persistent INTERCEPT ON cue with live held count and quick jump + Off toggle", () => {
    const activeHtml = renderToStaticMarkup(
      <InterceptWarningCue
        interceptEnabled
        heldCount={4}
        onJumpToIntercept={() => {}}
        onToggleIntercept={() => {}}
      />,
    );
    expect(activeHtml).toContain("tern-intercept-cue");
    expect(activeHtml).toContain('role="status"');
    expect(activeHtml).toContain('data-intercept-active="true"');
    expect(activeHtml).toContain("INTERCEPT ON");
    expect(activeHtml).toContain("4 held");
    expect(activeHtml).toContain('aria-label="Turn intercept off"');

    const pausedWithHeldHtml = renderToStaticMarkup(
      <InterceptWarningCue
        interceptEnabled={false}
        heldCount={2}
        onJumpToIntercept={() => {}}
        onToggleIntercept={() => {}}
      />,
    );
    expect(pausedWithHeldHtml).toContain('data-intercept-active="false"');
    expect(pausedWithHeldHtml).toContain("INTERCEPT HELD");
    expect(pausedWithHeldHtml).toContain("2 held");
    expect(pausedWithHeldHtml).toContain('aria-label="Turn intercept on"');
  });

  it("enforces WCAG AA (>= 4.5:1) contrast ratios for amber intercept tokens in both dark and light themes", async () => {
    const fsSpec: string = "node:fs";
    const fsMod: unknown = await import(fsSpec);
    const hasReadFileSync = (
      mod: unknown,
    ): mod is { readFileSync: (path: URL, enc: "utf8") => string } =>
      typeof mod === "object" &&
      mod !== null &&
      typeof (mod as { readFileSync?: unknown }).readFileSync === "function";
    expect(hasReadFileSync(fsMod)).toBe(true);
    if (!hasReadFileSync(fsMod)) {
      return;
    }
    const tokensCss = fsMod.readFileSync(new URL("./tokens.css", import.meta.url), "utf8");
    const lightSplit = tokensCss.indexOf(':root[data-theme="light"]');
    expect(lightSplit).toBeGreaterThan(0);

    const darkBlock = tokensCss.slice(0, lightSplit);
    const lightBlock = tokensCss.slice(lightSplit);

    const extractToken = (css: string, name: string): string => {
      const m = new RegExp(`${name}\\s*:\\s*(#[0-9a-fA-F]{6})`).exec(css);
      expect(m?.[1], `expected hex token ${name}`).toBeTruthy();
      return m?.[1] ?? "#000000";
    };

    for (const [label, block] of [
      ["dark", darkBlock],
      ["light", lightBlock],
    ] as const) {
      const bg = extractToken(block, "--intercept-amber-bg");
      const bgHover = extractToken(block, "--intercept-amber-bg-hover");
      const fg = extractToken(block, "--intercept-amber-fg");
      const pillBg = extractToken(block, "--intercept-amber-pill-bg");
      const pillFg = extractToken(block, "--intercept-amber-pill-fg");

      expect(wcagContrastRatio(fg, bg), `${label} amber cue text contrast`).toBeGreaterThanOrEqual(
        4.5,
      );
      expect(
        wcagContrastRatio(fg, bgHover),
        `${label} amber cue hover text contrast`,
      ).toBeGreaterThanOrEqual(4.5);
      expect(
        wcagContrastRatio(pillFg, pillBg),
        `${label} amber held-count pill contrast`,
      ).toBeGreaterThanOrEqual(4.5);
    }
  });
});
