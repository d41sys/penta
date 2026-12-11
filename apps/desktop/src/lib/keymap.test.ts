import { describe, expect, it } from "vitest";
import {
  bindChord,
  commandForKey,
  eventChord,
  formatChord,
  isCommandChanged,
  isPlainChord,
  KEY_COMMANDS,
  type KeyEventLike,
  keymapConflicts,
  normalizeChord,
  parseKeybindings,
  resetCommand,
  resolveKeymap,
  toAccelerator,
  unbindChord,
} from "./keymap";

const key = (over: Partial<KeyEventLike>): KeyEventLike => ({
  key: "",
  code: "",
  metaKey: false,
  ctrlKey: false,
  altKey: false,
  shiftKey: false,
  ...over,
});

describe("normalizeChord", () => {
  it("reads ⌘ as the primary modifier on macOS and Super elsewhere", () => {
    expect(normalizeChord("Cmd+Shift+D", true)).toBe("mod+shift+d");
    expect(normalizeChord("⌘⇧D", true)).toBe("mod+shift+d");
    expect(normalizeChord("Cmd+K", false)).toBe("meta+k");
  });

  it("reads Ctrl as the primary modifier off macOS and plain Ctrl on macOS", () => {
    expect(normalizeChord("Ctrl+K", false)).toBe("mod+k");
    expect(normalizeChord("ctrl+k", true)).toBe("ctrl+k");
    expect(normalizeChord("mod+k", true)).toBe(normalizeChord("mod+k", false));
  });

  it("orders modifiers and spells aliases one way", () => {
    expect(normalizeChord("shift+option+cmd+esc", true)).toBe("mod+alt+shift+escape");
    expect(normalizeChord("Control+Alt+Delete", false)).toBe("mod+alt+delete");
    expect(normalizeChord("alt+Space", true)).toBe("alt+space");
  });

  it("parses + as a key and drops a Shift the character already carries", () => {
    expect(normalizeChord("mod++", true)).toBe("mod++");
    expect(normalizeChord("⌘+", true)).toBe("mod++");
    expect(normalizeChord("shift+?", true)).toBe("?");
    expect(normalizeChord("mod+shift+1", true)).toBe("mod+shift+1");
  });

  it("rejects modifiers alone and unknown parts", () => {
    expect(normalizeChord("cmd+shift", true)).toBeNull();
    expect(normalizeChord("hyper+k", true)).toBeNull();
    expect(normalizeChord("mod+pageturn", true)).toBeNull();
    expect(normalizeChord("", true)).toBeNull();
  });
});

describe("eventChord", () => {
  it("names ⌘ chords on macOS and Ctrl chords elsewhere the same way", () => {
    expect(eventChord(key({ key: "k", code: "KeyK", metaKey: true }), true)).toBe("mod+k");
    expect(eventChord(key({ key: "k", code: "KeyK", ctrlKey: true }), false)).toBe("mod+k");
    expect(eventChord(key({ key: "k", code: "KeyK", ctrlKey: true }), true)).toBe("ctrl+k");
  });

  it("keeps Shift on letters and folds it into symbols", () => {
    expect(eventChord(key({ key: "D", code: "KeyD", metaKey: true, shiftKey: true }), true)).toBe(
      "mod+shift+d",
    );
    expect(eventChord(key({ key: "?", code: "Slash", shiftKey: true }), true)).toBe("?");
    expect(eventChord(key({ key: "+", code: "Equal", metaKey: true, shiftKey: true }), true)).toBe(
      "mod++",
    );
  });

  it("reads the physical key under Option, which composes characters on macOS", () => {
    expect(eventChord(key({ key: "˚", code: "KeyK", altKey: true }), true)).toBe("alt+k");
    expect(eventChord(key({ key: "≠", code: "Equal", altKey: true }), true)).toBe("alt+=");
    expect(eventChord(key({ key: " ", code: "Space", altKey: true }), true)).toBe("alt+space");
  });

  it("ignores lone modifiers and dead keys", () => {
    expect(eventChord(key({ key: "Meta", code: "MetaLeft", metaKey: true }), true)).toBeNull();
    expect(eventChord(key({ key: "Dead", code: "Quote" }), true)).toBeNull();
  });
});

describe("defaults", () => {
  const keymap = resolveKeymap({}, true);

  it("keeps the workbench's existing shortcuts", () => {
    expect(keymap.commandFor("mod+k")).toBe("palette.toggle");
    expect(keymap.commandFor("mod+t")).toBe("open.terminal");
    expect(keymap.commandFor("mod+d")).toBe("split.right");
    expect(keymap.commandFor("mod+shift+d")).toBe("split.down");
    expect(keymap.commandFor("mod+w")).toBe("pane.close");
    expect(keymap.commandFor("mod+1")).toBe("open.history");
    expect(keymap.commandFor("mod+8")).toBe("open.notes");
    expect(keymap.commandFor("mod+,")).toBe("open.settings");
    expect(keymap.commandFor("mod+=")).toBe("font.bigger");
    expect(keymap.commandFor("mod++")).toBe("font.bigger");
    expect(keymap.commandFor("mod+-")).toBe("font.smaller");
    expect(keymap.commandFor("mod+0")).toBe("font.reset");
    expect(keymap.commandFor("mod+/")).toBe("shortcuts.toggle");
    expect(keymap.commandFor("?")).toBe("shortcuts.toggle");
  });

  it("moves focus between panes with ⌘⌥ and the arrows", () => {
    const press = (arrow: string) =>
      eventChord(key({ key: arrow, code: arrow, metaKey: true, altKey: true }), true);
    expect(keymap.commandFor(press("ArrowLeft") ?? "")).toBe("pane.focus.left");
    expect(keymap.commandFor(press("ArrowRight") ?? "")).toBe("pane.focus.right");
    expect(keymap.commandFor(press("ArrowUp") ?? "")).toBe("pane.focus.up");
    expect(keymap.commandFor(press("ArrowDown") ?? "")).toBe("pane.focus.down");
    expect(keymap.label("pane.focus.left")).toBe("⌘⌥←");
  });

  it("has no conflicts and no command changed", () => {
    expect(keymapConflicts({}, true)).toEqual([]);
    expect(KEY_COMMANDS.filter((c) => isCommandChanged({}, c.id, true))).toEqual([]);
  });

  it("forwards, drops and toggles intercept with ⌘⇧ chords that leave find and split alone", () => {
    const press = (letter: string, mac: boolean) =>
      eventChord(
        key({
          key: letter.toUpperCase(),
          code: `Key${letter.toUpperCase()}`,
          metaKey: mac,
          ctrlKey: !mac,
          shiftKey: true,
        }),
        mac,
      ) ?? "";
    for (const mac of [true, false]) {
      const map = resolveKeymap({}, mac);
      expect(map.commandFor(press("f", mac))).toBe("intercept.forward");
      expect(map.commandFor(press("x", mac))).toBe("intercept.drop");
      expect(map.commandFor(press("i", mac))).toBe("intercept.toggle");
      expect(map.commandFor(normalizeChord("mod+d", mac) ?? "")).toBe("split.right");
      expect(map.commandFor(normalizeChord("mod+f", mac) ?? "")).toBeUndefined();
    }
    expect(keymap.label("intercept.forward")).toBe("⌘⇧F");
    expect(resolveKeymap({}, false).label("intercept.drop")).toBe("Ctrl+Shift+X");
  });

  it("shows macOS glyphs on macOS and names elsewhere", () => {
    expect(keymap.label("split.down")).toBe("⌘⇧D");
    expect(resolveKeymap({}, false).label("split.down")).toBe("Ctrl+Shift+D");
    expect(formatChord("alt+space", true)).toBe("⌥Space");
  });

  it("runs unmodified keys only outside text fields", () => {
    expect(isPlainChord("?")).toBe(true);
    expect(isPlainChord("shift+f5")).toBe(true);
    expect(isPlainChord("mod++")).toBe(false);
    expect(isPlainChord("alt+k")).toBe(false);
  });
});

describe("overrides", () => {
  it("replaces a command's chords and frees its defaults", () => {
    const keymap = resolveKeymap({ "palette.toggle": ["mod+p"] }, true);
    expect(keymap.commandFor("mod+p")).toBe("palette.toggle");
    expect(keymap.commandFor("mod+k")).toBeUndefined();
    expect(keymap.label("palette.toggle")).toBe("⌘P");
  });

  it("unbinds a command with an empty list", () => {
    const bindings = unbindChord({}, "pane.close", "mod+w", true);
    expect(bindings).toEqual({ "pane.close": [] });
    expect(resolveKeymap(bindings, true).commandFor("mod+w")).toBeUndefined();
    expect(isCommandChanged(bindings, "pane.close", true)).toBe(true);
  });

  it("takes a chord from the command that had it, marking both changed", () => {
    const { bindings, takenFrom } = bindChord({}, "theme.toggle", "mod+k", true);
    expect(takenFrom).toBe("palette.toggle");
    const keymap = resolveKeymap(bindings, true);
    expect(keymap.commandFor("mod+k")).toBe("theme.toggle");
    expect(keymap.chordsOf("palette.toggle")).toEqual([]);
    expect(keymapConflicts(bindings, true)).toEqual([]);
    expect(isCommandChanged(bindings, "palette.toggle", true)).toBe(true);
  });

  it("a user chord shadows a default of another command, as in Tern", () => {
    const keymap = resolveKeymap({ "theme.toggle": ["mod+d"] }, true);
    expect(keymap.commandFor("mod+d")).toBe("theme.toggle");
    expect(keymap.chordsOf("split.right")).toEqual([]);
  });

  it("reports two overrides that claim one chord; the first listed wins", () => {
    const bindings = { "palette.toggle": ["mod+j"], "theme.toggle": ["mod+j"] };
    expect(keymapConflicts(bindings, true)).toEqual([
      { chord: "mod+j", commands: ["palette.toggle", "theme.toggle"] },
    ]);
    expect(resolveKeymap(bindings, true).commandFor("mod+j")).toBe("palette.toggle");
  });

  it("reset restores the defaults and takes them back", () => {
    const { bindings } = bindChord({}, "theme.toggle", "mod+k", true);
    const reset = resetCommand(bindings, "palette.toggle", true);
    const keymap = resolveKeymap(reset, true);
    expect(keymap.commandFor("mod+k")).toBe("palette.toggle");
    expect(isCommandChanged(reset, "palette.toggle", true)).toBe(false);
    expect(keymap.chordsOf("theme.toggle")).toEqual([]);
  });

  it("binding a command back to its defaults leaves no override behind", () => {
    const unbound = unbindChord({}, "split.right", "mod+d", true);
    expect(bindChord(unbound, "split.right", "mod+d", true).bindings).toEqual({});
  });
});

describe("parseKeybindings", () => {
  it("keeps known commands with valid chords, empty lists included", () => {
    expect(
      parseKeybindings(
        {
          "palette.toggle": ["Cmd+P", "cmd+p", "nonsense+x", 4],
          "pane.close": [],
          "no.such.command": ["mod+x"],
          "split.right": "mod+d",
        },
        true,
      ),
    ).toEqual({ "palette.toggle": ["mod+p"], "pane.close": [] });
    expect(parseKeybindings(null, true)).toEqual({});
    expect(parseKeybindings(["mod+k"], true)).toEqual({});
  });
});

describe("toAccelerator", () => {
  it("spells chords as tauri-plugin-global-shortcut accelerators", () => {
    expect(toAccelerator("alt+space")).toBe("Alt+Space");
    expect(toAccelerator("mod+shift+k")).toBe("CommandOrControl+Shift+KeyK");
    expect(toAccelerator("ctrl+`")).toBe("Control+Backquote");
    expect(toAccelerator("meta+1")).toBe("Super+Digit1");
    expect(toAccelerator("mod+f12")).toBe("CommandOrControl+F12");
  });

  it("refuses chords without a modifier and keys without a fixed place", () => {
    expect(toAccelerator("f5")).toBeNull();
    expect(toAccelerator("shift+k")).toBeNull();
    expect(toAccelerator("mod++")).toBeNull();
  });
});

describe("commandForKey", () => {
  const keymap = resolveKeymap({});
  const free = { typing: false, recording: false };
  const typing = { typing: true, recording: false };
  const press = (over: Partial<KeyEventLike>, target = free, mac = true) =>
    commandForKey(key(over), keymap, target, mac);

  it.each([
    [{ key: "k", code: "KeyK", metaKey: true }, "palette.toggle"],
    [{ key: ",", code: "Comma", metaKey: true }, "open.settings"],
    [{ key: "/", code: "Slash", metaKey: true }, "shortcuts.toggle"],
    [{ key: "I", code: "KeyI", metaKey: true, shiftKey: true }, "intercept.toggle"],
    [{ key: "F", code: "KeyF", metaKey: true, shiftKey: true }, "intercept.forward"],
    [{ key: "X", code: "KeyX", metaKey: true, shiftKey: true }, "intercept.drop"],
    [{ key: "1", code: "Digit1", metaKey: true }, "open.history"],
    [{ key: "2", code: "Digit2", metaKey: true }, "open.intercept"],
    [{ key: "3", code: "Digit3", metaKey: true }, "open.repeater"],
    [{ key: "4", code: "Digit4", metaKey: true }, "open.findings"],
    [{ key: "5", code: "Digit5", metaKey: true }, "open.graph"],
    [{ key: "6", code: "Digit6", metaKey: true }, "open.agent"],
    [{ key: "7", code: "Digit7", metaKey: true }, "open.tools"],
    [{ key: "8", code: "Digit8", metaKey: true }, "open.notes"],
    [{ key: "t", code: "KeyT", metaKey: true }, "open.terminal"],
    [{ key: "w", code: "KeyW", metaKey: true }, "pane.close"],
    [{ key: "d", code: "KeyD", metaKey: true }, "split.right"],
    [{ key: "D", code: "KeyD", metaKey: true, shiftKey: true }, "split.down"],
    [{ key: "ArrowLeft", code: "ArrowLeft", metaKey: true, altKey: true }, "pane.focus.left"],
    [{ key: "=", code: "Equal", metaKey: true }, "font.bigger"],
    [{ key: "-", code: "Minus", metaKey: true }, "font.smaller"],
    [{ key: "0", code: "Digit0", metaKey: true }, "font.reset"],
  ] as const)("runs its command from inside an editor too: %o → %s", (event, id) => {
    expect(press(event)).toBe(id);
    expect(press(event, typing)).toBe(id);
  });

  it("reads the physical key when a layout or Option types another character", () => {
    expect(press({ key: "л", code: "KeyK", metaKey: true })).toBe("palette.toggle");
    expect(press({ key: "¡", code: "Digit1", metaKey: true })).toBe("open.history");
  });

  it("uses Ctrl as the primary modifier off macOS", () => {
    expect(press({ key: "k", code: "KeyK", ctrlKey: true }, free, false)).toBe("palette.toggle");
    expect(press({ key: "k", code: "KeyK", metaKey: true }, free, false)).toBeUndefined();
  });

  it("leaves unmodified keys to text fields and terminals", () => {
    expect(press({ key: "?", code: "Slash", shiftKey: true })).toBe("shortcuts.toggle");
    expect(press({ key: "?", code: "Slash", shiftKey: true }, typing)).toBeUndefined();
  });

  it("leaves every key to the Settings recorder", () => {
    expect(
      press({ key: "k", code: "KeyK", metaKey: true }, { typing: false, recording: true }),
    ).toBeUndefined();
  });

  it("follows the user's bindings and ignores unbound chords", () => {
    const custom = resolveKeymap({ "palette.toggle": ["mod+p"] }, true);
    expect(commandForKey(key({ key: "p", code: "KeyP", metaKey: true }), custom, free, true)).toBe(
      "palette.toggle",
    );
    expect(
      commandForKey(key({ key: "k", code: "KeyK", metaKey: true }), custom, free, true),
    ).toBeUndefined();
    expect(press({ key: "r", code: "KeyR", metaKey: true })).toBeUndefined();
  });
});
