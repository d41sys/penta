import { PANE_CATALOG } from "./splitTree";
import type { PaneKind } from "./types";

/**
 * Penta's keyboard commands, their default chords and the user's overrides.
 *
 * A chord is a canonical string: modifiers in a fixed order, then one key, joined by `+`
 * (`mod+shift+d`, `alt+space`, `?`). `mod` is the platform's primary modifier: ⌘ on macOS,
 * Ctrl elsewhere. The other physical modifier is `ctrl` on macOS and `meta` (Super/Win)
 * elsewhere, so a chord written with `mod` means the same shortcut on every platform.
 */

type Modifier = "mod" | "ctrl" | "meta" | "alt" | "shift";

const MODIFIER_ORDER: readonly Modifier[] = ["mod", "ctrl", "meta", "alt", "shift"];

const IS_MAC =
  typeof navigator !== "undefined" &&
  /Mac|iPhone|iPad/.test(`${navigator.platform ?? ""} ${navigator.userAgent ?? ""}`);

export type KeyGroup = "window" | "tabs" | "splits" | "views" | "terminal" | "workspace";

export const KEY_GROUP_LABELS: Readonly<Record<KeyGroup, string>> = {
  window: "Window",
  tabs: "Tabs and panes",
  splits: "Blocks and splits",
  views: "Open views",
  terminal: "Terminal",
  workspace: "Workspace & daemons",
};

type FixedCommandId =
  | "palette.toggle"
  | "shortcuts.toggle"
  | "pane.close"
  | "split.right"
  | "split.down"
  | "pane.focus.left"
  | "pane.focus.right"
  | "pane.focus.up"
  | "pane.focus.down"
  | "font.bigger"
  | "font.smaller"
  | "font.reset"
  | "theme.toggle"
  | "notifications.toggle"
  | "proxy.toggle"
  | "intercept.toggle"
  | "intercept.forward"
  | "intercept.drop"
  | "curl.import";

export type CommandId = FixedCommandId | `open.${PaneKind}`;

export interface KeyCommand {
  id: CommandId;
  group: KeyGroup;
  label: string;
  defaults: readonly string[];
}

const FIXED_COMMANDS: readonly KeyCommand[] = [
  { id: "palette.toggle", group: "window", label: "Command palette", defaults: ["mod+k"] },
  {
    id: "shortcuts.toggle",
    group: "window",
    label: "Keyboard shortcuts",
    defaults: ["mod+/", "?"],
  },
  { id: "theme.toggle", group: "window", label: "Switch light / dark theme", defaults: [] },
  { id: "notifications.toggle", group: "window", label: "Notifications", defaults: [] },
  { id: "pane.close", group: "tabs", label: "Close pane", defaults: ["mod+w"] },
  {
    id: "pane.focus.left",
    group: "tabs",
    label: "Focus the pane to the left",
    defaults: ["mod+alt+arrowleft"],
  },
  {
    id: "pane.focus.right",
    group: "tabs",
    label: "Focus the pane to the right",
    defaults: ["mod+alt+arrowright"],
  },
  {
    id: "pane.focus.up",
    group: "tabs",
    label: "Focus the pane above",
    defaults: ["mod+alt+arrowup"],
  },
  {
    id: "pane.focus.down",
    group: "tabs",
    label: "Focus the pane below",
    defaults: ["mod+alt+arrowdown"],
  },
  // The ids keep their old names so saved keybindings still apply; Split placement picks the side.
  { id: "split.right", group: "splits", label: "Split terminal", defaults: ["mod+d"] },
  {
    id: "split.down",
    group: "splits",
    label: "Split terminal the other way",
    defaults: ["mod+shift+d"],
  },
  {
    id: "font.bigger",
    group: "terminal",
    label: "Increase terminal font size",
    defaults: ["mod+=", "mod++"],
  },
  {
    id: "font.smaller",
    group: "terminal",
    label: "Decrease terminal font size",
    defaults: ["mod+-"],
  },
  { id: "font.reset", group: "terminal", label: "Reset terminal font size", defaults: ["mod+0"] },
  { id: "proxy.toggle", group: "workspace", label: "Start / stop MITM proxy", defaults: [] },
  // Burp's Ctrl+F / Ctrl+D are taken here (find, split), and chords are app-wide, so Intercept
  // uses ⌘⇧ chords that work while the message editor has focus.
  {
    id: "intercept.toggle",
    group: "workspace",
    label: "Turn intercept on / off",
    defaults: ["mod+shift+i"],
  },
  {
    id: "intercept.forward",
    group: "workspace",
    label: "Forward the selected intercepted message",
    defaults: ["mod+shift+f"],
  },
  {
    id: "intercept.drop",
    group: "workspace",
    label: "Drop the selected intercepted message",
    defaults: ["mod+shift+x"],
  },
  { id: "curl.import", group: "workspace", label: "Import cURL into Repeater", defaults: [] },
];

/** User overrides: command id → its chords (replacing the defaults); an empty list unbinds it. */
export type Keybindings = Readonly<Partial<Record<CommandId, readonly string[]>>>;

const MODIFIER_ALIASES: Readonly<Record<string, Modifier | "cmd" | "control">> = {
  mod: "mod",
  cmdorctrl: "mod",
  commandorcontrol: "mod",
  primary: "mod",
  cmd: "cmd",
  command: "cmd",
  meta: "cmd",
  super: "cmd",
  win: "cmd",
  "⌘": "cmd",
  ctrl: "control",
  control: "control",
  "⌃": "control",
  alt: "alt",
  option: "alt",
  opt: "alt",
  "⌥": "alt",
  shift: "shift",
  "⇧": "shift",
};

const NAMED_KEYS: ReadonlySet<string> = new Set([
  "escape",
  "enter",
  "tab",
  "space",
  "backspace",
  "delete",
  "insert",
  "home",
  "end",
  "pageup",
  "pagedown",
  "arrowup",
  "arrowdown",
  "arrowleft",
  "arrowright",
  ...Array.from({ length: 24 }, (_, i) => `f${i + 1}`),
]);

const KEY_ALIASES: Readonly<Record<string, string>> = {
  esc: "escape",
  return: "enter",
  "⏎": "enter",
  "↩": "enter",
  " ": "space",
  spacebar: "space",
  del: "delete",
  "⌫": "backspace",
  ins: "insert",
  pgup: "pageup",
  pgdn: "pagedown",
  up: "arrowup",
  down: "arrowdown",
  left: "arrowleft",
  right: "arrowright",
  "↑": "arrowup",
  "↓": "arrowdown",
  "←": "arrowleft",
  "→": "arrowright",
  plus: "+",
};

function isCased(char: string): boolean {
  return char.toLowerCase() !== char.toUpperCase();
}

/** A single character whose Shift is already in the character itself (`?`, `+`, `!`). */
function isShiftedInChar(key: string): boolean {
  return [...key].length === 1 && !isCased(key) && !/^[0-9]$/.test(key);
}

function canonicalKey(raw: string): string | null {
  const lower = raw.toLowerCase();
  const key = KEY_ALIASES[lower] ?? KEY_ALIASES[raw] ?? lower;
  if (NAMED_KEYS.has(key)) return key;
  if ([...key].length === 1 && !/[\p{Cc}\s]/u.test(key)) return key;
  return null;
}

function join(mods: ReadonlySet<Modifier>, key: string): string {
  const parts = MODIFIER_ORDER.filter(
    (m) => mods.has(m) && !(m === "shift" && isShiftedInChar(key)),
  );
  return [...parts, key].join("+");
}

/**
 * Parses a chord as people write it (`Cmd+Shift+D`, `⌘⇧D`, `ctrl+alt+delete`, `mod++`) into its
 * canonical form for this platform, or null when it has no key or an unknown part.
 */
export function normalizeChord(raw: string, mac: boolean = IS_MAC): string | null {
  let text = raw.trim();
  if (!text) return null;
  // Glyph prefixes (`⌘⇧D`) carry no separators: give each its own `+`.
  text = text.replace(/[⌘⌃⌥⇧]/g, (g) => `${g}+`).replace(/\+{2,}(?=[^+])/g, "+");
  const parts = text.split("+").map((p) => p.trim());
  let keyRaw: string | undefined;
  if (text.endsWith("+") && parts.length >= 2 && parts.at(-1) === "" && parts.at(-2) === "") {
    keyRaw = "+";
    parts.splice(-2);
  } else {
    keyRaw = parts.pop();
  }
  if (keyRaw === undefined || keyRaw === "") return null;
  const mods = new Set<Modifier>();
  for (const part of parts) {
    const alias = MODIFIER_ALIASES[part.toLowerCase()];
    if (!alias) return null;
    if (alias === "cmd") mods.add(mac ? "mod" : "meta");
    else if (alias === "control") mods.add(mac ? "ctrl" : "mod");
    else mods.add(alias);
  }
  const key = canonicalKey(keyRaw);
  return key ? join(mods, key) : null;
}

/** Every command, in the order a chord claimed by two of them resolves (first wins). */
export const KEY_COMMANDS: readonly KeyCommand[] = [
  ...FIXED_COMMANDS,
  ...PANE_CATALOG.map(
    (pane): KeyCommand => ({
      id: `open.${pane.kind}`,
      group: "views",
      label: pane.kind === "terminal" ? "New terminal tab" : `Open ${pane.title}`,
      // The catalog's badges are macOS glyphs (`⌘1`); read on macOS terms they become `mod+1`.
      defaults: pane.shortcut ? [normalizeChord(pane.shortcut, true) ?? pane.shortcut] : [],
    }),
  ),
];

const COMMAND_IDS: ReadonlySet<string> = new Set(KEY_COMMANDS.map((c) => c.id));

function isCommandId(id: string): id is CommandId {
  return COMMAND_IDS.has(id);
}

/** The subset of a `KeyboardEvent` a chord reads. */
export interface KeyEventLike {
  key: string;
  code: string;
  metaKey: boolean;
  ctrlKey: boolean;
  altKey: boolean;
  shiftKey: boolean;
}

/** Option on macOS composes characters (`⌥=` types `≠`); the physical key names the chord. */
const CODE_SYMBOLS: Readonly<Record<string, string>> = {
  Equal: "=",
  Minus: "-",
  BracketLeft: "[",
  BracketRight: "]",
  Backslash: "\\",
  Semicolon: ";",
  Quote: "'",
  Comma: ",",
  Period: ".",
  Slash: "/",
  Backquote: "`",
};

function eventKey(e: KeyEventLike, chordModifier: boolean, mac: boolean): string | null {
  if (/^[a-z]$/i.test(e.key)) return e.key.toLowerCase();
  if (chordModifier) {
    const letter = /^Key([A-Z])$/.exec(e.code)?.[1];
    if (letter) return letter.toLowerCase();
    const digit = /^Digit([0-9])$/.exec(e.code)?.[1];
    if (digit) return digit;
    if (mac && e.altKey) {
      const symbol = CODE_SYMBOLS[e.code];
      if (symbol) return symbol;
    }
  }
  if (e.key === "Dead" || e.key === "Unidentified" || e.key === "Process") return null;
  return canonicalKey(e.key);
}

/** The canonical chord a keydown event types, or null for a lone modifier or an unknown key. */
export function eventChord(e: KeyEventLike, mac: boolean = IS_MAC): string | null {
  const mods = new Set<Modifier>();
  if (mac ? e.metaKey : e.ctrlKey) mods.add("mod");
  if (mac && e.ctrlKey) mods.add("ctrl");
  if (!mac && e.metaKey) mods.add("meta");
  if (e.altKey) mods.add("alt");
  if (e.shiftKey) mods.add("shift");
  const chordModifier = mods.has("mod") || mods.has("ctrl") || mods.has("meta") || mods.has("alt");
  const key = eventKey(e, chordModifier, mac);
  return key ? join(mods, key) : null;
}

/** A chord without ⌘/Ctrl/Alt (`?`, `f5`): it would type text, so it runs only outside text fields. */
export function isPlainChord(chord: string): boolean {
  const mods = chordModifiers(chord);
  return !mods.some((m) => m !== "shift");
}

function chordModifiers(chord: string): Modifier[] {
  const parts = chord.endsWith("++") ? [...chord.slice(0, -2).split("+"), "+"] : chord.split("+");
  return parts.slice(0, -1).filter((p): p is Modifier => MODIFIER_ORDER.includes(p as Modifier));
}

function chordKey(chord: string): string {
  return chord.endsWith("++") || chord === "+" ? "+" : (chord.split("+").at(-1) ?? "");
}

const MAC_GLYPHS: Readonly<Record<Modifier, string>> = {
  mod: "⌘",
  ctrl: "⌃",
  meta: "◆",
  alt: "⌥",
  shift: "⇧",
};

const OTHER_NAMES: Readonly<Record<Modifier, string>> = {
  mod: "Ctrl",
  ctrl: "Ctrl",
  meta: "Super",
  alt: "Alt",
  shift: "Shift",
};

const KEY_LABELS: Readonly<Record<string, string>> = {
  escape: "Esc",
  enter: "Enter",
  tab: "Tab",
  space: "Space",
  backspace: "Backspace",
  delete: "Del",
  insert: "Ins",
  home: "Home",
  end: "End",
  pageup: "PgUp",
  pagedown: "PgDn",
  arrowup: "↑",
  arrowdown: "↓",
  arrowleft: "←",
  arrowright: "→",
};

const MAC_NAMES: Readonly<Record<Modifier, string>> = {
  mod: "Cmd",
  ctrl: "Ctrl",
  meta: "Cmd",
  alt: "Option",
  shift: "Shift",
};

/** A chord as separate keycaps: `["Cmd", "Shift", "D"]` on macOS, `["Ctrl", "Shift", "D"]` elsewhere. */
export function chordKeycaps(chord: string, mac: boolean = IS_MAC): string[] {
  const key = chordKey(chord);
  const names = mac ? MAC_NAMES : OTHER_NAMES;
  return [...chordModifiers(chord).map((m) => names[m]), KEY_LABELS[key] ?? key.toUpperCase()];
}

/** How a chord reads on this platform: `⌘⇧D` on macOS, `Ctrl+Shift+D` elsewhere. */
export function formatChord(chord: string, mac: boolean = IS_MAC): string {
  if (!mac) {
    return chordKeycaps(chord, false).join("+");
  }
  const key = chordKey(chord);
  const glyphs = chordModifiers(chord).map((m) => MAC_GLYPHS[m]);
  return `${glyphs.join("")}${KEY_LABELS[key] ?? key.toUpperCase()}`;
}

const MAX_CHORDS = 8;

/** Settings → `Keybindings`: known command ids, valid chords (deduplicated), empty lists kept. */
export function parseKeybindings(raw: unknown, mac: boolean = IS_MAC): Keybindings {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) return {};
  const out: Partial<Record<CommandId, readonly string[]>> = {};
  for (const [id, value] of Object.entries(raw)) {
    if (!isCommandId(id) || !Array.isArray(value)) continue;
    const chords: string[] = [];
    for (const item of value) {
      const chord = typeof item === "string" ? normalizeChord(item.slice(0, 64), mac) : null;
      if (chord && !chords.includes(chord) && chords.length < MAX_CHORDS) chords.push(chord);
    }
    out[id] = chords;
  }
  return out;
}

export interface ResolvedKeymap {
  /** The chords that run a command, first one shown as its badge. */
  chordsOf(id: CommandId): readonly string[];
  /** The command a chord runs, if any. */
  commandFor(chord: string): CommandId | undefined;
  /** The first chord of a command, formatted for display. */
  label(id: CommandId): string | undefined;
}

function sameChords(a: readonly string[], b: readonly string[]): boolean {
  return a.length === b.length && a.every((c, i) => c === b[i]);
}

function effectiveChords(bindings: Keybindings, mac: boolean): Map<CommandId, readonly string[]> {
  const claimed = new Set<string>();
  for (const chords of Object.values(bindings)) {
    for (const chord of chords ?? []) claimed.add(chord);
  }
  const out = new Map<CommandId, readonly string[]>();
  for (const command of KEY_COMMANDS) {
    const own = bindings[command.id];
    // A user's chord replaces every default binding of its keys, as in Tern.
    out.set(
      command.id,
      own ??
        command.defaults
          .map((d) => normalizeChord(d, mac))
          .filter((c): c is string => c !== null && !claimed.has(c)),
    );
  }
  return out;
}

export function resolveKeymap(bindings: Keybindings, mac: boolean = IS_MAC): ResolvedKeymap {
  const chordsById = effectiveChords(bindings, mac);
  const byChord = new Map<string, CommandId>();
  for (const [id, chords] of chordsById) {
    for (const chord of chords) {
      if (!byChord.has(chord)) byChord.set(chord, id);
    }
  }
  return {
    chordsOf: (id) => chordsById.get(id) ?? [],
    commandFor: (chord) => byChord.get(chord),
    label: (id) => {
      const first = chordsById.get(id)?.[0];
      return first ? formatChord(first, mac) : undefined;
    },
  };
}

/** Where a keydown landed, as far as the keymap cares. */
interface KeyTarget {
  /** A text field, an editable region or a terminal: unmodified keys type there. */
  typing: boolean;
  /** Settings → Keyboard is recording a chord: every key belongs to the recorder. */
  recording: boolean;
}

/**
 * The command a keydown runs, or undefined when the key belongs to its target. The window runs it
 * before the target sees the key, so chords work in editors, terminals and inputs alike.
 */
export function commandForKey(
  e: KeyEventLike,
  keymap: ResolvedKeymap,
  target: KeyTarget,
  mac: boolean = IS_MAC,
): CommandId | undefined {
  if (target.recording) return undefined;
  const chord = eventChord(e, mac);
  if (!chord) return undefined;
  const id = keymap.commandFor(chord);
  return id && target.typing && isPlainChord(chord) ? undefined : id;
}

export interface KeyConflict {
  chord: string;
  commands: CommandId[];
}

/** Chords that more than one command claims (only hand-edited settings can do that). */
export function keymapConflicts(bindings: Keybindings, mac: boolean = IS_MAC): KeyConflict[] {
  const owners = new Map<string, CommandId[]>();
  for (const [id, chords] of effectiveChords(bindings, mac)) {
    for (const chord of chords) owners.set(chord, [...(owners.get(chord) ?? []), id]);
  }
  return [...owners]
    .filter(([, commands]) => commands.length > 1)
    .map(([chord, commands]) => ({ chord, commands }));
}

/** Whether a command's chords differ from its defaults. */
export function isCommandChanged(
  bindings: Keybindings,
  id: CommandId,
  mac: boolean = IS_MAC,
): boolean {
  const defaults = effectiveChords({}, mac).get(id) ?? [];
  return !sameChords(effectiveChords(bindings, mac).get(id) ?? [], defaults);
}

/** Drops overrides equal to the defaults, so a reset row stops counting as changed. */
function compact(next: Partial<Record<CommandId, readonly string[]>>, mac: boolean): Keybindings {
  const defaults = effectiveChords({}, mac);
  const out: Partial<Record<CommandId, readonly string[]>> = {};
  for (const [id, chords] of Object.entries(next) as [CommandId, readonly string[]][]) {
    if (!sameChords(chords, defaults.get(id) ?? [])) out[id] = chords;
  }
  return out;
}

/**
 * Adds `chord` to a command. Any other command holding it loses it, so the keymap stays
 * free of conflicts; the returned `takenFrom` names the command it was taken from.
 */
export function bindChord(
  bindings: Keybindings,
  id: CommandId,
  chord: string,
  mac: boolean = IS_MAC,
): { bindings: Keybindings; takenFrom: CommandId | undefined } {
  const current = effectiveChords(bindings, mac);
  const next: Partial<Record<CommandId, readonly string[]>> = { ...bindings };
  let takenFrom: CommandId | undefined;
  for (const [other, chords] of current) {
    if (other !== id && chords.includes(chord)) {
      takenFrom ??= other;
      next[other] = chords.filter((c) => c !== chord);
    }
  }
  const own = current.get(id) ?? [];
  next[id] = own.includes(chord) ? own : [...own, chord].slice(-MAX_CHORDS);
  // Defaults of untouched commands that this chord shadowed are now explicit.
  return { bindings: compact(next, mac), takenFrom };
}

/** Removes one chord from a command; removing its last chord leaves it unbound. */
export function unbindChord(
  bindings: Keybindings,
  id: CommandId,
  chord: string,
  mac: boolean = IS_MAC,
): Keybindings {
  const own = effectiveChords(bindings, mac).get(id) ?? [];
  return compact({ ...bindings, [id]: own.filter((c) => c !== chord) }, mac);
}

/** Restores one command's default chords (taking them back from any command that had them). */
export function resetCommand(
  bindings: Keybindings,
  id: CommandId,
  mac: boolean = IS_MAC,
): Keybindings {
  const { [id]: _dropped, ...rest } = bindings;
  let next: Keybindings = rest;
  for (const chord of effectiveChords({}, mac).get(id) ?? []) {
    next = bindChord(next, id, chord, mac).bindings;
  }
  return next;
}

const ACCELERATOR_MODIFIERS: Readonly<Record<Modifier, string>> = {
  mod: "CommandOrControl",
  ctrl: "Control",
  meta: "Super",
  alt: "Alt",
  shift: "Shift",
};

const ACCELERATOR_KEYS: Readonly<Record<string, string>> = {
  escape: "Escape",
  enter: "Enter",
  tab: "Tab",
  space: "Space",
  backspace: "Backspace",
  delete: "Delete",
  insert: "Insert",
  home: "Home",
  end: "End",
  pageup: "PageUp",
  pagedown: "PageDown",
  arrowup: "ArrowUp",
  arrowdown: "ArrowDown",
  arrowleft: "ArrowLeft",
  arrowright: "ArrowRight",
  ...Object.fromEntries(Object.entries(CODE_SYMBOLS).map(([code, symbol]) => [symbol, code])),
};

/**
 * A chord as a system-wide accelerator (`CommandOrControl+Shift+KeyK`), or null when the
 * global hotkey cannot use it: no ⌘/Ctrl/Alt/Super, or a key without a fixed physical place.
 */
export function toAccelerator(chord: string): string | null {
  if (isPlainChord(chord)) return null;
  const key = chordKey(chord);
  const name = /^[a-z]$/.test(key)
    ? `Key${key.toUpperCase()}`
    : /^[0-9]$/.test(key)
      ? `Digit${key}`
      : /^f([1-9]|1[0-9]|2[0-4])$/.test(key)
        ? key.toUpperCase()
        : ACCELERATOR_KEYS[key];
  if (!name) return null;
  return [...chordModifiers(chord).map((m) => ACCELERATOR_MODIFIERS[m]), name].join("+");
}
