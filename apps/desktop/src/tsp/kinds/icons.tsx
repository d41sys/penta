/**
 * Icon names and key names as glyphs, shared by every kind that draws an `icon` prop or keycaps.
 * View-free (imports no `../view/*`), so group files may import it at module load.
 * Icons: https://docs.stencil.so/tern/elements/data.html#icon-names, drawn as Nerd Font glyphs in
 * the bundled "Penta Nerd Symbols" face. Keys: https://docs.stencil.so/tern/elements/data.html#kbd.
 */

import type { ReactNode } from "react";
import { OMP_COMMAND_ICONS, OMP_SYMBOLS, TERN_ICONS } from "./iconData";
import { positionalKeys } from "./keys";

/** Tern's aliases (omp symbol names and common words), tried when no icon has the name. */
const ALIASES: Readonly<Record<string, string>> = {
  success: "check",
  done: "check",
  error: "x",
  failed: "x",
  warning: "warn",
  pending: "clock",
  running: "activity",
  aborted: "stop",
  cancelled: "stop",
  disabled: "minus",
  model: "sparkle",
  plan: "list",
  goal: "pin",
  loop: "redo",
  git: "branch",
  pr: "merge",
  tokens: "hash",
  speculation: "selection",
  compaction: "wand",
  context: "layers",
  cost: "hash",
  time: "clock",
  omp: "app-omp",
  hermes: "app-hermes",
  agents: "user",
  agent: "user",
  job: "run",
  cache: "database",
  input: "download",
  output: "send",
  host: "laptop",
  session: "history",
  worktree: "tree",
  bash: "terminal",
  shell: "terminal",
  python: "app-python",
  edit: "pen",
  write: "pen",
  read: "doc",
  web: "globe",
  url: "link",
  todo: "list",
  task: "layers",
  thinking: "sparkle",
  settings: "sliders",
  appearance: "ink",
  interaction: "keyboard",
  memory: "brain",
  tools: "wand",
  tasks: "list",
  providers: "server",
  plugins: "box",
  advisor: "sparkle",
  "git-branch": "branch",
  sparkles: "sparkle",
  action: "terminal",
  extension: "puzzle",
  computer: "monitor",
  stats: "chart",
  news: "newspaper",
  export: "open",
  restart: "revert",
  compress: "shrink",
  handoff: "forward",
  question: "help",
  pencil: "pen",
  folderMove: "folder-go",
  folderPlus: "folder-plus",
  folderMinus: "folder-minus",
  hammer: "app-hammer",
  prewalk: "footprints",
  jobs: "run",
  signIn: "log-in",
  signOut: "log-out",
  package: "box",
  fast: "bolt",
  voice: "mic",
  rule: "scale",
  skill: "lightbulb",
  mcp: "plug",
  path: "folder",
  token_total: "hash",
  time_spent: "clock",
  refresh: "repeat",
};

/** Names programs use that neither Tern's set nor omp's tables draw. */
const EXTRA_ICONS: Readonly<Record<string, string>> = {
  attach: "\u{F03E2}",
  square: "\u{EA72}",
  circle: "\u{EBB5}",
};

/** omp's own lookup (`ThemeSymbols.icon`, MIT): the key, `icon.*`, `cmd.*`, then a command alias. */
function ompSymbol(name: string): string | undefined {
  const camel = name.replace(/-([a-z])/g, (_, letter: string) => letter.toUpperCase());
  for (const key of [name, camel]) {
    const glyph =
      OMP_SYMBOLS[key] ??
      OMP_SYMBOLS[`icon.${key}`] ??
      OMP_SYMBOLS[`cmd.${key}`] ??
      OMP_SYMBOLS[OMP_COMMAND_ICONS[key] ?? ""];
    if (glyph) {
      return glyph;
    }
  }
  return undefined;
}

/**
 * The glyph for an icon name: a Tern icon name, then a Tern alias, then omp's symbol tables.
 * A dotted omp key (`context.speculation`, `status.error`) draws omp's own symbol; otherwise
 * anything up to the last `.` is dropped, as Tern does. Undefined for an unknown name.
 */
export function iconGlyph(name: unknown): string | undefined {
  if (typeof name !== "string" || name === "") {
    return undefined;
  }
  if (name.includes(".") && OMP_SYMBOLS[name]) {
    return OMP_SYMBOLS[name];
  }
  const base = name.slice(name.lastIndexOf(".") + 1);
  return (
    TERN_ICONS[base] ?? TERN_ICONS[ALIASES[base] ?? ""] ?? ompSymbol(base) ?? EXTRA_ICONS[base]
  );
}

/** One icon glyph; an unknown name keeps an empty slot so labels stay aligned. */
export function IconGlyph({ name, className }: { name: unknown; className?: string }): ReactNode {
  return (
    <span
      className={className ? `ico sf-ico-glyph ${className}` : "ico sf-ico-glyph"}
      aria-hidden="true"
    >
      {iconGlyph(name) ?? ""}
    </span>
  );
}

const NAMED_KEYS: Readonly<Record<string, { cap: string; spoken: string }>> = {
  ctrl: { cap: "⌃", spoken: "Control" },
  control: { cap: "⌃", spoken: "Control" },
  alt: { cap: "⌥", spoken: "Option" },
  option: { cap: "⌥", spoken: "Option" },
  opt: { cap: "⌥", spoken: "Option" },
  shift: { cap: "⇧", spoken: "Shift" },
  cmd: { cap: "⌘", spoken: "Command" },
  command: { cap: "⌘", spoken: "Command" },
  meta: { cap: "⌘", spoken: "Command" },
  super: { cap: "⌘", spoken: "Command" },
  win: { cap: "⌘", spoken: "Command" },
  enter: { cap: "⏎", spoken: "Return" },
  return: { cap: "⏎", spoken: "Return" },
  esc: { cap: "esc", spoken: "Escape" },
  escape: { cap: "esc", spoken: "Escape" },
  tab: { cap: "⇥", spoken: "⇥" },
  backspace: { cap: "⌫", spoken: "⌫" },
  delete: { cap: "⌦", spoken: "⌦" },
  del: { cap: "⌦", spoken: "⌦" },
  space: { cap: "space", spoken: "space" },
  up: { cap: "↑", spoken: "↑" },
  down: { cap: "↓", spoken: "↓" },
  left: { cap: "←", spoken: "←" },
  right: { cap: "→", spoken: "→" },
  pageup: { cap: "⇞", spoken: "⇞" },
  pagedown: { cap: "⇟", spoken: "⇟" },
  home: { cap: "↖", spoken: "↖" },
  end: { cap: "↘", spoken: "↘" },
};

/** A key name as its keycap and spoken name (Tern's `kbd` table). */
export function keyCap(name: string): { cap: string; spoken: string } {
  const named = NAMED_KEYS[name.toLowerCase()];
  if (named) {
    return named;
  }
  if ([...name].length === 1 || /^f\d+$/i.test(name)) {
    const cap = name.toUpperCase();
    return { cap, spoken: cap };
  }
  return { cap: name, spoken: name };
}

/** Keycaps for key names (non-strings skipped). `aria` replaces the spoken label. */
export function KeyCaps({
  keys,
  className,
  aria,
}: {
  keys: unknown;
  className?: string;
  aria?: string;
}): ReactNode {
  const caps = Array.isArray(keys)
    ? keys.filter((key): key is string => typeof key === "string").map(keyCap)
    : [];
  const reactKeys = positionalKeys(caps.map((key) => key.cap));
  return (
    <span
      className={className ? `sf-kbd kbds ${className}` : "sf-kbd kbds"}
      role="img"
      aria-label={aria ?? caps.map((key) => key.spoken).join(" ")}
    >
      {caps.map((key, index) => (
        <span key={reactKeys[index]} className="kbd">
          {key.cap}
        </span>
      ))}
    </span>
  );
}
