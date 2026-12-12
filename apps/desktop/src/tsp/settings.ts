import { OMP_THEME_NAMES } from "./theme/ompTheme";

/**
 * How Penta draws program surfaces (Settings › Programs). These mirror Tern's surface settings:
 * https://docs.stencil.so/tern/ (Settings › Appearance › Programs, Agents › Chat).
 */

export type TspChatStyle = "reader" | "spine" | "console";
export type TspHeadings = "auto" | "annotated" | "sized";
export type TspMarkdownColors = "auto" | "plain" | "theme";
export type TspDiffLayout = "inline" | "split";
export type TspComposerText = "plain" | "markdown";
export type TspPrefsPlacement = "overlay" | "beside";
export type TspChatWidth = "standard" | "wide" | "full";

export interface TspViewSettings {
  /** Off: Penta never answers a program's TSP hello, so programs draw rows in the grid. */
  enabled: boolean;
  chatStyle: TspChatStyle;
  /** Group a turn's tool calls and thoughts under one "Worked for …" row. */
  foldWork: boolean;
  /** Show each thought as a folded "Thought for 5s" row instead of open text. */
  foldThinking: boolean;
  /** Lines a folded thought previews, 1–5. */
  thoughtLines: number;
  headings: TspHeadings;
  markdownColors: TspMarkdownColors;
  diffs: TspDiffLayout;
  /** Tab stop width in code and diff views, 1–16. */
  tabWidth: number;
  wrapCode: boolean;
  composerText: TspComposerText;
  /** Mouse selection and caret placement in a program's composer (needs the program's `edit`). */
  nativeEditing: boolean;
  keepComposerOpen: boolean;
  chatWidth: TspChatWidth;
  /** Where a program's settings sheet (`prefs`) opens. */
  prefsPlacement: TspPrefsPlacement;
  /** Width of the docked settings sheet in px (at most 60 % of the pane). */
  prefsWidth: number;
  /** omp palette surfaces colour theme keys from; `auto` is omp's `dark` or `light` by app theme. */
  programTheme: string;
}

export const DEFAULT_TSP_SETTINGS: TspViewSettings = {
  enabled: false,
  chatStyle: "reader",
  foldWork: true,
  foldThinking: false,
  thoughtLines: 1,
  headings: "auto",
  markdownColors: "auto",
  diffs: "inline",
  tabWidth: 3,
  wrapCode: true,
  composerText: "markdown",
  nativeEditing: true,
  keepComposerOpen: false,
  chatWidth: "standard",
  prefsPlacement: "overlay",
  prefsWidth: 440,
  programTheme: "auto",
};

function pick<T extends string>(value: unknown, allowed: readonly T[], fallback: T): T {
  return allowed.includes(value as T) ? (value as T) : fallback;
}

function flag(value: unknown, fallback: boolean): boolean {
  return typeof value === "boolean" ? value : fallback;
}

function whole(value: unknown, min: number, max: number, fallback: number): number {
  return typeof value === "number" && Number.isFinite(value)
    ? Math.max(min, Math.min(max, Math.round(value)))
    : fallback;
}

/** Settings from stored JSON, each field clamped or defaulted on its own. */
export function parseTspSettings(raw: unknown): TspViewSettings {
  const d = DEFAULT_TSP_SETTINGS;
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return d;
  }
  const v = raw as Record<string, unknown>;
  return {
    enabled: flag(v.enabled, d.enabled),
    chatStyle: pick(v.chatStyle, ["reader", "spine", "console"], d.chatStyle),
    foldWork: flag(v.foldWork, d.foldWork),
    foldThinking: flag(v.foldThinking, d.foldThinking),
    thoughtLines: whole(v.thoughtLines, 1, 5, d.thoughtLines),
    headings: pick(v.headings, ["auto", "annotated", "sized"], d.headings),
    markdownColors: pick(v.markdownColors, ["auto", "plain", "theme"], d.markdownColors),
    diffs: pick(v.diffs, ["inline", "split"], d.diffs),
    tabWidth: whole(v.tabWidth, 1, 16, d.tabWidth),
    wrapCode: flag(v.wrapCode, d.wrapCode),
    composerText: pick(v.composerText, ["plain", "markdown"], d.composerText),
    nativeEditing: flag(v.nativeEditing, d.nativeEditing),
    keepComposerOpen: flag(v.keepComposerOpen, d.keepComposerOpen),
    chatWidth: pick(v.chatWidth, ["standard", "wide", "full"], d.chatWidth),
    prefsPlacement: pick(v.prefsPlacement, ["overlay", "beside"], d.prefsPlacement),
    prefsWidth: whole(v.prefsWidth, 280, 1200, d.prefsWidth),
    programTheme:
      typeof v.programTheme === "string" &&
      (v.programTheme === "auto" || OMP_THEME_NAMES.includes(v.programTheme))
        ? v.programTheme
        : d.programTheme,
  };
}

let current: TspViewSettings = DEFAULT_TSP_SETTINGS;
const listeners = new Set<() => void>();

/** The settings every surface view draws with; the app sets them from its appearance config. */
export function setTspViewSettings(next: TspViewSettings): void {
  if (next === current) {
    return;
  }
  current = next;
  for (const listener of [...listeners]) {
    listener();
  }
}

export function getTspViewSettings(): TspViewSettings {
  return current;
}

export function subscribeTspViewSettings(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}
