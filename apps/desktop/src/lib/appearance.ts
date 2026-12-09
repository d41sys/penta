import type { SpinnerVariant } from "../components/PentaSpinner";
import { DEFAULT_TSP_SETTINGS, parseTspSettings, type TspViewSettings } from "../tsp/settings";
import { OMP_THEME_NAMES } from "../tsp/theme/ompTheme";
import { type Keybindings, parseKeybindings } from "./keymap";
import { cssFamilyList, thickenStroke } from "./terminal/lookMath";
import {
  DEFAULT_PROMPT_SETTINGS,
  type PromptSettings,
  parsePromptSettings,
} from "./terminal/prompt/settings";
import type { ThemeMode } from "./types";
import { DEFAULT_WIDGET_BAR, parseWidgetBar, type WidgetBarSettings } from "./widgets";

export type ThemePreference = "system" | ThemeMode;
export type AccentPresetId = "cyan" | "cobalt" | "emerald" | "amber" | "rose" | "mono";
export type LayoutStyle = "islands" | "flush";
export type UiDensity = "compact" | "default" | "comfortable";
export type CornerStyle = "sharp" | "soft" | "round";
export type CursorShape = "block" | "bar" | "underline";
/** How the cursor draws while its terminal is not focused. */
export type CursorInactiveStyle = "outline" | "block" | "bar" | "underline" | "none";
/** Which Option keys send Meta (Esc-prefixed keys) instead of composing characters. */
export type OptionAsMeta = "off" | "both" | "left" | "right";
export type ScrollbarMode = "always" | "scrolling" | "never";
export type LoaderStyle = Exclude<SpinnerVariant, "pulse">;
export type UiLocale = "en" | "vi";
/** The mouse pointer over terminals. */
export type PointerShape = "ibeam" | "arrow";
/** What the cursor leaves behind as it moves (Tern's `cursor.trail`). */
export type CursorTrail = "off" | "warp" | "comet" | "blaze" | "sparks" | "echo";
/** What the cursor sends out when it jumps (Tern's `cursor.pulse`). */
export type CursorPulse = "off" | "ripple" | "sonic_boom" | "box_ripple" | "box_boom";
/** Which click opens a terminal link; ⌘-click always does. */
export type LinkClick = "click" | "cmd-click";
/** What a program may do through an escape code: always, after the user confirms, or never. */
export type Permission = "allow" | "ask" | "never";
/** When closing a terminal asks first. */
export type ConfirmClose = "never" | "running" | "always";

export const LOADER_STYLES: Array<{ value: LoaderStyle; label: string }> = [
  { value: "orbit", label: "Orbit 3D" },
  { value: "dual-orbit", label: "Dual Orbit" },
  { value: "triad", label: "Triad 3D" },
  { value: "helix", label: "Helix Wave" },
  { value: "radar", label: "Radar Sweep" },
  { value: "neural", label: "Neural Core" },
  { value: "matrix", label: "Quantum Matrix" },
];

/** The terminal palette that follows Penta's theme and accent; any other value names an omp palette. */
export const PENTA_PALETTE = "penta";

/** Inclusive bounds and step of each numeric terminal setting. */
export const TERM_LIMITS = {
  fontSize: { min: 8, max: 32, step: 1 },
  fontWeight: { min: 100, max: 900, step: 100 },
  lineHeight: { min: 1, max: 2, step: 0.02 },
  letterSpacing: { min: -1, max: 4, step: 0.5 },
  padding: { min: 0, max: 40, step: 2 },
  scrollback: { min: 1000, max: 100000, step: 1000 },
  minContrast: { min: 1, max: 21, step: 0.5 },
  cursorWidth: { min: 1, max: 4, step: 1 },
  scrollSpeed: { min: 25, max: 500, step: 25 },
  /** The interface's font size in px; Penta's chrome is drawn for 13. */
  uiFontSize: { min: 9, max: 24, step: 1 },
  fontThickenStrength: { min: 0, max: 255, step: 1 },
  /** Percent of contrast unfocused split panes give up. */
  unfocusedDim: { min: 0, max: 60, step: 5 },
  glassOpacity: { min: 0, max: 100, step: 5 },
  largePasteKb: { min: 1, max: 10240, step: 1 },
  /** A finished command's output longer than this folds; 0 never folds. */
  foldOutputLines: { min: 0, max: 100000, step: 50 },
} as const;

export interface AppearanceConfig {
  theme: ThemePreference;
  accent: AccentPresetId;
  layout: LayoutStyle;
  density: UiDensity;
  corners: CornerStyle;
  termFontSize: number;
  /** Terminal font family; empty uses the built-in Geist Mono. */
  termFontFamily: string;
  termFontWeight: number;
  termFontWeightBold: number;
  /** Row height as a multiple of the font's line height. */
  termLineHeight: number;
  /** Pixels added to every cell's width. */
  termLetterSpacing: number;
  /** Space between the grid and the pane edge, in pixels. */
  termPadding: number;
  termScrollback: number;
  /** `penta`, or one of omp's built-in palette names. */
  termPalette: string;
  /** Contrast xterm.js keeps between text and its background, 1 (off) to 21. */
  termMinContrast: number;
  termBoldAsBright: boolean;
  cursorStyle: CursorShape;
  cursorBlink: boolean;
  /** Bar cursor thickness in pixels. */
  cursorWidth: number;
  cursorInactiveStyle: CursorInactiveStyle;
  copyOnSelect: boolean;
  optionAsMeta: OptionAsMeta;
  /** Wheel scroll distance in percent of the default. */
  scrollSpeed: number;
  smoothScroll: boolean;
  scrollbar: ScrollbarMode;
  visualBell: boolean;
  /** Ask before pasting multi-line text outside bracketed paste, control codes or large text. */
  pasteConfirm: boolean;
  spinnerStyle: LoaderStyle;
  glassBackdrop: boolean;
  privacyBlur: boolean;
  locale: UiLocale;
  /** How program surfaces (TSP) draw. */
  programs: TspViewSettings;
  /** The widget bar along the window's foot: its widgets, look, and whether it is put away. */
  widgets: WidgetBarSettings;
  /** The interface's font size in px; null follows Penta's 13 px. */
  uiFontSize: number | null;
  /** Interface font family; empty uses the built-in sans. */
  uiFont: string;
  /** Monospace family outside the terminal grid (code views); empty uses the built-in mono. */
  codeFont: string;
  /** Families bold, italic and bold italic terminal text draw in; empty uses the terminal font's. */
  termFontFamilyBold: string;
  termFontFamilyItalic: string;
  termFontFamilyBoldItalic: string;
  /** Thicker glyphs for terminal and code text (macOS font smoothing), by `fontThickenStrength`. */
  fontThicken: boolean;
  fontThickenStrength: number;
  pointerShape: PointerShape;
  cursorTrail: CursorTrail;
  cursorPulse: CursorPulse;
  /** The bell also ripples out from the cursor, beside the edge flash. */
  bellRipple: boolean;
  /** Percent of contrast unfocused split panes give up; 0 keeps every pane at full contrast. */
  unfocusedDim: number;
  /**
   * How much of the terminal panes' background covers the window's glass behind them, 0–100 %
   * (Ghostty's `background-opacity`). The window itself is opaque: below 100 the panes show the
   * window's own glass gradient, not the desktop.
   */
  glassOpacity: number;
  linkClick: LinkClick;
  /** Programs' OSC 8 hyperlinks: opened as clicked, after showing their address, or ignored. */
  hyperlinks: Permission;
  /** Programs writing the clipboard (OSC 52). Programs never read it. */
  clipboardWrite: Permission;
  /** Programs' desktop notifications (OSC 9, 99, 777) show as toasts. */
  programNotifications: boolean;
  /** Ask before pasting more than `largePasteKb` KB. */
  confirmLargePaste: boolean;
  largePasteKb: number;
  /** Pasted control codes become visible symbols (U+2400 block), without asking. */
  sanitizePaste: boolean;
  /** Into a program that would run each line, line breaks paste as NEL, which runs nothing. */
  pasteNewlinesWithoutEnter: boolean;
  /** A URL pasted at the shell prompt is quoted, so `?` and `&` stay part of it. */
  quoteUrlsAtPrompt: boolean;
  confirmClose: ConfirmClose;
  /** The shell new terminals run, with its flags; empty runs the login shell. */
  shell: string;
  /** A finished command's output longer than this many lines folds; 0 never folds. */
  foldOutputLines: number;
  /** Penta draws the shell's prompt bar itself (zsh, bash); applies to new terminals. */
  nativePrompt: boolean;
  /** The native prompt's style and the parts picked over it (Tern's `prompt_style`, `prompt_parts`). */
  prompt: PromptSettings;
  /** The shell's Tab completions show in a popover at the cursor (zsh); new terminals. */
  nativeCompletion: boolean;
  /** Shows or hides Penta from any app, e.g. `Alt+Space`; empty: none. */
  globalHotkey: string;
  /** Keyboard shortcuts over the defaults: command id → chords; an empty list unbinds. */
  keybindings: Keybindings;
}

export interface AccentPreset {
  id: AccentPresetId;
  label: string;
  dark: string;
  light: string;
}

export const ACCENT_PRESETS: AccentPreset[] = [
  { id: "cyan", label: "Tern Cyan", dark: "#1ba6e0", light: "#0e85b8" },
  { id: "cobalt", label: "Cobalt", dark: "#4f8df7", light: "#2563eb" },
  { id: "emerald", label: "Emerald", dark: "#34c174", light: "#15803d" },
  { id: "amber", label: "Amber", dark: "#e8a33d", light: "#b45309" },
  { id: "rose", label: "Rose", dark: "#f06285", light: "#be123c" },
  { id: "mono", label: "Monochrome", dark: "#9ba3b1", light: "#4b5262" },
];

export const DEFAULT_APPEARANCE: AppearanceConfig = {
  theme: "dark",
  accent: "cyan",
  layout: "islands",
  density: "default",
  corners: "round",
  termFontSize: 13,
  termFontFamily: "",
  termFontWeight: 400,
  termFontWeightBold: 700,
  termLineHeight: 1.38,
  termLetterSpacing: 0,
  termPadding: 10,
  termScrollback: 10000,
  termPalette: PENTA_PALETTE,
  termMinContrast: 1,
  termBoldAsBright: true,
  cursorStyle: "block",
  cursorBlink: true,
  cursorWidth: 1,
  cursorInactiveStyle: "outline",
  copyOnSelect: false,
  optionAsMeta: "off",
  scrollSpeed: 100,
  smoothScroll: true,
  scrollbar: "scrolling",
  visualBell: true,
  pasteConfirm: true,
  spinnerStyle: "orbit",
  glassBackdrop: true,
  privacyBlur: false,
  locale: "en",
  programs: DEFAULT_TSP_SETTINGS,
  widgets: DEFAULT_WIDGET_BAR,
  uiFontSize: null,
  uiFont: "",
  codeFont: "",
  termFontFamilyBold: "",
  termFontFamilyItalic: "",
  termFontFamilyBoldItalic: "",
  fontThicken: false,
  fontThickenStrength: 128,
  pointerShape: "ibeam",
  cursorTrail: "off",
  cursorPulse: "off",
  bellRipple: true,
  unfocusedDim: 0,
  glassOpacity: 100,
  linkClick: "click",
  hyperlinks: "ask",
  clipboardWrite: "ask",
  programNotifications: true,
  confirmLargePaste: true,
  largePasteKb: 5,
  sanitizePaste: false,
  pasteNewlinesWithoutEnter: false,
  quoteUrlsAtPrompt: true,
  confirmClose: "running",
  shell: "",
  foldOutputLines: 0,
  nativePrompt: false,
  prompt: DEFAULT_PROMPT_SETTINGS,
  nativeCompletion: false,
  globalHotkey: "",
  keybindings: {},
};

const STORAGE_KEY = "penta-appearance-v1";

/** One font family name: no quotes, commas or CSS punctuation, at most 64 characters. */
export function normalizeFontFamily(raw: string): string {
  return raw
    .replace(/[\p{Cc}"'`,;{}\\]/gu, "")
    .trim()
    .slice(0, 64);
}

/** Bundled Nerd Font icons (base.css), limited to icon code points by `unicode-range`. */
const NERD_SYMBOLS_FAMILY = '"Penta Nerd Symbols"';

/** The terminal font stack: the chosen family, the bundled Nerd Font icons, then `fallback`. */
export function terminalFontStack(family: string, fallback: string): string {
  const name = normalizeFontFamily(family);
  return name
    ? `"${name}", ${NERD_SYMBOLS_FAMILY}, ${fallback}`
    : `${NERD_SYMBOLS_FAMILY}, ${fallback}`;
}

/**
 * Whether the browser engine can render `family`: text drawn in it must differ in width from
 * both generic fallbacks, which is what an unknown family resolves to.
 */
export function isFontAvailable(family: string): boolean {
  if (typeof document === "undefined") return false;
  const ctx = document.createElement("canvas").getContext("2d");
  if (!ctx) return false;
  const sample = "mmmmmmmmmmlli0O@#WW";
  return ["monospace", "serif"].some((generic) => {
    ctx.font = `72px ${generic}`;
    const base = ctx.measureText(sample).width;
    ctx.font = `72px "${family}", ${generic}`;
    return ctx.measureText(sample).width !== base;
  });
}

type Limit = { readonly min: number; readonly max: number; readonly step: number };

/** `value` clamped to `limit` and snapped to its step, or `fallback` when it is not a number. */
export function clampSetting(value: unknown, limit: Limit, fallback: number): number {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    return fallback;
  }
  const snapped = limit.min + Math.round((value - limit.min) / limit.step) * limit.step;
  return Number(Math.max(limit.min, Math.min(limit.max, snapped)).toFixed(2));
}

/** The terminal font size one zoom step from `size` (`0` resets to the default). */
export function zoomTermFontSize(size: number, direction: -1 | 0 | 1): number {
  return direction === 0
    ? DEFAULT_APPEARANCE.termFontSize
    : clampSetting(size + direction, TERM_LIMITS.fontSize, DEFAULT_APPEARANCE.termFontSize);
}

function oneOf<T extends string>(value: unknown, allowed: readonly T[], fallback: T): T {
  return allowed.includes(value as T) ? (value as T) : fallback;
}

function flag(value: unknown, fallback: boolean): boolean {
  return typeof value === "boolean" ? value : fallback;
}

/** Appearance from stored JSON, each field validated or defaulted on its own; null when not an object. */
export function parseAppearance(raw: unknown): AppearanceConfig | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return null;
  }
  const cfg = raw as Record<string, unknown>;
  const d = DEFAULT_APPEARANCE;
  const L = TERM_LIMITS;
  return {
    theme: oneOf(cfg.theme, ["system", "dark", "light"], d.theme),
    accent: oneOf(
      cfg.accent,
      ACCENT_PRESETS.map((p) => p.id),
      d.accent,
    ),
    layout: oneOf(cfg.layout, ["islands", "flush"], d.layout),
    density: oneOf(cfg.density, ["compact", "default", "comfortable"], d.density),
    corners: oneOf(cfg.corners, ["sharp", "soft", "round"], d.corners),
    termFontSize: clampSetting(cfg.termFontSize, L.fontSize, d.termFontSize),
    termFontFamily:
      typeof cfg.termFontFamily === "string" ? normalizeFontFamily(cfg.termFontFamily) : "",
    termFontWeight: clampSetting(cfg.termFontWeight, L.fontWeight, d.termFontWeight),
    termFontWeightBold: clampSetting(cfg.termFontWeightBold, L.fontWeight, d.termFontWeightBold),
    termLineHeight: clampSetting(cfg.termLineHeight, L.lineHeight, d.termLineHeight),
    termLetterSpacing: clampSetting(cfg.termLetterSpacing, L.letterSpacing, d.termLetterSpacing),
    termPadding: clampSetting(cfg.termPadding, L.padding, d.termPadding),
    termScrollback: clampSetting(cfg.termScrollback, L.scrollback, d.termScrollback),
    termPalette: oneOf(cfg.termPalette, [PENTA_PALETTE, ...OMP_THEME_NAMES], d.termPalette),
    termMinContrast: clampSetting(cfg.termMinContrast, L.minContrast, d.termMinContrast),
    termBoldAsBright: flag(cfg.termBoldAsBright, d.termBoldAsBright),
    cursorStyle: oneOf(cfg.cursorStyle, ["block", "bar", "underline"], d.cursorStyle),
    cursorBlink: flag(cfg.cursorBlink, d.cursorBlink),
    cursorWidth: clampSetting(cfg.cursorWidth, L.cursorWidth, d.cursorWidth),
    cursorInactiveStyle: oneOf(
      cfg.cursorInactiveStyle,
      ["outline", "block", "bar", "underline", "none"],
      d.cursorInactiveStyle,
    ),
    copyOnSelect: flag(cfg.copyOnSelect, d.copyOnSelect),
    optionAsMeta: oneOf(cfg.optionAsMeta, ["off", "both", "left", "right"], d.optionAsMeta),
    scrollSpeed: clampSetting(cfg.scrollSpeed, L.scrollSpeed, d.scrollSpeed),
    smoothScroll: flag(cfg.smoothScroll, d.smoothScroll),
    scrollbar: oneOf(cfg.scrollbar, ["always", "scrolling", "never"], d.scrollbar),
    visualBell: flag(cfg.visualBell, d.visualBell),
    pasteConfirm: flag(cfg.pasteConfirm, d.pasteConfirm),
    spinnerStyle: oneOf(
      cfg.spinnerStyle,
      LOADER_STYLES.map((s) => s.value),
      d.spinnerStyle,
    ),
    glassBackdrop: flag(cfg.glassBackdrop, d.glassBackdrop),
    privacyBlur: flag(cfg.privacyBlur, d.privacyBlur),
    locale: oneOf(cfg.locale, ["en", "vi"], d.locale),
    programs: parseTspSettings(cfg.programs),
    widgets: parseWidgetBar(cfg.widgets),
    uiFontSize:
      cfg.uiFontSize === null || cfg.uiFontSize === undefined
        ? null
        : clampSetting(cfg.uiFontSize, L.uiFontSize, 13),
    uiFont: typeof cfg.uiFont === "string" ? normalizeFontFamily(cfg.uiFont) : "",
    codeFont: typeof cfg.codeFont === "string" ? normalizeFontFamily(cfg.codeFont) : "",
    termFontFamilyBold:
      typeof cfg.termFontFamilyBold === "string" ? normalizeFontFamily(cfg.termFontFamilyBold) : "",
    termFontFamilyItalic:
      typeof cfg.termFontFamilyItalic === "string"
        ? normalizeFontFamily(cfg.termFontFamilyItalic)
        : "",
    termFontFamilyBoldItalic:
      typeof cfg.termFontFamilyBoldItalic === "string"
        ? normalizeFontFamily(cfg.termFontFamilyBoldItalic)
        : "",
    fontThicken: flag(cfg.fontThicken, d.fontThicken),
    fontThickenStrength: clampSetting(
      cfg.fontThickenStrength,
      L.fontThickenStrength,
      d.fontThickenStrength,
    ),
    pointerShape: oneOf(cfg.pointerShape, ["ibeam", "arrow"], d.pointerShape),
    cursorTrail: oneOf(
      cfg.cursorTrail,
      ["off", "warp", "comet", "blaze", "sparks", "echo"],
      d.cursorTrail,
    ),
    cursorPulse: oneOf(
      cfg.cursorPulse,
      ["off", "ripple", "sonic_boom", "box_ripple", "box_boom"],
      d.cursorPulse,
    ),
    bellRipple: flag(cfg.bellRipple, d.bellRipple),
    unfocusedDim: clampSetting(cfg.unfocusedDim, L.unfocusedDim, d.unfocusedDim),
    glassOpacity: clampSetting(cfg.glassOpacity, L.glassOpacity, d.glassOpacity),
    linkClick: oneOf(cfg.linkClick, ["click", "cmd-click"], d.linkClick),
    hyperlinks: oneOf(cfg.hyperlinks, ["allow", "ask", "never"], d.hyperlinks),
    clipboardWrite: oneOf(cfg.clipboardWrite, ["allow", "ask", "never"], d.clipboardWrite),
    programNotifications: flag(cfg.programNotifications, d.programNotifications),
    confirmLargePaste: flag(cfg.confirmLargePaste, d.confirmLargePaste),
    largePasteKb: clampSetting(cfg.largePasteKb, L.largePasteKb, d.largePasteKb),
    sanitizePaste: flag(cfg.sanitizePaste, d.sanitizePaste),
    pasteNewlinesWithoutEnter: flag(cfg.pasteNewlinesWithoutEnter, d.pasteNewlinesWithoutEnter),
    quoteUrlsAtPrompt: flag(cfg.quoteUrlsAtPrompt, d.quoteUrlsAtPrompt),
    confirmClose: oneOf(cfg.confirmClose, ["never", "running", "always"], d.confirmClose),
    shell: typeof cfg.shell === "string" ? normalizeShell(cfg.shell) : "",
    foldOutputLines: clampSetting(cfg.foldOutputLines, L.foldOutputLines, d.foldOutputLines),
    nativePrompt: flag(cfg.nativePrompt, d.nativePrompt),
    prompt: parsePromptSettings(cfg.prompt),
    nativeCompletion: flag(cfg.nativeCompletion, d.nativeCompletion),
    globalHotkey: typeof cfg.globalHotkey === "string" ? cfg.globalHotkey.trim().slice(0, 64) : "",
    keybindings: parseKeybindings(cfg.keybindings),
  };
}

/** A shell command line as typed: no control characters, at most 512 characters. */
export function normalizeShell(raw: string): string {
  let out = "";
  for (const ch of raw) {
    const code = ch.codePointAt(0) ?? 0;
    if (code >= 0x20 && code !== 0x7f && !(code >= 0x80 && code <= 0x9f)) {
      out += ch;
    }
  }
  return out.trim().slice(0, 512);
}

export function loadAppearance(): AppearanceConfig {
  if (typeof window === "undefined") {
    return DEFAULT_APPEARANCE;
  }
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (raw) {
      try {
        const parsed = parseAppearance(JSON.parse(raw));
        if (parsed) {
          return parsed;
        }
      } catch {
        // Fall through to legacy theme migration when stored appearance JSON is invalid
      }
    }
    const legacyTheme = window.localStorage.getItem("penta-theme");
    if (legacyTheme === "light" || legacyTheme === "dark") {
      return { ...DEFAULT_APPEARANCE, theme: legacyTheme };
    }
  } catch {
    // Ignore storage read errors
  }
  return DEFAULT_APPEARANCE;
}

export function saveAppearance(cfg: AppearanceConfig): void {
  if (typeof window === "undefined") {
    return;
  }
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(cfg));
  } catch {
    // Ignore storage write errors
  }
}

const DARK_QUERY = "(prefers-color-scheme: dark)";

/** Whether the system appearance is dark (dark when the engine cannot tell). */
export function systemPrefersDark(): boolean {
  return typeof window === "undefined" || window.matchMedia?.(DARK_QUERY).matches !== false;
}

/** Calls `listener` whenever the system appearance flips; returns the unsubscribe. */
export function subscribeSystemTheme(listener: () => void): () => void {
  const query = typeof window === "undefined" ? undefined : window.matchMedia?.(DARK_QUERY);
  query?.addEventListener("change", listener);
  return () => query?.removeEventListener("change", listener);
}

/** The light or dark theme Penta draws with for `preference`. */
export function resolveTheme(preference: ThemePreference, systemDark: boolean): ThemeMode {
  if (preference === "system") {
    return systemDark ? "dark" : "light";
  }
  return preference;
}

export function resolveAccentHex(accent: AccentPresetId, theme: ThemeMode): string {
  const preset = ACCENT_PRESETS.find((p) => p.id === accent) ?? ACCENT_PRESETS[0];
  return theme === "light" ? (preset?.light ?? "#0e85b8") : (preset?.dark ?? "#1ba6e0");
}

/** Puts `cfg` on `<html>`; `theme` is the resolved light or dark theme. */
export function applyAppearanceToDocument(cfg: AppearanceConfig, theme: ThemeMode): void {
  if (typeof document === "undefined") {
    return;
  }
  const root = document.documentElement;
  root.dataset.theme = theme;
  root.dataset.accent = cfg.accent;
  root.dataset.layout = cfg.layout;
  root.dataset.density = cfg.density;
  root.dataset.corners = cfg.corners;
  root.dataset.backdrop = cfg.glassBackdrop ? "glass" : "solid";
  root.dataset.privacy = cfg.privacyBlur ? "on" : "off";
  root.lang = cfg.locale;
  // The UI and code fonts ahead of the built-in faces (tokens.css); the terminal keeps its own.
  const families: Array<[string, string, string]> = [
    ["--font-sans", cfg.uiFont, "var(--font-sans-builtin)"],
    ["--font-mono", cfg.codeFont, "var(--font-mono-builtin)"],
  ];
  for (const [property, family, fallback] of families) {
    const name = normalizeFontFamily(family);
    if (name) root.style.setProperty(property, cssFamilyList(name, fallback));
    else root.style.removeProperty(property);
  }
  root.dataset.termPointer = cfg.pointerShape;
  root.dataset.thicken = cfg.fontThicken ? "on" : "off";
  root.style.setProperty("--penta-thicken", `${thickenStroke(cfg.fontThickenStrength)}px`);
  root.style.setProperty("--penta-unfocused-dim", `${cfg.unfocusedDim / 100}`);
  root.style.setProperty("--penta-glass-opacity", `${cfg.glassOpacity / 100}`);
}
