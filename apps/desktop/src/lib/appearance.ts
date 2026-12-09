import type { SpinnerVariant } from "../components/PentaSpinner";
import type { ThemeMode } from "./types";

export type AccentPresetId = "cyan" | "cobalt" | "emerald" | "amber" | "rose" | "mono";
export type LayoutStyle = "islands" | "flush";
export type UiDensity = "compact" | "default" | "comfortable";
export type CornerStyle = "sharp" | "soft" | "round";
export type CursorShape = "block" | "bar" | "underline";
export type LoaderStyle = Exclude<SpinnerVariant, "pulse">;
export type UiLocale = "en" | "vi";

export const LOADER_STYLES: Array<{ value: LoaderStyle; label: string }> = [
  { value: "orbit", label: "Orbit 3D" },
  { value: "dual-orbit", label: "Dual Orbit" },
  { value: "triad", label: "Triad 3D" },
  { value: "helix", label: "Helix Wave" },
  { value: "radar", label: "Radar Sweep" },
  { value: "neural", label: "Neural Core" },
  { value: "matrix", label: "Quantum Matrix" },
];

export interface AppearanceConfig {
  theme: ThemeMode;
  accent: AccentPresetId;
  layout: LayoutStyle;
  density: UiDensity;
  corners: CornerStyle;
  termFontSize: number;
  /** Terminal font family; empty uses the built-in Geist Mono. */
  termFontFamily: string;
  cursorStyle: CursorShape;
  cursorBlink: boolean;
  spinnerStyle: LoaderStyle;
  glassBackdrop: boolean;
  privacyBlur: boolean;
  locale: UiLocale;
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
  cursorStyle: "block",
  cursorBlink: true,
  spinnerStyle: "orbit",
  glassBackdrop: true,
  privacyBlur: false,
  locale: "en",
};

const STORAGE_KEY = "penta-appearance-v1";

/** Monospace fonts offered in Settings when installed. */
export const TERMINAL_FONT_CANDIDATES = [
  "SF Mono",
  "Menlo",
  "Monaco",
  "Andale Mono",
  "Courier New",
  "JetBrains Mono",
  "JetBrainsMono Nerd Font",
  "Fira Code",
  "FiraCode Nerd Font",
  "Cascadia Code",
  "Source Code Pro",
  "IBM Plex Mono",
  "Hack",
  "Hack Nerd Font",
  "MesloLGS NF",
  "MesloLGS Nerd Font",
  "Iosevka",
  "Inconsolata",
  "Roboto Mono",
  "Ubuntu Mono",
  "Victor Mono",
  "DejaVu Sans Mono",
];

/** One font family name: no quotes, commas or CSS punctuation, at most 64 characters. */
export function normalizeFontFamily(raw: string): string {
  return raw
    .replace(/[\p{Cc}"'`,;{}\\]/gu, "")
    .trim()
    .slice(0, 64);
}

/** The terminal font stack: the chosen family first, then `fallback`. */
export function terminalFontStack(family: string, fallback: string): string {
  const name = normalizeFontFamily(family);
  return name ? `"${name}", ${fallback}` : fallback;
}

/**
 * Whether the browser engine can render `family`: text drawn in it must differ in width from
 * both generic fallbacks, which is what an unknown family resolves to.
 */
export function isFontAvailable(family: string): boolean {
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

export function loadAppearance(): AppearanceConfig {
  if (typeof window === "undefined") {
    return DEFAULT_APPEARANCE;
  }
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (raw) {
      try {
        const parsed: unknown = JSON.parse(raw);
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          const cfg = parsed as Partial<AppearanceConfig>;
          const fontSize =
            typeof cfg.termFontSize === "number" && Number.isFinite(cfg.termFontSize)
              ? Math.max(11, Math.min(18, Math.round(cfg.termFontSize)))
              : DEFAULT_APPEARANCE.termFontSize;
          return {
            theme: cfg.theme === "light" || cfg.theme === "dark" ? cfg.theme : "dark",
            accent: ACCENT_PRESETS.some((p) => p.id === cfg.accent)
              ? (cfg.accent as AccentPresetId)
              : "cyan",
            layout: cfg.layout === "flush" ? "flush" : "islands",
            density:
              cfg.density === "compact" || cfg.density === "comfortable" ? cfg.density : "default",
            corners: cfg.corners === "sharp" || cfg.corners === "soft" ? cfg.corners : "round",
            termFontSize: fontSize,
            termFontFamily:
              typeof cfg.termFontFamily === "string" ? normalizeFontFamily(cfg.termFontFamily) : "",
            cursorStyle:
              cfg.cursorStyle === "bar" || cfg.cursorStyle === "underline"
                ? cfg.cursorStyle
                : "block",
            cursorBlink: typeof cfg.cursorBlink === "boolean" ? cfg.cursorBlink : true,
            spinnerStyle: LOADER_STYLES.some((s) => s.value === cfg.spinnerStyle)
              ? (cfg.spinnerStyle as LoaderStyle)
              : "orbit",
            glassBackdrop: typeof cfg.glassBackdrop === "boolean" ? cfg.glassBackdrop : true,
            privacyBlur: typeof cfg.privacyBlur === "boolean" ? cfg.privacyBlur : false,
            locale: cfg.locale === "vi" ? "vi" : "en",
          };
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
    window.localStorage.setItem("penta-theme", cfg.theme);
  } catch {
    // Ignore storage write errors
  }
}

export function resolveAccentHex(accent: AccentPresetId, theme: ThemeMode): string {
  const preset = ACCENT_PRESETS.find((p) => p.id === accent) ?? ACCENT_PRESETS[0];
  return theme === "light" ? (preset?.light ?? "#0e85b8") : (preset?.dark ?? "#1ba6e0");
}

export function applyAppearanceToDocument(cfg: AppearanceConfig): void {
  if (typeof document === "undefined") {
    return;
  }
  const root = document.documentElement;
  root.dataset.theme = cfg.theme;
  root.dataset.accent = cfg.accent;
  root.dataset.layout = cfg.layout;
  root.dataset.density = cfg.density;
  root.dataset.corners = cfg.corners;
  root.dataset.backdrop = cfg.glassBackdrop ? "glass" : "solid";
  root.dataset.privacy = cfg.privacyBlur ? "on" : "off";
  root.lang = cfg.locale;
}
